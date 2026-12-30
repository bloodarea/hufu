// runtime.go composes KEK unlock, SQLite migrations, server identity, audit, C9 Admin HTTPS and the separate mTLS listener.
// Startup binds only after durable state is ready; missing identity is generated and persisted through the OS keyring or an explicitly confirmed encrypted file.
// Shutdown rejects new work, drains tracked HTTP/tunnel streams, closes listeners, then closes SQLite; never log KEKs, private keys or upstream credentials.
package runtime

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/credentials"
	"github.com/bloodarea/hufu/internal/githelper"
	"github.com/bloodarea/hufu/internal/gui"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/provider/ocitoken"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/bloodarea/hufu/internal/tunnel"
	"github.com/bloodarea/hufu/internal/update"
)

const serverIdentityAccount = "hufud-server"

// Runtime owns the initialized service resources. Open initializes storage and
// security dependencies; Start additionally binds both independent listeners.
type Runtime struct {
	oauthGitHTTPClient *http.Client // nil in production; isolated TLS issuer in integration tests
	oauthRefreshLocks  [32]sync.Mutex
	cfg                Config
	db                 *sql.DB
	keys               secret.KeyProvider
	kekSource          string
	desktopService     *DesktopService
	updater            *update.Manager
	identity           *identity.Device
	cert               tls.Certificate // Ed25519 identity certificate for Go tunnel peers only.
	adminCert          tls.Certificate // Independent, persisted P-256 HTTPS certificate for browsers.
	fingerprint        string
	bus                *audit.Bus
	writer             *audit.Writer
	binding            *bind.Service
	credentialService  *credentials.Service
	proxyAdmissions    proxyAdmissionLimiter
	adminMutationMu    sync.Mutex
	approvalFailures   map[string]adminApprovalAttempt
	// leaseTestBackend admits a loopback Vault stub for integration tests. It is
	// never set by production code, so the TLS requirement stays enforced for
	// operators; a test cannot weaken it through configuration.
	leaseTestBackend bool
	// ociExchanger mints distribution tokens for OCI providers. It lives on the
	// runtime so its cache is shared across requests, and is built lazily because
	// it needs the runtime's outbound transport policy.
	ociExchangerOnce sync.Once
	ociExchanger     *ocitoken.Exchanger
	killSwitchMu     sync.Mutex
	killSwitchCtx    context.Context
	killSwitchCancel context.CancelFunc

	adminServer    *admin.Server
	adminSessions  *admin.MemorySessions
	adminListener  net.Listener
	tunnelListener net.Listener
	adminServeDone chan struct{}
	adminShutdown  chan struct{}
	adminURL       string
	tunnelAddr     string
	dbLock         *sqlite.FileLock
	adminGate      sync.Mutex
	adminAccepting bool
	adminRequests  sync.WaitGroup
	tunnelWG       sync.WaitGroup
	workerWG       sync.WaitGroup
	// desktopMode mirrors cfg.DesktopMode for the security wiring, so the
	// passwordless gate is decided in exactly one place.
	desktopMode       bool
	desktopGrant      admin.DesktopGrant
	tunnelMu          sync.Mutex
	tunnelConns       map[net.Conn]struct{}
	tunnelSessions    map[*tunnel.Session]struct{}
	tunnelCtx         context.Context
	tunnelCancel      context.CancelFunc
	errorCh           chan error
	started           atomic.Bool
	stopping          atomic.Bool
	shutdownOnce      sync.Once
	shutdownForceOnce sync.Once
	shutdownDone      chan struct{}
	shutdownErr       error
	shutdownDrained   bool
}

// Open initializes config, KEK, SQLite/migrations, identity, binding and audit.
// It does not open listening sockets, which also makes it suitable for CLI admin
// operations that must share the service database without starting the daemon.
func Open(ctx context.Context, cfg Config) (*Runtime, error) { return open(ctx, cfg, true) }

// OpenControlPlane initializes shared durable state without creating a TLS
// identity. Use only for local administrative commands which do not serve TLS.
func OpenControlPlane(ctx context.Context, cfg Config) (*Runtime, error) {
	return open(ctx, cfg, false)
}

func open(ctx context.Context, cfg Config, requireIdentity bool) (*Runtime, error) {
	if ctx == nil {
		return nil, errors.New("runtime: context is required")
	}
	defer clear(cfg.IdentityPassphrase)
	cfg, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("runtime: create data directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.DatabasePath), 0o700); err != nil {
		return nil, fmt.Errorf("runtime: create database directory: %w", err)
	}
	// Hold the shared database lock from version resolution through shutdown so
	// an operator mutation cannot rotate the KEK while the runtime is opening.
	dbLock, err := sqlite.Acquire(ctx, cfg.DatabasePath, sqlite.LockShared)
	if err != nil {
		return nil, fmt.Errorf("runtime: acquire database lock: %w", err)
	}
	failed := true
	defer func() {
		if failed {
			_ = dbLock.Release()
		}
	}()

	// The database is the authority after a KEK rotation: starting with the
	// retired version must fail instead of decrypting with a retired key.
	authority, err := ResolveKEKAuthority(ctx, cfg)
	if err != nil {
		return nil, err
	}
	cfg.KEKVersion = authority.Version
	keys := authority.Keys
	key, err := keys.Key(ctx, cfg.KEKVersion)
	if err != nil {
		return nil, fmt.Errorf("runtime: unlock KEK: %w", err)
	}
	clear(key)

	db, err := sqlite.OpenRuntime(ctx, cfg.DatabasePath)
	if err != nil {
		return nil, fmt.Errorf("runtime: open SQLite database: %w", err)
	}
	defer func() {
		if failed {
			_ = db.Close()
		}
	}()
	if err := sqlite.Migrate(ctx, db); err != nil {
		return nil, fmt.Errorf("runtime: migrate SQLite database: %w", err)
	}

	bus := audit.NewBus(256, 64)
	killSwitchCtx, killSwitchCancel := context.WithCancel(context.Background())
	r := &Runtime{
		cfg: cfg, db: db, keys: keys, dbLock: dbLock, kekSource: authority.Source,
		bus: bus, writer: audit.NewWriter(audit.SQLiteSink{}, bus),
		killSwitchCtx: killSwitchCtx, killSwitchCancel: killSwitchCancel,
		tunnelConns: make(map[net.Conn]struct{}), tunnelSessions: make(map[*tunnel.Session]struct{}),
		errorCh: make(chan error, 2),
	}
	r.desktopMode = cfg.DesktopMode
	if cfg.DesktopMode {
		// The desktop host must be usable on first launch without running
		// `hufud admin init`. Provisioning is idempotent and refuses to touch an
		// existing account, so a configured deployment keeps its real password.
		if _, _, err := r.ensureDesktopAdmin(ctx, time.Now()); err != nil {
			return nil, fmt.Errorf("runtime: provision the desktop administrator: %w", err)
		}
	}
	credentialService, err := credentials.NewService(db, runtimeAuthorizationAudit{r}, runtimeCredentialRevoker{r})
	if err != nil {
		return nil, fmt.Errorf("runtime: initialize credential authorization: %w", err)
	}
	r.credentialService = credentialService
	binding, err := bind.NewService(db, keys, cfg.KEKVersion)
	if err != nil {
		return nil, fmt.Errorf("runtime: initialize device binding service: %w", err)
	}
	r.binding = binding
	if r.cfg.CredentialWorker == nil {
		worker, err := githelper.NewWorker(githelper.WorkerOptions{Store: githelper.NewSQLStore(db), Keys: keys, Providers: runtimeTokenProviders{r}})
		if err != nil {
			return nil, errors.New("runtime: initialize short-token revocation worker")
		}
		r.cfg.CredentialWorker = worker
	}
	if requireIdentity {
		device, err := loadOrCreateServerIdentity(cfg)
		if err != nil {
			return nil, err
		}
		cert, err := makeServerCertificate(device)
		if err != nil {
			return nil, err
		}
		adminCert, err := loadOrCreateAdminCertificate(cfg.DataDir)
		if err != nil {
			return nil, err
		}
		fingerprint, err := identity.SPKIFingerprint(adminCert.Leaf.PublicKey)
		if err != nil {
			return nil, errors.New("runtime: compute Admin HTTPS SPKI fingerprint")
		}
		r.identity, r.cert, r.adminCert, r.fingerprint = device, cert, adminCert, fingerprint
	}
	failed = false
	return r, nil
}

func loadOrCreateServerIdentity(cfg Config) (*identity.Device, error) {
	store := cfg.IdentityStore
	if store == nil {
		store = identity.NewKeyringStore("hufu")
	}
	device, err := identity.LoadDevice(store, serverIdentityAccount)
	if err == nil {
		return device, nil
	}
	if cfg.IdentityFilePath != "" {
		if fileDevice, fileErr := identity.LoadEncryptedFile(cfg.IdentityFilePath, cfg.IdentityPassphrase); fileErr == nil {
			return fileDevice, nil
		} else if !errors.Is(fileErr, os.ErrNotExist) {
			return nil, errors.New("runtime: encrypted server identity could not be loaded")
		}
	}
	if !errors.Is(err, identity.ErrNotFound) && !errors.Is(err, identity.ErrSecureStoreUnavailable) {
		return nil, errors.New("runtime: server identity could not be loaded")
	}
	device, err = identity.GenerateDevice("Hufu server", 5*365*24*time.Hour)
	if err != nil {
		return nil, errors.New("runtime: could not generate server identity")
	}
	var fallback *identity.EncryptedFileOptions
	if cfg.IdentityFilePath != "" && len(cfg.IdentityPassphrase) > 0 {
		fallback = &identity.EncryptedFileOptions{Confirmed: true, Path: cfg.IdentityFilePath, Passphrase: cfg.IdentityPassphrase}
	}
	if _, err = identity.SaveDevice(store, serverIdentityAccount, device, fallback); err != nil {
		if errors.Is(err, identity.ErrConfirmationRequired) || errors.Is(err, identity.ErrSecureStoreUnavailable) {
			return nil, fmt.Errorf("runtime: server identity was generated but not persisted securely: %w", err)
		}
		return nil, errors.New("runtime: server identity could not be persisted")
	}
	return device, nil
}

// makeServerCertificate is used only by the Go business tunnel. Its Ed25519
// Device key remains the binding/mTLS identity; Admin HTTPS must use the separate
// persisted P-256 certificate so Windows Schannel clients can connect.
func makeServerCertificate(device *identity.Device) (tls.Certificate, error) {
	if device == nil {
		return tls.Certificate{}, errors.New("runtime: server identity unavailable")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: generate server certificate serial")
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Hufu server"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, device.Public(), device)
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: create self-signed server certificate")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: device}, nil
}

// Start binds Admin HTTPS and the separate mTLS tunnel listener and starts the
// serving goroutines. Admin configuration is finalized after binding so port 0
// tests expose the exact origin used by CSRF security.
func (r *Runtime) Start(parent context.Context) error {
	if r == nil || r.db == nil || r.cert.PrivateKey == nil || r.adminCert.PrivateKey == nil {
		return errors.New("runtime: service is not initialized")
	}
	if parent == nil {
		return errors.New("runtime: context is required")
	}
	if !r.started.CompareAndSwap(false, true) {
		return errors.New("runtime: service already started")
	}
	adminListener, err := net.Listen("tcp", r.cfg.AdminAddr)
	if err != nil {
		r.started.Store(false)
		return fmt.Errorf("runtime: bind Admin HTTPS listener: %w", err)
	}
	tunnelListener, err := net.Listen("tcp", r.cfg.TunnelAddr)
	if err != nil {
		_ = adminListener.Close()
		r.started.Store(false)
		return fmt.Errorf("runtime: bind business tunnel listener: %w", err)
	}
	actualAdmin := adminListener.Addr().String()
	host, _, err := net.SplitHostPort(actualAdmin)
	if err != nil {
		_ = adminListener.Close()
		_ = tunnelListener.Close()
		r.started.Store(false)
		return errors.New("runtime: resolve Admin listener address")
	}
	if host == "" {
		host = "127.0.0.1"
	}
	originHost := net.JoinHostPort(host, mustPort(actualAdmin))
	r.adminURL = "https://" + originHost
	r.tunnelAddr = tunnelListener.Addr().String()
	r.adminListener, r.tunnelListener = adminListener, tunnelListener

	adminHandler, err := r.adminHandler(r.adminURL)
	if err != nil {
		_ = adminListener.Close()
		_ = tunnelListener.Close()
		r.started.Store(false)
		return err
	}
	server, err := admin.NewServer(admin.Config{
		Addr:      actualAdmin,
		Origin:    r.adminURL,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{r.adminCert}},
	}, adminHandler)
	if err != nil {
		_ = adminListener.Close()
		_ = tunnelListener.Close()
		r.started.Store(false)
		return fmt.Errorf("runtime: configure Admin HTTPS server: %w", err)
	}
	r.adminServer = server
	r.adminServeDone = make(chan struct{})
	r.adminShutdown = make(chan struct{})
	r.tunnelCtx, r.tunnelCancel = context.WithCancel(parent)
	r.adminGate.Lock()
	r.adminAccepting = true
	r.adminGate.Unlock()
	go func() {
		defer close(r.adminServeDone)
		if err := server.ServeTLS(adminListener); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
			r.reportError(fmt.Errorf("runtime: Admin HTTPS listener stopped: %w", err))
		}
	}()
	r.tunnelWG.Add(1)
	go r.acceptTunnels(r.tunnelCtx, tunnelListener)
	r.workerWG.Add(1)
	go func() { defer r.workerWG.Done(); r.runVaultRecovery(r.tunnelCtx) }()
	if worker := r.cfg.CredentialWorker; worker != nil {
		r.workerWG.Add(1)
		go func() {
			defer r.workerWG.Done()
			if err := worker.Run(r.tunnelCtx); err != nil && !errors.Is(err, context.Canceled) {
				r.reportError(fmt.Errorf("runtime: credential revocation worker stopped: %w", err))
			}
		}()
	}
	tunnelFingerprint, _ := r.identity.Fingerprint()
	r.cfg.Logger.Printf("hufud ready: SPKI=%s admin_spki=%s tunnel_spki=%s admin=%s tunnel=%s", r.fingerprint, r.fingerprint, tunnelFingerprint, r.adminURL, r.tunnelAddr)
	return nil
}

func mustPort(address string) string {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return "8443"
	}
	return port
}

func (r *Runtime) adminHandler(origin string) (http.Handler, error) {
	sessions := r.adminSessions
	if sessions == nil {
		sessions = admin.NewMemorySessions()
		r.adminSessions = sessions
	}
	auth := &admin.Authenticator{
		Store:     sqliteAdminStore{db: r.db},
		Passwords: admin.Argon2idVerifier{},
		TOTP:      admin.EncryptedTOTPVerifier{Decryptor: sqlTOTPDecryptor{keys: r.keys}},
	}
	passkeys, _ := admin.NewPasskeys(nil, nil, origin, nil)
	security := admin.Security{
		Origin: origin, Auth: auth, Sessions: sessions, Passkeys: passkeys,
		// The passwordless gate exists only for the native desktop window. A --web
		// runtime leaves DesktopMode false, so this stays closed and a remote
		// visitor must present the password and any enabled second factor.
		DesktopPasswordless: r.desktopMode,
		DesktopGrant:        &r.desktopGrant,
		PasswordLogin:       r.passwordLogin(),
		DesktopAdmin:        r.desktopAdminName,
		// A local visitor may create the first administrator without the terminal
		// step; the admin layer issues the session in the same response.
		AutoProvision: r.autoProvision,
		FirstRunLocal: loopbackBootstrapRequest,
		SettingsSecurity: func() admin.SettingsSecurity {
			return admin.SettingsSecurity{KEKSource: r.kekSource, KEKVersion: r.cfg.KEKVersion, KEKRotationAvailable: r.desktopKEKAvailable()}
		},
	}
	schema, latest, schemaErr := sqlite.SchemaVersions(context.Background(), r.db)
	if schemaErr != nil || schema != latest {
		schema = 0
	}
	r.updater = update.New(r.desktopMode && r.desktopService != nil, schema)
	oauthFlows := &oauthGitOnboarding{pending: make(map[string]oauthGitDraft)}
	business := map[string]http.Handler{
		"POST /api/v1/providers/oauth/git/begin":             r.beginOAuthGit(origin, oauthFlows),
		"POST /api/v1/providers/oauth/git/finish":            r.finishOAuthGit(oauthFlows),
		"GET /api/v1/events":                                 http.HandlerFunc(r.getEvents),
		"GET /api/v1/kill-switch":                            http.HandlerFunc(r.getKillSwitch),
		"GET /api/v1/access-code/qr":                         http.HandlerFunc(r.getAccessCodeQR),
		"PUT /api/v1/kill-switch":                            http.HandlerFunc(r.putKillSwitch),
		"GET /api/v1/devices":                                http.HandlerFunc(r.getDevices),
		"GET /api/v1/audit":                                  http.HandlerFunc(r.getAudit),
		"GET /api/v1/overview":                               http.HandlerFunc(r.getOverview),
		"GET /api/v1/providers":                              http.HandlerFunc(r.getProviders),
		"GET /api/v1/providers/{id}/resources":               http.HandlerFunc(r.getProviderResources),
		"GET /api/v1/providers/{id}/registered-resources":    http.HandlerFunc(r.getRegisteredResources),
		"POST /api/v1/providers/{id}/registered-resources":   http.HandlerFunc(r.registerResources),
		"DELETE /api/v1/providers/{id}/registered-resources": http.HandlerFunc(r.unregisterResource),
		"POST /api/v1/providers":                             http.HandlerFunc(r.createProvider),
		"PUT /api/v1/providers/{id}/config":                  http.HandlerFunc(r.updateProviderConfig),
		"PATCH /api/v1/providers/{id}/status":                http.HandlerFunc(r.updateProviderStatus),
		"PUT /api/v1/providers/{id}/credentials":             http.HandlerFunc(r.replaceProviderCredentials),
		"POST /api/v1/providers/{id}/connectivity":           http.HandlerFunc(r.checkProviderConnection),
		"POST /api/v1/providers/{id}/rotate":                 http.HandlerFunc(r.providerRotate),
		"DELETE /api/v1/providers/{id}":                      http.HandlerFunc(r.deleteProvider),
		"GET /api/v1/policies":                               http.HandlerFunc(r.getPolicies),
		"POST /api/v1/policies":                              http.HandlerFunc(r.createPolicy),
		"PUT /api/v1/policies/{id}":                          http.HandlerFunc(r.updatePolicy),
		"DELETE /api/v1/policies/{id}":                       http.HandlerFunc(r.deletePolicy),
		"POST /api/v1/devices/{id}/approve":                  http.HandlerFunc(r.approveDevice),
		"POST /api/v1/devices/{id}/reject":                   http.HandlerFunc(r.rejectDeviceBind),
		"PATCH /api/v1/devices/{id}":                         http.HandlerFunc(r.renameDevice),
		"POST /api/v1/devices/{id}/revoke":                   http.HandlerFunc(r.revokeDevice),
		"POST /api/v1/devices/{id}/pause":                    http.HandlerFunc(r.pauseDevice),
		"POST /api/v1/devices/{id}/resume":                   http.HandlerFunc(r.resumeDevice),
		"GET /api/v1/credentials":                            http.HandlerFunc(r.getCredentials),
		"POST /api/v1/credentials/{id}/retry-revoke":         http.HandlerFunc(r.retryCredentialRevoke),
		"GET /api/v1/settings/totp/setup":                    http.HandlerFunc(r.totpSetup),
		"PUT /api/v1/settings/totp":                          r.setTOTP(auth),
		"PUT /api/v1/settings/auth":                          http.HandlerFunc(r.settingsAuth),
		"GET /api/v1/auth/bootstrap":                         http.HandlerFunc(r.getBootstrap),
		"GET /api/v1/settings/database/backup":               http.HandlerFunc(r.getDatabaseBackup),
		"POST /api/v1/settings/database/restore":             http.HandlerFunc(r.postDatabaseRestore),
		"POST /api/v1/settings/kek/rotate":                   http.HandlerFunc(r.postDesktopKEKRotation),
		"GET /api/v1/update/check":                           http.HandlerFunc(r.checkUpdate),
		"POST /api/v1/update/prepare":                        http.HandlerFunc(r.prepareUpdate),
		"POST /api/v1/update/apply":                          http.HandlerFunc(r.applyUpdate),
	}
	apiHandler, err := security.Handler(business)
	if err != nil {
		return nil, fmt.Errorf("runtime: compose Admin security routes: %w", err)
	}
	assets := http.FileServer(http.FS(r.cfg.Assets))
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.adminGate.Lock()
		if !r.adminAccepting {
			r.adminGate.Unlock()
			http.Error(w, "service shutting down", http.StatusServiceUnavailable)
			return
		}
		r.adminRequests.Add(1)
		r.adminGate.Unlock()
		defer r.adminRequests.Done()
		w.Header().Set("Connection", "close")
		if strings.HasPrefix(req.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, req)
			return
		}
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if req.URL.Path == oauthGitCallback {
			callback := oauthGitEndpoint(origin + oauthGitCallback)
			if callback == nil || req.TLS == nil || req.URL.EscapedPath() != oauthGitCallback || !strings.EqualFold(req.Host, callback.Host) {
				http.NotFound(w, req)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "strict-origin")
			req = req.Clone(req.Context())
			req.URL.Path = "/"
			req.URL.RawPath = ""
			req.URL.RawQuery = ""
		}
		assets.ServeHTTP(w, req)
	}), nil
}

func (r *Runtime) getKillSwitch(w http.ResponseWriter, req *http.Request) {
	enabled, err := r.KillSwitchEnabled(req.Context())
	if err != nil {
		http.Error(w, "state unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]bool{"enabled": enabled})
}

func (r *Runtime) putKillSwitch(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	body := http.MaxBytesReader(w, req.Body, 1024)
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || input.Enabled == nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := r.persistKillSwitch(req.Context(), *input.Enabled); err != nil {
		http.Error(w, "state update failed", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// KillSwitchEnabled returns the authoritative persisted global kill-switch state.
func (r *Runtime) KillSwitchEnabled(ctx context.Context) (bool, error) {
	var value string
	err := r.db.QueryRowContext(ctx, `SELECT value FROM meta_config WHERE key='global_kill_switch'`).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if value != "0" && value != "1" {
		return true, errors.New("runtime: invalid kill switch state")
	}
	return value == "1", nil
}

// TrayStatus is a read-only projection. Database uncertainty is shown red so the
// tray never presents an unknown state as healthy.
func (r *Runtime) TrayStatus() gui.TrayStatus {
	if r == nil {
		return gui.KillSwitch
	}
	if enabled, err := r.KillSwitchEnabled(context.Background()); err != nil || enabled {
		return gui.KillSwitch
	}
	var count int
	if err := r.db.QueryRow(`SELECT COUNT(*) FROM device_bind_requests WHERE status='pending' AND expires_at>?`, time.Now().Unix()).Scan(&count); err != nil {
		return gui.KillSwitch
	}
	if count > 0 {
		return gui.PendingApproval
	}
	return gui.Normal
}

// OnKillSwitch authorizes only the desktop shell's navigation to the C9 card. It
// intentionally performs no state mutation: the tray is not an auth principal.
func (r *Runtime) OnKillSwitch(enable bool) error {
	if r == nil || !r.started.Load() || r.stopping.Load() || r.adminURL == "" {
		return errors.New("runtime: authenticated control console is unavailable; open it manually to change the kill switch")
	}
	_ = enable // The desktop shell encodes the requested target in its navigation URL.
	return nil
}

// BindingService exposes the existing server-side Device Flow service to the
// local hufud admin command; the runtime does not duplicate its logic.
func (r *Runtime) BindingService() *bind.Service {
	if r == nil {
		return nil
	}
	return r.binding
}

func (r *Runtime) DB() *sql.DB {
	if r == nil {
		return nil
	}
	return r.db
}

func (r *Runtime) AdminURL() string {
	if r == nil {
		return ""
	}
	return r.adminURL
}
func (r *Runtime) TunnelAddr() string {
	if r == nil {
		return ""
	}
	return r.tunnelAddr
}

// desktopAdminName resolves the provisioned administrator for the desktop
// bootstrap. It reports false when no account exists, so the handler fails closed
// instead of inventing a username.
func (r *Runtime) desktopAdminName() (string, bool) {
	if r == nil || r.db == nil {
		return "", false
	}
	var username string
	if err := r.db.QueryRow(`SELECT username FROM admin_auth ORDER BY username LIMIT 1`).Scan(&username); err != nil {
		return "", false
	}
	return username, username != ""
}

// SPKIFingerprint identifies the Admin HTTPS certificate for trust pins and
// browser sessions. It is deliberately independent of the tunnel Device SPKI.
func (r *Runtime) SPKIFingerprint() string {
	if r == nil {
		return ""
	}
	return r.fingerprint
}
func (r *Runtime) Assets() fs.FS {
	if r == nil {
		return nil
	}
	return r.cfg.Assets
}

func (r *Runtime) reportError(err error) {
	select {
	case r.errorCh <- err:
	default:
	}
}

func (r *Runtime) acceptTunnels(ctx context.Context, listener net.Listener) {
	defer r.tunnelWG.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.reportError(fmt.Errorf("runtime: accept tunnel connection: %w", err))
			return
		}
		r.tunnelMu.Lock()
		r.tunnelConns[conn] = struct{}{}
		r.tunnelMu.Unlock()
		r.tunnelWG.Add(1)
		go r.serveTunnelConnection(ctx, conn)
	}
}

type tunnelAdmissionKey struct{}

func (r *Runtime) serveTunnelConnection(ctx context.Context, conn net.Conn) {
	defer r.tunnelWG.Done()
	defer func() {
		r.tunnelMu.Lock()
		delete(r.tunnelConns, conn)
		r.tunnelMu.Unlock()
		_ = conn.Close()
	}()
	serverTLS, err := tunnel.ServerTLSConfigCustomVerification(r.cert)
	if err != nil {
		return
	}
	secureConn, device, err := tunnel.AcceptTLSCustomVerification(ctx, conn, serverTLS, r.verifyDeviceFromDB)
	if err != nil {
		return // Unapproved or untrusted clients fail closed.
	}
	session, err := tunnel.NewServerSessionCustomVerification(secureConn, device, tunnel.SessionOptions{})
	if err != nil {
		return
	}
	r.tunnelMu.Lock()
	r.tunnelSessions[session] = struct{}{}
	r.tunnelMu.Unlock()
	// Only enrolled peers enter the lifecycle registry. Unenrolled peers
	// retain the binding-only path and cannot use resource RPCs.
	if device.DeviceID != "" {
		unregister, registerErr := r.credentialService.Registry().RegisterSession(ctx, device.DeviceID, session)
		if registerErr != nil {
			_ = session.Close()
			r.tunnelMu.Lock()
			delete(r.tunnelSessions, session)
			r.tunnelMu.Unlock()
			return
		}
		defer unregister()
	}
	defer func() {
		r.tunnelMu.Lock()
		delete(r.tunnelSessions, session)
		r.tunnelMu.Unlock()
		_ = session.Close()
	}()
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	streamCtx = context.WithValue(streamCtx, tunnelAdmissionKey{}, device.DeviceID)
	r.tunnelWG.Add(2)
	go func() {
		defer r.tunnelWG.Done()
		for {
			stream, err := session.AcceptControl(streamCtx)
			if err != nil {
				return
			}
			r.tunnelWG.Add(1)
			go func(stream *tunnel.Stream) {
				defer r.tunnelWG.Done()
				r.serveControlStream(streamCtx, stream, secureConn)
			}(stream)
		}
	}()
	go func() {
		defer r.tunnelWG.Done()
		for {
			stream, err := session.AcceptProxy(streamCtx)
			if err != nil {
				return
			}
			r.tunnelWG.Add(1)
			go func(stream *tunnel.Stream) {
				defer r.tunnelWG.Done()
				r.serveProxyStream(streamCtx, stream, secureConn)
			}(stream)
		}
	}()
	select {
	case <-ctx.Done():
	case <-session.Done():
	}
}

// Wait blocks until cancellation or a serving goroutine fails, then drains
// requests, closes listeners and the database. A normal signal cancellation exits
// with nil if shutdown succeeds.
func (r *Runtime) Wait(ctx context.Context) error {
	if r == nil || !r.started.Load() {
		return errors.New("runtime: service is not started")
	}
	var cause error
	select {
	case <-ctx.Done():
	case cause = <-r.errorCh:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), r.cfg.DrainTimeout)
	defer cancel()
	if err := r.Shutdown(shutdownCtx); err != nil {
		return err
	}
	return cause
}

// Shutdown stops accepting new requests, gives active HTTP/tunnel streams a
// bounded drain window, closes remaining connections, and closes the database.
func (r *Runtime) Shutdown(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok && r.cfg.DrainTimeout > 0 {
		bounded, cancel := context.WithTimeout(ctx, r.cfg.DrainTimeout)
		defer cancel()
		ctx = bounded
	}
	r.shutdownOnce.Do(func() {
		r.shutdownDone = make(chan struct{})
		go func() {
			r.shutdownErr = r.shutdown()
			close(r.shutdownDone)
		}()
	})
	select {
	case <-r.shutdownDone:
		return r.shutdownErr
	case <-ctx.Done():
		// A timed-out caller may force transport cancellation, but it cannot
		// make outstanding workers disappear or release the database lock.
		r.shutdownForceOnce.Do(func() { go r.forceCloseTransports() })
		return ctx.Err()
	}
}

func (r *Runtime) shutdown() error {
	r.stopping.Store(true)
	r.killSwitchMu.Lock()
	if r.killSwitchCancel != nil {
		r.killSwitchCancel()
	}
	r.killSwitchMu.Unlock()
	r.adminGate.Lock()
	r.adminAccepting = false
	r.adminGate.Unlock()
	if r.adminShutdown != nil {
		close(r.adminShutdown)
	}
	if r.adminListener != nil {
		_ = r.adminListener.Close()
	}
	if r.tunnelListener != nil {
		_ = r.tunnelListener.Close()
	}
	if r.tunnelCancel != nil {
		r.tunnelCancel()
	}
	if r.adminServeDone != nil {
		<-r.adminServeDone
	}
	// The admission gate and listener are closed. Do not close storage, even
	// after the caller's timeout, until all users have actually settled.
	r.adminRequests.Wait()
	r.tunnelWG.Wait()
	r.workerWG.Wait()
	if r.adminServer != nil {
		_ = r.adminServer.Close()
	}
	r.shutdownDrained = true
	return r.closeDatabase()
}

// Closing transports may block, so do this separately from the caller waiting
// on its deadline. Never hold the session map mutex while closing a session.
func (r *Runtime) forceCloseTransports() {
	if r.adminServer != nil {
		_ = r.adminServer.Close()
	}
	r.tunnelMu.Lock()
	conns := make([]net.Conn, 0, len(r.tunnelConns))
	for conn := range r.tunnelConns {
		conns = append(conns, conn)
	}
	sessions := make([]*tunnel.Session, 0, len(r.tunnelSessions))
	for session := range r.tunnelSessions {
		sessions = append(sessions, session)
	}
	r.tunnelMu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
	for _, session := range sessions {
		_ = session.Close()
	}
}

// closeDatabase releases the database handle first and only then the
// cross-process lock: the lock must never be dropped while a writer can still
// reach the file.
func (r *Runtime) closeDatabase() error {
	var err error
	if r.db != nil {
		err = r.db.Close()
	}
	if r.dbLock != nil {
		err = errors.Join(err, r.dbLock.Release())
		r.dbLock = nil
	}
	return err
}

// Run starts a fresh runtime and waits for cancellation or a listener failure.
func Run(ctx context.Context, cfg Config) error {
	r, err := Open(ctx, cfg)
	if err != nil {
		return err
	}
	if err = r.Start(ctx); err != nil {
		_ = r.Shutdown(context.Background())
		return err
	}
	return r.Wait(ctx)
}

// DesktopConfig produces the exact shared-resource config consumed by the
// Windows native shell. Its kill-switch callback is navigation-only.
func (r *Runtime) DesktopConfig() gui.DesktopConfig {
	return gui.DesktopConfig{
		AdminURL: r.AdminURL(), AssetFS: r.Assets(), TrayState: r.TrayStatus,
		ProfileFallbackDir: r.cfg.DataDir,
		OnQuit: func() error {
			ctx, cancel := context.WithTimeout(context.Background(), r.cfg.DrainTimeout)
			defer cancel()
			return r.Shutdown(ctx)
		},
		OnKillSwitch:    r.OnKillSwitch,
		SPKIFingerprint: r.SPKIFingerprint(),
		DesktopCapability: func() string {
			if !r.desktopMode || r.stopping.Load() {
				return ""
			}
			return r.desktopGrant.Issue(time.Now())
		},
	}
}

func originForURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// Ensure static resource paths cannot escape the embedded filesystem when a
// caller supplies an alternate FS in tests.
func assetPath(path string) (string, bool) {
	cleaned := strings.TrimPrefix(path, "/")
	if cleaned == "" {
		cleaned = "index.html"
	}
	return cleaned, fs.ValidPath(cleaned)
}

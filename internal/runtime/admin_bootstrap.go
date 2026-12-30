// admin_bootstrap.go owns the one-time, local-only first-run setup gate for the
// browser console.
//
// Threat model: a fresh --web deployment has no administrator, and the console
// must not let a remote visitor claim that account. Two independent locks apply:
//
//  1. Both handlers refuse any request that is not a genuine loopback client.
//     RemoteAddr and Host must both be loopback and no forwarding header may be
//     present, so a reverse proxy cannot make a remote request look local.
//  2. Creating the account additionally requires a one-time capability that only
//     a local operator can obtain: `hufud bootstrap` writes it into an owner-only
//     file inside the data directory before the service first starts.
//
// The capability is short-lived, single-use, and destroyed the moment an account
// exists. Its bytes never enter a log, an audit row or an HTTP response. The CLI
// prints it once to the operator's own terminal, exactly like `admin init` prints
// a TOTP seed once; the service itself never generates or prints one.
//
// The TOTP seed travels in the opposite direction: the browser generates it and
// the server only validates and seals it, so a fresh secret is never transmitted
// over the channel it protects.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/store/sqlite"
)

const (
	// bootstrapTokenFile is the capability artifact inside the service data
	// directory. It is created by the CLI and deleted by the service.
	bootstrapTokenFile = "admin-bootstrap-token"
	// BootstrapTokenTTL bounds how long an issued capability stays usable.
	BootstrapTokenTTL = 10 * time.Minute
	// bootstrapTokenBytes is the raw entropy of a capability (160 bits).
	bootstrapTokenBytes = 20
	// bootstrapTokenScope records the only client class the capability is for.
	bootstrapTokenScope = "loopback"
	// bootstrapTokenMaxBytes bounds the parsed artifact.
	bootstrapTokenMaxBytes = 4096
)

// ErrBootstrapTokenExpired reports that a capability artifact exists but its
// validity window has passed. It is deliberately distinct from a missing file so
// the handler can answer "the CLI was never run" separately from "the code aged out".
var ErrBootstrapTokenExpired = errors.New("runtime: the bootstrap code has expired")

// BootstrapToken is the on-disk capability record. Code is the value the operator
// pastes into the setup page; the timestamps and scope are validated server-side
// so a copied file cannot be replayed later or from elsewhere.
type BootstrapToken struct {
	Code      string `json:"code"`
	IssuedAt  int64  `json:"issued_at_ms"`
	ExpiresAt int64  `json:"expires_at_ms"`
	Scope     string `json:"scope"`
}

// BootstrapTokenPath is the single location both the CLI and the service use.
func BootstrapTokenPath(dataDir string) string {
	return filepath.Join(dataDir, bootstrapTokenFile)
}

// IssueBootstrapToken returns the capability the operator should use, creating it
// only when no usable one already exists. Re-running the command therefore never
// silently invalidates a code the operator already copied.
func IssueBootstrapToken(dataDir string, now time.Time) (BootstrapToken, error) {
	if strings.TrimSpace(dataDir) == "" {
		return BootstrapToken{}, errors.New("runtime: a data directory is required")
	}
	if existing, err := ReadBootstrapToken(dataDir, now); err == nil {
		return existing, nil
	}
	var raw [bootstrapTokenBytes]byte
	defer clear(raw[:])
	if _, err := rand.Read(raw[:]); err != nil {
		return BootstrapToken{}, errors.New("runtime: cannot generate a bootstrap code")
	}
	record := BootstrapToken{
		Code:      base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:]),
		IssuedAt:  now.UTC().UnixMilli(),
		ExpiresAt: now.Add(BootstrapTokenTTL).UTC().UnixMilli(),
		Scope:     bootstrapTokenScope,
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return BootstrapToken{}, errors.New("runtime: cannot encode the bootstrap code")
	}
	defer clear(payload)
	// A fresh --data-dir may not exist yet; the service creates it on first
	// start, but the capability has to be in place before that start.
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return BootstrapToken{}, errors.New("runtime: cannot create the data directory")
	}
	if err := publishProtectedFile(BootstrapTokenPath(dataDir), payload, true); err != nil {
		return BootstrapToken{}, errors.New("runtime: cannot write the bootstrap code file")
	}
	return record, nil
}

// ReadBootstrapToken loads and validates the capability artifact. Permission
// checks are inherited from readProtectedFile, so a world-readable or symlinked
// file fails closed instead of being trusted.
func ReadBootstrapToken(dataDir string, now time.Time) (BootstrapToken, error) {
	payload, err := readProtectedFile(BootstrapTokenPath(dataDir), bootstrapTokenMaxBytes)
	if err != nil {
		return BootstrapToken{}, err
	}
	defer clear(payload)
	var record BootstrapToken
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return BootstrapToken{}, errors.New("runtime: invalid bootstrap code file")
	}
	if !validBootstrapCode(record.Code) || record.Scope != bootstrapTokenScope {
		return BootstrapToken{}, errors.New("runtime: invalid bootstrap code file")
	}
	if record.ExpiresAt <= record.IssuedAt || !time.UnixMilli(record.ExpiresAt).After(now) {
		return BootstrapToken{}, ErrBootstrapTokenExpired
	}
	return record, nil
}

// validBootstrapCode accepts only the canonical base32 form the CLI writes, so a
// modified artifact cannot smuggle in a different encoding.
func validBootstrapCode(code string) bool {
	if len(code) < 16 || len(code) > 64 {
		return false
	}
	for _, r := range code {
		if r < 'A' || r > 'Z' {
			if r < '2' || r > '7' {
				return false
			}
		}
	}
	return true
}

// validBootstrapPassword mirrors the provisioning rule rather than inventing a
// second policy: a non-blank password of at most 4096 bytes, with no embedded NUL.
// The setup page additionally enforces a minimum length; the server only refuses
// what it can prove unusable.
func validBootstrapPassword(password []byte) bool {
	if len(password) == 0 || len(password) > 4096 {
		return false
	}
	if len(strings.TrimSpace(string(password))) == 0 {
		return false
	}
	return bytes.IndexByte(password, 0) < 0
}

// bootstrapForwardingHeaders lists headers that prove the request crossed a
// proxy. Any one of them disqualifies the request, because only a direct loopback
// client may claim the first administrator.
var bootstrapForwardingHeaders = []string{
	"Forwarded",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"X-Real-Ip",
	"X-Client-Ip",
	"Cf-Connecting-Ip",
	"True-Client-Ip",
	"X-Original-Forwarded-For",
}

// loopbackBootstrapRequest is the whole locality gate. It deliberately trusts
// nothing but the transport: a missing Host or RemoteAddr fails closed, and a
// forwarding header is treated as proof the client is not local.
func loopbackBootstrapRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	for _, name := range bootstrapForwardingHeaders {
		if len(req.Header.Values(name)) > 0 {
			return false
		}
	}
	rawHost := strings.TrimSpace(req.Host)
	if rawHost == "" {
		return false
	}
	host := rawHost
	if parsed, _, err := net.SplitHostPort(rawHost); err == nil {
		host = parsed
	} else {
		host = strings.Trim(rawHost, "[]")
	}
	if !loopbackHostName(host) {
		return false
	}
	remote := strings.TrimSpace(req.RemoteAddr)
	if remote == "" {
		return false
	}
	remoteHost := remote
	if parsed, _, err := net.SplitHostPort(remote); err == nil {
		remoteHost = parsed
	}
	ip := net.ParseIP(strings.Trim(remoteHost, "[]"))
	return ip != nil && ip.IsLoopback()
}

func loopbackHostName(host string) bool {
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost", "localhost.":
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// bootstrapView is the complete GET projection. It carries no capability and no
// account material, only whether a first-run setup is currently possible here.
type bootstrapView struct {
	Required bool   `json:"required"`
	Username string `json:"username,omitempty"`
}

// getBootstrap tells a local client whether the first-run page applies. Any
// other caller, and any deployment that already has an administrator, is told
// "not required" so the console falls through to the normal login gate.
func (r *Runtime) getBootstrap(w http.ResponseWriter, req *http.Request) {
	view := bootstrapView{Required: false}
	if r != nil && r.db != nil && loopbackBootstrapRequest(req) {
		exists, err := r.adminExists(req.Context())
		if err != nil {
			adminError(w, http.StatusServiceUnavailable, "admin_state_unavailable")
			return
		}
		if !exists {
			view.Required = true
			view.Username = desktopAdminUsername
		}
	}
	adminJSON(w, http.StatusOK, view)
}

// postBootstrap creates the first administrator exactly once.
//
// Ordering is part of the contract: locality is decided before anything is read,
// an existing account is reported before the capability is examined, the
// capability is checked before any caller-supplied secret is validated, and the
// password and seed are validated before the provisioning transaction starts. A
// rejected attempt never consumes the capability, so an operator who mistypes a
// password can retry within the same window; a successful attempt destroys it.
//
// A headless --web deployment reaches the same one-shot creation through
// postAutoProvision instead, which needs no terminal step but is still confined
// to a genuine loopback caller.
func (r *Runtime) postBootstrap(w http.ResponseWriter, req *http.Request) {
	if r == nil || r.db == nil || r.keys == nil || r.writer == nil {
		adminError(w, http.StatusServiceUnavailable, "provisioning_unavailable")
		return
	}
	if !loopbackBootstrapRequest(req) {
		adminError(w, http.StatusForbidden, "bootstrap_denied")
		return
	}
	var input struct {
		Token    string `json:"token"`
		Password string `json:"password"`
		Seed     string `json:"seed"`
	}
	if !adminDecode(w, req, &input) {
		return
	}
	defer func() { input.Token, input.Password, input.Seed = "", "", "" }()

	exists, err := r.adminExists(req.Context())
	if err != nil {
		adminError(w, http.StatusServiceUnavailable, "admin_state_unavailable")
		return
	}
	if exists {
		adminError(w, http.StatusConflict, "admin_exists")
		return
	}

	record, err := ReadBootstrapToken(r.cfg.DataDir, time.Now())
	switch {
	case errors.Is(err, os.ErrNotExist):
		adminError(w, http.StatusForbidden, "bootstrap_token_required")
		return
	case err != nil:
		// Expired, malformed, or not owner-only: all fail the same way so the
		// answer never describes the artifact's content or its permissions.
		adminError(w, http.StatusForbidden, "bootstrap_denied")
		return
	}
	if subtle.ConstantTimeCompare([]byte(record.Code), []byte(strings.TrimSpace(input.Token))) != 1 {
		adminError(w, http.StatusForbidden, "bootstrap_denied")
		return
	}

	password := []byte(input.Password)
	defer clear(password)
	if !validBootstrapPassword(password) {
		adminError(w, http.StatusBadRequest, "invalid_password")
		return
	}
	canonical, ok := canonicalTOTPSeed(input.Seed)
	if !ok {
		adminError(w, http.StatusBadRequest, "invalid_totp_seed")
		return
	}

	r.adminMutationMu.Lock()
	defer r.adminMutationMu.Unlock()
	// The audit row (admin.provisioned) and the account commit in one transaction
	// inside provisionAdmin; no second write path is introduced here.
	if err := r.provisionAdmin(req.Context(), desktopAdminUsername, password, canonical, true, true, time.Now()); err != nil {
		switch {
		case errors.Is(err, ErrAdminExists):
			adminError(w, http.StatusConflict, "admin_exists")
		case errors.Is(err, ErrBootstrapInvalidPassword):
			adminError(w, http.StatusBadRequest, "invalid_password")
		default:
			adminError(w, http.StatusServiceUnavailable, "provisioning_failed")
		}
		return
	}
	// Destroy the capability before answering. Even if removal fails, a replay
	// is stopped by the account check above; the removal is what makes "once"
	// true on disk as well.
	_ = os.Remove(BootstrapTokenPath(r.cfg.DataDir))
	adminJSON(w, http.StatusCreated, struct {
		Username string `json:"username"`
	}{desktopAdminUsername})
}

// BootstrapAdminExists reports whether the database at path already holds an
// administrator, without opening the runtime, needing a KEK, or migrating. A
// missing database, or one that predates the admin tables, is not an error: the
// caller then knows only that no account can be confirmed.
func BootstrapAdminExists(ctx context.Context, path string) (bool, error) {
	if strings.TrimSpace(path) == "" {
		return false, nil
	}
	db, err := sqlite.OpenExisting(ctx, path, true)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer db.Close()
	var hasTable bool
	if err := db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='admin_auth')`).Scan(&hasTable); err != nil {
		return false, err
	}
	if !hasTable {
		return false, nil
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_auth`).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

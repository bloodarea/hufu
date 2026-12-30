// 注意事项：纯离线夹具；所有密钥运行时生成，随机端口只绑定环回，数据库各测试独立。
package githelper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/provider/githubapp"
	"github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/bloodarea/hufu/internal/testutil"
	"github.com/bloodarea/hufu/internal/tunnel"
)

type providerFunc func(context.Context, string) (Provider, error)

func (f providerFunc) Provider(ctx context.Context, id string) (Provider, error) { return f(ctx, id) }

type authorizerFunc func(context.Context, string, Query) (Grant, error)

func (f authorizerFunc) AuthorizeShortToken(ctx context.Context, id string, q Query) (Grant, error) {
	return f(ctx, id, q)
}

type requesterFunc func(context.Context, Query) (ShortToken, error)

func (f requesterFunc) RequestToken(ctx context.Context, q Query) (ShortToken, error) {
	return f(ctx, q)
}

type fakeAPI struct {
	create func(context.Context, string, githubapp.TokenRequest, time.Duration) (githubapp.InstallationToken, error)
	revoke func(context.Context, string) (githubapp.RevokeResult, error)
}

func (f *fakeAPI) CreateInstallationToken(ctx context.Context, jwt string, r githubapp.TokenRequest, max time.Duration) (githubapp.InstallationToken, error) {
	return f.create(ctx, jwt, r, max)
}
func (f *fakeAPI) RevokeInstallationToken(ctx context.Context, token string) (githubapp.RevokeResult, error) {
	return f.revoke(ctx, token)
}

type testEnv struct {
	db     *sql.DB
	path   string
	keys   *testutil.KeyFixture
	issuer *Issuer
	source ProviderSource
	grant  Grant
	token  string
	api    TokenAPI
}

func newEnv(t *testing.T, api TokenAPI) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "helper.db")
	db, err := sqlite.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	keys, err := testutil.NewKeyFixture(1, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := testutil.NewTestGitHubAppRSAKey()
	if err != nil {
		t.Fatal(err)
	}
	device, err := identity.GenerateDevice("helper-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := device.Fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO devices(id,name,pubkey_ed25519,fingerprint,status,created_at)VALUES('device-1','test',?,?,'active',?)`, []byte(device.Public().(ed25519.PublicKey)), fp, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO providers(id,name,kind,status,created_at,updated_at)VALUES('provider-1','test','githubapp','active',?,?)`, time.Now().Unix(), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	randomID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	token := "test_installation_" + randomID
	if api == nil {
		api = &fakeAPI{create: func(_ context.Context, _ string, r githubapp.TokenRequest, _ time.Duration) (githubapp.InstallationToken, error) {
			now := time.Now()
			return githubapp.InstallationToken{Token: token, ExpiresAt: now.Add(time.Hour), LocalEnforcementWindow: now.Add(r.TTL)}, nil
		}, revoke: func(context.Context, string) (githubapp.RevokeResult, error) { return githubapp.RevokeSucceeded, nil }}
	}
	source := providerFunc(func(_ context.Context, id string) (Provider, error) {
		if id != "provider-1" {
			return Provider{}, ErrDenied
		}
		return Provider{API: api, AppID: "1234", PrivateKeyPEM: key.PEM}, nil
	})
	grant := Grant{ProviderID: "provider-1", Resource: "owner/repo", InstallationID: 41, RepositoryID: 7, Contents: githubapp.ContentsWrite, TTL: 2 * time.Minute, MaxTTL: 5 * time.Minute}
	issuer, err := NewIssuer(IssuerOptions{Store: NewSQLStore(db), Keys: keys, KEKVersion: 1, Providers: source, Authorizer: authorizerFunc(func(_ context.Context, id string, q Query) (Grant, error) {
		if id != "device-1" || q.Host != "github.example" || q.Path != "owner/repo.git" {
			return Grant{}, ErrDenied
		}
		return grant, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{db: db, path: dbPath, keys: keys, issuer: issuer, source: source, grant: grant, token: token, api: api}
}
func query() Query { return Query{Protocol: "https", Host: "github.example", Path: "owner/repo.git"} }

type testPins struct{ set tunnel.PinSet }

func (p *testPins) LoadPins(context.Context, string) (tunnel.PinSet, error) {
	if p.set.Primary == "" {
		return tunnel.PinSet{}, tunnel.ErrNoPins
	}
	return p.set, nil
}
func (p *testPins) StorePins(_ context.Context, _ string, s tunnel.PinSet) error {
	p.set = s
	return nil
}

type rpcHarness struct {
	address     string
	pin         string
	registerURL string
	proxyBytes  atomic.Int64
	rootsMu     sync.Mutex
	roots       *x509.CertPool
}

func startRPC(t *testing.T, issuer *Issuer) *rpcHarness {
	t.Helper()
	ca, err := testutil.GenerateCertificateChain("server-fixture", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "test tunnel"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.CACertificate, pub, ca.CASigner)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der, ca.CACertificate.Raw}, PrivateKey: key}
	pin, err := identity.SPKIFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &rpcHarness{address: l.Addr().String(), pin: pin, roots: x509.NewCertPool()}
	// Test-only enrollment accepts public certificates from our helper child.
	// No private identity or App key crosses this loopback fixture endpoint.
	registration := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		if err != nil {
			w.WriteHeader(400)
			return
		}
		device, err := x509.ParseCertificate(raw)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		h.rootsMu.Lock()
		h.roots.AddCert(device)
		h.rootsMu.Unlock()
		w.WriteHeader(204)
	}))
	h.registerURL = registration.URL
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				h.rootsMu.Lock()
				cfg, err := tunnel.ServerTLSConfig(cert, h.roots)
				h.rootsMu.Unlock()
				if err != nil {
					raw.Close()
					return
				}
				conn, err := tunnel.AcceptTLS(ctx, raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				session, err := tunnel.NewServerSession(conn, tunnel.SessionOptions{})
				if err != nil {
					return
				}
				defer session.Close()
				var streams sync.WaitGroup
				streams.Add(1)
				go func() {
					defer streams.Done()
					for {
						stream, err := session.AcceptProxy(ctx)
						if err != nil {
							return
						}
						streams.Add(1)
						go func() {
							defer streams.Done()
							defer stream.Close()
							buf := make([]byte, 32<<10)
							for {
								n, err := stream.Read(buf)
								if n > 0 {
									h.proxyBytes.Add(int64(n))
									if _, e := stream.Write(buf[:n]); e != nil {
										return
									}
								}
								if err != nil {
									return
								}
							}
						}()
					}
				}()
				for {
					stream, err := session.AcceptControl(ctx)
					if err != nil {
						break
					}
					streams.Add(1)
					go func() { defer streams.Done(); _ = issuer.ServeControl(ctx, "device-1", stream) }()
				}
				session.Close()
				streams.Wait()
			}()
		}
	}()
	t.Cleanup(func() { cancel(); l.Close(); <-acceptDone; registration.Close(); wg.Wait() })
	return h
}
func (h *rpcHarness) connect(ctx context.Context) (*tunnel.Session, error) {
	device, err := identity.GenerateDevice("helper-child", time.Hour)
	if err != nil {
		return nil, err
	}
	response, err := http.Post(h.registerURL, "application/octet-stream", bytesReader(device.CertificateDER()))
	if err != nil {
		return nil, err
	}
	response.Body.Close()
	if response.StatusCode != 204 {
		return nil, ErrDenied
	}
	trust := tunnel.NewTrustStore(&testPins{})
	if err = trust.Add(ctx, h.address, h.pin); err != nil {
		return nil, err
	}
	conn, err := tunnel.DialTLS(ctx, h.address, device, trust, tunnel.ClientOptions{})
	if err != nil {
		return nil, err
	}
	session, err := tunnel.NewClientSession(conn, tunnel.SessionOptions{})
	if err != nil {
		conn.Close()
	}
	return session, err
}

// bytesReader avoids retaining fixture certificate data beyond the HTTP request.
func bytesReader(p []byte) io.Reader { return &sliceReader{data: p} }

type sliceReader struct{ data []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

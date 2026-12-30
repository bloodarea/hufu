// device_verification_test.go exercises live database enrollment and real TLS/yamux
// control/proxy admission. All identities, upstreams and SQLite files are temporary.
package runtime

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/tunnel"
)

func verificationRuntime(t *testing.T, start bool) *Runtime {
	t.Helper()
	ctx := context.Background()
	r, err := Open(ctx, runtimeTestConfig(t, &testIdentityStore{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if start {
		if err := r.Start(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return r
}
func verificationDevice(t *testing.T) *identity.Device {
	t.Helper()
	d, err := identity.GenerateDevice("test-device", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func TestVerifyDeviceFromDBRejectsInvalidAndReadsLiveState(t *testing.T) {
	r := verificationRuntime(t, false)
	d := verificationDevice(t)
	cert := [][]byte{d.CertificateDER()}
	fp, _ := d.Fingerprint()
	unknown, err := r.verifyDeviceFromDB(cert)
	if err != nil || unknown.EnrollmentState != tunnel.Unenrolled || unknown.Fingerprint != fp {
		t.Fatalf("unknown=%+v err=%v", unknown, err)
	}
	// Each callback re-queries SQLite, including transitions after a prior allow.
	if _, err := r.db.Exec(`INSERT INTO devices(id,name,pubkey_ed25519,fingerprint,status,created_at) VALUES('device','test',?,?,'active',?)`, d.Public(), fp, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	for _, state := range []struct {
		status  string
		expires int64
		allow   bool
	}{
		{"active", 0, true}, {"paused", 0, false}, {"revoked", 0, false}, {"expired", 0, false}, {"active", time.Now().Unix() - 1, false}, {"active", time.Now().Unix() + 60, true},
	} {
		if _, err := r.db.Exec(`UPDATE devices SET status=?,expires_at=? WHERE id='device'`, state.status, state.expires); err != nil {
			t.Fatal(err)
		}
		got, err := r.verifyDeviceFromDB(cert)
		if (err == nil) != state.allow {
			t.Fatalf("state=%+v got=%+v err=%v", state, got, err)
		}
		if state.allow && (got.DeviceID != "device" || got.EnrollmentState != tunnel.EnrolledActive) {
			t.Fatalf("identity=%+v", got)
		}
	}
	for name, raw := range map[string][][]byte{"absent": nil, "empty": {{}}, "malformed": {[]byte("invalid")}} {
		t.Run(name, func(t *testing.T) {
			if _, err := r.verifyDeviceFromDB(raw); err == nil {
				t.Fatal("invalid certificate accepted")
			}
		})
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if _, err := r.verifyDeviceFromDB([][]byte{der}); err == nil {
		t.Fatal("non-Ed25519 accepted")
	}
	for _, validity := range []struct{ before, after time.Time }{{time.Now().Add(time.Hour), time.Now().Add(2 * time.Hour)}, {time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}} {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: validity.before, NotAfter: validity.after}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, d.Public(), d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.verifyDeviceFromDB([][]byte{der}); err == nil {
			t.Fatal("invalid validity accepted")
		}
	}
	forged := verificationDevice(t)
	got, err := r.verifyDeviceFromDB([][]byte{forged.CertificateDER()})
	if err != nil || got.EnrollmentState != tunnel.Unenrolled {
		t.Fatalf("forged unknown key=%+v %v", got, err)
	}
	if _, err := r.db.Exec(`UPDATE devices SET fingerprint='sha256:inconsistent' WHERE id='device'`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.verifyDeviceFromDB(cert); err == nil {
		t.Fatal("database key/fingerprint inconsistency accepted")
	}
	if err := r.db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.verifyDeviceFromDB(cert); err == nil {
		t.Fatal("database failure treated as unenrolled")
	}
}

func tunnelTestSession(t *testing.T, r *Runtime, d *identity.Device) (*tunnel.Session, error) {
	t.Helper()
	trust := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: filepath.Join(t.TempDir(), "trust")})
	pin, _ := r.identity.Fingerprint()
	if err := trust.Add(context.Background(), r.TunnelAddr(), pin); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := tunnel.DialTLS(ctx, r.TunnelAddr(), d, trust, tunnel.ClientOptions{})
	if err != nil {
		return nil, err
	}
	session, err := tunnel.NewClientSession(conn, tunnel.SessionOptions{})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, nil
}
func tunnelControlCall(t *testing.T, s *tunnel.Session, method string, payload any) (protocol.ControlFrame, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stream, err := s.OpenControl(ctx)
	if err != nil {
		return protocol.ControlFrame{}, err
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	raw, err := json.Marshal(payload)
	if err != nil {
		return protocol.ControlFrame{}, err
	}
	if err := protocol.WriteControlFrame(stream, protocol.ControlFrame{ID: "test", Method: method, Payload: raw}); err != nil {
		return protocol.ControlFrame{}, err
	}
	return protocol.ReadControlFrame(stream)
}
func TestRuntimeTunnelEnrollmentStatesAndBind(t *testing.T) {
	r := verificationRuntime(t, true)
	d := verificationDevice(t)
	s, err := tunnelTestSession(t, r, d)
	if err != nil {
		t.Fatal(err)
	}
	before, err := tunnelControlCall(t, s, "Ping", map[string]any{})
	if err != nil || before.Error != protocol.ErrUnauthenticated {
		t.Fatalf("before Ping=%+v %v", before, err)
	}
	challenge, err := tunnelControlCall(t, s, "BindRequest", map[string]string{"phase": "challenge"})
	if err != nil || challenge.Error.Failed() {
		t.Fatalf("challenge=%+v %v", challenge, err)
	}
	var c struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(challenge.Payload, &c); err != nil {
		t.Fatal(err)
	}
	nonce, err := base64.StdEncoding.DecodeString(c.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := d.Sign(rand.Reader, nonce, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := d.Fingerprint()
	bindResponse, err := tunnelControlCall(t, s, "BindRequest", map[string]string{"pubkey_ed25519": base64.StdEncoding.EncodeToString(d.Public().(ed25519.PublicKey)), "fingerprint": fp, "hostname": "integration", "os": "windows", "arch": "amd64", "challenge": c.Challenge, "signature": base64.StdEncoding.EncodeToString(sig)})
	if err != nil || bindResponse.Error.Failed() {
		t.Fatalf("bind=%+v %v", bindResponse, err)
	}
	var result struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(bindResponse.Payload, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Code) != 8 {
		t.Fatalf("code length=%d", len(result.Code))
	}
	var hash []byte
	var status string
	if err := r.db.QueryRow(`SELECT code_hash,status FROM device_bind_requests WHERE fingerprint=?`, fp).Scan(&hash, &status); err != nil {
		t.Fatal(err)
	}
	if len(hash) != 32 || bytes.Contains(hash, []byte(result.Code)) || status != "pending" {
		t.Fatal("pending request did not persist HMAC-only")
	}
	enrolled, err := r.binding.ApproveCode(context.Background(), result.Code, "127.0.0.1", fp)
	if err != nil {
		t.Fatal(err)
	}
	// Approval cannot promote the preapproval TLS session without passing
	// through handshake admission and the device lifecycle registry.
	stillUnadmitted, err := tunnelControlCall(t, s, "Ping", map[string]any{})
	if err != nil || stillUnadmitted.Error != protocol.ErrUnauthenticated {
		t.Fatal("preapproval tunnel was promoted without a new handshake")
	}
	_ = s.Close()
	active, err := tunnelTestSession(t, r, d)
	if err != nil {
		t.Fatal(err)
	}
	after, err := tunnelControlCall(t, active, "Ping", map[string]any{})
	if err != nil || after.Error.Failed() {
		t.Fatalf("active Ping=%+v %v", after, err)
	}
	t.Logf("enrollment: before=%s after=Ping-success device=%s code_hash_bytes=%d", before.Error, enrolled.ID, len(hash))
	unknown, err := tunnelControlCall(t, active, "UnregisteredMethod", map[string]any{})
	if err != nil || !unknown.Error.Failed() {
		t.Fatalf("unknown method=%+v %v", unknown, err)
	}
	for _, state := range []string{"paused", "revoked", "expired"} {
		if _, err := r.db.Exec(`UPDATE devices SET status=? WHERE fingerprint=?`, state, fp); err != nil {
			t.Fatal(err)
		}
		candidate, err := tunnelTestSession(t, r, d)
		if err == nil {
			_, err = tunnelControlCall(t, candidate, "Ping", map[string]any{})
			_ = candidate.Close()
		}
		if err == nil {
			t.Fatalf("%s handshake was admitted", state)
		}
		t.Logf("%s: rejected before application response", state)
	}
	forged := verificationDevice(t)
	other, err := tunnelTestSession(t, r, forged)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := tunnelControlCall(t, other, "Ping", map[string]any{})
	if err != nil || denied.Error != protocol.ErrUnauthenticated {
		t.Fatalf("forged key Ping=%+v %v", denied, err)
	}
	allowed, err := tunnelControlCall(t, other, "BindRequest", map[string]string{"phase": "challenge"})
	if err != nil || allowed.Error.Failed() {
		t.Fatalf("forged BindRequest=%+v %v", allowed, err)
	}
}

type verificationZeroReader struct{}

func (verificationZeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type verificationCountingWriter struct {
	total   int64
	largest int
}

func (w *verificationCountingWriter) Write(p []byte) (int, error) {
	w.total += int64(len(p))
	if len(p) > w.largest {
		w.largest = len(p)
	}
	return len(p), nil
}

func TestChunkedBodyHasBoundedHeadersAndStreamingBuffers(t *testing.T) {
	const size = int64(8 << 20)
	body := io.MultiReader(strings.NewReader(fmt.Sprintf("%x\r\n", size)), io.LimitReader(verificationZeroReader{}, size), strings.NewReader("\r\n0\r\n\r\n"))
	writer := &verificationCountingWriter{}
	if _, err := io.CopyBuffer(writer, newChunkedBody(body), make([]byte, 32<<10)); err != nil {
		t.Fatal(err)
	}
	if writer.total != size || writer.largest > 32<<10 {
		t.Fatalf("bytes=%d largest buffer=%d", writer.total, writer.largest)
	}
	for name, body := range map[string]string{
		"oversized header": strings.Repeat("a", 8193) + "\r\n",
		"invalid CRLF":     "1\r\nxZZ0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := io.Copy(io.Discard, newChunkedBody(strings.NewReader(body))); err == nil {
				t.Fatal("malformed chunks accepted")
			}
		})
	}
	t.Logf("streamed %d bytes with maximum transfer buffer %d bytes", writer.total, writer.largest)
}

func TestRuntimeProxyOverTunnelFramingAndDeny(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		n, err := io.Copy(io.Discard, req.Body)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Set-Cookie", "discard=yes")
		w.Header().Set("WWW-Authenticate", "discard")
		w.Header().Set("Content-Length", "5")
		_, _ = io.WriteString(w, fmt.Sprintf("%05d", n))
	}))
	defer upstream.Close()
	r := verificationRuntime(t, true)
	d := verificationDevice(t)
	fp, _ := d.Fingerprint()
	if _, err := r.db.Exec(`INSERT INTO devices(id,name,pubkey_ed25519,fingerprint,created_at) VALUES('proxy-device','proxy',?,?,?)`, d.Public(), fp, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('registry','registry','registry',?,'{"allow_private_network":true}',0,0)`, upstream.URL); err != nil {
		t.Fatal(err)
	}
	setProviderTestCredential(t, r, "registry", credentialTestValue(t))
	if _, err := r.db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('policy','proxy-device','registry','@test/pkg','["npm:install","npm:publish"]','proxy',0,0)`); err != nil {
		t.Fatal(err)
	}
	s, err := tunnelTestSession(t, r, d)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path, body string
		headers                  map[string][]string
		want                     int
	}{
		{"content-length", "PUT", "/@test/pkg", "hello", map[string][]string{"Content-Length": {"5"}}, 200},
		{"chunked", "PUT", "/@test/pkg", "5\r\nhello\r\n0\r\n\r\n", map[string][]string{"Transfer-Encoding": {"chunked"}}, 200},
		{"empty", "GET", "/@test/pkg", "", map[string][]string{"Content-Length": {"0"}}, 200},
		{"deny", "GET", "/@other/pkg", "", map[string][]string{"Content-Length": {"0"}}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := s.OpenProxy(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			before := hits.Load()
			if err := protocol.WriteProxyRequest(stream, protocol.ProxyRequest{ProviderID: "registry", Method: tc.method, NormalizedPath: tc.path, Headers: tc.headers}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(stream, tc.body); err != nil {
				t.Fatal(err)
			}
			response, err := protocol.ReadProxyResponse(stream)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != tc.want {
				t.Fatalf("response=%+v", response)
			}
			if tc.want == 403 {
				if hits.Load() != before {
					t.Fatal("DENY touched upstream")
				}
				return
			}
			if http.Header(response.Headers).Get("Set-Cookie") != "" || http.Header(response.Headers).Get("WWW-Authenticate") != "" {
				t.Fatal("credential headers leaked")
			}
			if http.Header(response.Headers).Get("Content-Length") != "" {
				t.Fatal("chunked response carried conflicting content length")
			}
			var out strings.Builder
			if _, err := io.Copy(&out, newChunkedBody(stream)); err != nil {
				t.Fatal(err)
			}
			want := "00005"
			if tc.name == "empty" {
				want = "00000"
			}
			if out.String() != want {
				t.Fatalf("body=%q", out.String())
			}
		})
	}
	// A missing DB row must never be mistaken for an infrastructure failure.
	if _, err := r.verifyDeviceFromDB([][]byte{d.CertificateDER()}); err != nil {
		t.Fatal(err)
	}
}

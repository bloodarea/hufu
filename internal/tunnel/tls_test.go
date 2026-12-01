// 注意事项：证书及私钥每次测试动态生成；只使用随机环回端口和临时目录。
package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
)

type testCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

func makeCA(t *testing.T) testCA {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ephemeral test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert, key}
}
func makeServerCert(t *testing.T, ca testCA, change func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "test tunnel"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	if change != nil {
		change(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key, Leaf: leaf}
}
func makeDevice(t *testing.T) *identity.Device {
	t.Helper()
	d, err := identity.GenerateDevice("tunnel-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func serverConfig(t *testing.T, cert tls.Certificate, d *identity.Device) *tls.Config {
	t.Helper()
	leaf, err := x509.ParseCertificate(d.CertificateDER())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cfg, err := ServerTLSConfig(cert, pool)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
func pinOf(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	pin, err := identity.SPKIFingerprint(cert.Leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}
func trustFor(t *testing.T, server string, certs ...tls.Certificate) *TrustStore {
	t.Helper()
	s := NewTrustStore(FilePinStorage{Directory: t.TempDir()})
	for _, cert := range certs {
		if err := s.Add(context.Background(), server, pinOf(t, cert)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}
func startServer(t *testing.T, cfg *tls.Config, handler func(*tls.Conn)) (string, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})
	count := &atomic.Int32{}
	go func() {
		defer close(acceptDone)
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				conn, err := AcceptTLS(ctx, raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				handler(conn)
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); <-acceptDone; wg.Wait() })
	return l.Addr().String(), count
}
func ack(conn *tls.Conn) { conn.Write([]byte{1}) }
func dialAck(ctx context.Context, server string, d *identity.Device, s *TrustStore, opts ClientOptions) error {
	conn, err := DialTLS(ctx, server, d, s, opts)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	_, err = io.ReadFull(conn, b[:])
	return err
}
func TestServerTLS13AndRequiredClientCertificate(t *testing.T) {
	d := makeDevice(t)
	cert := makeServerCert(t, makeCA(t), nil)
	cfg := serverConfig(t, cert, d)
	if cfg.MinVersion != tls.VersionTLS13 || len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != protocol.ALPN || cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatal("insecure server defaults")
	}
	server, _ := startServer(t, cfg, ack)
	trust := trustFor(t, server, cert)
	client, err := ClientTLSConfig(context.Background(), server, d, trust, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("RejectTLS12", func(t *testing.T) {
		old := client.Clone()
		old.MinVersion = tls.VersionTLS12
		old.MaxVersion = tls.VersionTLS12
		c, err := tls.Dial("tcp", server, old)
		if c != nil {
			c.Close()
		}
		if err == nil {
			t.Fatal("TLS 1.2 accepted")
		}
	})
	t.Run("RejectNoClientCertificate", func(t *testing.T) {
		bare := client.Clone()
		bare.Certificates = nil
		c, err := tls.Dial("tcp", server, bare)
		if err == nil {
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			_, err = c.Read(b[:])
		}
		if err == nil {
			t.Fatal("client without certificate accepted")
		}
	})
	t.Run("RejectUntrustedDevice", func(t *testing.T) {
		other := makeDevice(t)
		if err := dialAck(context.Background(), server, other, trust, ClientOptions{}); err == nil {
			t.Fatal("untrusted device accepted")
		}
	})
	t.Run("RejectMissingALPN", func(t *testing.T) {
		bad := client.Clone()
		bad.NextProtos = nil
		bad.VerifyConnection = nil
		c, err := tls.Dial("tcp", server, bad)
		if err == nil {
			defer c.Close()
			c.SetReadDeadline(time.Now().Add(time.Second))
			var b [1]byte
			_, err = c.Read(b[:])
		}
		if err == nil {
			t.Fatal("missing ALPN accepted")
		}
	})
	t.Run("RejectMutatedClientAuth", func(t *testing.T) {
		bad := cfg.Clone()
		bad.ClientAuth = tls.NoClientCert
		a, b := net.Pipe()
		defer b.Close()
		if _, err := AcceptTLS(context.Background(), a, bad); !errors.Is(err, ErrTLSConfig) {
			t.Fatal(err)
		}
	})
	if err := dialAck(context.Background(), server, d, trust, ClientOptions{}); err != nil {
		t.Fatal(err)
	}
}
func TestAcceptanceA_NoTrustAddAlwaysRejected(t *testing.T) {
	d := makeDevice(t)
	cert := makeServerCert(t, makeCA(t), nil)
	server, count := startServer(t, serverConfig(t, cert, d), ack)
	dir := t.TempDir()
	trust := NewTrustStore(FilePinStorage{Directory: dir})
	for i := 0; i < 20; i++ {
		if err := dialAck(context.Background(), server, d, trust, ClientOptions{}); !errors.Is(err, ErrNoPins) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if count.Load() != 0 {
		t.Fatal("no-pin path opened network connection")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("silent TOFU wrote trust record")
	}
}
func TestAcceptanceB_LegitimateCAMITMRejected(t *testing.T) {
	d := makeDevice(t)
	ca := makeCA(t)
	real := makeServerCert(t, ca, nil)
	mitm := makeServerCert(t, ca, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := mitm.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatal("MITM fixture must have valid public-style chain", err)
	}
	server, _ := startServer(t, serverConfig(t, mitm, d), ack)
	trust := trustFor(t, server, real)
	cfg, err := ClientTLSConfig(context.Background(), server, d, trust, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.RootCAs = roots
	conn, err := tls.Dial("tcp", server, cfg)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, ErrPinMismatch) {
		t.Fatalf("CA-trusted wrong SPKI accepted: %v", err)
	}
}
func TestAcceptanceC_PrimaryAndRotationPins(t *testing.T) {
	d := makeDevice(t)
	ca := makeCA(t)
	primary := makeServerCert(t, ca, nil)
	rotation := makeServerCert(t, ca, nil)
	// One endpoint hot-swaps certificates, proving overlap works without changing
	// server keys in the trust namespace or relying on a second endpoint record.
	cfg := serverConfig(t, primary, d)
	var current atomic.Pointer[tls.Certificate]
	current.Store(&primary)
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return current.Load(), nil }
	cfg.Certificates = nil
	server, _ := startServer(t, cfg, ack)
	dir := t.TempDir()
	trust := NewTrustStore(FilePinStorage{Directory: dir})
	ctx := context.Background()
	for _, cert := range []tls.Certificate{primary, rotation, rotation} {
		if err := trust.Add(ctx, server, pinOf(t, cert)); err != nil {
			t.Fatal(err)
		}
	}
	trust = NewTrustStore(FilePinStorage{Directory: dir})
	pins, err := trust.Pins(ctx, server)
	if err != nil || pins.Primary != pinOf(t, primary) || len(pins.Rotation) != 1 {
		t.Fatalf("persistent pin set %+v %v", pins, err)
	}
	if err = dialAck(ctx, server, d, trust, ClientOptions{}); err != nil {
		t.Fatal("primary", err)
	}
	current.Store(&rotation)
	if err = dialAck(ctx, server, d, trust, ClientOptions{}); err != nil {
		t.Fatal("rotation", err)
	}
	if err = trust.Set(ctx, server, PinSet{Primary: pinOf(t, rotation)}); err != nil {
		t.Fatal(err)
	}
	current.Store(&primary)
	if err = dialAck(ctx, server, d, trust, ClientOptions{}); !errors.Is(err, ErrPinMismatch) {
		t.Fatal("removed old pin remained trusted", err)
	}
}
func TestPinnedCertificateConstraints(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*x509.Certificate)
		pinOnly bool
		allow   bool
	}{
		{"PinnedWithoutSystemCA", nil, false, true},
		{"Expired", func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(-2 * time.Hour)
			c.NotAfter = time.Now().Add(-time.Hour)
		}, false, false},
		{"NotYetValid", func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(time.Hour)
			c.NotAfter = time.Now().Add(2 * time.Hour)
		}, false, false},
		{"WrongEKU", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, false, false},
		{"MissingEKU", func(c *x509.Certificate) { c.ExtKeyUsage = nil }, false, false},
		{"MissingSigningUsage", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }, false, false},
		{"WrongSAN", func(c *x509.Certificate) { c.IPAddresses = nil; c.DNSNames = []string{"other.invalid"} }, false, false},
		{"ExplicitSPKIPinMode", func(c *x509.Certificate) { c.IPAddresses = nil; c.DNSNames = []string{"other.invalid"} }, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := makeDevice(t)
			cert := makeServerCert(t, makeCA(t), tc.change)
			server, _ := startServer(t, serverConfig(t, cert, d), ack)
			trust := trustFor(t, server, cert)
			err := dialAck(context.Background(), server, d, trust, ClientOptions{SPKIPinOnly: tc.pinOnly})
			if (err == nil) != tc.allow {
				t.Fatalf("allowed=%v err=%v", tc.allow, err)
			}
		})
	}
}
func TestTLSHandshakeProvesServerPrivateKey(t *testing.T) {
	d := makeDevice(t)
	cert := makeServerCert(t, makeCA(t), nil)
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert.PrivateKey = wrongKey
	server, _ := startServer(t, serverConfig(t, cert, d), ack)
	trust := trustFor(t, server, cert)
	if err := dialAck(context.Background(), server, d, trust, ClientOptions{}); err == nil {
		t.Fatal("pinned certificate without matching private key accepted")
	}
}
func TestPinValidationAndEndpointIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewTrustStore(FilePinStorage{Directory: t.TempDir()})
	cert := makeServerCert(t, makeCA(t), nil)
	pin := pinOf(t, cert)
	for _, server := range []string{"localhost", "localhost:0", "localhost:65536", "localhost:x", "../escape:443"} {
		if err := store.Add(ctx, server, pin); !errors.Is(err, ErrInvalidServer) {
			t.Fatalf("%s accepted: %v", server, err)
		}
	}
	if err := store.Add(ctx, "LOCALHOST:443", pin); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pins(ctx, "localhost:443"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pins(ctx, "localhost:444"); !errors.Is(err, ErrNoPins) {
		t.Fatal("trust leaked across endpoints")
	}
	for _, bad := range []string{"", "sha1:abcd", "sha256:xyz"} {
		if err := store.Add(ctx, "localhost:443", bad); !errors.Is(err, ErrInvalidPin) {
			t.Fatal(err)
		}
	}
	if _, err := NewTrustStore(nil).Pins(ctx, "localhost:443"); !errors.Is(err, ErrTrustStorage) {
		t.Fatal(err)
	}
}

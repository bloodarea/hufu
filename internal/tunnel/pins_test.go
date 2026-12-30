// 注意事项：存储故障必须默认拒绝，不能被当成缺少记录而自动建立信任。
package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"os"
	"testing"
)

type failingPinStorage struct {
	loadErr error
	saveErr error
	writes  int
	set     PinSet
}

func (s *failingPinStorage) LoadPins(context.Context, string) (PinSet, error) {
	return s.set, s.loadErr
}
func (s *failingPinStorage) StorePins(_ context.Context, _ string, p PinSet) error {
	s.writes++
	s.set = p
	return s.saveErr
}
func TestInjectedPinStorageFailsClosed(t *testing.T) {
	ctx := context.Background()
	cert := makeServerCert(t, makeCA(t), nil)
	pin := pinOf(t, cert)
	backend := &failingPinStorage{loadErr: errors.New("backend failure details must not escape")}
	trust := NewTrustStore(backend)
	if err := trust.Add(ctx, "localhost:443", pin); err != ErrTrustStorage {
		t.Fatal(err)
	}
	if backend.writes != 0 {
		t.Fatal("load failure overwritten as new trust")
	}
	if _, err := trust.Pins(ctx, "localhost:443"); err != ErrTrustStorage {
		t.Fatal(err)
	}
	backend.loadErr = ErrNoPins
	backend.saveErr = errors.New("write failure details must not escape")
	if err := trust.Add(ctx, "localhost:443", pin); err != ErrTrustStorage {
		t.Fatal(err)
	}
	backend.loadErr = nil
	backend.saveErr = nil
	backend.set = PinSet{Primary: pin, Rotation: []string{"malformed"}}
	if _, err := trust.Pins(ctx, "localhost:443"); !errors.Is(err, ErrInvalidPin) {
		t.Fatal("malformed injected record trusted", err)
	}
}
func TestMultipleRotationPinsPersist(t *testing.T) {
	ctx := context.Background()
	backend := FilePinStorage{Directory: t.TempDir()}
	trust := NewTrustStore(backend)
	ca := makeCA(t)
	certs := []string{pinOf(t, makeServerCert(t, ca, nil)), pinOf(t, makeServerCert(t, ca, nil)), pinOf(t, makeServerCert(t, ca, nil))}
	for _, pin := range certs {
		if err := trust.Add(ctx, "localhost:443", pin); err != nil {
			t.Fatal(err)
		}
	}
	got, err := NewTrustStore(backend).Pins(ctx, "localhost:443")
	if err != nil || got.Primary != certs[0] || len(got.Rotation) != 2 || got.Rotation[0] != certs[1] || got.Rotation[1] != certs[2] {
		t.Fatalf("persistent multiple rotation set: %+v %v", got, err)
	}
	// Callers cannot mutate backend state through a returned slice.
	got.Rotation[0] = "malformed"
	if _, err := trust.Pins(ctx, "localhost:443"); err != nil {
		t.Fatal(err)
	}
}
func TestCorruptPinFileNeverEnrolls(t *testing.T) {
	ctx := context.Background()
	backend := FilePinStorage{Directory: t.TempDir()}
	path := backend.path("localhost:443")
	if err := os.WriteFile(path, []byte(`not-json`), 0600); err != nil {
		t.Fatal(err)
	}
	trust := NewTrustStore(backend)
	cert := makeServerCert(t, makeCA(t), nil)
	if err := trust.Add(ctx, "localhost:443", pinOf(t, cert)); err != ErrTrustStorage {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "not-json" {
		t.Fatal("corrupt trust overwritten")
	}
}
func TestSelfSignedServerWorksWithOnlySPKIPin(t *testing.T) {
	d := makeDevice(t)
	ca := makeCA(t)
	cert := makeServerCert(t, ca, nil)
	// Reissue the test leaf with its own key; no CA or root pool is sent to the client.
	leaf := *cert.Leaf
	leaf.Raw = nil
	leaf.RawTBSCertificate = nil
	leaf.RawSubjectPublicKeyInfo = nil
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, leaf.PublicKey, cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert.Leaf, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cert.Certificate = [][]byte{der}
	server, _ := startServer(t, serverConfig(t, cert, d), ack)
	if err := dialAck(context.Background(), server, d, trustFor(t, server, cert), ClientOptions{}); err != nil {
		t.Fatal(err)
	}
}

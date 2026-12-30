// Package testutil contains offline-only fixtures shared by Hufu tests.
//
// Every key and certificate in this package is generated at runtime. The package
// never reads the network: HTTP fixtures bind to 127.0.0.1 and are intended for
// tests only. Keep heavyweight fixture setup out of production packages; callers
// should import this package from tests or other test-only helpers.
package testutil

import (
	"context"
	"crypto"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
)

// CertificateChain contains a runtime-generated Ed25519 CA and client device
// certificate. Signer is the in-memory device private-key signer; it is never
// persisted by this fixture.
type CertificateChain struct {
	CACertificate     *x509.Certificate
	DeviceCertificate *x509.Certificate
	Certificates      [][]byte
	CASigner          crypto.Signer
	Signer            crypto.Signer
	TLSCertificate    *tls.Certificate
	SPKIFingerprint   string
}

// NewCertificateChain creates an Ed25519 CA and a device certificate signed by
// that CA. A nil random source uses crypto/rand.Reader. The returned chain is
// suitable for TLS client tests and certificate-pool verification.
func NewCertificateChain(name string, validFor time.Duration, random io.Reader) (*CertificateChain, error) {
	if strings.TrimSpace(name) == "" || validFor <= 0 {
		return nil, errors.New("testutil: certificate name and positive lifetime are required")
	}
	if random == nil {
		random = cryptorand.Reader
	}
	caPub, caPriv, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, err
	}
	caTemplate, err := certificateTemplate(random, "Hufu Test CA", validFor, true)
	if err != nil {
		return nil, err
	}
	caTemplate.IsCA = true
	caTemplate.MaxPathLen = 1
	caTemplate.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	caDER, err := x509.CreateCertificate(random, caTemplate, caTemplate, caPub, caPriv)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}

	devicePub, devicePriv, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, err
	}
	deviceTemplate, err := certificateTemplate(random, name, validFor, false)
	if err != nil {
		return nil, err
	}
	deviceTemplate.Issuer = caTemplate.Subject
	deviceTemplate.AuthorityKeyId = caCert.SubjectKeyId
	deviceTemplate.KeyUsage = x509.KeyUsageDigitalSignature
	deviceTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	deviceDER, err := x509.CreateCertificate(random, deviceTemplate, caCert, devicePub, caPriv)
	if err != nil {
		return nil, err
	}
	deviceCert, err := x509.ParseCertificate(deviceDER)
	if err != nil {
		return nil, err
	}
	fingerprint, err := identity.SPKIFingerprint(deviceCert.PublicKey)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{Certificate: [][]byte{deviceDER, caDER}, PrivateKey: devicePriv}
	return &CertificateChain{
		CACertificate: caCert, DeviceCertificate: deviceCert,
		Certificates: [][]byte{append([]byte(nil), deviceDER...), append([]byte(nil), caDER...)},
		CASigner:     caPriv, Signer: devicePriv, TLSCertificate: tlsCert,
		SPKIFingerprint: fingerprint,
	}, nil
}

// GenerateCertificateChain is the convenience form using crypto/rand.Reader.
func GenerateCertificateChain(name string, validFor time.Duration) (*CertificateChain, error) {
	return NewCertificateChain(name, validFor, nil)
}

// NewTestCertificateChain is kept as an expressive alias for callers writing
// table-driven tests.
func NewTestCertificateChain(name string, validFor time.Duration) (*CertificateChain, error) {
	return GenerateCertificateChain(name, validFor)
}

func certificateTemplate(random io.Reader, name string, validFor time.Duration, isCA bool) (*x509.Certificate, error) {
	serialBytes := make([]byte, 16)
	if _, err := io.ReadFull(random, serialBytes); err != nil {
		return nil, err
	}
	serialBytes[0] &= 0x7f
	serial := new(big.Int).SetBytes(serialBytes)
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	now := time.Now().UTC()
	return &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(validFor),
		BasicConstraintsValid: true, IsCA: isCA,
	}, nil
}

// DeterministicReader is a repeatable hash-counter reader for tests. It is not
// cryptographically secure and must never be used by production code.
type DeterministicReader struct {
	mu      sync.Mutex
	seed    []byte
	counter uint64
	buf     []byte
}

func NewDeterministicReader(seed []byte) io.Reader {
	return &DeterministicReader{seed: append([]byte(nil), seed...)}
}

func (r *DeterministicReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	requested := len(p)
	for len(p) > 0 {
		if len(r.buf) == 0 {
			h := sha256.New()
			_, _ = h.Write(r.seed)
			var ctr [8]byte
			for i := range ctr {
				ctr[7-i] = byte(r.counter >> (i * 8))
			}
			r.counter++
			_, _ = h.Write(ctr[:])
			r.buf = h.Sum(nil)
		}
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		p = p[n:]
	}
	return requested, nil
}

// KeyFixture is an in-memory secret.KeyProvider with independently generated
// KEK and DEK material. Key returns a copy and rejects unsupported versions.
type KeyFixture struct {
	version uint32
	kek     []byte
	dek     []byte
}

func NewKeyFixture(version uint32, random io.Reader) (*KeyFixture, error) {
	if version == 0 {
		return nil, errors.New("testutil: KEK version must be positive")
	}
	if random == nil {
		random = cryptorand.Reader
	}
	kek, err := RandomKEK(random)
	if err != nil {
		return nil, err
	}
	dek, err := RandomDEK(random)
	if err != nil {
		return nil, err
	}
	return &KeyFixture{version: version, kek: kek, dek: dek}, nil
}

func NewRandomKeys(version uint32, random io.Reader) (*KeyFixture, error) {
	return NewKeyFixture(version, random)
}

func RandomKEK(random io.Reader) ([]byte, error) { return randomBytes(random, secret.KEKSize) }
func RandomDEK(random io.Reader) ([]byte, error) { return randomBytes(random, secret.KEKSize) }

func randomBytes(random io.Reader, n int) ([]byte, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	value := make([]byte, n)
	if _, err := io.ReadFull(random, value); err != nil {
		return nil, err
	}
	return value, nil
}

func (k *KeyFixture) Key(ctx context.Context, version uint32) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("testutil: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if k == nil || version != k.version {
		return nil, secret.ErrUnsupportedKeyVersion
	}
	return append([]byte(nil), k.kek...), nil
}

func (k *KeyFixture) Version() uint32 {
	if k == nil {
		return 0
	}
	return k.version
}
func (k *KeyFixture) KEK() []byte {
	if k == nil {
		return nil
	}
	return append([]byte(nil), k.kek...)
}
func (k *KeyFixture) DEK() []byte {
	if k == nil {
		return nil
	}
	return append([]byte(nil), k.dek...)
}

// NewFixtureAAD centralizes the canonical AAD constructor used by tests.
func NewFixtureAAD(table secret.TableName, recordID secret.RecordID, principal secret.PrincipalID, purpose secret.Purpose, version uint32) (secret.AAD, error) {
	return secret.NewAAD(table, recordID, principal, purpose, version)
}

// HexFingerprint is useful for fixtures that need the same public format as
// identity.SPKIFingerprint without exposing any key material.
func HexFingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

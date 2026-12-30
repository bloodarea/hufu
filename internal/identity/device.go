// 注意事项：设备私钥仅保留在包内；不得导出、记录或以明文落盘。
// 自签名证书只证明持钥，设备是否获批必须由服务端另行授权。
package identity

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
	"time"
)

// DefaultCertificateValidity is the device certificate lifetime used by callers.
const DefaultCertificateValidity = 365 * 24 * time.Hour

var ErrInvalidIdentity = errors.New("invalid Ed25519 device identity")

// Device is an Ed25519 signer with a self-signed client certificate. Private key
// bytes are deliberately unexported; TLS uses Device as a crypto.Signer.
type Device struct {
	privateKey  ed25519.PrivateKey
	certificate *x509.Certificate
}

var _ crypto.Signer = (*Device)(nil)

// GenerateDevice creates an independent identity without touching any storage.
func GenerateDevice(name string, validFor time.Duration) (*Device, error) {
	if strings.TrimSpace(name) == "" || validFor <= 0 {
		return nil, ErrInvalidIdentity
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("generate device key failed")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, errors.New("generate device certificate serial failed")
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		return nil, errors.New("create device certificate failed")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, ErrInvalidIdentity
	}
	return &Device{privateKey: privateKey, certificate: cert}, nil
}

// SPKIFingerprint hashes DER SubjectPublicKeyInfo, never the raw public key.
func SPKIFingerprint(publicKey crypto.PublicKey) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return "", errors.New("marshal device public key failed")
	}
	sum := sha256.Sum256(spki)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (d *Device) Public() crypto.PublicKey {
	if d == nil || len(d.privateKey) != ed25519.PrivateKeySize {
		return nil
	}
	return d.privateKey.Public()
}

func (d *Device) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if d == nil || len(d.privateKey) != ed25519.PrivateKeySize || opts == nil {
		return nil, ErrInvalidIdentity
	}
	return d.privateKey.Sign(random, message, opts)
}

// CertificateDER returns a copy of the public certificate, never the key.
func (d *Device) CertificateDER() []byte {
	if d == nil || d.certificate == nil {
		return nil
	}
	return bytes.Clone(d.certificate.Raw)
}

// TLSCertificate retains the private key behind the Device signer interface.
func (d *Device) TLSCertificate() (tls.Certificate, error) {
	if d == nil || d.certificate == nil || len(d.privateKey) != ed25519.PrivateKeySize {
		return tls.Certificate{}, ErrInvalidIdentity
	}
	return tls.Certificate{Certificate: [][]byte{d.CertificateDER()}, PrivateKey: d}, nil
}

func (d *Device) Fingerprint() (string, error) {
	if d == nil || d.certificate == nil {
		return "", ErrInvalidIdentity
	}
	return SPKIFingerprint(d.certificate.PublicKey)
}

// String and GoString keep ordinary diagnostic formatting free of key bytes.
func (d Device) String() string   { return "Ed25519 device identity (private key redacted)" }
func (d Device) GoString() string { return d.String() }

type deviceRecord struct {
	Version     int    `json:"version"`
	Certificate []byte `json:"certificate"`
	PrivateKey  []byte `json:"private_key"`
}

// marshalDevice is only used for OS secure storage or in-memory encryption.
func marshalDevice(d *Device) ([]byte, error) {
	if d == nil || d.certificate == nil || len(d.privateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidIdentity
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(d.privateKey)
	if err != nil {
		return nil, ErrInvalidIdentity
	}
	defer clear(keyDER)
	return json.Marshal(deviceRecord{Version: 1, Certificate: d.CertificateDER(), PrivateKey: keyDER})
}

func unmarshalDevice(data []byte) (*Device, error) {
	var record deviceRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, ErrInvalidIdentity
	}
	defer clear(record.PrivateKey)
	if record.Version != 1 {
		return nil, ErrInvalidIdentity
	}
	key, err := x509.ParsePKCS8PrivateKey(record.PrivateKey)
	if err != nil {
		return nil, ErrInvalidIdentity
	}
	privateKey, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrInvalidIdentity
	}
	cert, err := x509.ParseCertificate(record.Certificate)
	if err != nil {
		clear(privateKey)
		return nil, ErrInvalidIdentity
	}
	publicKey, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(privateKey.Public().(ed25519.PublicKey), publicKey) ||
		!bytes.Equal(cert.RawSubject, cert.RawIssuer) || cert.IsCA ||
		cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(cert.ExtKeyUsage) != 1 ||
		cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		clear(privateKey)
		return nil, ErrInvalidIdentity
	}
	return &Device{privateKey: privateKey, certificate: cert}, nil
}

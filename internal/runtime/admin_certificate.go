// admin_certificate.go persists the browser-compatible Admin HTTPS identity.
// Its P-256 key is independent of the Ed25519 Device used for binding and tunnel mTLS.
// Never log or serve this private key; corrupt or insecure storage fails closed without rotating pins.
package runtime

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const adminCertificateFile = "admin-tls.pem"

var errAdminCertificatePermissions = errors.New("runtime: Admin TLS file requires owner-only permissions")

func loadOrCreateAdminCertificate(dataDir string) (tls.Certificate, error) {
	path := filepath.Join(dataDir, adminCertificateFile)
	cert, err := loadAdminCertificate(path)
	if err == nil {
		return cert, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: generate Admin TLS key")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: generate Admin TLS serial")
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "Hufu Admin HTTPS"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: create Admin TLS certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: encode Admin TLS key")
	}
	defer clear(keyDER)
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	defer clear(data)
	// CREATE_NEW/O_EXCL never overwrites an existing certificate, even on a racing start.
	// Permissions are set at creation, before any private bytes reach disk.
	file, err := createAdminTLSFile(path)
	if errors.Is(err, os.ErrExist) {
		return loadAdminCertificate(path)
	}
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: create protected Admin TLS file")
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	if err := checkAdminTLSFile(file); err != nil {
		return tls.Certificate{}, err
	}
	if _, err := file.Write(data); err != nil {
		return tls.Certificate{}, errors.New("runtime: persist Admin TLS certificate")
	}
	if err := file.Sync(); err != nil {
		return tls.Certificate{}, errors.New("runtime: sync Admin TLS certificate")
	}
	if err := file.Close(); err != nil {
		return tls.Certificate{}, errors.New("runtime: close Admin TLS file")
	}
	complete = true
	return parseAdminCertificate(data)
}

func loadAdminCertificate(path string) (tls.Certificate, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return tls.Certificate{}, err
	}
	if !info.Mode().IsRegular() {
		return tls.Certificate{}, errors.New("runtime: Admin TLS file must be regular")
	}
	file, err := os.Open(path)
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: open Admin TLS file")
	}
	defer file.Close()
	if err := checkAdminTLSFile(file); err != nil {
		return tls.Certificate{}, err
	}
	data, err := io.ReadAll(io.LimitReader(file, 16385))
	defer clear(data)
	if err != nil || len(data) > 16384 {
		return tls.Certificate{}, errors.New("runtime: read Admin TLS file")
	}
	return parseAdminCertificate(data)
}

func parseAdminCertificate(data []byte) (tls.Certificate, error) {
	cert, err := tls.X509KeyPair(data, data)
	if err != nil || len(cert.Certificate) != 1 {
		return tls.Certificate{}, errors.New("runtime: invalid Admin TLS certificate/key pair")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, errors.New("runtime: invalid Admin TLS certificate")
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil ||
		leaf.VerifyHostname("localhost") != nil || leaf.VerifyHostname("127.0.0.1") != nil || leaf.VerifyHostname("::1") != nil {
		return tls.Certificate{}, errors.New("runtime: Admin TLS certificate must be self-signed P-256 with loopback ServerAuth")
	}
	cert.Leaf = leaf
	return cert, nil
}

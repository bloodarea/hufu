// Command hufu-healthcheck proves the Admin HTTPS listener answers with the
// certificate identity the server persisted. It never trusts the public CA
// store: the Admin listener uses a locally generated identity, so the only
// acceptable pin is derived from that persisted certificate.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	envURL = "HUFU_HEALTHCHECK_URL"
	envPin = "HUFU_HEALTHCHECK_SPKI"
	// Admin certificate file written by the runtime (certificate and key in PEM).
	certFile = "admin-tls.pem"
	// Anonymous CSRF bootstrap: documented 204, no session required.
	probe = "/api/v1/auth/csrf"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		os.Exit(1)
	}
}

type pinnedDialer struct {
	pin [sha256.Size]byte
}

// verify replaces the PKI chain for this loopback probe and pins the exact
// public key instead. Hostname, validity and server-auth usage are still checked.
func (d *pinnedDialer) verify(host string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("peer presented no certificate")
		}
		leaf := state.PeerCertificates[0]
		actual := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if subtle.ConstantTimeCompare(actual[:], d.pin[:]) != 1 {
			return fmt.Errorf("admin SPKI %s does not match the persisted identity", "sha256:"+hex.EncodeToString(actual[:]))
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return fmt.Errorf("certificate is outside its validity window")
		}
		if err := leaf.VerifyHostname(host); err != nil {
			return fmt.Errorf("certificate does not cover %s", host)
		}
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				return nil
			}
		}
		return fmt.Errorf("certificate is not valid for server authentication")
	}
}

func run() error {
	base := strings.TrimSuffix(os.Getenv(envURL), "/")
	if base == "" {
		base = "https://127.0.0.1:8443"
	}
	pin, err := expectedPin()
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://"))
	if err != nil {
		return fmt.Errorf("invalid %s value, expected https://host:port", envURL)
	}
	dialer := &pinnedDialer{pin: pin}
	config := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// The pin comparison above is the only trust decision for this probe.
		InsecureSkipVerify: true, // Verified by VerifyConnection against the persisted identity.
		VerifyConnection:   dialer.verify(host),
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&tls.Dialer{NetDialer: &net.Dialer{}, Config: config}).DialContext(ctx, network, address)
		},
	}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+probe, nil)
	if err != nil {
		return err
	}
	response, err := (&http.Client{Transport: transport, CheckRedirect: nil}).Do(request)
	if err != nil {
		return fmt.Errorf("admin listener did not answer: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("admin endpoint answered %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	fmt.Println("healthy: admin identity pin verified and the handler chain answered")
	return nil
}

// expectedPin prefers the explicit variable; otherwise the pin is derived from
// the certificate the runtime persisted, because a container has no operator to
// copy a fingerprint into the environment.
func expectedPin() ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if raw := os.Getenv(envPin); raw != "" {
		decoded, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(raw), "sha256:"))
		if err != nil || len(decoded) != sha256.Size {
			return zero, fmt.Errorf("%s must be sha256:<64 hex characters>", envPin)
		}
		var pin [sha256.Size]byte
		copy(pin[:], decoded)
		return pin, nil
	}
	dataDir := os.Getenv("HUFU_DATA_DIR")
	if dataDir == "" {
		return zero, fmt.Errorf("neither %s nor HUFU_DATA_DIR is set", envPin)
	}
	path := filepath.Join(dataDir, certFile)
	certificate, err := os.ReadFile(path)
	if err != nil {
		return zero, fmt.Errorf("cannot read the Admin certificate at %s: %w", path, err)
	}
	pair, err := tls.X509KeyPair(certificate, certificate)
	if err != nil || len(pair.Certificate) != 1 {
		return zero, fmt.Errorf("the Admin certificate at %s is not a readable identity", path)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return zero, fmt.Errorf("cannot parse the Admin certificate at %s", path)
	}
	return sha256.Sum256(leaf.RawSubjectPublicKeyInfo), nil
}

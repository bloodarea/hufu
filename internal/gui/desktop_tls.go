// Desktop TLS pins are derived from the live Admin certificate and checked against runtime's out-of-band fingerprint; they never grant trust to another public key.
package gui

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"
)

var errDesktopTLS = errors.New("desktop: cannot verify the local Admin TLS certificate")

func desktopExternalURL(raw, origin string) (string, bool) {
	if len(raw) > 8192 || strings.ContainsAny(raw, "\x00\r\n") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Scheme+"://"+u.Host == origin {
		return "", false
	}
	return u.String(), true
}

func desktopAdminOrigin(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Port() == "" {
		return nil, false
	}
	if u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" {
		return nil, false
	}
	return u, true
}

// desktopAdminSPKI reads the actual TLS leaf, pins it to the value supplied by
// this process's runtime, and returns Chromium's base64 SHA-256 SPKI encoding.
// InsecureSkipVerify only replaces PKI-chain verification in this one probe;
// VerifyConnection still checks the pin, hostname, validity and server usage.
func desktopAdminSPKI(ctx context.Context, cfg DesktopConfig) (string, error) {
	u, ok := desktopAdminOrigin(cfg.AdminURL)
	if !ok || !strings.HasPrefix(cfg.SPKIFingerprint, "sha256:") {
		return "", errDesktopTLS
	}
	pin, err := hex.DecodeString(strings.TrimPrefix(cfg.SPKIFingerprint, "sha256:"))
	if err != nil || len(pin) != sha256.Size {
		return "", errDesktopTLS
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var actual [sha256.Size]byte
	dialer := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Verified below using runtime's exact Admin pin.
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errDesktopTLS
			}
			leaf := state.PeerCertificates[0]
			actual = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			now := time.Now()
			if subtle.ConstantTimeCompare(actual[:], pin) != 1 || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || leaf.VerifyHostname(u.Hostname()) != nil {
				return errDesktopTLS
			}
			for _, usage := range leaf.ExtKeyUsage {
				if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
					return nil
				}
			}
			return errDesktopTLS
		},
	}}
	conn, err := dialer.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return "", errDesktopTLS
	}
	_ = conn.Close()
	return base64.StdEncoding.EncodeToString(actual[:]), nil
}

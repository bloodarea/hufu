// 注意事项：禁止 TOFU；InsecureSkipVerify 仅用于下方完整 Pin 校验替代系统 CA。
// TLS CertificateVerify 证明持钥；绝不能把手工调用证书回调当作握手完成。
package tunnel

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
)

var (
	ErrTLSConfig         = errors.New("tunnel requires TLS 1.3, hufu/1 and verified client certificates")
	ErrServerCertificate = errors.New("server certificate invalid for tunnel")
)

// ServerTLSConfig is exclusively for the business listener, never Admin HTTPS.
// ClientCAs must contain approved device trust anchors (self-signed device
// certificates can be enrolled as roots); mTLS does not replace per-RPC ACLs.
func ServerTLSConfig(cert tls.Certificate, clientCAs *x509.CertPool) (*tls.Config, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || clientCAs == nil {
		return nil, ErrTLSConfig
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{protocol.ALPN}, Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientCAs.Clone(), SessionTicketsDisabled: true}, nil
}

// ClientOptions defaults to hostname + pin verification. SPKIPinOnly must be
// explicitly enabled by the administrator to permit a SAN mismatch. Neither
// mode requires a system/public CA: the enrolled leaf SPKI is the trust anchor.
type ClientOptions struct{ SPKIPinOnly bool }

func ClientTLSConfig(ctx context.Context, server string, device *identity.Device, trust *TrustStore, opts ClientOptions) (*tls.Config, error) {
	key, err := canonicalServer(server)
	if err != nil {
		return nil, err
	}
	if device == nil || trust == nil {
		return nil, ErrTLSConfig
	}
	if _, err = trust.Pins(ctx, key); err != nil {
		return nil, err
	}
	cert, err := device.TLSCertificate()
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(key)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{protocol.ALPN}, ServerName: host, Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true, SessionTicketsDisabled: true}
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		// Reload local pins for each handshake, so removal/replacement takes effect.
		pins, err := trust.Pins(ctx, key)
		if err != nil {
			return err
		}
		if len(rawCerts) == 0 {
			return ErrServerCertificate
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return ErrServerCertificate
		}
		now := time.Now()
		if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.UnhandledCriticalExtensions) != 0 {
			return ErrServerCertificate
		}
		serverAuth := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				serverAuth = true
			}
		}
		if !serverAuth {
			return ErrServerCertificate
		}
		if !opts.SPKIPinOnly && leaf.VerifyHostname(host) != nil {
			return ErrServerCertificate
		}
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		pin := "sha256:" + hex.EncodeToString(sum[:])
		match := subtle.ConstantTimeCompare([]byte(pin), []byte(pins.Primary))
		for _, candidate := range pins.Rotation {
			match |= subtle.ConstantTimeCompare([]byte(pin), []byte(candidate))
		}
		if match != 1 {
			return ErrPinMismatch
		}
		return nil
	}
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != protocol.ALPN || state.DidResume {
			return ErrTLSConfig
		}
		return nil
	}
	return cfg, nil
}

func ServerTLSConfigCustomVerification(cert tls.Certificate) (*tls.Config, error) {
	cfg, err := ServerTLSConfig(cert, x509.NewCertPool())
	if err != nil {
		return nil, err
	}
	cfg.ClientAuth = tls.RequireAnyClientCert
	return cfg, nil
}

func validateCustomServerConfig(cfg *tls.Config) error {
	if cfg == nil || cfg.MinVersion < tls.VersionTLS13 || cfg.ClientAuth != tls.RequireAnyClientCert || cfg.ClientCAs == nil || len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != protocol.ALPN || cfg.GetConfigForClient != nil {
		return ErrTLSConfig
	}
	return nil
}

// AcceptTLSCustomVerification requires a client certificate and TLS proof of
// possession, then requires the caller to return a non-empty authoritative
// identity from its database check. It does not accept empty or malformed certs.
func AcceptTLSCustomVerification(ctx context.Context, raw net.Conn, cfg *tls.Config, verify func([][]byte) (DeviceIdentity, error)) (*tls.Conn, DeviceIdentity, error) {
	if err := validateCustomServerConfig(cfg); err != nil || verify == nil {
		raw.Close()
		return nil, DeviceIdentity{}, ErrTLSConfig
	}
	var identity DeviceIdentity
	verified := false
	custom := cfg.Clone()
	custom.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return ErrTLSConfig
		}
		value, err := verify(rawCerts)
		if err != nil || !value.valid() {
			return ErrTLSConfig
		}
		identity = value
		verified = true
		return nil
	}
	conn := tls.Server(raw, custom)
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, DeviceIdentity{}, err
	}
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != protocol.ALPN || len(state.PeerCertificates) == 0 || !verified || !identity.valid() {
		conn.Close()
		return nil, DeviceIdentity{}, ErrTLSConfig
	}
	return conn, identity, nil
}

func validateServerConfig(cfg *tls.Config) error {
	if cfg == nil || cfg.MinVersion < tls.VersionTLS13 || cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil || len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != protocol.ALPN || cfg.GetConfigForClient != nil {
		return ErrTLSConfig
	}
	return nil
}

// AcceptTLS performs a complete handshake before returning any application I/O.
func AcceptTLS(ctx context.Context, raw net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	if err := validateServerConfig(cfg); err != nil {
		raw.Close()
		return nil, err
	}
	conn := tls.Server(raw, cfg.Clone())
	if err := conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != protocol.ALPN || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		conn.Close()
		return nil, ErrTLSConfig
	}
	return conn, nil
}

// DialTLS requires an enrolled pin before even opening a network connection.
func DialTLS(ctx context.Context, server string, device *identity.Device, trust *TrustStore, opts ClientOptions) (*tls.Conn, error) {
	cfg, err := ClientTLSConfig(ctx, server, device, trust, opts)
	if err != nil {
		return nil, err
	}
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, cfg)
	if err = conn.HandshakeContext(ctx); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Provider connectivity probes perform anonymous, non-following HEAD checks.
package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"
)

// ErrDNSResolution is sanitized. The original DNS error contains details that
// need not be sent to a console caller.
var ErrDNSResolution = errors.New("proxy: upstream DNS resolution failed")

type ConnectionReceipt struct {
	Outcome    string `json:"outcome"`
	HTTPStatus int    `json:"http_status,omitempty"`
}

// ProbeHTTPS attempts exactly one HEAD to the saved endpoint over our guarded
// direct transport. No credentials, caller headers, proxy environment, or
// redirect are used. An HTTP response only establishes that HTTPS reached an
// upstream, not that the requested business flow can authenticate.
func ProbeHTTPS(ctx context.Context, base string) ConnectionReceipt {
	p, err := New(Config{BaseURL: base, DialTimeout: 4 * time.Second, ResponseHeaderTimeout: 5 * time.Second})
	if err != nil || p.base.Scheme != "https" {
		return ConnectionReceipt{Outcome: "invalid"}
	}
	defer p.CloseIdleConnections()
	return probeHead(ctx, p.transport, p.base.String())
}

func probeHead(ctx context.Context, transport http.RoundTripper, target string) ConnectionReceipt {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return ConnectionReceipt{Outcome: "invalid"}
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return ConnectionReceipt{Outcome: connectionFailure(err)}
	}
	defer res.Body.Close()
	return ConnectionReceipt{Outcome: "reached", HTTPStatus: res.StatusCode}
}

func connectionFailure(err error) string {
	var verify *tls.CertificateVerificationError
	var certificate x509.UnknownAuthorityError
	var neterr net.Error
	switch {
	case errors.Is(err, ErrPrivateNetworkDenied):
		return "private_address"
	case errors.Is(err, ErrDNSResolution):
		return "dns"
	case errors.As(err, &verify), errors.As(err, &certificate):
		return "certificate"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &neterr) && neterr.Timeout():
		return "timeout"
	default:
		return "unreachable"
	}
}

// control_dispatch.go serves authenticated control and proxy streams.
// It keeps bind admission default-deny, delegates enrollment to internal/bind,
// and delegates all upstream network access to internal/proxy.
package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/authz"
	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/proxy"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/bloodarea/hufu/internal/tunnel"
)

const maxProxyBody = int64(64 << 20)

type controlPeer struct {
	deviceID string
	pubkey   ed25519.PublicKey
	ip       string
}

func (r *Runtime) serveControlStream(ctx context.Context, stream *tunnel.Stream, conn *tls.Conn) {
	defer stream.Close()
	peer := r.peerForTLS(conn)
	if admitted, ok := ctx.Value(tunnelAdmissionKey{}).(string); ok {
		peer.deviceID = admitted
	}
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		frame, err := protocol.ReadControlFrame(stream)
		if err != nil {
			return
		}
		response := r.dispatchControl(ctx, peer, frame)
		if err := protocol.WriteControlFrame(stream, response); err != nil {
			return
		}
	}
}

func (r *Runtime) peerForTLS(conn *tls.Conn) controlPeer {
	peer := controlPeer{}
	if conn == nil {
		return peer
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		if pub, ok := state.PeerCertificates[0].PublicKey.(ed25519.PublicKey); ok {
			peer.pubkey = append(ed25519.PublicKey(nil), pub...)
			peer.deviceID = r.lookupDeviceID(context.Background(), pub)
		}
	}
	peer.ip = remoteIP(conn.RemoteAddr())
	return peer
}

func remoteIP(addr net.Addr) string {
	if addr == nil {
		return "127.0.0.1"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

func (r *Runtime) lookupDeviceID(ctx context.Context, pub ed25519.PublicKey) string {
	if r == nil || r.db == nil || len(pub) != ed25519.PublicKeySize {
		return ""
	}
	fingerprint, err := identity.SPKIFingerprint(pub)
	if err != nil {
		return ""
	}
	var id, status string
	if err := r.db.QueryRowContext(ctx, `SELECT id,status FROM devices WHERE fingerprint=?`, fingerprint).Scan(&id, &status); err != nil {
		return ""
	}
	return id
}

func (r *Runtime) dispatchControl(ctx context.Context, peer controlPeer, request protocol.ControlFrame) protocol.ControlFrame {
	response := protocol.ControlFrame{ID: request.ID, Method: request.Method}
	if request.Error.Failed() {
		response.Error = protocol.ErrInvalidFrame
		return response
	}
	if peer.deviceID == "" && request.Method != "BindRequest" {
		response.Error = protocol.ErrUnauthenticated
		return response
	}
	switch request.Method {
	case "Ping":
		response.Payload = json.RawMessage(`{}`)
	case "DeviceStatus":
		var status string
		if err := r.db.QueryRowContext(ctx, `SELECT status FROM devices WHERE id=?`, peer.deviceID).Scan(&status); err != nil {
			response.Error = protocol.ErrDeviceInactive
			break
		}
		response.Payload, _ = json.Marshal(struct {
			DeviceID string `json:"device_id"`
			Status   string `json:"status"`
		}{peer.deviceID, status})
	case "BindRequest":
		response.Payload, response.Error = r.handleBindRequest(ctx, peer, request.Payload)
	case "IssueShortToken":
		response.Payload, response.Error = r.issueShortToken(ctx, peer, request.Payload)
	case "IssueLease":
		response.Payload, response.Error = r.issueLease(ctx, peer, request.Payload)
	case "RevokeLease":
		response.Payload, response.Error = r.revokeLease(ctx, peer, request.Payload)
	default:
		response.Error = protocol.ErrInvalidFrame
	}
	return response
}

func (r *Runtime) handleBindRequest(ctx context.Context, peer controlPeer, raw json.RawMessage) (json.RawMessage, protocol.ErrorCode) {
	if r == nil || r.binding == nil || len(peer.pubkey) != ed25519.PublicKeySize {
		return nil, protocol.ErrUnauthenticated
	}
	var phase struct {
		Phase string `json:"phase"`
	}
	if json.Unmarshal(raw, &phase) == nil && phase.Phase == "challenge" {
		challenge, err := r.binding.IssueChallenge(ctx, peer.ip, peer.pubkey)
		if err != nil {
			return nil, bindErrorCode(err)
		}
		payload, _ := json.Marshal(struct {
			Challenge string `json:"challenge"`
		}{base64.StdEncoding.EncodeToString(challenge)})
		return payload, ""
	}
	var wire struct {
		Pubkey      string `json:"pubkey_ed25519"`
		Fingerprint string `json:"fingerprint"`
		Hostname    string `json:"hostname"`
		OS          string `json:"os"`
		Arch        string `json:"arch"`
		Challenge   string `json:"challenge"`
		Signature   string `json:"signature"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return nil, protocol.ErrInvalidFrame
	}
	pubkey, err1 := base64.StdEncoding.DecodeString(wire.Pubkey)
	challenge, err2 := base64.StdEncoding.DecodeString(wire.Challenge)
	signature, err3 := base64.StdEncoding.DecodeString(wire.Signature)
	if err1 != nil || err2 != nil || err3 != nil || len(pubkey) != ed25519.PublicKeySize || len(challenge) != 32 || len(signature) != ed25519.SignatureSize {
		return nil, protocol.ErrInvalidFrame
	}
	request, code, err := r.binding.BindRequest(ctx, peer.ip, peer.pubkey, bind.Payload{PubkeyEd25519: pubkey, Fingerprint: wire.Fingerprint, Hostname: wire.Hostname, OS: wire.OS, Arch: wire.Arch, Challenge: challenge, Signature: signature})
	if err != nil {
		return nil, bindErrorCode(err)
	}
	_ = request
	payload, _ := json.Marshal(struct {
		Code string `json:"code"`
	}{code})
	return payload, ""
}

func bindErrorCode(err error) protocol.ErrorCode {
	switch {
	case errors.Is(err, bind.ErrExpired), errors.Is(err, bind.ErrConsumed), errors.Is(err, bind.ErrInvalidProof), errors.Is(err, bind.ErrInvalidRequest):
		return protocol.ErrPermissionDenied
	case errors.Is(err, bind.ErrRateLimited):
		return protocol.ErrResourceExhausted
	default:
		return protocol.ErrInternal
	}
}

func (r *Runtime) serveProxyStream(ctx context.Context, stream *tunnel.Stream, conn *tls.Conn) {
	defer stream.Close()
	peer := r.peerForTLS(conn)
	if admitted, ok := ctx.Value(tunnelAdmissionKey{}).(string); ok {
		peer.deviceID = admitted
	}
	header, err := protocol.ReadProxyRequest(stream)
	if err != nil {
		return
	}
	if peer.deviceID == "" {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusForbidden, Error: protocol.ErrPermissionDenied})
		return
	}
	requestPath, err := url.ParseRequestURI(header.NormalizedPath)
	if err != nil || requestPath.IsAbs() || requestPath.Host != "" || requestPath.Path == "" {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidResource})
		return
	}
	flowCtx, cleanup, err := r.RegisterManagedFlow(ctx, peer.deviceID)
	if err != nil {
		code := protocol.ErrDeviceInactive
		if errors.Is(err, ErrGlobalKillSwitchEnabled) {
			code = protocol.ErrGlobalKillSwitch
		}
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusForbidden, Error: code})
		return
	}
	defer cleanup()
	stop := context.AfterFunc(flowCtx, func() { _ = stream.Close() })
	defer stop()
	ctx = flowCtx
	release, status := r.proxyAdmissions.tryAcquire(peer.deviceID)
	if status != 0 {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: status, Error: protocol.ErrResourceExhausted})
		return
	}
	defer release()
	request := authz.Request{DeviceID: peer.deviceID, ProviderID: header.ProviderID, Method: header.Method, RawPath: requestPath.Path, RawQuery: requestPath.RawQuery, Headers: http.Header(header.Headers), CorrelationID: newCorrelationID()}
	decision, err := r.Authorize(ctx, request)
	if err != nil || !decision.Allowed {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusForbidden, Error: decisionErrorCode(decision.Reason)})
		return
	}
	provider, authorization, err := r.providerProxyConfigFor(ctx, header.ProviderID, decision.Resource, decision.Action)
	if err != nil {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadGateway, Error: protocol.ErrSourceError})
		return
	}
	if decision.Action == resource.GitPull || decision.Action == resource.GitPush {
		provider.RedirectGuard = gitProxyRedirectGuard(provider.BaseURL, header.Method, decision.Resource, decision.Action)
		provider.HideUpstreamLocation = true
	}
	body, contentLength, err := proxyBody(stream, header.Headers)
	if decision.Action == resource.ModelDownload && (contentLength != 0 || requestPath.ForceQuery || requestPath.EscapedPath() != requestPath.Path) {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidResource})
		return
	}
	if err != nil {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidFrame})
		return
	}
	if decision.Action == resource.PyPIPublish {
		if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return
		}
		project, upload, err := resource.PyPIUploadBody(http.Header(header.Headers), body, contentLength)
		if err == nil {
			defer func() { _ = upload.Close(); _ = os.Remove(upload.Name()) }()
		}
		if deadlineErr := stream.SetReadDeadline(time.Time{}); deadlineErr != nil {
			return
		}
		if err != nil {
			_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidResource})
			return
		}
		if project != decision.Resource || requestPath.ForceQuery || requestPath.EscapedPath() != requestPath.Path {
			_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidResource})
			return
		}
		body = upload
		requestPath.Path, requestPath.RawPath = "/legacy/", ""
	}
	if decision.Action == resource.CargoPublish {
		fields := make(http.Header)
		for k, values := range header.Headers {
			for _, v := range values {
				fields.Add(k, v)
			}
		}
		if requestPath.Path != resource.CargoPublishPath+"/"+string(decision.Resource) || requestPath.EscapedPath() != requestPath.Path || requestPath.RawQuery != "" || requestPath.ForceQuery || len(fields.Values("Content-Type")) != 1 || fields.Get("Content-Type") != "application/octet-stream" || len(fields.Values("Content-Encoding")) != 0 || len(fields.Values("Transfer-Encoding")) != 0 || len(fields.Values("Content-Length")) != 1 {
			_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidResource})
			return
		}
		if err := stream.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
			return
		}
		name, data, err := resource.ParseCargoPublish(body, contentLength)
		if err == nil {
			defer func() { _ = data.Close(); _ = os.Remove(data.Name()) }()
		}
		if deadlineErr := stream.SetReadDeadline(time.Time{}); deadlineErr != nil {
			return
		}
		if err != nil || name != string(decision.Resource) {
			_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidResource})
			return
		}
		body = data
		requestPath.Path = resource.CargoPublishPath
	}
	incoming, err := http.NewRequestWithContext(proxy.ContextWithDeviceID(ctx, peer.deviceID), header.Method, requestPath.String(), body)
	if err != nil {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadRequest, Error: protocol.ErrInvalidFrame})
		return
	}
	incoming.ContentLength = contentLength
	// This server-owned request is the outbound handoff, never the client's map.
	incoming.Header = upstreamHeaders(header.Headers, authorization)
	if decision.Action == resource.CargoPublish {
		incoming.Header = make(http.Header)
		incoming.Header.Set("Authorization", authorization)
		incoming.Header.Set("Content-Type", "application/octet-stream")
		incoming.Header.Set("Accept", "application/json")
	}
	if decision.Action == resource.NPMInstall {
		incoming = proxy.WithNPMMetadata(incoming, header.ProviderID, decision.Resource)
	}
	incoming.Header.Del("X-Hufu-Npm-Origin")
	incoming.Host = ""
	proxyServer, err := proxy.New(provider)
	if err != nil {
		_ = protocol.WriteProxyResponse(stream, protocol.ProxyResponse{StatusCode: http.StatusBadGateway, Error: protocol.ErrSourceError})
		return
	}
	defer proxyServer.CloseIdleConnections()
	writer := newProxyStreamWriter(stream)
	proxyServer.ServeHTTP(writer, incoming)
	writer.finish()
}

// Git same-origin redirects must stay within the resource/action authorized by
// the gateway. POST can lose its method/body on a redirect; don't follow it.
func gitProxyRedirectGuard(baseURL, method string, res resource.Resource, action resource.Action) func(*url.URL, *url.URL) bool {
	base, err := url.Parse(baseURL)
	return func(_, target *url.URL) bool {
		if err != nil || base == nil || target == nil || target.User != nil || target.Opaque != "" || target.Fragment != "" || (method != http.MethodGet && method != http.MethodHead) {
			return false
		}
		if !strings.EqualFold(base.Scheme, target.Scheme) || !strings.EqualFold(base.Host, target.Host) {
			return false
		}
		prefix := strings.TrimSuffix(path.Clean("/"+strings.TrimLeft(base.Path, "/")), "/")
		if !strings.HasPrefix(target.Path, prefix+"/") || target.EscapedPath() != target.Path {
			return false
		}
		got, verb, resolveErr := resource.Resolve("genericgit", method, strings.TrimPrefix(target.Path, prefix), target.RawQuery)
		return resolveErr == nil && got == res && verb == action
	}
}

func decisionErrorCode(reason authz.ReasonCode) protocol.ErrorCode {
	switch reason {
	case authz.GlobalKillSwitch:
		return protocol.ErrGlobalKillSwitch
	case authz.DeviceInactive:
		return protocol.ErrDeviceInactive
	case authz.ProviderInactive:
		return protocol.ErrProviderInactive
	case authz.InvalidResource:
		return protocol.ErrInvalidResource
	case authz.NoMatchingPolicy:
		return protocol.ErrNoMatchingPolicy
	case authz.InvalidPolicy:
		return protocol.ErrInvalidPolicy
	case authz.AmbiguousPolicy:
		return protocol.ErrAmbiguousPolicy
	default:
		return protocol.ErrSourceError
	}
}

func proxyBody(stream io.Reader, headers map[string][]string) (io.ReadCloser, int64, error) {
	contentLength := int64(-1)
	for key, values := range headers {
		if strings.EqualFold(key, "Content-Length") && len(values) > 0 {
			parsed, err := strconv.ParseInt(strings.TrimSpace(values[0]), 10, 64)
			if err != nil || parsed < 0 || parsed > maxProxyBody {
				return nil, 0, errors.New("invalid content length")
			}
			contentLength = parsed
		}
	}
	if contentLength >= 0 {
		if contentLength == 0 {
			return http.NoBody, 0, nil
		}
		return io.NopCloser(io.LimitReader(stream, contentLength)), contentLength, nil
	}
	for key, values := range headers {
		if strings.EqualFold(key, "Transfer-Encoding") && len(values) > 0 && strings.EqualFold(strings.TrimSpace(values[0]), "chunked") {
			return io.NopCloser(newChunkedBody(stream)), -1, nil
		}
	}
	return io.NopCloser(stream), -1, nil
}

// The standard decoder caps chunk-header lines and validates CRLF framing;
// never accumulate attacker-controlled header lines with ReadString.
func newChunkedBody(r io.Reader) io.Reader {
	return httputil.NewChunkedReader(r)
}

type proxyStreamWriter struct {
	stream  io.Writer
	status  int
	headers http.Header
	started bool
	aborted bool
}

func newProxyStreamWriter(stream io.Writer) *proxyStreamWriter {
	return &proxyStreamWriter{stream: stream, headers: make(http.Header)}
}
func (w *proxyStreamWriter) Header() http.Header { return w.headers }
func (w *proxyStreamWriter) WriteHeader(status int) {
	if w.started {
		return
	}
	w.started = true
	w.status = status
	if w.status == 0 {
		w.status = 200
	}
	w.headers.Del("Content-Length")
	w.headers.Set("Transfer-Encoding", "chunked")
	_ = protocol.WriteProxyResponse(w.stream, protocol.ProxyResponse{StatusCode: w.status, Headers: map[string][]string(w.headers)})
}
func (w *proxyStreamWriter) Write(p []byte) (int, error) {
	if !w.started {
		w.WriteHeader(http.StatusOK)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if _, err := fmt.Fprintf(w.stream, "%x\r\n", len(p)); err != nil {
		return 0, err
	}
	if _, err := w.stream.Write(p); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(w.stream, "\r\n"); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (w *proxyStreamWriter) Flush()            {}
func (w *proxyStreamWriter) AbortProxyStream() { w.aborted = true }
func (w *proxyStreamWriter) finish() {
	if w.aborted {
		return
	}
	if !w.started {
		w.WriteHeader(http.StatusOK)
	}
	_, _ = io.WriteString(w.stream, "0\r\n\r\n")
}

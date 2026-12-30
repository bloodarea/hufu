// 注意事项：令牌仅通过认证 TLS 控制流显式序列化；禁止日志化 Frame/Payload。
package githelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/tunnel"
)

const IssueShortTokenMethod = "IssueShortToken"

// RPCClient opens only Control Streams. It has no Proxy transport capability.
type RPCClient struct {
	Session *tunnel.Session
	Timeout time.Duration
	Now     func() time.Time
}

var _ TokenRequester = (*RPCClient)(nil)

type tokenResponse struct {
	Token             string    `json:"token"`
	CredentialID      string    `json:"credential_id"`
	ExpiresAt         time.Time `json:"expires_at"`
	UpstreamExpiresAt time.Time `json:"upstream_expires_at"`
}

func (tokenResponse) String() string     { return "githelper.tokenResponse[REDACTED]" }
func (t tokenResponse) GoString() string { return t.String() }
func (c *RPCClient) RequestToken(ctx context.Context, q Query) (ShortToken, error) {
	return c.requestToken(ctx, q, "")
}

// RequestPushToken explicitly asks the server to evaluate the git:push policy.
// It is intentionally separate from Query and the untrusted helper stdin.
func (c *RPCClient) RequestPushToken(ctx context.Context, q Query) (ShortToken, error) {
	return c.requestToken(ctx, q, "git:push")
}

func (c *RPCClient) requestToken(ctx context.Context, q Query, action string) (ShortToken, error) {
	if c == nil || c.Session == nil || q.validate() != nil {
		return ShortToken{}, ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, limitedTimeout(c.Timeout))
	defer cancel()
	stream, err := c.Session.OpenControl(ctx)
	if err != nil {
		return ShortToken{}, safeRPCError(ctx)
	}
	defer stream.Close()
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		stream.SetDeadline(deadline)
	}
	id, err := newID()
	if err != nil {
		return ShortToken{}, ErrUnavailable
	}
	payload, err := json.Marshal(struct {
		Query
		Action string `json:"action,omitempty"`
	}{q, action})
	if err != nil {
		return ShortToken{}, ErrInvalidRequest
	}
	request := protocol.ControlFrame{ID: id, Method: IssueShortTokenMethod, Payload: payload}
	if err = protocol.WriteControlFrame(stream, request); err != nil {
		return ShortToken{}, safeRPCError(ctx)
	}
	response, err := protocol.ReadControlFrame(stream)
	if err != nil {
		return ShortToken{}, safeRPCError(ctx)
	}
	if response.ID != id || response.Method != IssueShortTokenMethod || response.Error.Failed() {
		return ShortToken{}, ErrDenied
	}
	var token tokenResponse
	if json.Unmarshal(response.Payload, &token) != nil {
		return ShortToken{}, ErrUnavailable
	}
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	if !validToken(token.Token) || token.CredentialID == "" || !token.ExpiresAt.After(now()) || token.UpstreamExpiresAt.Before(token.ExpiresAt) {
		return ShortToken{}, ErrDenied
	}
	return ShortToken{Token: token.Token, CredentialID: token.CredentialID, LocalEnforcementWindow: token.ExpiresAt, UpstreamExpiresAt: token.UpstreamExpiresAt}, nil
}
func safeRPCError(ctx context.Context) error {
	if ctx.Err() != nil {
		return ErrTimeout
	}
	return ErrUnavailable
}

// Handle is suitable for a shared C4 dispatcher; authenticatedDeviceID MUST be
// obtained from the verified connection, never from a field in request.Payload.
func (s *Issuer) Handle(ctx context.Context, authenticatedDeviceID string, request protocol.ControlFrame) protocol.ControlFrame {
	response := protocol.ControlFrame{ID: request.ID, Method: request.Method}
	if request.Method != IssueShortTokenMethod || request.Error.Failed() {
		response.Error = protocol.ErrPermissionDenied
		return response
	}
	var q Query
	decoder := json.NewDecoder(bytes.NewReader(request.Payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&q) != nil || q.validate() != nil {
		response.Error = protocol.ErrInvalidFrame
		return response
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		response.Error = protocol.ErrInvalidFrame
		return response
	}
	token, err := s.Issue(ctx, authenticatedDeviceID, q)
	if err != nil {
		switch {
		case errors.Is(err, ErrDenied):
			response.Error = protocol.ErrPermissionDenied
		case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrTimeout):
			response.Error = protocol.ErrDeadlineExceeded
		default:
			response.Error = protocol.ErrInternal
		}
		return response
	}
	payload, err := json.Marshal(tokenResponse{Token: token.Token, CredentialID: token.CredentialID, ExpiresAt: token.LocalEnforcementWindow, UpstreamExpiresAt: token.UpstreamExpiresAt})
	if err != nil {
		response.Error = protocol.ErrInternal
		return response
	}
	response.Payload = payload
	return response
}

// ServeControl owns one accepted Control Stream and serves repeated RPC frames.
// The host owns the outer accept loop and per-device session cancellation.
func (s *Issuer) ServeControl(ctx context.Context, authenticatedDeviceID string, stream net.Conn) error {
	if s == nil || stream == nil || authenticatedDeviceID == "" {
		return ErrDenied
	}
	defer stream.Close()
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	defer stop()
	for {
		deadline := time.Now().Add(HelperTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		stream.SetDeadline(deadline)
		request, err := protocol.ReadControlFrame(stream)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return safeRPCError(ctx)
		}
		response := s.Handle(ctx, authenticatedDeviceID, request)
		if err := protocol.WriteControlFrame(stream, response); err != nil {
			return safeRPCError(ctx)
		}
	}
}

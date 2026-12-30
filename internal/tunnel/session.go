// 注意事项：控制流与代理流分别限额；不得在 accept 循环等待代理配额或读取请求体。
// 关闭 Session 会中断所有流，供设备撤销/暂停路径调用；不得记录流载荷。
package tunnel

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/hashicorp/yamux"
)

type EnrollmentState string

const (
	EnrolledActive EnrollmentState = "active"
	Unenrolled     EnrollmentState = "unenrolled"
)

// DeviceIdentity is returned by the caller's authoritative database verifier.
// Custom sessions cannot be constructed without a valid state and fingerprint.
type DeviceIdentity struct {
	DeviceID        string
	Fingerprint     string
	EnrollmentState EnrollmentState
}

func (i DeviceIdentity) valid() bool {
	if i.Fingerprint == "" {
		return false
	}
	switch i.EnrollmentState {
	case EnrolledActive:
		return i.DeviceID != ""
	case Unenrolled:
		return i.DeviceID == ""
	default:
		return false
	}
}

// SessionOptions limits each plane independently, per direction. Zero uses
// defaults: 4 control streams, 16 proxy streams and a 5s stream preface timeout.
type SessionOptions struct {
	ControlLimit  int
	ProxyLimit    int
	HeaderTimeout time.Duration
}
type plane struct {
	incoming chan *Stream
	inbound  chan struct{}
	outbound chan struct{}
}

// Session owns exactly one authenticated TLS connection and one yamux session.
// Saturated inbound planes reject excess streams; they never block the other
// plane. Handlers must Close streams promptly to release their admission slots.
type Session struct {
	mux           *yamux.Session
	control       plane
	proxy         plane
	headerTimeout time.Duration
	identity      *DeviceIdentity
	done          chan struct{}
	once          sync.Once
}

// Stream embeds yamux's net.Conn; Close also releases its admission permit.
type Stream struct {
	*yamux.Stream
	once    sync.Once
	release func()
}

var _ net.Conn = (*Stream)(nil)

func (s *Stream) Close() error { err := s.Stream.Close(); s.once.Do(s.release); return err }
func newPlane(n int) plane {
	return plane{make(chan *Stream, n), make(chan struct{}, n), make(chan struct{}, n)}
}

// NewClientSession requires a completed, pin-verified DialTLS connection.
func NewClientSession(conn *tls.Conn, opts SessionOptions) (*Session, error) {
	return newSession(conn, opts, true, nil)
}

// NewServerSession refuses connections lacking verified mTLS client chains.
func NewServerSession(conn *tls.Conn, opts SessionOptions) (*Session, error) {
	return newSession(conn, opts, false, nil)
}

// NewServerSessionCustomVerification requires the non-empty database-verified
// identity returned by AcceptTLSCustomVerification; it never infers identity.
func NewServerSessionCustomVerification(conn *tls.Conn, identity DeviceIdentity, opts SessionOptions) (*Session, error) {
	if !identity.valid() {
		return nil, ErrTLSConfig
	}
	return newSession(conn, opts, false, &identity)
}

func (s *Session) DeviceIdentity() (DeviceIdentity, bool) {
	if s == nil || s.identity == nil || !s.identity.valid() {
		return DeviceIdentity{}, false
	}
	return *s.identity, true
}

func newSession(conn *tls.Conn, opts SessionOptions, client bool, customIdentity *DeviceIdentity) (*Session, error) {
	if conn == nil {
		return nil, ErrTLSConfig
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != protocol.ALPN || (!client && customIdentity == nil && len(state.VerifiedChains) == 0) || (!client && customIdentity != nil && (len(state.PeerCertificates) == 0 || !customIdentity.valid())) {
		return nil, ErrTLSConfig
	}
	if opts.ControlLimit < 0 || opts.ProxyLimit < 0 || opts.HeaderTimeout < 0 {
		return nil, protocol.ErrInvalidFrame
	}
	if opts.ControlLimit == 0 {
		opts.ControlLimit = 4
	}
	if opts.ProxyLimit == 0 {
		opts.ProxyLimit = 16
	}
	if opts.HeaderTimeout == 0 {
		opts.HeaderTimeout = 5 * time.Second
	}
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.StreamOpenTimeout = 10 * time.Second
	cfg.StreamCloseTimeout = 5 * time.Second
	var mux *yamux.Session
	var err error
	if client {
		mux, err = yamux.Client(conn, cfg)
	} else {
		mux, err = yamux.Server(conn, cfg)
	}
	if err != nil {
		return nil, err
	}
	s := &Session{mux: mux, identity: customIdentity, control: newPlane(opts.ControlLimit), proxy: newPlane(opts.ProxyLimit), headerTimeout: opts.HeaderTimeout, done: make(chan struct{})}
	go s.acceptLoop()
	return s, nil
}
func (s *Session) Close() error {
	var err error
	s.once.Do(func() { close(s.done); err = s.mux.Close() })
	return err
}
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) acceptLoop() {
	defer s.Close()
	// Only incomplete prefaces count here. A stalled/hostile preface cannot
	// allocate unbounded goroutines or stop acceptance of well-formed streams.
	pending := make(chan struct{}, 64)
	for {
		stream, err := s.mux.AcceptStream()
		if err != nil {
			return
		}
		select {
		case pending <- struct{}{}:
			go func() { defer func() { <-pending }(); s.classify(stream) }()
		default:
			stream.Close()
		}
	}
}
func (s *Session) classify(raw *yamux.Stream) {
	if err := raw.SetReadDeadline(time.Now().Add(s.headerTimeout)); err != nil {
		raw.Close()
		return
	}
	t, err := protocol.ReadStreamHeader(raw)
	raw.SetReadDeadline(time.Time{})
	if err != nil {
		raw.Close()
		return
	}
	p := &s.control
	if t == protocol.ProxyStream {
		p = &s.proxy
	}
	select {
	case p.inbound <- struct{}{}:
	default:
		raw.Close()
		return
	}
	stream := &Stream{Stream: raw, release: func() { <-p.inbound }}
	select {
	case p.incoming <- stream:
	case <-s.done:
		stream.Close()
	}
}
func (s *Session) accept(ctx context.Context, p *plane) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-s.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case stream := <-p.incoming:
		return stream, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, net.ErrClosed
	}
}
func (s *Session) AcceptControl(ctx context.Context) (*Stream, error) {
	return s.accept(ctx, &s.control)
}
func (s *Session) AcceptProxy(ctx context.Context) (*Stream, error) { return s.accept(ctx, &s.proxy) }
func (s *Session) open(ctx context.Context, p *plane, t protocol.StreamType) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case p.outbound <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, net.ErrClosed
	}
	release := func() { <-p.outbound }
	raw, err := s.mux.OpenStream()
	if err != nil {
		release()
		return nil, err
	}
	stream := &Stream{Stream: raw, release: release}
	deadline := time.Now().Add(s.headerTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	raw.SetWriteDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	err = protocol.WriteStreamHeader(raw, t)
	stop()
	raw.SetWriteDeadline(time.Time{})
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}
func (s *Session) OpenControl(ctx context.Context) (*Stream, error) {
	return s.open(ctx, &s.control, protocol.ControlStream)
}
func (s *Session) OpenProxy(ctx context.Context) (*Stream, error) {
	return s.open(ctx, &s.proxy, protocol.ProxyStream)
}

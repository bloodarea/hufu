// 注意事项：大流量测试使用固定 32 KiB 缓冲，不分配完整代理正文；端口由系统分配。
package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }
func sessionPair(t *testing.T, opts SessionOptions) (*Session, *Session) {
	t.Helper()
	d := makeDevice(t)
	cert := makeServerCert(t, makeCA(t), nil)
	ready := make(chan *Session, 1)
	errs := make(chan error, 1)
	server, _ := startServer(t, serverConfig(t, cert, d), func(conn *tls.Conn) {
		s, err := NewServerSession(conn, opts)
		if err != nil {
			errs <- err
			return
		}
		ready <- s
		<-s.Done()
	})
	conn, err := DialTLS(context.Background(), server, d, trustFor(t, server, cert), ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClientSession(conn, opts)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	select {
	case peer := <-ready:
		t.Cleanup(func() { peer.Close() })
		return client, peer
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		t.Fatal("server session timeout")
	}
	return nil, nil
}
func TestAcceptanceD_ControlPingDuringSaturatedProxy(t *testing.T) {
	client, server := sessionPair(t, SessionOptions{ControlLimit: 1, ProxyLimit: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	proxy, err := client.OpenProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	inbound, err := server.AcceptProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer inbound.Close()
	const total = 32 << 20
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.CopyBuffer(proxy, io.LimitReader(zeroReader{}, total), make([]byte, 32<<10))
		writeDone <- err
	}()
	// Consume one fixed chunk then stop. The peer's receive window fills,
	// blocking the bulk sender while control still has its own permit/window.
	first := make([]byte, 32<<10)
	if _, err := io.ReadFull(inbound, first); err != nil {
		t.Fatal(err)
	}
	blocked, cancelBlocked := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelBlocked()
	if extra, err := client.OpenProxy(blocked); !errors.Is(err, context.DeadlineExceeded) {
		if extra != nil {
			extra.Close()
		}
		t.Fatal("proxy semaphore did not saturate", err)
	}
	select {
	case err := <-writeDone:
		t.Fatalf("large proxy unexpectedly completed before drain: %v", err)
	default:
	}
	control, err := client.OpenControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	remote, err := server.AcceptControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	control.SetDeadline(time.Now().Add(2 * time.Second))
	remote.SetDeadline(time.Now().Add(2 * time.Second))
	echoDone := make(chan error, 1)
	go func() {
		for range 20 {
			f, err := protocol.ReadControlFrame(remote)
			if err != nil {
				echoDone <- err
				return
			}
			if err = protocol.WriteControlFrame(remote, f); err != nil {
				echoDone <- err
				return
			}
		}
		echoDone <- nil
	}()
	var maxRTT time.Duration
	for range 20 {
		start := time.Now()
		if err := protocol.WriteControlFrame(control, protocol.ControlFrame{ID: "ping", Method: "Ping"}); err != nil {
			t.Fatal(err)
		}
		f, err := protocol.ReadControlFrame(control)
		if err != nil || f.Method != "Ping" {
			t.Fatalf("Ping response: %v %v", f, err)
		}
		if rtt := time.Since(start); rtt > maxRTT {
			maxRTT = rtt
		}
	}
	if err := <-echoDone; err != nil {
		t.Fatal(err)
	}
	if maxRTT > time.Second {
		t.Fatalf("control stalled behind proxy: %v", maxRTT)
	}
	n, err := io.CopyBuffer(io.Discard, io.LimitReader(inbound, total-int64(len(first))), make([]byte, 32<<10))
	if err != nil || n != total-int64(len(first)) {
		t.Fatalf("proxy drain %d %v", n, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	t.Logf("one TLS/yamux session; proxy bytes=%d; 20 Ping round trips; max RTT=%v (<1s), independent proxy slot exhausted", total, maxRTT)
}
func TestInboundProxySaturationDoesNotBlockControl(t *testing.T) {
	client, server := sessionPair(t, SessionOptions{ControlLimit: 1, ProxyLimit: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Deliberately bypass the public outbound limiter to simulate an abusive peer.
	first, err := client.OpenProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	accepted, err := server.AcceptProxy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	excess, err := client.mux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer excess.Close()
	if err := protocol.WriteStreamHeader(excess, protocol.ProxyStream); err != nil {
		t.Fatal(err)
	}
	excess.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := excess.Read(b[:]); err == nil {
		t.Fatal("excess stream not rejected")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("inbound excess waited instead of failing closed")
	}
	control, err := client.OpenControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	remote, err := server.AcceptControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	remote.Close()
}
func TestSessionCloseAndAdmissionCancellation(t *testing.T) {
	client, server := sessionPair(t, SessionOptions{ControlLimit: 1, ProxyLimit: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := client.OpenControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in, err := server.AcceptControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	short, stop := context.WithTimeout(ctx, 20*time.Millisecond)
	defer stop()
	if _, err := client.OpenControl(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	c.Close()
	c.Close()
	next, err := client.OpenControl(ctx)
	if err != nil {
		t.Fatal("Close did not release permit", err)
	}
	defer next.Close()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.Done():
	case <-ctx.Done():
		t.Fatal("peer closure not propagated")
	}
	if _, err := client.AcceptProxy(ctx); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
func TestUnfinishedPrefaceDoesNotBlockOtherPlane(t *testing.T) {
	client, server := sessionPair(t, SessionOptions{HeaderTimeout: 50 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stalled, err := client.mux.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	control, err := client.OpenControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	remote, err := server.AcceptControl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	stalled.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := stalled.Read(b[:]); err == nil {
		t.Fatal("stalled preface accepted")
	}
}

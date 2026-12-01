// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；验证有界队列、显式 gap 和不阻塞发布。
package audit_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
)

func receive(t *testing.T, s *audit.Subscription) audit.Message {
	t.Helper()
	select {
	case message, ok := <-s.Events():
		if !ok {
			t.Fatal("subscription unexpectedly closed")
		}
		return message
	case <-time.After(2 * time.Second):
		t.Fatal("event delivery timed out")
		return audit.Message{}
	}
}

func TestBusBroadcastMultipleSubscribers(t *testing.T) {
	bus := audit.NewBus(8, 8)
	first, _ := bus.Subscribe("")
	second, _ := bus.Subscribe("")
	defer first.Close()
	defer second.Close()
	want := bus.Publish(audit.Event{ID: 7, Action: "Bearer synthetic-value"})
	for _, s := range []*audit.Subscription{first, second} {
		got := receive(t, s)
		if got.ID != want.ID || got.Event.ID != 7 {
			t.Fatal("broadcast mismatch")
		}
		if strings.Contains(got.Event.Action, "synthetic-value") {
			t.Fatal("bus leaked input")
		}
	}
	first.Close()
	first.Close()
	bus.Publish(audit.Event{ID: 8})
	if receive(t, second).Event.ID != 8 {
		t.Fatal("closing peer disrupted subscriber")
	}
}

func TestBusReconnectReplayAndLive(t *testing.T) {
	bus := audit.NewBus(8, 1)
	one := bus.Publish(audit.Event{ID: 1})
	two := bus.Publish(audit.Event{ID: 2})
	three := bus.Publish(audit.Event{ID: 3})
	s, err := bus.Subscribe(one.ID)
	if err != nil {
		t.Fatal("resume failed")
	}
	defer s.Close()
	for _, want := range []string{two.ID, three.ID} {
		if receive(t, s).ID != want {
			t.Fatal("replay not ordered or exclusive")
		}
	}
	four := bus.Publish(audit.Event{ID: 4})
	if receive(t, s).ID != four.ID {
		t.Fatal("live delivery lost after replay")
	}
	s.Close()
	reconnected, err := bus.Subscribe(four.ID)
	if err != nil {
		t.Fatal("reconnect from latest failed")
	}
	defer reconnected.Close()
	select {
	case <-reconnected.Events():
		t.Fatal("latest cursor duplicated an event")
	default:
	}
}

func TestBusSlowConsumerNeverBlocksPublisherAndCanResume(t *testing.T) {
	bus := audit.NewBus(8, 1)
	slow, _ := bus.Subscribe("")
	defer slow.Close()
	fast, _ := bus.Subscribe("")
	defer fast.Close()
	one := bus.Publish(audit.Event{ID: 1})
	if receive(t, fast).ID != one.ID {
		t.Fatal("fast subscriber missing first event")
	}
	finished := make(chan audit.Message, 1)
	go func() { finished <- bus.Publish(audit.Event{ID: 2}) }()
	var two audit.Message
	select {
	case two = <-finished:
	case <-time.After(time.Second):
		t.Fatal("publisher blocked on unread subscriber")
	}
	if !errors.Is(slow.Err(), audit.ErrSlowConsumer) {
		t.Fatal("overflow gap was not explicit")
	}
	if receive(t, fast).ID != two.ID {
		t.Fatal("slow subscriber blocked fast peer")
	}
	if receive(t, slow).ID != one.ID {
		t.Fatal("retained queue changed")
	}
	if _, ok := <-slow.Events(); ok {
		t.Fatal("overflowed subscription not closed")
	}
	resumed, err := bus.Subscribe(one.ID)
	if err != nil {
		t.Fatal("overflow reconnect failed")
	}
	defer resumed.Close()
	if receive(t, resumed).ID != two.ID {
		t.Fatal("dropped message not replayed")
	}
}

func TestBusCursorGapsExplicit(t *testing.T) {
	bus := audit.NewBus(1, 1)
	one := bus.Publish(audit.Event{ID: 1})
	bus.Publish(audit.Event{ID: 2})
	bus.Publish(audit.Event{ID: 3})
	if _, err := bus.Subscribe(one.ID); !errors.Is(err, audit.ErrReplayUnavailable) {
		t.Fatal("evicted cursor silently accepted")
	}
	if _, err := audit.NewBus(8, 8).Subscribe(one.ID); !errors.Is(err, audit.ErrReplayUnavailable) {
		t.Fatal("prior boot cursor silently accepted")
	}
	prefix, _, _ := strings.Cut(one.ID, ":")
	if _, err := bus.Subscribe(prefix + ":999"); !errors.Is(err, audit.ErrReplayUnavailable) {
		t.Fatal("future cursor silently accepted")
	}
	if _, err := bus.Subscribe("bad"); !errors.Is(err, audit.ErrInvalidCursor) {
		t.Fatal("invalid cursor accepted")
	}
}

func TestBusConcurrentPublishAndSubscribe(t *testing.T) {
	bus := audit.NewBus(256, 256)
	s, _ := bus.Subscribe("")
	defer s.Close()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				bus.Publish(audit.Event{Action: "read"})
				peer, _ := bus.Subscribe("")
				peer.Close()
			}
		}()
	}
	wg.Wait()
	seen := make(map[string]bool)
	for range 200 {
		message := receive(t, s)
		if seen[message.ID] {
			t.Fatal("duplicate cursor")
		}
		seen[message.ID] = true
	}
	if s.Err() != nil {
		t.Fatal("bounded but sufficient queue overflowed")
	}
}

func frame(t *testing.T, scanner *bufio.Scanner) string {
	t.Helper()
	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			return strings.Join(lines, "\n")
		}
		lines = append(lines, line)
	}
	t.Fatal("SSE ended before complete frame")
	return ""
}

func TestSSELastEventIDReplayAndLive(t *testing.T) {
	bus := audit.NewBus(8, 8)
	one := bus.Publish(audit.Event{ID: 1})
	two := bus.Publish(audit.Event{ID: 2, Reason: "token=synthetic-wire"})
	server := httptest.NewServer(bus)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	req.Header.Set("Last-Event-ID", one.ID)
	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatal("connect SSE failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("invalid SSE response")
	}
	scanner := bufio.NewScanner(response.Body)
	if !strings.Contains(frame(t, scanner), "retry: 1000") {
		t.Fatal("automatic reconnect hint missing")
	}
	replay := frame(t, scanner)
	if !strings.Contains(replay, "id: "+two.ID) || !strings.Contains(replay, "event: audit") || strings.Contains(replay, "synthetic-wire") {
		t.Fatal("bad or unredacted replay frame")
	}
	three := bus.Publish(audit.Event{ID: 3})
	if !strings.Contains(frame(t, scanner), "id: "+three.ID) {
		t.Fatal("live frame missing")
	}
	cancel()
}

func TestSSERejectsExpiredAndMalformedCursorsAndMutation(t *testing.T) {
	bus := audit.NewBus(1, 1)
	old := bus.Publish(audit.Event{})
	bus.Publish(audit.Event{})
	bus.Publish(audit.Event{})
	for _, tc := range []struct {
		cursor string
		status int
		code   string
	}{
		{old.ID, 409, "replay_unavailable"}, {"malformed", 400, "invalid_cursor"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/audit/events", nil)
		req.Header.Set("Last-Event-ID", tc.cursor)
		response := httptest.NewRecorder()
		bus.ServeHTTP(response, req)
		if response.Code != tc.status || !strings.Contains(response.Body.String(), tc.code) {
			t.Fatal("cursor gap was not HTTP-visible")
		}
	}
	response := httptest.NewRecorder()
	bus.ServeHTTP(response, httptest.NewRequest(http.MethodDelete, "/audit/events", nil))
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatal("SSE accepted mutation request")
	}
}

// stalledWriter deterministically blocks the HTTP network writer, not Publish.
type stalledWriter struct {
	header  http.Header
	ready   chan struct{}
	blocked chan struct{}
	release chan struct{}
	body    strings.Builder
	once    sync.Once
}

func (w *stalledWriter) Header() http.Header { return w.header }
func (*stalledWriter) WriteHeader(int)       {}
func (*stalledWriter) Flush()                {}
func (w *stalledWriter) Write(data []byte) (int, error) {
	text := string(data)
	if strings.HasPrefix(text, "retry:") {
		close(w.ready)
	}
	if strings.HasPrefix(text, "id:") {
		w.once.Do(func() { close(w.blocked); <-w.release })
	}
	return io.WriteString(&w.body, text)
}

func TestSSESlowConsumerEmitsGap(t *testing.T) {
	bus := audit.NewBus(8, 1)
	writer := &stalledWriter{header: make(http.Header), ready: make(chan struct{}), blocked: make(chan struct{}), release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/audit/events", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() { defer close(done); bus.ServeHTTP(writer, req) }()
	select {
	case <-writer.ready:
	case <-time.After(time.Second):
		t.Fatal("SSE did not start")
	}
	one := bus.Publish(audit.Event{ID: 1})
	select {
	case <-writer.blocked:
	case <-time.After(time.Second):
		t.Fatal("SSE did not reach stalled network writer")
	}
	published := make(chan struct{})
	go func() { bus.Publish(audit.Event{ID: 2}); bus.Publish(audit.Event{ID: 3}); close(published) }()
	select {
	case <-published:
	case <-time.After(time.Second):
		t.Fatal("publisher waited for stalled HTTP client")
	}
	close(writer.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("overflow did not disconnect SSE")
	}
	body := writer.body.String()
	if !strings.Contains(body, "event: gap\ndata: {\"code\":\"slow_consumer\"}") {
		t.Fatal("client was not informed of delivery gap")
	}
	resumed, err := bus.Subscribe(one.ID)
	if err != nil {
		t.Fatal("resume after network stall failed")
	}
	defer resumed.Close()
	if receive(t, resumed).Event.ID != 2 || receive(t, resumed).Event.ID != 3 {
		t.Fatal("network overflow lost replay")
	}
}

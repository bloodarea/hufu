// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；仅广播已提交脱敏事件，不阻塞持久化。
package audit

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidCursor     = errors.New("audit: invalid event cursor")
	ErrReplayUnavailable = errors.New("audit: replay gap; refresh audit history")
	ErrSlowConsumer      = errors.New("audit: subscriber overflow; reconnect from last received event ID")
)

// Message.ID is an opaque boot-epoch/sequence SSE cursor, distinct from Event.ID.
type Message struct {
	ID       string `json:"id"`
	Event    Event  `json:"event"`
	sequence uint64
}

// Bus is an in-process bounded replay window, not the durable audit history.
// A process restart invalidates old cursors explicitly. Mount ServeHTTP only
// behind the admin authentication/authorization middleware.
type Bus struct {
	mu                 sync.Mutex
	epoch              string
	sequence           uint64
	history            []Message
	historyCapacity    int
	subscriberCapacity int
	subscribers        map[*Subscription]struct{}
}

// NewBus clamps nonpositive capacities to one. Each subscription queue holds at
// most max(subscriberCapacity, replay-count) messages, bounded by the larger of
// the two configured capacities. Full queues are disconnected, never waited on.
func NewBus(historyCapacity, subscriberCapacity int) *Bus {
	if historyCapacity < 1 {
		historyCapacity = 1
	}
	if subscriberCapacity < 1 {
		subscriberCapacity = 1
	}
	return &Bus{epoch: rand.Text(), historyCapacity: historyCapacity, subscriberCapacity: subscriberCapacity, subscribers: make(map[*Subscription]struct{})}
}

// Publish is a low-level delivery API, not an audit write. Call only after a
// successful durable commit; prefer Writer.Transact, which enforces this order.
// On overflow the new message is dropped for that subscriber and it is closed
// with ErrSlowConsumer. Other subscribers and the publisher keep progressing.
func (b *Bus) Publish(event Event) Message {
	e := event.sanitized()
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sequence++
	message := Message{ID: b.epoch + ":" + strconv.FormatUint(b.sequence, 10), Event: e, sequence: b.sequence}
	if len(b.history) == b.historyCapacity {
		copy(b.history, b.history[1:])
		b.history[len(b.history)-1] = message
	} else {
		b.history = append(b.history, message)
	}
	for s := range b.subscribers {
		select {
		case s.events <- message:
		default:
			b.closeLocked(s, ErrSlowConsumer)
		}
	}
	return message
}

// Subscription owns a queue. Always Close when disconnecting. Err is safe to
// call concurrently and explicitly reports a gap caused by consumer overflow.
type Subscription struct {
	bus    *Bus
	events chan Message
	done   chan struct{}
	err    error
}

func (s *Subscription) Events() <-chan Message { return s.events }
func (s *Subscription) Close() {
	s.bus.mu.Lock()
	defer s.bus.mu.Unlock()
	s.bus.closeLocked(s, nil)
}
func (s *Subscription) Err() error {
	s.bus.mu.Lock()
	defer s.bus.mu.Unlock()
	return s.err
}

func (b *Bus) closeLocked(s *Subscription, err error) {
	if _, ok := b.subscribers[s]; !ok {
		return
	}
	delete(b.subscribers, s)
	s.err = err
	close(s.done)
	close(s.events)
}

// Subscribe atomically snapshots replay and attaches to live publication, so
// there is no replay/live race. Empty cursor starts live-only. Stale, future,
// and previous-boot cursors fail explicitly rather than silently losing events.
func (b *Bus) Subscribe(lastEventID string) (*Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var after uint64
	if lastEventID != "" {
		epoch, number, ok := strings.Cut(lastEventID, ":")
		if !ok {
			return nil, ErrInvalidCursor
		}
		var err error
		after, err = strconv.ParseUint(number, 10, 64)
		if err != nil || after == 0 {
			return nil, ErrInvalidCursor
		}
		if epoch != b.epoch || after > b.sequence {
			return nil, ErrReplayUnavailable
		}
		if len(b.history) > 0 && after < b.history[0].sequence-1 {
			return nil, ErrReplayUnavailable
		}
	}
	var replay []Message
	if lastEventID != "" {
		for _, message := range b.history {
			if message.sequence > after {
				replay = append(replay, message)
			}
		}
	}
	capacity := max(b.subscriberCapacity, len(replay))
	s := &Subscription{bus: b, events: make(chan Message, capacity), done: make(chan struct{})}
	for _, message := range replay {
		s.events <- message
	}
	b.subscribers[s] = struct{}{}
	return s, nil
}

// ServeHTTP streams SSE with a reconnect hint, keepalives, and Last-Event-ID
// replay. An expired cursor receives HTTP 409 with code replay_unavailable;
// overflow emits a gap event (without advancing ID) before disconnecting when
// the connection permits it. Clients must reload durable history on either gap.
func (b *Bus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s, err := b.Subscribe(r.Header.Get("Last-Event-ID"))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		status, code := http.StatusConflict, "replay_unavailable"
		if errors.Is(err, ErrInvalidCursor) {
			status, code = http.StatusBadRequest, "invalid_cursor"
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": code})
		return
	}
	defer s.Close()
	controller := http.NewResponseController(w)
	defer controller.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	write := func(data string) bool {
		_ = controller.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprint(w, data); err != nil {
			return false
		}
		return controller.Flush() == nil
	}
	if !write("retry: 1000\n\n") {
		return
	}
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	gap := func() {
		if errors.Is(s.Err(), ErrSlowConsumer) {
			write("event: gap\ndata: {\"code\":\"slow_consumer\"}\n\n")
		}
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.done:
			gap()
			return
		case message, ok := <-s.events:
			if !ok {
				gap()
				return
			}
			if s.Err() != nil {
				gap()
				return
			}
			data, err := json.Marshal(message.Event)
			if err != nil {
				return
			}
			if !write("id: " + message.ID + "\nevent: audit\ndata: " + string(data) + "\n\n") {
				return
			}
		case <-heartbeat.C:
			if !write(": keepalive\n\n") {
				return
			}
		}
	}
}

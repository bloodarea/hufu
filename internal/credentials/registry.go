// The credential registry gates new sessions and flows from live device status, returning stable denial codes; status-source errors and revoked devices must never degrade into allow.
package credentials

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// DeviceStatusReader provides the live persisted state used to gate every new
// session and flow. Registry never treats an unavailable status source as allow.
type DeviceStatusReader interface {
	DeviceStatus(context.Context, string) (string, error)
}

type ErrorCode string

const (
	CodeConnectionPaused   ErrorCode = "CONNECTION_DENIED_PAUSED"
	CodeConnectionRevoked  ErrorCode = "CONNECTION_DENIED_REVOKED"
	CodeConnectionInactive ErrorCode = "CONNECTION_DENIED_INACTIVE"
	CodeConnectionSource   ErrorCode = "CONNECTION_DENIED_SOURCE_ERROR"
	CodeFlowPaused         ErrorCode = "FLOW_DENIED_PAUSED"
	CodeFlowRevoked        ErrorCode = "FLOW_DENIED_REVOKED"
	CodeFlowInactive       ErrorCode = "FLOW_DENIED_INACTIVE"
	CodeFlowSource         ErrorCode = "FLOW_DENIED_SOURCE_ERROR"
)

// RegistryError exposes a stable denial code without leaking device data.
type RegistryError struct {
	Code  ErrorCode
	Cause error
}

func (e *RegistryError) Error() string {
	if e == nil {
		return "credentials: registry operation denied"
	}
	if e.Cause != nil {
		return fmt.Sprintf("credentials: %s: %v", e.Code, e.Cause)
	}
	return "credentials: " + string(e.Code)
}
func (e *RegistryError) Unwrap() error { return e.Cause }

// ErrorCodeOf returns a stable registry denial code, or the empty string when
// err is not a RegistryError.
func ErrorCodeOf(err error) ErrorCode {
	var registryErr *RegistryError
	if errors.As(err, &registryErr) {
		return registryErr.Code
	}
	return ""
}

var (
	ErrDeviceNotFound    = errors.New("credentials: device not found")
	ErrDeviceRevoked     = errors.New("credentials: revoked device is terminal")
	ErrInvalidTransition = errors.New("credentials: invalid device status transition")
	ErrRevokerRequired   = errors.New("credentials: revoker required before device revocation")
	ErrCloseTimeout      = errors.New("credentials: session close deadline exceeded")
)

type deviceResources struct {
	sessions map[uint64]io.Closer
	flows    map[uint64]context.CancelFunc
}

// Registry owns active yamux/session handles and per-flow cancellation funcs.
// Its mutex serializes admission with state transitions so a new handle cannot
// slip in between the DB update and detaching existing resources.
type Registry struct {
	mu      sync.Mutex
	reader  DeviceStatusReader
	status  map[string]string
	items   map[string]*deviceResources
	nextID  uint64
	closeBy time.Duration
}

// NewRegistry creates a fail-closed registry backed by current device status.
func NewRegistry(reader DeviceStatusReader) *Registry {
	return &Registry{
		reader:  reader,
		status:  make(map[string]string),
		items:   make(map[string]*deviceResources),
		closeBy: 900 * time.Millisecond,
	}
}

// RegisterSession records an active device session. The returned function
// removes the entry and is safe to call more than once.
func (r *Registry) RegisterSession(ctx context.Context, deviceID string, closer io.Closer) (func(), error) {
	if closer == nil {
		return nil, errors.New("credentials: nil session closer")
	}
	if err := r.admit(ctx, deviceID, true); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.checkStatusLocked(ctx, deviceID, true); err != nil {
		return nil, err
	}
	id := r.nextIDLocked()
	items := r.itemsForLocked(deviceID)
	items.sessions[id] = closer
	var once sync.Once
	return func() { once.Do(func() { r.removeSession(deviceID, id) }) }, nil
}

// RegisterFlow creates and registers a child context. The returned cleanup
// function removes the flow and cancels it; parent cancellation also unregisters.
func (r *Registry) RegisterFlow(parent context.Context, deviceID string) (context.Context, func(), error) {
	if parent == nil {
		return nil, nil, errors.New("credentials: nil flow context")
	}
	if err := r.admit(parent, deviceID, false); err != nil {
		return nil, nil, err
	}
	flowCtx, cancel := context.WithCancel(parent)
	r.mu.Lock()
	if err := r.checkStatusLocked(parent, deviceID, false); err != nil {
		r.mu.Unlock()
		cancel()
		return nil, nil, err
	}
	id := r.nextIDLocked()
	items := r.itemsForLocked(deviceID)
	items.flows[id] = cancel
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			r.removeFlow(deviceID, id)
			cancel()
		})
	}
	r.mu.Unlock()
	stopAfter := context.AfterFunc(flowCtx, cleanup)
	return flowCtx, func() {
		stopAfter()
		cleanup()
	}, nil
}

func (r *Registry) admit(ctx context.Context, deviceID string, connection bool) error {
	if r == nil {
		return &RegistryError{Code: sourceCode(connection), Cause: errors.New("registry unavailable")}
	}
	if ctx == nil || deviceID == "" {
		return &RegistryError{Code: inactiveCode(connection), Cause: errors.New("missing identity or context")}
	}
	if err := ctx.Err(); err != nil {
		return &RegistryError{Code: inactiveCode(connection), Cause: err}
	}
	return nil
}

func (r *Registry) checkStatusLocked(ctx context.Context, deviceID string, connection bool) error {
	if r.status[deviceID] == "revoked" {
		return &RegistryError{Code: revokedCode(connection)}
	}
	if r.reader == nil {
		return &RegistryError{Code: sourceCode(connection), Cause: errors.New("device status source unavailable")}
	}
	status, err := r.reader.DeviceStatus(ctx, deviceID)
	if err != nil {
		return &RegistryError{Code: sourceCode(connection), Cause: err}
	}
	if status == "revoked" {
		r.status[deviceID] = "revoked"
		return &RegistryError{Code: revokedCode(connection)}
	}
	if status == "paused" {
		return &RegistryError{Code: pausedCode(connection)}
	}
	if status != "active" {
		return &RegistryError{Code: inactiveCode(connection)}
	}
	r.status[deviceID] = "active"
	return nil
}

func pausedCode(connection bool) ErrorCode {
	if connection {
		return CodeConnectionPaused
	}
	return CodeFlowPaused
}
func revokedCode(connection bool) ErrorCode {
	if connection {
		return CodeConnectionRevoked
	}
	return CodeFlowRevoked
}
func inactiveCode(connection bool) ErrorCode {
	if connection {
		return CodeConnectionInactive
	}
	return CodeFlowInactive
}
func sourceCode(connection bool) ErrorCode {
	if connection {
		return CodeConnectionSource
	}
	return CodeFlowSource
}
func (r *Registry) nextIDLocked() uint64 {
	r.nextID++
	return r.nextID
}
func (r *Registry) itemsForLocked(deviceID string) *deviceResources {
	items := r.items[deviceID]
	if items == nil {
		items = &deviceResources{sessions: make(map[uint64]io.Closer), flows: make(map[uint64]context.CancelFunc)}
		r.items[deviceID] = items
	}
	return items
}
func (r *Registry) removeSession(deviceID string, id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if items := r.items[deviceID]; items != nil {
		delete(items.sessions, id)
		r.removeEmptyLocked(deviceID, items)
	}
}
func (r *Registry) removeFlow(deviceID string, id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if items := r.items[deviceID]; items != nil {
		delete(items.flows, id)
		r.removeEmptyLocked(deviceID, items)
	}
}
func (r *Registry) removeEmptyLocked(deviceID string, items *deviceResources) {
	if len(items.sessions) == 0 && len(items.flows) == 0 {
		delete(r.items, deviceID)
	}
}

// transition persists the target while admission is locked, updates the cached
// state only after persistence succeeds, and detaches old resources on pause or
// revocation. Callbacks are invoked after unlocking to avoid user code deadlocks.
func (r *Registry) transition(ctx context.Context, deviceID, target string, persist func() error, interrupt bool) error {
	if r == nil || deviceID == "" {
		return errors.New("credentials: invalid device transition")
	}
	r.mu.Lock()
	if r.status[deviceID] == "revoked" && target != "revoked" {
		r.mu.Unlock()
		return ErrDeviceRevoked
	}
	if err := persist(); err != nil {
		r.mu.Unlock()
		return err
	}
	r.status[deviceID] = target
	var sessions []io.Closer
	var cancels []context.CancelFunc
	if interrupt {
		if items := r.items[deviceID]; items != nil {
			for _, closer := range items.sessions {
				sessions = append(sessions, closer)
			}
			for _, cancel := range items.flows {
				cancels = append(cancels, cancel)
			}
			delete(r.items, deviceID)
		}
	}
	r.mu.Unlock()
	if interrupt {
		return interruptResources(sessions, cancels, r.closeBy)
	}
	return nil
}

func interruptResources(sessions []io.Closer, cancels []context.CancelFunc, timeout time.Duration) error {
	for _, cancel := range cancels {
		safeCancel(cancel)
	}
	if len(sessions) == 0 {
		return nil
	}
	if timeout <= 0 {
		timeout = 900 * time.Millisecond
	}
	results := make(chan error, len(sessions))
	for _, closer := range sessions {
		go func(c io.Closer) {
			var err error
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						err = fmt.Errorf("session close panicked: %v", recovered)
					}
				}()
				err = c.Close()
			}()
			results <- err
		}(closer)
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var closeErr error
	for remaining := len(sessions); remaining > 0; remaining-- {
		select {
		case err := <-results:
			if err != nil {
				closeErr = errors.Join(closeErr, err)
			}
		case <-timer.C:
			return errors.Join(closeErr, ErrCloseTimeout)
		}
	}
	return closeErr
}
func safeCancel(cancel context.CancelFunc) {
	defer func() { _ = recover() }()
	cancel()
}

// Counts reports currently registered handles for tests and operational health.
func (r *Registry) Counts(deviceID string) (sessions, flows int) {
	if r == nil {
		return 0, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if items := r.items[deviceID]; items != nil {
		return len(items.sessions), len(items.flows)
	}
	return 0, 0
}

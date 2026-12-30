// 注意事项：Pin 只能来自显式带外操作；连接失败不能创建或覆盖信任记录。
package tunnel

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

var (
	ErrNoPins        = errors.New("server has no out-of-band trust pin; run hufu trust add")
	ErrInvalidPin    = errors.New("invalid SPKI pin")
	ErrInvalidServer = errors.New("invalid server host:port")
	ErrPinMismatch   = errors.New("server SPKI pin mismatch")
	ErrTrustStorage  = errors.New("trust storage unavailable")
)

// PinSet separates the primary pin from explicitly enrolled transition pins.
type PinSet struct {
	Primary  string   `json:"primary"`
	Rotation []string `json:"rotation,omitempty"`
}

// PinStorage must provide atomic replacement and integrity-protected local
// storage. ErrNoPins denotes a missing record, never implicit enrollment.
type PinStorage interface {
	LoadPins(context.Context, string) (PinSet, error)
	StorePins(context.Context, string, PinSet) error
}
type TrustStore struct {
	mu      sync.Mutex
	storage PinStorage
}

func NewTrustStore(storage PinStorage) *TrustStore { return &TrustStore{storage: storage} }
func canonicalServer(server string) (string, error) {
	host, port, err := net.SplitHostPort(server)
	if err != nil || strings.TrimSpace(host) != host || host == "" {
		return "", ErrInvalidServer
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", ErrInvalidServer
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host == "" || strings.ContainsAny(host, " /\\\t\r\n") {
			return "", ErrInvalidServer
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), nil
}
func normalizePin(pin string) (string, error) {
	if !strings.HasPrefix(pin, "sha256:") || len(pin) != 71 {
		return "", ErrInvalidPin
	}
	raw, err := hex.DecodeString(pin[7:])
	if err != nil || len(raw) != 32 {
		return "", ErrInvalidPin
	}
	return strings.ToLower(pin), nil
}
func validatePins(p PinSet) (PinSet, error) {
	var err error
	p.Primary, err = normalizePin(p.Primary)
	if err != nil {
		return PinSet{}, err
	}
	out := PinSet{Primary: p.Primary}
	seen := map[string]bool{p.Primary: true}
	for _, v := range p.Rotation {
		v, err = normalizePin(v)
		if err != nil {
			return PinSet{}, err
		}
		if !seen[v] {
			out.Rotation = append(out.Rotation, v)
			seen[v] = true
		}
	}
	return out, nil
}

// Add implements trust add: the first pin is primary; later distinct pins are
// rotation pins. It never silently replaces the established primary.
func (s *TrustStore) Add(ctx context.Context, server, pin string) error {
	key, err := canonicalServer(server)
	if err != nil {
		return err
	}
	pin, err = normalizePin(pin)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.storage == nil {
		return ErrTrustStorage
	}
	p, err := s.storage.LoadPins(ctx, key)
	if errors.Is(err, ErrNoPins) {
		p = PinSet{Primary: pin}
	} else if err != nil {
		return ErrTrustStorage
	} else {
		p, err = validatePins(p)
		if err != nil {
			return err
		}
		if p.Primary != pin {
			p.Rotation = append(p.Rotation, pin)
		}
		p, err = validatePins(p)
		if err != nil {
			return err
		}
	}
	if err = s.storage.StorePins(ctx, key, p); err != nil {
		return ErrTrustStorage
	}
	return nil
}

// Set explicitly promotes/replaces pins; callers must obtain administrator
// authorization before invoking it. No connection path calls this method.
func (s *TrustStore) Set(ctx context.Context, server string, p PinSet) error {
	key, err := canonicalServer(server)
	if err != nil {
		return err
	}
	p, err = validatePins(p)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.storage == nil {
		return ErrTrustStorage
	}
	if s.storage.StorePins(ctx, key, p) != nil {
		return ErrTrustStorage
	}
	return nil
}
func (s *TrustStore) Pins(ctx context.Context, server string) (PinSet, error) {
	key, err := canonicalServer(server)
	if err != nil {
		return PinSet{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.storage == nil {
		return PinSet{}, ErrTrustStorage
	}
	p, err := s.storage.LoadPins(ctx, key)
	if errors.Is(err, ErrNoPins) {
		return PinSet{}, ErrNoPins
	}
	if err != nil {
		return PinSet{}, ErrTrustStorage
	}
	return validatePins(p)
}

// FilePinStorage stores public pin records, never private identity material.
// Directory must be a user-owned, access-controlled configuration directory.
// A TrustStore serializes updates; use one owner for a directory per process.
type FilePinStorage struct{ Directory string }

func (f FilePinStorage) path(server string) string {
	// Encode the canonical endpoint so hostnames cannot escape Directory.
	return filepath.Join(f.Directory, hex.EncodeToString([]byte(server))+".json")
}
func (f FilePinStorage) LoadPins(ctx context.Context, server string) (PinSet, error) {
	if err := ctx.Err(); err != nil {
		return PinSet{}, err
	}
	file, err := os.Open(f.path(server))
	if errors.Is(err, os.ErrNotExist) {
		return PinSet{}, ErrNoPins
	}
	if err != nil {
		return PinSet{}, ErrTrustStorage
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() > 64<<10 {
		return PinSet{}, ErrTrustStorage
	}
	var p PinSet
	if json.NewDecoder(file).Decode(&p) != nil {
		return PinSet{}, ErrTrustStorage
	}
	return validatePins(p)
}
func (f FilePinStorage) StorePins(ctx context.Context, server string, p PinSet) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := validatePins(p)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(f.Directory, 0700); err != nil {
		return ErrTrustStorage
	}
	data, err := json.Marshal(p)
	if err != nil || len(data) > 64<<10 {
		return ErrTrustStorage
	}
	tmp, err := os.CreateTemp(f.Directory, ".pins-*")
	if err != nil {
		return ErrTrustStorage
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if tmp.Chmod(0600) != nil {
		return ErrTrustStorage
	}
	if _, err = tmp.Write(data); err != nil {
		return ErrTrustStorage
	}
	if tmp.Sync() != nil {
		return ErrTrustStorage
	}
	if tmp.Close() != nil {
		return ErrTrustStorage
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if os.Rename(tmp.Name(), f.path(server)) != nil {
		return ErrTrustStorage
	}
	return nil
}

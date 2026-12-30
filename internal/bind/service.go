// Package bind implements the server-side, one-time device enrollment flow.
// The caller must supply the verified mTLS peer Ed25519 public key; approval
// activates a device but deliberately creates no authorization policy.
package bind

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"
)

const (
	// CodeDigits is the fixed number of decimal digits in a binding code.
	CodeDigits = 8
	// DefaultRequestTTL is the lifetime of the one-time binding code.
	DefaultRequestTTL = 300 * time.Second
	// bindPepperInfo domain-separates the code-hash key from other KEK uses.
	bindPepperInfo = "hufu/bind-code/v1"
)

var (
	ErrInvalidRequest = errors.New("bind: invalid enrollment request")
	ErrInvalidProof   = errors.New("bind: invalid proof of possession")
	ErrInvalidCode    = errors.New("bind: invalid or unavailable code")
	ErrExpired        = errors.New("bind: enrollment request expired")
	ErrConsumed       = errors.New("bind: enrollment request is no longer pending")
	ErrRateLimited    = errors.New("bind: rate limit exceeded")
	ErrNotFound       = errors.New("bind: enrollment request not found")
)

// Payload is the untrusted device's BindRequest content. Challenge is the
// server-generated nonce obtained from IssueChallenge; Signature must be an
// Ed25519 signature of that exact nonce.
type Payload struct {
	PubkeyEd25519 []byte `json:"pubkey_ed25519"`
	Fingerprint   string `json:"fingerprint"`
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Challenge     []byte `json:"challenge"`
	Signature     []byte `json:"signature"`
}

// Request is a safe administrative view of a binding request. It never
// includes a code or code hash.
type Request struct {
	ID          string
	Fingerprint string
	Hostname    string
	OS          string
	Arch        string
	ClientIP    string
	Status      string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// Device is the identity created by approval.
type Device struct {
	ID          string
	Name        string
	Hostname    string
	OS          string
	Arch        string
	Fingerprint string
	Status      string
}

type Option func(*serviceConfig)

type serviceConfig struct {
	now func() time.Time
}

// WithClock injects a clock for deterministic expiry and lockout tests.
func WithClock(now func() time.Time) Option {
	return func(c *serviceConfig) {
		if now != nil {
			c.now = now
		}
	}
}

type challengeState struct {
	ip          string
	fingerprint string
	expiresAt   time.Time
}

// Service owns transient challenges and rate-limit state. The database stores
// only the HMAC of a code; codes, KEKs, and derived peppers are never retained.
type Service struct {
	db         *sql.DB
	keys       secret.KeyProvider
	kekVersion uint32
	now        func() time.Time

	challengeMu sync.Mutex
	challenges  map[string]challengeState
	limits      *limiter
}

// NewService creates a binding service over the already-migrated application
// database. KEKs are fetched from KeyProvider only when hashing a code.
func NewService(db *sql.DB, keys secret.KeyProvider, kekVersion uint32, options ...Option) (*Service, error) {
	if db == nil || keys == nil || kekVersion == 0 {
		return nil, fmt.Errorf("bind: database, key provider, and positive KEK version are required")
	}
	config := serviceConfig{now: time.Now}
	for _, option := range options {
		if option != nil {
			option(&config)
		}
	}
	return &Service{
		db: db, keys: keys, kekVersion: kekVersion, now: config.now,
		challenges: make(map[string]challengeState),
		limits:     newLimiter(5, 5*time.Minute, 5*time.Minute, config.now),
	}, nil
}

// AllowedMethod is the default-deny mTLS admission gate for an unregistered
// device. Callers must invoke it before dispatching any control or proxy method.
func AllowedMethod(method string) bool { return method == "BindRequest" }

// RequireAllowedMethod rejects every pre-registration method except BindRequest.
func RequireAllowedMethod(method string) error {
	if !AllowedMethod(method) {
		return protocol.ErrPermissionDenied
	}
	return nil
}

// IssueChallenge creates a fresh, short-lived challenge for a verified mTLS
// peer. clientPublicKey must come from the peer certificate after TLS verifies
// that certificate; it is not trusted caller-provided metadata.
func (s *Service) IssueChallenge(ctx context.Context, sourceIP string, clientPublicKey ed25519.PublicKey) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ip, err := normalizeIP(sourceIP)
	if err != nil || len(clientPublicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidRequest
	}
	fingerprint, err := identity.SPKIFingerprint(clientPublicKey)
	if err != nil {
		return nil, ErrInvalidRequest
	}
	if s.limits.blocked(ip, fingerprint) {
		return nil, ErrRateLimited
	}
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, errors.New("bind: generate challenge failed")
	}
	now := s.now().UTC()
	hash := sha256.Sum256(nonce)
	key := hex.EncodeToString(hash[:])
	s.challengeMu.Lock()
	for challengeKey, state := range s.challenges {
		if !now.Before(state.expiresAt) {
			delete(s.challenges, challengeKey)
		}
	}
	if len(s.challenges) >= 10000 {
		s.challengeMu.Unlock()
		clear(nonce)
		return nil, ErrRateLimited
	}
	s.challenges[key] = challengeState{ip: ip, fingerprint: fingerprint, expiresAt: now.Add(DefaultRequestTTL)}
	s.challengeMu.Unlock()
	return nonce, nil
}

// BindRequest validates the mTLS peer, payload fingerprint, and Ed25519
// proof-of-possession before creating a pending request and returning the code
// exactly once. The nonce is consumed even when the submitted proof is invalid.
func (s *Service) BindRequest(ctx context.Context, sourceIP string, clientPublicKey ed25519.PublicKey, payload Payload) (Request, string, error) {
	if err := ctx.Err(); err != nil {
		return Request{}, "", err
	}
	ip, ipErr := normalizeIP(sourceIP)
	fingerprint, fpErr := identity.SPKIFingerprint(clientPublicKey)
	if ipErr != nil || fpErr != nil || len(clientPublicKey) != ed25519.PublicKeySize ||
		!bytes.Equal(clientPublicKey, payload.PubkeyEd25519) ||
		payload.Fingerprint != fingerprint || !validMetadata(payload) {
		if ipErr == nil {
			s.limits.failure(ip, validFingerprint(payload.Fingerprint))
		}
		return Request{}, "", ErrInvalidProof
	}
	if s.limits.blocked(ip, fingerprint) {
		return Request{}, "", ErrRateLimited
	}
	challengeHash := sha256.Sum256(payload.Challenge)
	challengeKey := hex.EncodeToString(challengeHash[:])
	now := s.now().UTC()
	s.challengeMu.Lock()
	challenge, exists := s.challenges[challengeKey]
	delete(s.challenges, challengeKey)
	s.challengeMu.Unlock()
	if !exists || challenge.ip != ip || challenge.fingerprint != fingerprint || !now.Before(challenge.expiresAt) ||
		!ed25519.Verify(clientPublicKey, payload.Challenge, payload.Signature) {
		s.limits.failure(ip, fingerprint)
		return Request{}, "", ErrInvalidProof
	}

	code, err := generateCode()
	if err != nil {
		return Request{}, "", err
	}
	codeHash, err := s.codeHash(ctx, code)
	if err != nil {
		return Request{}, "", err
	}
	defer clear(codeHash)
	created := now.Unix()
	expires := now.Add(DefaultRequestTTL).Unix()
	if expires <= created {
		return Request{}, "", ErrInvalidRequest
	}
	request := Request{
		ID: uuid.NewString(), Fingerprint: fingerprint, Hostname: payload.Hostname,
		OS: payload.OS, Arch: payload.Arch, ClientIP: ip, Status: "pending",
		CreatedAt: time.Unix(created, 0).UTC(), ExpiresAt: time.Unix(expires, 0).UTC(),
	}
	// One device, one live request. Re-running `hufu connect` from the same
	// installation is a retry, not a second device, so the older pending row is
	// retired in the same statement group. Without this the approval queue shows
	// duplicates and an operator who pastes the newest code approves nothing,
	// because the code belongs to a row the window no longer points at.
	_, err = s.db.ExecContext(ctx, `UPDATE device_bind_requests
		SET status='expired', consumed_at=?
		WHERE fingerprint=? AND status='pending'`,
		created, fingerprint)
	if err != nil {
		return Request{}, "", fmt.Errorf("bind: retire superseded enrollment request failed: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO device_bind_requests
		(id,code_hash,challenge_nonce_hash,pubkey_ed25519,fingerprint,hostname,os,arch,client_ip,status,expires_at,created_at)
		VALUES (?,?,?,?,?,?,?,?,?,'pending',?,?)`,
		request.ID, codeHash, challengeHash[:], payload.PubkeyEd25519, fingerprint, payload.Hostname, payload.OS, payload.Arch, ip, expires, created)
	if err != nil {
		return Request{}, "", fmt.Errorf("bind: persist enrollment request failed: %w", err)
	}
	s.limits.success(ip, fingerprint)
	return request, code, nil
}

// ListPending returns only pending requests, ordered oldest first. No code or
// hash value is ever exposed to administrators.
func (s *Service) ListPending(ctx context.Context) ([]Request, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,fingerprint,hostname,os,arch,client_ip,status,created_at,expires_at
		FROM device_bind_requests WHERE status='pending' ORDER BY created_at,id`)
	if err != nil {
		return nil, fmt.Errorf("bind: list requests failed: %w", err)
	}
	defer rows.Close()
	var requests []Request
	for rows.Next() {
		var request Request
		var created, expires int64
		if err := rows.Scan(&request.ID, &request.Fingerprint, &request.Hostname, &request.OS, &request.Arch, &request.ClientIP, &request.Status, &created, &expires); err != nil {
			return nil, fmt.Errorf("bind: read request failed: %w", err)
		}
		request.CreatedAt = time.Unix(created, 0).UTC()
		request.ExpiresAt = time.Unix(expires, 0).UTC()
		requests = append(requests, request)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("bind: read requests failed: %w", err)
	}
	return requests, nil
}

// ApproveCode consumes a pending short code and creates one active device. It
// records the approval in the append-only audit table in the same transaction;
// it deliberately does not create a policies row.
func (s *Service) ApproveCode(ctx context.Context, code, sourceIP, fingerprint string) (Device, error) {
	ip, err := normalizeIP(sourceIP)
	if err != nil {
		return Device{}, ErrInvalidRequest
	}
	fingerprint = validFingerprint(fingerprint)
	if s.limits.blocked(ip, fingerprint) {
		return Device{}, ErrRateLimited
	}
	codeHash, err := s.codeHash(ctx, code)
	if err != nil {
		return Device{}, err
	}
	defer clear(codeHash)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Device{}, fmt.Errorf("bind: begin approval failed: %w", err)
	}
	defer tx.Rollback()
	request, err := loadByCodeHash(ctx, tx, codeHash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Device{}, s.failCode(ip, fingerprint)
		}
		return Device{}, fmt.Errorf("bind: lookup request failed: %w", err)
	}
	if request.Status != "pending" {
		return Device{}, ErrConsumed
	}
	now := s.now().UTC()
	if request.ExpiresAt.Unix() <= now.Unix() {
		if _, err := tx.ExecContext(ctx, `UPDATE device_bind_requests SET status='expired',consumed_at=? WHERE id=? AND status='pending'`, now.Unix(), request.ID); err != nil {
			return Device{}, fmt.Errorf("bind: expire request failed: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return Device{}, fmt.Errorf("bind: persist expiry failed: %w", err)
		}
		return Device{}, ErrExpired
	}
	device := Device{
		ID: uuid.NewString(), Name: request.Hostname, Hostname: request.Hostname,
		OS: request.OS, Arch: request.Arch, Fingerprint: request.Fingerprint, Status: "active",
	}
	if device.Name == "" {
		device.Name = device.Fingerprint
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO devices
		(id,name,hostname,os,arch,pubkey_ed25519,fingerprint,status,created_at)
		VALUES (?,?,?,?,?,?,?,'active',?)`,
		device.ID, device.Name, device.Hostname, device.OS, device.Arch, request.publicKey, device.Fingerprint, now.Unix()); err != nil {
		return Device{}, fmt.Errorf("bind: create active device failed: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE device_bind_requests SET status='approved',approved_device_id=?,consumed_at=? WHERE id=? AND status='pending'`, device.ID, now.Unix(), request.ID)
	if err != nil {
		return Device{}, fmt.Errorf("bind: consume approved request failed: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return Device{}, ErrConsumed
	}
	// audit_logs.ts is Unix milliseconds per the C9 audit contract; consumed_at on
	// the bind table keeps its own seconds convention, so the two must not share
	// one timestamp value.
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (ts,actor_type,device_id,action,decision,client_ip) VALUES (?, 'admin', ?, 'device.bind.approve', 'INFO', ?)`, now.UnixMilli(), device.ID, ip); err != nil {
		return Device{}, fmt.Errorf("bind: record approval audit failed: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Device{}, fmt.Errorf("bind: commit approval failed: %w", err)
	}
	s.limits.success(ip, request.Fingerprint)
	return device, nil
}

// RejectCode consumes a pending short code without creating a device.
func (s *Service) RejectCode(ctx context.Context, code, sourceIP, fingerprint string) error {
	ip, err := normalizeIP(sourceIP)
	if err != nil {
		return ErrInvalidRequest
	}
	fingerprint = validFingerprint(fingerprint)
	if s.limits.blocked(ip, fingerprint) {
		return ErrRateLimited
	}
	codeHash, err := s.codeHash(ctx, code)
	if err != nil {
		return err
	}
	defer clear(codeHash)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("bind: begin rejection failed: %w", err)
	}
	defer tx.Rollback()
	request, err := loadByCodeHash(ctx, tx, codeHash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return s.failCode(ip, fingerprint)
		}
		return fmt.Errorf("bind: lookup request failed: %w", err)
	}
	if request.Status != "pending" {
		return ErrConsumed
	}
	now := s.now().UTC()
	status := "rejected"
	var expired bool
	if request.ExpiresAt.Unix() <= now.Unix() {
		status, expired = "expired", true
	}
	result, err := tx.ExecContext(ctx, `UPDATE device_bind_requests SET status=?,consumed_at=? WHERE id=? AND status='pending'`, status, now.Unix(), request.ID)
	if err != nil {
		return fmt.Errorf("bind: consume rejected request failed: %w", err)
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		return ErrConsumed
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (ts,actor_type,action,decision,client_ip) VALUES (?, 'admin', 'device.bind.reject', 'INFO', ?)`, now.Unix(), ip); err != nil {
		return fmt.Errorf("bind: record rejection audit failed: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("bind: commit rejection failed: %w", err)
	}
	if expired {
		return ErrExpired
	}
	s.limits.success(ip, request.Fingerprint)
	return nil
}

type requestRow struct {
	Request
	publicKey []byte
}

type rowQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func loadByCodeHash(ctx context.Context, queryer rowQueryer, codeHash []byte) (requestRow, error) {
	var row requestRow
	var created, expires int64
	err := queryer.QueryRowContext(ctx, `SELECT id,pubkey_ed25519,fingerprint,hostname,os,arch,client_ip,status,created_at,expires_at
		FROM device_bind_requests WHERE code_hash=?`, codeHash).Scan(
		&row.ID, &row.publicKey, &row.Fingerprint, &row.Hostname, &row.OS, &row.Arch, &row.ClientIP, &row.Status, &created, &expires)
	if err != nil {
		return requestRow{}, err
	}
	row.CreatedAt, row.ExpiresAt = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC()
	return row, nil
}

func (s *Service) codeHash(ctx context.Context, code string) ([]byte, error) {
	if !validCode(code) {
		return nil, ErrInvalidCode
	}
	kek, err := s.keys.Key(ctx, s.kekVersion)
	if err != nil {
		return nil, errors.New("bind: code protection key unavailable")
	}
	defer clear(kek)
	pepper := make([]byte, sha256.Size)
	if _, err := io.ReadFull(hkdf.New(sha256.New, kek, nil, []byte(bindPepperInfo)), pepper); err != nil {
		clear(pepper)
		return nil, errors.New("bind: derive code protection key failed")
	}
	defer clear(pepper)
	mac := hmac.New(sha256.New, pepper)
	_, _ = mac.Write([]byte(code))
	return mac.Sum(nil), nil
}

func (s *Service) failCode(ip, fingerprint string) error {
	if s.limits.failure(ip, fingerprint) {
		return ErrRateLimited
	}
	return ErrInvalidCode
}

func generateCode() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		return "", errors.New("bind: generate one-time code failed")
	}
	return fmt.Sprintf("%08d", value.Int64()), nil
}

func validCode(code string) bool {
	if len(code) != CodeDigits {
		return false
	}
	for _, digit := range code {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func validMetadata(payload Payload) bool {
	return strings.TrimSpace(payload.Hostname) != "" && len(payload.Hostname) <= 255 &&
		strings.TrimSpace(payload.OS) != "" && len(payload.OS) <= 64 &&
		strings.TrimSpace(payload.Arch) != "" && len(payload.Arch) <= 64 &&
		validFingerprint(payload.Fingerprint) != "" && len(payload.Signature) == ed25519.SignatureSize && len(payload.Challenge) == 32
}

func validFingerprint(fingerprint string) string {
	if len(fingerprint) != len("sha256:")+sha256.Size*2 || !strings.HasPrefix(fingerprint, "sha256:") {
		return ""
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(fingerprint, "sha256:"))
	if err != nil || len(decoded) != sha256.Size {
		return ""
	}
	return fingerprint
}

func normalizeIP(value string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return "", ErrInvalidRequest
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4.String(), nil
	}
	return ip.String(), nil
}

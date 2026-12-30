// 注意事项：只保存信封密文；所有 SQL 值参数化，数据库错误不得包含凭据返回调用方。
package githelper

import (
	"context"
	"database/sql"
	"time"

	"github.com/bloodarea/hufu/internal/secret"
)

type Record struct {
	ID          string
	DeviceID    string
	ProviderID  string
	Resource    string
	Envelope    secret.Envelope
	Status      string
	IssuedAt    time.Time
	Deadline    time.Time
	RetryCount  int
	NextRetryAt time.Time
}

// CredentialStore persists ciphertext only. Due must also recover active rows
// whose local deadline, device status or provider status now requires revocation.
type CredentialStore interface {
	Insert(context.Context, Record) error
	Due(context.Context, time.Time, int) ([]Record, error)
	QueueDevice(context.Context, string, time.Time) error
	Finish(context.Context, Record, Outcome) error
	Active(context.Context, string, time.Time) (bool, error)
}
type Outcome struct {
	Status      string
	RetryCount  int
	NextRetryAt time.Time
	RevokedAt   time.Time
	Reason      string
}

// SQLStore touches only active_credentials and reads device/provider eligibility.
// It interoperates with credentials.Service's revoke_pending updates.
type SQLStore struct{ DB *sql.DB }

func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{DB: db} }
func (s *SQLStore) Insert(ctx context.Context, r Record) error {
	if s == nil || s.DB == nil || r.ID == "" || r.DeviceID == "" || r.ProviderID == "" || r.Resource == "" || (r.Status != "active" && r.Status != "revoke_pending") || r.Deadline.Before(r.IssuedAt) {
		return ErrStore
	}
	// Active issuance races device revocation safely: this statement writes only
	// while both authorities remain active. Pending cleanup is allowed for revoked
	// devices, since withholding a cleanup handle would make revocation impossible.
	result, err := s.DB.ExecContext(ctx, `INSERT INTO active_credentials
 (id,credential_type,device_id,provider_id,resource,revoke_supported,dek_wrapped,dek_wrapped_nonce,handle_ciphertext,handle_nonce,crypto_version,kek_version,status,issued_at,expires_at,next_retry_at)
 SELECT ?, 'short_token', d.id,p.id,?,1,?,?,?,?,?,?,?,?,?,?
 FROM devices d JOIN providers p ON p.id=?
 WHERE d.id=? AND p.kind='githubapp' AND (?='revoke_pending' OR (d.status='active' AND (d.expires_at=0 OR d.expires_at>?) AND p.status='active'))`,
		r.ID, r.Resource, r.Envelope.WrappedDEK, r.Envelope.WrappedDEKNonce, r.Envelope.Ciphertext, r.Envelope.Nonce, r.Envelope.CryptoVersion, r.Envelope.KEKVersion, r.Status, r.IssuedAt.Unix(), r.Deadline.Unix(), unixOrZero(r.NextRetryAt), r.ProviderID, r.DeviceID, r.Status, r.IssuedAt.Unix())
	if err != nil {
		return ErrStore
	}
	n, err := result.RowsAffected()
	if err != nil {
		return ErrStore
	}
	if n != 1 {
		return ErrDenied
	}
	return nil
}
func (s *SQLStore) Active(ctx context.Context, id string, now time.Time) (bool, error) {
	if s == nil || s.DB == nil {
		return false, ErrStore
	}
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM active_credentials c JOIN devices d ON d.id=c.device_id JOIN providers p ON p.id=c.provider_id
 WHERE c.id=? AND c.status='active' AND c.expires_at>? AND d.status='active' AND (d.expires_at=0 OR d.expires_at>?) AND p.status='active'`, id, now.Unix(), now.Unix()).Scan(&n)
	if err != nil {
		return false, ErrStore
	}
	return n == 1, nil
}
func (s *SQLStore) QueueDevice(ctx context.Context, deviceID string, now time.Time) error {
	if s == nil || s.DB == nil {
		return ErrStore
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE active_credentials SET status='revoke_pending',next_retry_at=?,last_error=''
 WHERE device_id=? AND credential_type='short_token' AND revoke_supported=1 AND status='active'
 AND provider_id IN (SELECT id FROM providers WHERE kind='githubapp')`, now.Unix(), deviceID)
	if err != nil {
		return ErrStore
	}
	return nil
}
func (s *SQLStore) Due(ctx context.Context, now time.Time, limit int) ([]Record, error) {
	if s == nil || s.DB == nil || limit <= 0 {
		return nil, ErrStore
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, ErrStore
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `UPDATE active_credentials SET status='revoke_pending',next_retry_at=?,last_error=''
 WHERE credential_type='short_token' AND revoke_supported=1 AND status='active'
 AND provider_id IN (SELECT id FROM providers WHERE kind='githubapp')
 AND (expires_at<=? OR device_id IN (SELECT id FROM devices WHERE status<>'active' OR (expires_at>0 AND expires_at<=?))
 OR provider_id IN (SELECT id FROM providers WHERE status<>'active'))`, now.Unix(), now.Unix(), now.Unix())
	if err != nil {
		return nil, ErrStore
	}
	rows, err := tx.QueryContext(ctx, `SELECT c.id,c.device_id,c.provider_id,c.resource,c.dek_wrapped,c.dek_wrapped_nonce,c.handle_ciphertext,c.handle_nonce,c.crypto_version,c.kek_version,c.status,c.issued_at,c.expires_at,c.retry_count,c.next_retry_at
 FROM active_credentials c JOIN providers p ON p.id=c.provider_id
 WHERE c.credential_type='short_token' AND c.revoke_supported=1 AND p.kind='githubapp' AND c.status='revoke_pending' AND c.next_retry_at<=?
 ORDER BY c.next_retry_at,c.id LIMIT ?`, now.Unix(), limit)
	if err != nil {
		return nil, ErrStore
	}
	out := make([]Record, 0)
	for rows.Next() {
		var r Record
		var issued, expires, next int64
		if err = rows.Scan(&r.ID, &r.DeviceID, &r.ProviderID, &r.Resource, &r.Envelope.WrappedDEK, &r.Envelope.WrappedDEKNonce, &r.Envelope.Ciphertext, &r.Envelope.Nonce, &r.Envelope.CryptoVersion, &r.Envelope.KEKVersion, &r.Status, &issued, &expires, &r.RetryCount, &next); err != nil {
			rows.Close()
			return nil, ErrStore
		}
		r.IssuedAt = time.Unix(issued, 0)
		r.Deadline = time.Unix(expires, 0)
		if next != 0 {
			r.NextRetryAt = time.Unix(next, 0)
		}
		out = append(out, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, ErrStore
	}
	if tx.Commit() != nil {
		return nil, ErrStore
	}
	return out, nil
}
func (s *SQLStore) Finish(ctx context.Context, old Record, next Outcome) error {
	if s == nil || s.DB == nil || (next.Status != "revoked" && next.Status != "revoke_pending" && next.Status != "expired") {
		return ErrStore
	}
	if !safeReason(next.Reason) {
		return ErrStore
	}
	var revoked any
	if !next.RevokedAt.IsZero() {
		revoked = next.RevokedAt.Unix()
	}
	result, err := s.DB.ExecContext(ctx, `UPDATE active_credentials SET status=?,retry_count=?,next_retry_at=?,revoked_at=?,last_error=?
 WHERE id=? AND status='revoke_pending' AND retry_count=?`, next.Status, next.RetryCount, unixOrZero(next.NextRetryAt), revoked, next.Reason, old.ID, old.RetryCount)
	if err != nil {
		return ErrStore
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return ErrStore
	}
	return nil
}
func safeReason(s string) bool {
	switch s {
	case "", "UPSTREAM_TIMEOUT", "REVOKE_RETRYABLE", "REVOKE_PERMANENT", "HANDLE_DECRYPTION_FAILED", "PROVIDER_UNAVAILABLE":
		return true
	}
	return false
}
func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

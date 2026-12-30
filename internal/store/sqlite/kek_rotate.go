// KEK vN -> vN+1 migration executed as one SQLite transaction.
//
// The daemon's device-binding code derives its HMAC pepper from the *active* KEK
// version, and only the HMAC of a pending code is stored, so a pending request
// can never be re-hashed after the KEK version moves. The rotation therefore
// refuses while an unexpired pending binding exists and tells the operator to
// resolve it first.
//
// Every re-wrap, the meta_config authority row and the audit row are written in
// the same transaction, so a mid-flight failure leaves the database byte-for-byte
// unchanged: no half-old/half-new ciphertext is ever committed.
// 注意事项：三元组 (表,记录,principal,purpose) 必须与写入端完全一致；此处不得记录任何密钥材料。
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bloodarea/hufu/internal/audit"
	"github.com/bloodarea/hufu/internal/secret"
)

// KEKVersionKey is the meta_config key that records the authoritative active KEK
// version. Absence means "never rotated": callers fall back to the build default.
const KEKVersionKey = "kek_active_version"

// KEKAuditAction is the append-only audit action written with every rotation.
const KEKAuditAction = "admin.kek_rotated"

var (
	// ErrPendingBindings means an unexpired pending device binding blocks the
	// rotation; resolve (approve/reject) or let it expire first.
	ErrPendingBindings = errors.New("sqlite: pending device bindings must be resolved before KEK rotation")
	// ErrKEKVersionUnchanged means the requested target equals the stored version.
	ErrKEKVersionUnchanged = errors.New("sqlite: target KEK version is already the active version")
	// ErrKEKVersionAhead means stored data is newer than the requested target.
	ErrKEKVersionAhead = errors.New("sqlite: database holds a newer KEK version than the requested target")
	// ErrNoRotatableRows means there is nothing to re-wrap at the target.
	ErrNoRotatableRows = errors.New("sqlite: no envelope rows are below the target KEK version")
)

// KEKRotation describes one version migration. OldKeys must serve every version
// currently present in the rows; NewKeys must serve TargetVersion.
type KEKRotation struct {
	OldKeys       secret.KeyProvider
	NewKeys       secret.KeyProvider
	TargetVersion uint32
	Now           time.Time
	BatchSize     int
	// SourceVersion is used if the database has no recorded authority yet.
	SourceVersion uint32
	// RewrapCredentialHandles preserves active and pending revocations across
	// an automatic service restart. Offline callers can retain their existing policy.
	RewrapCredentialHandles bool
}

// KEKRotationResult reports what was committed. It contains no key material.
type KEKRotationResult struct {
	FromVersion                 uint32 `json:"from_version"`
	ToVersion                   uint32 `json:"to_version"`
	ProvidersRewrapped          int    `json:"providers_rewrapped"`
	AdminTOTPRewrapped          int    `json:"admin_totp_rewrapped"`
	AdminLoginSealsRewrapped    int    `json:"admin_password_rewrapped"`
	ActiveCredentialsLeftBehind int    `json:"active_credentials_left_behind"`
	CredentialHandlesRewrapped  int    `json:"credential_handles_rewrapped,omitempty"`
}

// ActiveKEKVersion reads the authoritative active version. The boolean is false
// when the database predates rotation bookkeeping.
func ActiveKEKVersion(ctx context.Context, db *sql.DB) (uint32, bool, error) {
	if db == nil {
		return 0, false, errors.New("sqlite: database handle is required")
	}
	var raw string
	err := db.QueryRowContext(ctx, `SELECT value FROM meta_config WHERE key=?`, KEKVersionKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var version uint32
	if _, scanErr := fmt.Sscanf(raw, "%d", &version); scanErr != nil || version == 0 {
		return 0, false, errors.New("sqlite: stored KEK version is not a positive integer")
	}
	return version, true, nil
}

type sealedRow struct {
	aad  secret.AAD
	seal secret.Seal
}

// RotateKEK re-wraps every envelope row below TargetVersion and moves the
// authoritative version in one transaction. It must only be called while the
// caller owns the exclusive database lock; the daemon must be stopped.
func RotateKEK(ctx context.Context, db *sql.DB, opts KEKRotation) (KEKRotationResult, error) {
	var result KEKRotationResult
	if db == nil {
		return result, errors.New("sqlite: database handle is required")
	}
	if opts.OldKeys == nil || opts.NewKeys == nil || opts.TargetVersion == 0 {
		return result, errors.New("sqlite: rotation requires old keys, new keys and a positive target version")
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 64
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	result.ToVersion = opts.TargetVersion

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return result, fmt.Errorf("sqlite: begin rotation transaction: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	// 1. Refuse while a pending binding request still depends on the active KEK.
	//    Its code HMAC can only be recomputed with the same KEK version and the
	//    plaintext code is never stored, so the request cannot be migrated.
	var pending int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM device_bind_requests WHERE status='pending' AND expires_at > ?`,
		opts.Now.Unix()).Scan(&pending); err != nil {
		return result, fmt.Errorf("sqlite: check pending bindings: %w", err)
	}
	if pending > 0 {
		return result, fmt.Errorf("%w: %d unexpired pending request(s)", ErrPendingBindings, pending)
	}

	// 2. Establish the source version, preferring recorded database authority.
	result.FromVersion = opts.SourceVersion
	if result.FromVersion == 0 {
		result.FromVersion = 1
	}
	var storedRaw string
	switch err := tx.QueryRowContext(ctx, `SELECT value FROM meta_config WHERE key=?`, KEKVersionKey).Scan(&storedRaw); {
	case err == nil:
		var version uint32
		if _, scanErr := fmt.Sscanf(storedRaw, "%d", &version); scanErr != nil || version == 0 {
			return result, errors.New("sqlite: stored KEK version is not a positive integer")
		}
		result.FromVersion = version
	case errors.Is(err, sql.ErrNoRows):
	default:
		return result, fmt.Errorf("sqlite: read active KEK version: %w", err)
	}
	if result.FromVersion == opts.TargetVersion {
		return result, ErrKEKVersionUnchanged
	}
	if result.FromVersion > opts.TargetVersion {
		return result, fmt.Errorf("%w: active=%d target=%d", ErrKEKVersionAhead, result.FromVersion, opts.TargetVersion)
	}

	// 3. Load every row that still binds an older KEK together with the AAD
	//    fields required to reproduce its exact envelope.
	var records []secret.RotationRecord
	var seals []sealedRow
	seen := make(map[string]bool)
	addRecord := func(aad secret.AAD, envelope secret.Envelope) error {
		if seen[aad.String()] {
			return errors.New("sqlite: duplicate envelope identity during rotation")
		}
		seen[aad.String()] = true
		records = append(records, secret.RotationRecord{AAD: aad, Envelope: envelope})
		return nil
	}
	addSeal := func(aad secret.AAD, seal secret.Seal) error {
		if seen[aad.String()] {
			return errors.New("sqlite: duplicate sealed identity during rotation")
		}
		seen[aad.String()] = true
		seals = append(seals, sealedRow{aad: aad, seal: seal})
		return nil
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT id, kek_version, crypto_version, dek_wrapped, dek_wrapped_nonce, secrets_ciphertext, secrets_nonce
		 FROM providers WHERE secrets_ciphertext IS NOT NULL AND kek_version < ? ORDER BY id`, opts.TargetVersion)
	if err != nil {
		return result, fmt.Errorf("sqlite: load provider envelopes: %w", err)
	}
	for rows.Next() {
		var id string
		var version, cryptoVersion uint32
		var wrapped, wrappedNonce, ciphertext, nonce []byte
		if err := rows.Scan(&id, &version, &cryptoVersion, &wrapped, &wrappedNonce, &ciphertext, &nonce); err != nil {
			_ = rows.Close()
			return result, fmt.Errorf("sqlite: scan provider envelope: %w", err)
		}
		aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(id), secret.PrincipalID(id), "credential", version)
		if err != nil {
			_ = rows.Close()
			return result, fmt.Errorf("sqlite: provider AAD: %w", err)
		}
		envelope := secret.Envelope{WrappedDEK: wrapped, WrappedDEKNonce: wrappedNonce,
			Ciphertext: ciphertext, Nonce: nonce, KEKVersion: version, CryptoVersion: cryptoVersion}
		if err := addRecord(aad, envelope); err != nil {
			_ = rows.Close()
			return result, err
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return result, fmt.Errorf("sqlite: iterate provider envelopes: %w", err)
	}

	rows, err = tx.QueryContext(ctx,
		`SELECT username, totp_kek_version, totp_secret_ciphertext, totp_nonce
		 FROM admin_auth WHERE totp_secret_ciphertext IS NOT NULL AND totp_kek_version < ? ORDER BY username`, opts.TargetVersion)
	if err != nil {
		return result, fmt.Errorf("sqlite: load admin TOTP seals: %w", err)
	}
	for rows.Next() {
		var username string
		var version uint32
		var ciphertext, nonce []byte
		if err := rows.Scan(&username, &version, &ciphertext, &nonce); err != nil {
			_ = rows.Close()
			return result, fmt.Errorf("sqlite: scan admin TOTP seal: %w", err)
		}
		aad, err := secret.NewAAD(secret.TableAdminAuth, secret.RecordID(username), "admin", "totp", version)
		if err != nil {
			_ = rows.Close()
			return result, fmt.Errorf("sqlite: admin TOTP AAD: %w", err)
		}
		if err := addSeal(aad, secret.Seal{Ciphertext: ciphertext, Nonce: nonce, KEKVersion: version}); err != nil {
			_ = rows.Close()
			return result, err
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return result, fmt.Errorf("sqlite: iterate admin TOTP seals: %w", err)
	}

	rows, err = tx.QueryContext(ctx,
		`SELECT username, password_kek_version, password_ciphertext, password_nonce
		 FROM admin_password_login WHERE password_ciphertext IS NOT NULL AND password_kek_version < ? ORDER BY username`, opts.TargetVersion)
	if err != nil {
		return result, fmt.Errorf("sqlite: load admin password seals: %w", err)
	}
	for rows.Next() {
		var username string
		var version uint32
		var ciphertext, nonce []byte
		if err := rows.Scan(&username, &version, &ciphertext, &nonce); err != nil {
			_ = rows.Close()
			return result, fmt.Errorf("sqlite: scan admin password seal: %w", err)
		}
		aad, err := secret.NewAAD(secret.TableAdminAuth, secret.RecordID(username), "admin", "password", version)
		if err != nil {
			_ = rows.Close()
			return result, fmt.Errorf("sqlite: admin password AAD: %w", err)
		}
		if err := addSeal(aad, secret.Seal{Ciphertext: ciphertext, Nonce: nonce, KEKVersion: version}); err != nil {
			_ = rows.Close()
			return result, err
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return result, fmt.Errorf("sqlite: iterate admin password seals: %w", err)
	}

	if opts.RewrapCredentialHandles {
		if err := collectCredentialHandles(ctx, tx, opts.TargetVersion, addRecord); err != nil {
			return result, fmt.Errorf("sqlite: collect revocation handles: %w", err)
		}
	} else if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM active_credentials WHERE handle_ciphertext IS NOT NULL AND kek_version < ?`,
		opts.TargetVersion).Scan(&result.ActiveCredentialsLeftBehind); err != nil {
		return result, fmt.Errorf("sqlite: count active credential envelopes: %w", err)
	}
	if len(records) == 0 && len(seals) == 0 {
		return result, ErrNoRotatableRows
	}

	// 4. Re-wrap and re-seal everything inside this transaction.
	if len(records) > 0 {
		err := secret.RotateBatch(ctx, records, opts.OldKeys, opts.NewKeys, opts.TargetVersion, opts.BatchSize,
			func(ctx context.Context, record secret.RotationRecord) error {
				if record.AAD.Table() == secret.TableActiveCredentials {
					_, err := tx.ExecContext(ctx,
						`UPDATE active_credentials SET dek_wrapped=?, dek_wrapped_nonce=?, handle_ciphertext=?, handle_nonce=?, kek_version=?, crypto_version=? WHERE id=?`,
						record.Envelope.WrappedDEK, record.Envelope.WrappedDEKNonce, record.Envelope.Ciphertext,
						record.Envelope.Nonce, record.Envelope.KEKVersion, record.Envelope.CryptoVersion, string(record.AAD.RecordID()))
					if err == nil {
						result.CredentialHandlesRewrapped++
					}
					return err
				}
				if record.AAD.Table() != secret.TableProviders {
					return errors.New("sqlite: unexpected envelope table during rotation")
				}
				_, err := tx.ExecContext(ctx,
					`UPDATE providers SET dek_wrapped=?, dek_wrapped_nonce=?, secrets_ciphertext=?, secrets_nonce=?, kek_version=?, crypto_version=? WHERE id=?`,
					record.Envelope.WrappedDEK, record.Envelope.WrappedDEKNonce, record.Envelope.Ciphertext,
					record.Envelope.Nonce, record.Envelope.KEKVersion, record.Envelope.CryptoVersion, string(record.AAD.RecordID()))
				if err != nil {
					return err
				}
				result.ProvidersRewrapped++
				return nil
			})
		if err != nil {
			return result, err
		}
	}

	if len(seals) > 0 {
		sealRecords := make([]secret.SealedRecord, 0, len(seals))
		for _, row := range seals {
			sealRecords = append(sealRecords, secret.SealedRecord{AAD: row.aad, Seal: row.seal})
		}
		err := secret.RotateSealBatch(ctx, sealRecords, opts.OldKeys, opts.NewKeys, opts.TargetVersion, opts.BatchSize,
			func(ctx context.Context, record secret.SealedRecord) error {
				table, purpose := record.AAD.Table(), record.AAD.Purpose()
				username := string(record.AAD.RecordID())
				switch {
				case table == secret.TableAdminAuth && purpose == "totp":
					_, err := tx.ExecContext(ctx,
						`UPDATE admin_auth SET totp_secret_ciphertext=?, totp_nonce=?, totp_kek_version=? WHERE username=?`,
						record.Seal.Ciphertext, record.Seal.Nonce, record.Seal.KEKVersion, username)
					if err != nil {
						return err
					}
					result.AdminTOTPRewrapped++
					return nil
				case table == secret.TableAdminAuth && purpose == "password":
					_, err := tx.ExecContext(ctx,
						`UPDATE admin_password_login SET password_ciphertext=?, password_nonce=?, password_kek_version=? WHERE username=?`,
						record.Seal.Ciphertext, record.Seal.Nonce, record.Seal.KEKVersion, username)
					if err != nil {
						return err
					}
					result.AdminLoginSealsRewrapped++
					return nil
				default:
					return errors.New("sqlite: unexpected sealed table during rotation")
				}
			})
		if err != nil {
			return result, err
		}
	}

	// 5. The authority row and the audit event land with the ciphertext.
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO meta_config (key,value,updated_at) VALUES (?,?,?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		KEKVersionKey, fmt.Sprintf("%d", opts.TargetVersion), opts.Now.UnixMilli()); err != nil {
		return result, fmt.Errorf("sqlite: record active KEK version: %w", err)
	}
	auditEvent := audit.Event{
		TS:            opts.Now.UnixMilli(),
		ActorType:     "admin",
		Action:        KEKAuditAction,
		Resource:      fmt.Sprintf("kek_v%d", opts.TargetVersion),
		Decision:      "INFO",
		CorrelationID: fmt.Sprintf("kek-rotation-%d-%d", result.FromVersion, opts.TargetVersion),
		// Column names are deliberately avoided here: the audit redactor treats
		// words like "password" as sensitive and would mask a plain count.
		Reason: fmt.Sprintf("from_v%d providers=%d totp=%d login_seals=%d revocation_handles=%d",
			result.FromVersion, result.ProvidersRewrapped, result.AdminTOTPRewrapped, result.AdminLoginSealsRewrapped, result.CredentialHandlesRewrapped),
	}
	if _, err := (audit.SQLiteSink{}).Insert(ctx, tx, auditEvent); err != nil {
		return result, err
	}

	if err := tx.Commit(); err != nil {
		return result, fmt.Errorf("sqlite: commit KEK rotation: %w", err)
	}
	committed = true
	return result, nil
}

func collectCredentialHandles(ctx context.Context, tx *sql.Tx, target uint32, add func(secret.AAD, secret.Envelope) error) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, credential_type, provider_id, kek_version, crypto_version,
		dek_wrapped, dek_wrapped_nonce, handle_ciphertext, handle_nonce FROM active_credentials
		WHERE handle_ciphertext IS NOT NULL AND kek_version < ? AND status IN ('active','revoke_pending') ORDER BY id`, target)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind, providerID string
		var envelope secret.Envelope
		if err := rows.Scan(&id, &kind, &providerID, &envelope.KEKVersion, &envelope.CryptoVersion,
			&envelope.WrappedDEK, &envelope.WrappedDEKNonce, &envelope.Ciphertext, &envelope.Nonce); err != nil {
			return err
		}
		principal, purpose := providerID, "revoke_handle"
		if kind == "vault_lease" {
			principal, purpose = id, "credential"
		}
		aad, err := secret.NewAAD(secret.TableActiveCredentials, secret.RecordID(id), secret.PrincipalID(principal), secret.Purpose(purpose), envelope.KEKVersion)
		if err != nil {
			return err
		}
		if err := add(aad, envelope); err != nil {
			return err
		}
	}
	return rows.Err()
}

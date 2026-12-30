// 注意事项：只用 t.TempDir 内独立数据库；绑定请求夹具为合成指纹，不含真实凭据。
package sqlite_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/secret"
	store "github.com/bloodarea/hufu/internal/store/sqlite"
)

// TestKEKRotationRefusesPendingBindings proves the KEK-version gate: a pending,
// unexpired device binding request stores only HMAC(pepper(active KEK), code),
// so it can never be migrated. Rotation must refuse and change nothing; an
// expired pending row must not block.
func TestKEKRotationRefusesPendingBindings(t *testing.T) {
	db := openTestDB(t)
	oldKey, newKey := randomKey(t), randomKey(t)
	keys := versionedKeys{1: oldKey, 2: newKey}

	const providerID = "provider-pending"
	mustExec(t, db, `INSERT INTO providers (id,name,kind,created_at,updated_at) VALUES (?, 'fixture','genericgit',1,1)`, providerID)
	aad, err := secret.NewAAD(secret.TableProviders, secret.RecordID(providerID), secret.PrincipalID(providerID), "credential", 1)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secret.Encrypt(t.Context(), fixedKeys{version: 1, key: oldKey}, aad, []byte("synthetic-payload"))
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `UPDATE providers SET dek_wrapped=?,dek_wrapped_nonce=?,secrets_ciphertext=?,secrets_nonce=?,kek_version=1 WHERE id=?`,
		envelope.WrappedDEK, envelope.WrappedDEKNonce, envelope.Ciphertext, envelope.Nonce, providerID)

	mustExec(t, db, `INSERT INTO device_bind_requests
		(id,code_hash,challenge_nonce_hash,pubkey_ed25519,fingerprint,status,expires_at,created_at)
		VALUES ('req-pending',?,?,?,'synthetic-fingerprint','pending',5,1)`,
		bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32), bytes.Repeat([]byte{9}, 32))

	before := snapshotEnvelopes(t, db)
	_, err = store.RotateKEK(t.Context(), db, store.KEKRotation{OldKeys: keys, NewKeys: keys, TargetVersion: 2, Now: time.Unix(2, 0)})
	if !errors.Is(err, store.ErrPendingBindings) {
		t.Fatalf("rotation error = %v, want ErrPendingBindings", err)
	}
	if after := snapshotEnvelopes(t, db); !bytes.Equal(before, after) {
		t.Fatal("refused rotation mutated the database")
	}
	var status string
	if err := db.QueryRowContext(t.Context(), `SELECT status FROM device_bind_requests WHERE id='req-pending'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("bind request status changed to %q", status)
	}

	// Once the request has expired it no longer depends on the active KEK.
	// The schema requires expires_at > created_at, so expiry is expressed by
	// moving both endpoints into the past relative to the rotation clock.
	mustExec(t, db, `UPDATE device_bind_requests SET created_at=-5, expires_at=-1 WHERE id='req-pending'`)
	result, err := store.RotateKEK(t.Context(), db, store.KEKRotation{OldKeys: keys, NewKeys: keys, TargetVersion: 2, Now: time.Unix(2, 0)})
	if err != nil {
		t.Fatalf("rotation after expiry: %v", err)
	}
	if result.ProvidersRewrapped != 1 {
		t.Fatalf("providers rewrapped = %d, want 1", result.ProvidersRewrapped)
	}
}

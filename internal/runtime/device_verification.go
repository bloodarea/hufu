// device_verification.go admits self-signed Ed25519 devices using live SQLite state.
// Never cache enrollment decisions: paused, revoked and expired devices must fail
// their next handshake, while unknown keys may enter only the binding flow.
package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"github.com/bloodarea/hufu/internal/tunnel"
)

func (r *Runtime) verifyDeviceFromDB(rawCerts [][]byte) (tunnel.DeviceIdentity, error) {
	deny := errors.New("runtime: device certificate or enrollment is invalid")
	if len(rawCerts) == 0 {
		return tunnel.DeviceIdentity{}, deny
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return tunnel.DeviceIdentity{}, deny
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return tunnel.DeviceIdentity{}, deny
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || !bytes.Equal(spki, leaf.RawSubjectPublicKeyInfo) {
		return tunnel.DeviceIdentity{}, deny
	}
	sum := sha256.Sum256(spki)
	fingerprint := "sha256:" + hex.EncodeToString(sum[:])
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tunnel.DeviceIdentity{}, deny
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return tunnel.DeviceIdentity{}, deny
	}
	if len(leaf.ExtKeyUsage) > 0 {
		usable := false
		for _, usage := range leaf.ExtKeyUsage {
			if usage == x509.ExtKeyUsageClientAuth || usage == x509.ExtKeyUsageAny {
				usable = true
			}
		}
		if !usable {
			return tunnel.DeviceIdentity{}, deny
		}
	}
	if r == nil || r.db == nil {
		return tunnel.DeviceIdentity{}, deny
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var id, storedFingerprint, status string
	var storedPub []byte
	var expires int64
	err = r.db.QueryRowContext(ctx, `SELECT id,pubkey_ed25519,fingerprint,status,expires_at FROM devices WHERE pubkey_ed25519=? OR fingerprint=?`, []byte(pub), fingerprint).Scan(&id, &storedPub, &storedFingerprint, &status, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return tunnel.DeviceIdentity{Fingerprint: fingerprint, EnrollmentState: tunnel.Unenrolled}, nil
	}
	if err != nil || id == "" || !bytes.Equal(pub, storedPub) || storedFingerprint != fingerprint || status != "active" || (expires != 0 && expires <= now.Unix()) {
		return tunnel.DeviceIdentity{}, deny
	}
	return tunnel.DeviceIdentity{DeviceID: id, Fingerprint: fingerprint, EnrollmentState: tunnel.EnrolledActive}, nil
}

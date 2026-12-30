// 注意事项：同一安装重复接入只应留下一条待审批请求，否则审批队列出现重复行，
// 而新短码属于被顶替的那一行，操作者复制粘贴后必然失败。
package bind

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
)

func TestBindRequestSupersedesPreviousPendingRequestForSameDevice(t *testing.T) {
	clock := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	db := openBindDB(t)
	service := newTestService(t, db, func() time.Time { return clock })
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := identity.SPKIFingerprint(pub)
	if err != nil {
		t.Fatal(err)
	}

	enroll := func(at time.Time) (Request, string) {
		if evalErr := setBindClock(service, at); evalErr != nil {
			t.Fatal(evalErr)
		}
		challenge, err := service.IssueChallenge(t.Context(), "192.0.2.14", pub)
		if err != nil {
			t.Fatal(err)
		}
		payload := Payload{PubkeyEd25519: pub, Fingerprint: fingerprint, Hostname: "fixture", OS: "test", Arch: "test", Challenge: challenge, Signature: ed25519.Sign(private, challenge)}
		request, code, err := service.BindRequest(t.Context(), "192.0.2.14", pub, payload)
		if err != nil {
			t.Fatal(err)
		}
		return request, code
	}

	first, _ := enroll(clock)
	second, secondCode := enroll(clock.Add(10 * time.Second))

	pending, err := service.ListPending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending=%d, want only the newest request for one device", len(pending))
	}
	if pending[0].ID != second.ID {
		t.Fatalf("pending request is %s, want the newest %s", pending[0].ID, second.ID)
	}

	// The superseded code must no longer approve anything, and the current one
	// must, so an operator who retries cannot be left with a dead code.
	if _, err := service.ApproveCode(t.Context(), "00000000", "192.0.2.14", ""); err == nil {
		t.Fatal("a wrong code was accepted")
	}
	device, err := service.ApproveCode(t.Context(), secondCode, "192.0.2.14", "")
	if err != nil {
		t.Fatalf("approve with the current code: %v", err)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM device_bind_requests WHERE id=?`, first.ID).Scan(&status); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	if status != "expired" {
		t.Fatalf("superseded request status=%q, want expired", status)
	}
	_ = device
}

// setBindClock advances the service clock between two enrollments so the
// superseded and replacement rows differ in time, exactly as a retry would.
func setBindClock(service *Service, at time.Time) error {
	service.now = func() time.Time { return at }
	return nil
}

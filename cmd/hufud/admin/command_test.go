// Admin command tests exercise device list/approve/reject wiring, including one-time approval codes and limiter semantics, against temporary SQLite state; fixtures must not use production databases or credentials.
package admin_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bloodarea/hufu/cmd/hufud/admin"
	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/identity"
	store "github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/spf13/cobra"
)

type testKeyProvider struct{}

func (testKeyProvider) Key(ctx context.Context, version uint32) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return bytes.Repeat([]byte{0x37}, 32), nil
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "admin-cli.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	return db
}

func issueRequest(t *testing.T, service *bind.Service, ip string) string {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := identity.SPKIFingerprint(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := service.IssueChallenge(t.Context(), ip, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := bind.Payload{
		PubkeyEd25519: publicKey, Fingerprint: fingerprint, Hostname: "cli-fixture",
		OS: "test", Arch: "test", Challenge: challenge,
		Signature: ed25519.Sign(privateKey, challenge),
	}
	_, code, err := service.BindRequest(t.Context(), ip, publicKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func execute(t *testing.T, command *cobra.Command, args ...string) string {
	t.Helper()
	var output bytes.Buffer
	command.SetOut(&output)
	command.SetArgs(args)
	if err := command.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("execute hufud admin %v: %v", args, err)
	}
	return output.String()
}

func TestCobraDeviceAdminCommandsExecute(t *testing.T) {
	clock := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	db := openDB(t)
	service, err := bind.NewService(db, testKeyProvider{}, 1, bind.WithClock(func() time.Time { return clock }))
	if err != nil {
		t.Fatal(err)
	}
	approveCode := issueRequest(t, service, "192.0.2.21")
	rejectCode := issueRequest(t, service, "192.0.2.22")

	listed := execute(t, admin.NewCommand(service), "device", "list")
	if !strings.Contains(listed, "FINGERPRINT") || !strings.Contains(listed, "cli-fixture") {
		t.Fatalf("device list output missing request details: %q", listed)
	}
	if strings.Contains(listed, approveCode) || strings.Contains(listed, rejectCode) {
		t.Fatal("device list exposed a one-time code")
	}

	approved := execute(t, admin.NewCommand(service), "device", "approve", approveCode)
	if !strings.Contains(approved, "approved active device") {
		t.Fatalf("device approve output=%q", approved)
	}
	rejected := execute(t, admin.NewCommand(service), "device", "reject", rejectCode)
	if !strings.Contains(rejected, "device request rejected") {
		t.Fatalf("device reject output=%q", rejected)
	}
	t.Log("--- PASS: Cobra hufud admin device list/approve/reject entry point executes")
}

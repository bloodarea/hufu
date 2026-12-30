// 注意事项：夹具在 t.TempDir 内建库，本地 KEK 文件运行时随机生成且为 owner-only；
// 不写入真实凭据，不替换既有密钥文件。
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

// writeOwnerOnlyKey creates the same owner-only local KEK file the service uses,
// so the authority resolver can prove it can actually serve that version.
func writeOwnerOnlyKey(t *testing.T, path string, key []byte) {
	t.Helper()
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create KEK directory: %v", err)
		}
	}
	file, err := identity.CreateOwnerOnlyFile(path)
	if err != nil {
		// A platform that cannot restrict the file must fail the start rather
		// than store a KEK anyone can read; skip instead of weakening the test.
		t.Skipf("platform cannot create an owner-only key file: %v", err)
	}
	if _, err := file.Write(key); err != nil {
		_ = file.Close()
		t.Fatalf("write local key: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close local key: %v", err)
	}
}

func randomKEK(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, secret.KEKSize)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("generate KEK: %v", err)
	}
	return key
}

// seedRotatedDatabase records the authoritative version, exactly as
// `hufud kek rotate` does inside its transaction.
func seedRotatedDatabase(t *testing.T, database string, version uint32) {
	t.Helper()
	db, err := sqlite.Open(t.Context(), database)
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(),
		`INSERT INTO meta_config (key,value,updated_at) VALUES (?, ?, 1)`,
		sqlite.KEKVersionKey, fmt.Sprintf("%d", version)); err != nil {
		t.Fatalf("record authority version: %v", err)
	}
}

// TestResolveKEKAuthorityPrefersDatabaseVersion proves the runtime reads the
// authoritative version after a rotation and serves it from the versioned local
// key file, even though the process was configured for the older version.
func TestResolveKEKAuthorityPrefersDatabaseVersion(t *testing.T) {
	dataDir := t.TempDir()
	database := filepath.Join(dataDir, "hufu.db")
	seedRotatedDatabase(t, database, 2)
	key := randomKEK(t)
	writeOwnerOnlyKey(t, filepath.Join(dataDir, localKEKFileNameFor(2)), key)
	t.Setenv("HUFU_KEK_FILE", "")
	t.Setenv("HUFU_KEK", "")
	os.Unsetenv("HUFU_KEK")

	authority, err := ResolveKEKAuthority(t.Context(), Config{DatabasePath: database, DataDir: dataDir, KEKVersion: 1})
	if err != nil {
		t.Fatalf("ResolveKEKAuthority: %v", err)
	}
	if authority.Version != 2 || !authority.FromDatabase {
		t.Fatalf("authority = version %d fromDatabase=%v, want version 2 from the database", authority.Version, authority.FromDatabase)
	}
	served, err := authority.Keys.Key(t.Context(), 2)
	if err != nil {
		t.Fatalf("authority key source cannot serve version 2: %v", err)
	}
	defer scanClear(served)
	if !bytes.Equal(served, key) {
		t.Fatal("authority key source returned the wrong key material")
	}
	if _, err := authority.Keys.Key(t.Context(), 1); err == nil {
		t.Fatal("authority key source still serves the retired version")
	}
}

// TestResolveKEKAuthorityRefusesMissingRotatedKey proves a recorded version
// without matching key material is refused, never satisfied by a fresh random
// key (which would leave the whole database unreadable).
func TestResolveKEKAuthorityRefusesMissingRotatedKey(t *testing.T) {
	dataDir := t.TempDir()
	database := filepath.Join(dataDir, "hufu.db")
	seedRotatedDatabase(t, database, 3)
	t.Setenv("HUFU_KEK_FILE", "")
	os.Unsetenv("HUFU_KEK")

	_, err := ResolveKEKAuthority(t.Context(), Config{DatabasePath: database, DataDir: dataDir, KEKVersion: 1})
	if err == nil {
		t.Fatal("authority resolved without the rotated version's key file")
	}
	if !errors.Is(err, ErrKEKAuthorityUnavailable) {
		t.Fatalf("error = %v, want ErrKEKAuthorityUnavailable", err)
	}
	// Nothing may be created as a side effect of a refused resolution.
	if _, statErr := os.Stat(filepath.Join(dataDir, localKEKFileNameFor(3))); statErr == nil {
		t.Fatal("refused resolution invented a key file")
	}
}

// TestResolveKEKAuthorityKeepsConfiguredVersionForFreshDatabase proves an
// unrotated database falls back to the configured (or locally created) version.
func TestResolveKEKAuthorityKeepsConfiguredVersionForFreshDatabase(t *testing.T) {
	dataDir := t.TempDir()
	database := filepath.Join(dataDir, "missing.db")
	t.Setenv("HUFU_KEK_FILE", "")
	os.Unsetenv("HUFU_KEK")

	authority, err := ResolveKEKAuthority(t.Context(), Config{DatabasePath: database, DataDir: dataDir, KEKVersion: 1})
	if err != nil {
		t.Fatalf("ResolveKEKAuthority: %v", err)
	}
	if authority.Version != 1 || authority.FromDatabase {
		t.Fatalf("authority = version %d fromDatabase=%v, want version 1 from configuration", authority.Version, authority.FromDatabase)
	}
	// A fresh install may create its version-1 key file locally.
	if _, statErr := os.Stat(filepath.Join(dataDir, localKEKFileName)); statErr != nil {
		t.Fatalf("local version-1 key file was not created: %v", statErr)
	}
}

// TestResolveKEKAuthorityRefusesStaleExternalFile proves a file-backed KEK
// pinned to the configured version cannot silently serve a rotated database.
func TestResolveKEKAuthorityRefusesStaleExternalFile(t *testing.T) {
	dataDir := t.TempDir()
	database := filepath.Join(dataDir, "hufu.db")
	seedRotatedDatabase(t, database, 2)

	keyPath := filepath.Join(t.TempDir(), "kek")
	writeOwnerOnlyKey(t, keyPath, randomKEK(t))
	t.Setenv("HUFU_KEK_FILE", keyPath)
	t.Setenv("HUFU_KEK_VERSION", "1")
	_, err := ResolveKEKAuthority(t.Context(), Config{DatabasePath: database, DataDir: dataDir, KEKVersion: 1})
	if err == nil {
		t.Fatal("stale external KEK version was accepted")
	}
	if !errors.Is(err, ErrKEKVersionConflict) {
		t.Fatalf("error = %v, want ErrKEKVersionConflict", err)
	}
	// The message names the source and versions, never the key bytes.
	if message := err.Error(); len(message) == 0 {
		t.Fatal("conflict error has no explanation")
	}
}

// TestResolveKEKAuthorityHonoursInjectedProvider keeps embedding/test callers
// working: an injected multi-version provider is trusted for any version.
func TestResolveKEKAuthorityHonoursInjectedProvider(t *testing.T) {
	dataDir := t.TempDir()
	database := filepath.Join(dataDir, "hufu.db")
	seedRotatedDatabase(t, database, 4)
	provider := &recordingKeys{version: 4, key: randomKEK(t)}
	authority, err := ResolveKEKAuthority(t.Context(), Config{
		DatabasePath: database, DataDir: dataDir, KEKVersion: 1, KeyProvider: provider,
	})
	if err != nil {
		t.Fatalf("ResolveKEKAuthority: %v", err)
	}
	if authority.Version != 4 || authority.Keys != provider {
		t.Fatalf("authority = version %d provider=%p, want version 4 with the injected provider", authority.Version, authority.Keys)
	}
}

type recordingKeys struct {
	version uint32
	key     []byte
}

func (r *recordingKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if version != r.version {
		return nil, secret.ErrUnsupportedKeyVersion
	}
	return append([]byte(nil), r.key...), nil
}

// scanClear wipes key material returned by a provider once the assertion is done.
func scanClear(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// kek_authority.go resolves the authoritative active KEK version before the
// service unlocks its key source.
//
// `hufud kek rotate` moves every envelope to a new KEK version and records that
// version in meta_config (`kek_active_version`). After a rotation the database —
// not the environment — is the authority: starting the daemon with the old
// HUFU_KEK_VERSION must be refused rather than silently decrypting with a retired
// key. This file performs that read without touching runtime.go; Open() needs one
// call (see docs/operations.md for the exact wiring).
// 注意事项：不记录、不返回密钥材料；只返回版本号与一个按该版本取键的 provider。
package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
)

// ErrKEKVersionConflict reports that the database's active KEK version differs
// from the version this process was configured with. The operator must either
// supply key material for the database version or roll the configuration back.
var ErrKEKVersionConflict = errors.New("runtime: database KEK version conflicts with this process configuration")

// ErrKEKAuthorityUnavailable reports that the recorded version exists but the
// configured key source cannot serve it.
var ErrKEKAuthorityUnavailable = errors.New("runtime: KEK source cannot serve the database's active version")

const (
	kekSourceLocalFile          = "local-file"
	kekSourceExternalFile       = "external-file"
	kekSourceEnvironment        = "environment"
	kekSourceConfiguredProvider = "configured-provider"
)

// KEKAuthority is the resolved key source plus the version it must serve.
type KEKAuthority struct {
	Keys    secret.KeyProvider
	Version uint32
	Source  string
	// FromDatabase reports whether Version came from meta_config (true) or from
	// the process configuration because the database has never been rotated.
	FromDatabase bool
}

// ResolveKEKAuthority reads meta_config.kek_active_version from the existing
// database and returns a provider that serves exactly that version.
//
// Rules, in order:
//  1. No database file, or no authority row -> the configured version stands
//     (a fresh install may legitimately start at any version).
//  2. Authority row equals the configured version -> that version is used.
//  3. Authority row differs -> the database wins, but only if the configured
//     external key source can actually serve it. An injected provider
//     (cfg.KeyProvider) is trusted to serve the recorded version; file/env
//     sources are rejected because they are pinned to the configured version,
//     which is what "外部文件版本不符就拒绝" requires.
func ResolveKEKAuthority(ctx context.Context, cfg Config) (KEKAuthority, error) {
	if ctx == nil {
		return KEKAuthority{}, errors.New("runtime: context is required")
	}
	normalized, err := cfg.normalized()
	if err != nil {
		return KEKAuthority{}, err
	}
	recorded, found, err := readRecordedKEKVersion(ctx, normalized.DatabasePath)
	if err != nil {
		return KEKAuthority{}, err
	}
	effective := normalized.KEKVersion
	if !found || effective == recorded {
		keys, source, err := normalized.keyProvider()
		if err != nil {
			return KEKAuthority{}, fmt.Errorf("runtime: configure KEK provider: %w", err)
		}
		return KEKAuthority{Keys: keys, Source: source, Version: effective, FromDatabase: found}, nil
	}
	if normalized.KeyProvider != nil {
		// Test and embedding callers inject a provider that may serve several
		// versions; trust it and let the first Key call fail loudly if it cannot.
		return KEKAuthority{Keys: normalized.KeyProvider, Source: kekSourceConfiguredProvider, Version: recorded, FromDatabase: true}, nil
	}
	if source := externalKEKSource(); source != "" {
		return KEKAuthority{}, fmt.Errorf("%w: database=%d configured=%d source=%s; 请先把 %s 设为 %d 并配置对应版本的 key 后重启",
			ErrKEKVersionConflict, recorded, effective, source, "HUFU_KEK_VERSION", recorded)
	}
	// The local source has a separate key file for each version.
	keys, err := normalized.localKEKProviderForVersion(recorded)
	if err != nil {
		return KEKAuthority{}, fmt.Errorf("%w: %v", ErrKEKAuthorityUnavailable, err)
	}
	return KEKAuthority{Keys: keys, Source: kekSourceLocalFile, Version: recorded, FromDatabase: true}, nil
}

// keyProviderForVersion builds a key source pinned to version. It mirrors
// Config.keyProvider but takes the version as an argument, so an operator can
// point the process at the database's authoritative version without editing
// config.go. External file/env sources stay version-pinned: a mismatch is an
// error instead of an implicit fallback.
func (c Config) keyProviderForVersion(version uint32) (secret.KeyProvider, error) {
	if c.KeyProvider != nil {
		return c.KeyProvider, nil
	}
	if path := os.Getenv("HUFU_KEK_FILE"); path != "" {
		configured, err := secret.NewFileKeyProvider(path, version)
		if err != nil {
			return nil, err
		}
		// The file source is bound to one version; prove it before returning.
		key, err := configured.Key(context.Background(), version)
		if err != nil {
			return nil, fmt.Errorf("%w: file source cannot serve version %d", ErrKEKAuthorityUnavailable, version)
		}
		clear(key)
		return configured, nil
	}
	if _, ok := os.LookupEnv("HUFU_KEK"); ok {
		return secret.NewEnvKeyProvider(version, c.Logger)
	}
	return c.localKEKProviderForVersion(version)
}

func (c Config) localKEKProviderForVersion(version uint32) (secret.KeyProvider, error) {
	path := filepath.Join(c.DataDir, localKEKFileNameFor(version))
	if _, err := ensureLocalKEKFile(path, version); err != nil {
		return nil, err
	}
	keys, err := secret.NewFileKeyProvider(path, version)
	if err != nil {
		return nil, err
	}
	// Prove the file can actually serve the authoritative version before the
	// caller opens the database with it.
	key, err := keys.Key(context.Background(), version)
	if err != nil {
		return nil, fmt.Errorf("%w: local key file cannot serve version %d", ErrKEKAuthorityUnavailable, version)
	}
	clear(key)
	return keys, nil
}

// externalKEKSource names the configured external key source for diagnostics.
// It never includes a path or a key value.
func externalKEKSource() string {
	if os.Getenv("HUFU_KEK_FILE") != "" {
		return "HUFU_KEK_FILE"
	}
	if _, ok := os.LookupEnv("HUFU_KEK"); ok {
		return "HUFU_KEK"
	}
	return ""
}

// readRecordedKEKVersion opens the database read-only and reads the authority
// row. A missing database or a missing table means "not rotated yet".
func readRecordedKEKVersion(ctx context.Context, databasePath string) (uint32, bool, error) {
	if _, err := os.Stat(databasePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("runtime: cannot inspect the database file: %w", err)
	}
	db, err := sqlite.OpenExisting(ctx, databasePath, true)
	if err != nil {
		return 0, false, fmt.Errorf("runtime: cannot open the database read-only: %w", err)
	}
	defer db.Close()
	version, found, err := sqlite.ActiveKEKVersion(ctx, db)
	if err != nil {
		// A database created before meta_config existed cannot hold an authority
		// row; treat the schema gap as "never rotated". Any other failure is real.
		if isMissingRelation(err) {
			return 0, false, nil
		}
		return 0, false, err
	}
	return version, found, nil
}

func isMissingRelation(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "no such table") || strings.Contains(message, "no such column")
}

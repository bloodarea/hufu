// `hufud kek rotate` performs the KEK version migration the closure-gap report
// §2.3 asked for: back up first, then re-wrap every envelope row (providers,
// admin TOTP, admin password login) in one transaction, move
// meta_config.kek_active_version, and write an append-only audit row.
//
// The command never guesses key material. It requires the old key to still be
// configured and a new 32-byte key from --new-key-file (or, for development and
// CI only, HUFU_KEK_NEW). A missing new key is an error, never a fallback.
// 注意事项：不得打印 KEK/明文；备份失败或任一重包失败时数据库必须保持原样。
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/runtime"
	"github.com/bloodarea/hufu/internal/secret"
	"github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/spf13/cobra"
)

// newKEKCommand builds the `hufud kek` tree.
func newKEKCommand() *cobra.Command {
	kek := &cobra.Command{
		Use:           "kek",
		Short:         "Manage envelope key-encryption-key versions",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	kek.AddCommand(newKEKRotateCommand())
	return kek
}

func newKEKRotateCommand() *cobra.Command {
	var databasePath, backupPath, newKeyFile, oldKeyFile string
	var targetVersion uint32
	var force bool
	command := &cobra.Command{
		Use:   "rotate",
		Short: "Re-wrap every envelope under a newer KEK version (offline, backup-first)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !force && strings.TrimSpace(backupPath) == "" {
				return operatorErrorf(exitUsage, "--backup is required: rotation refuses to run without a fresh snapshot")
			}
			if targetVersion == 0 {
				return operatorErrorf(exitUsage, "--to-version must be a positive KEK version")
			}
			if strings.TrimSpace(newKeyFile) == "" && os.Getenv("HUFU_KEK_NEW") == "" {
				return operatorErrorf(exitUsage,
					"缺少新版本密钥材料：请先用 --new-key-file 指向一个 32 字节新密钥文件（或仅限开发/CI 设置 HUFU_KEK_NEW），再重启服务")
			}
			return runKEKRotate(cmd.Context(), cmd.OutOrStdout(), kekRotateOptions{
				databasePath: databasePath,
				backupPath:   backupPath,
				newKeyFile:   newKeyFile,
				oldKeyFile:   oldKeyFile,
				target:       targetVersion,
				force:        force,
			})
		},
	}
	command.Flags().StringVar(&databasePath, "database", "", "SQLite database path (default: configured Hufu database)")
	command.Flags().StringVar(&backupPath, "backup", "", "new file to snapshot the database into before rotating")
	command.Flags().StringVar(&newKeyFile, "new-key-file", "", "file holding the new 32-byte raw KEK")
	command.Flags().StringVar(&oldKeyFile, "old-key-file", "", "file holding the current 32-byte raw KEK (default: configured source)")
	command.Flags().Uint32Var(&targetVersion, "to-version", 0, "target KEK version (must be greater than the active version)")
	command.Flags().BoolVar(&force, "force", false, "skip the mandatory snapshot (not recommended)")
	return command
}

type kekRotateOptions struct {
	databasePath string
	backupPath   string
	newKeyFile   string
	oldKeyFile   string
	target       uint32
	force        bool
}

func runKEKRotate(ctx context.Context, out io.Writer, opts kekRotateOptions) error {
	cfg, err := runtime.LoadConfig()
	if err != nil {
		return operatorErrorf(exitUsage, "无法读取配置: %v", err)
	}
	if opts.databasePath != "" {
		cfg.DatabasePath = opts.databasePath
	}
	normalized, err := cfg.NormalizedForOperators()
	if err != nil {
		return operatorErrorf(exitUsage, "配置无效: %v", err)
	}
	path, err := sqlite.DatabasePath(normalized.DatabasePath)
	if err != nil {
		return operatorErrorf(exitUsage, "数据库路径无效: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		return operatorErrorf(exitFailure, "数据库不存在: %v", err)
	}
	// Rotation mutates every envelope; it must never race the daemon.
	lock, err := sqlite.Acquire(ctx, path, sqlite.LockExclusive)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()

	db, err := sqlite.OpenExisting(ctx, path, false)
	if err != nil {
		return operatorErrorf(exitFailure, "无法打开数据库: %v", err)
	}
	defer db.Close()

	active, found, err := sqlite.ActiveKEKVersion(ctx, db)
	if err != nil {
		return operatorErrorf(exitFailure, "无法读取当前 KEK 版本: %v", err)
	}
	if !found {
		active = cfg.KEKVersion
	}
	if opts.target <= active {
		return operatorErrorf(exitUsage, "--to-version 必须大于当前版本 %d", active)
	}

	// Old keys: the operator may point at an explicit file (needed when the
	// configured source has already moved on to the new version), otherwise the
	// configured source stands in and is pinned to the active version.
	oldKeys, err := rotateKeyProvider(ctx, normalized, opts.oldKeyFile, active)
	if err != nil {
		return operatorErrorf(exitFailure, "旧版本密钥不可用: %v", err)
	}
	newKey, err := loadNewKeyMaterial(opts.newKeyFile, opts.target)
	if err != nil {
		return operatorErrorf(exitUsage, "%v", err)
	}
	defer clearBytes(newKey)
	if equalsKey(oldKeys, newKey, ctx, active) {
		return operatorErrorf(exitUsage, "新密钥与当前版本密钥相同：请生成真正的新 32 字节密钥")
	}

	// Snapshot first: an operator who forgets --force always has a rollback point.
	if !opts.force && opts.backupPath != "" {
		if err := sqlite.Backup(ctx, db, opts.backupPath); err != nil {
			if strings.Contains(err.Error(), "already exists") {
				return operatorErrorf(exitTargetExists, "拒绝覆盖既有备份: %v", err)
			}
			return operatorErrorf(exitFailure, "轮换前备份失败: %v", err)
		}
		if _, err := fmt.Fprintf(out, "pre-rotation snapshot: %s\n", opts.backupPath); err != nil {
			return err
		}
	}

	newKeys := &singleVersionKeys{version: opts.target, key: newKey}
	result, err := sqlite.RotateKEK(ctx, db, sqlite.KEKRotation{
		OldKeys:       oldKeys,
		NewKeys:       newKeys,
		TargetVersion: opts.target,
		Now:           time.Now(),
		BatchSize:     32,
	})
	if err != nil {
		switch {
		case errors.Is(err, sqlite.ErrPendingBindings):
			return operatorErrorf(exitPendingBinds,
				"存在未过期且状态为 pending 的设备绑定请求，必须先取消或等待过期后再轮换：%v", err)
		case errors.Is(err, sqlite.ErrKEKVersionUnchanged):
			return operatorErrorf(exitUsage, "目标版本就是当前版本，无需轮换")
		case errors.Is(err, sqlite.ErrNoRotatableRows):
			return operatorErrorf(exitFailure, "没有需要重包的密文行")
		default:
			return operatorErrorf(exitFailure, "轮换失败（数据库已回滚到原状）: %v", err)
		}
	}
	// Counts only: the guard rejects anything that looks like a secret accessor,
	// and a count is the sole fact an operator needs from this step.
	_, err = fmt.Fprintf(out, "KEK rotated v%d -> v%d: providers=%d totp_seals=%d login_seals=%d short_handles=%d\n",
		result.FromVersion, result.ToVersion, result.ProvidersRewrapped,
		result.AdminTOTPRewrapped, result.AdminLoginSealsRewrapped, result.ActiveCredentialsLeftBehind)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "现在请把 HUFU_KEK_VERSION 设为 %d 并配置对应版本的 key，然后重启服务。审计已写入 %s。\n",
		result.ToVersion, sqlite.KEKAuditAction)
	return err
}

// rotateKeyProvider returns a provider for the active version.
func rotateKeyProvider(ctx context.Context, cfg runtime.Config, keyFile string, version uint32) (secret.KeyProvider, error) {
	if keyFile != "" {
		key, err := secret.ReadKeyFile(keyFile, version)
		if err != nil {
			return nil, err
		}
		// The provider owns its own copy: the buffer returned by the reader is
		// wiped here, so handing it over directly would zero the live key.
		owned := append([]byte(nil), key...)
		clearBytes(key)
		return &singleVersionKeys{version: version, key: owned}, nil
	}
	return cfg.KeyProviderForVersion(version)
}

func loadNewKeyMaterial(path string, version uint32) ([]byte, error) {
	if path != "" {
		key, err := secret.ReadKeyFile(path, version)
		if err != nil {
			return nil, fmt.Errorf("无法读取 --new-key-file（必须是恰好 32 字节的原始密钥）: %v", err)
		}
		return key, nil
	}
	// Development/CI only, mirroring the documented HUFU_KEK escape hatch.
	// Production operators use --new-key-file so the new key never enters a
	// process environment or shell history.
	encoded := os.Getenv("HUFU_KEK_NEW")
	if encoded == "" {
		return nil, errors.New("缺少新版本密钥材料：请用 --new-key-file 指定 32 字节密钥文件")
	}
	key, err := decodeEnvKey(encoded)
	if err != nil {
		return nil, err
	}
	return key, nil
}

// decodeEnvKey accepts the same base64 encodings as the HUFU_KEK source and
// rejects anything that is not exactly 32 bytes. The value is never echoed.
func decodeEnvKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil || len(key) != secret.KEKSize {
		clearBytes(key)
		return nil, errors.New("HUFU_KEK_NEW 必须是 base64 编码的 32 字节密钥")
	}
	return key, nil
}

func equalsKey(provider secret.KeyProvider, candidate []byte, ctx context.Context, version uint32) bool {
	existing, err := provider.Key(ctx, version)
	if err != nil {
		return false
	}
	defer clearBytes(existing)
	return secret.SameKeyMaterial(existing, candidate)
}

// singleVersionKeys is a minimal in-memory provider for operator commands. The
// key bytes are wiped when the process exits or when the caller clears them.
type singleVersionKeys struct {
	version uint32
	key     []byte
}

func (k *singleVersionKeys) Key(ctx context.Context, version uint32) ([]byte, error) {
	if k == nil || version != k.version {
		return nil, secret.ErrUnsupportedKeyVersion
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return append([]byte(nil), k.key...), nil
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// desktop_cli_path.go wires the operator's explicit CLI choice into the desktop
// shell: a file dialog, validation, persistence and the resulting lookup used by
// one-click enrollment.
package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/runtime"
)

// readCLIPath returns the stored explicit path, or "" when unset or stale.
func readCLIPath(ctx context.Context, service *runtime.Runtime) string {
	if service == nil || service.DB() == nil {
		return ""
	}
	return readCLIPathSetting(func(key string) (string, error) {
		var value string
		err := service.DB().QueryRowContext(ctx, `SELECT value FROM meta_config WHERE key=?`, key).Scan(&value)
		return value, err
	})
}

// saveCLIPath persists an operator choice after validating it.
func saveCLIPath(ctx context.Context, service *runtime.Runtime, path string) error {
	if err := validateCLIPath(path); err != nil {
		return err
	}
	if service == nil || service.DB() == nil {
		return errors.New("服务不可用，无法保存路径")
	}
	_, err := service.DB().ExecContext(ctx,
		`INSERT INTO meta_config(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`,
		cliPathSetting, path, time.Now().UnixMilli())
	return err
}

// resolveCLI picks the executable for enrollment: the stored choice first, then
// the binary beside this executable, then PATH.
func resolveCLI(ctx context.Context, service *runtime.Runtime) string {
	path, _ := resolveCLIWithSearch(ctx, service)
	return path
}

// resolveCLIWithSearch reports the executable plus the locations examined, so a
// failed enrollment can tell the operator where the desktop already looked
// instead of only saying nothing was found.
func resolveCLIWithSearch(ctx context.Context, service *runtime.Runtime) (string, []string) {
	// An environment override outranks a stored choice: the environment describes
	// how this host was deployed, while the stored value is only a local
	// preference, and a deploy that pins the CLI expects it to win.
	if raw := strings.TrimSpace(os.Getenv(cliPathEnv)); raw != "" {
		return discoverCLI()
	}
	if stored := readCLIPath(ctx, service); stored != "" {
		return stored, nil
	}
	return discoverCLI()
}

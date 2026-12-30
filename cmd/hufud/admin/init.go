// init.go implements `hufud admin init`, the first-admin bootstrap command.
//
// The password is read from a terminal prompt or stdin, never from a flag, so it
// cannot leak through shell history or the process argument list. The TOTP seed
// is printed only with explicit --require-totp, and neither value
// is written to any log.
package admin

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bloodarea/hufu/internal/runtime"
	"github.com/spf13/cobra"
)

// NewInitCommand wires the bootstrap step onto an already-open runtime. The
// caller owns the runtime lifecycle, so this command never shuts it down.
func NewInitCommand(r *runtime.Runtime) *cobra.Command {
	var username string
	var requireTOTP bool
	command := &cobra.Command{
		Use:           "init",
		Short:         "Create the first administrator account (one-time bootstrap)",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if r == nil {
				return errors.New("admin init: runtime is unavailable")
			}
			password, err := readPassword(cmd.InOrStdin(), cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer clear(password)
			create := r.ProvisionPasswordAdmin
			if requireTOTP {
				create = r.ProvisionAdmin
			}
			provision, err := create(cmd.Context(), username, password, time.Now())
			if err != nil {
				if errors.Is(err, runtime.ErrAdminExists) {
					return fmt.Errorf("admin init: %v\n管理账号已存在，未做任何修改。如需更换密码，请在控制台的设置页操作", err)
				}
				return fmt.Errorf("admin init: %w", err)
			}
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(out, "created administrator %q\n", provision.Username); err != nil {
				return err
			}
			if !requireTOTP {
				_, err = fmt.Fprintln(out, "默认只需管理员密码。可在「系统设置 → 登录与安全」开启二步验证。")
				return err
			}
			// The seed is shown once so the operator can add it to an authenticator
			// app. It is deliberately the only secret written to stdout.
			if _, err := fmt.Fprintf(out, "TOTP seed (登记到认证器后立即清除终端记录): %s\n", provision.TOTPSeed); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "登录时使用 6 位动态码（30 秒周期）。密码与种子均未写入日志。\n")
			return err
		},
	}
	command.Flags().StringVar(&username, "username", "admin", "administrator login name")
	command.Flags().BoolVar(&requireTOTP, "require-totp", false, "require an authenticator code from the first login")
	return command
}

// readPassword accepts a terminal-entered password on a single line. Interactive
// echo suppression is the terminal's responsibility; stdin is used so the value
// never appears in the process argument list.
func readPassword(in io.Reader, out io.Writer) ([]byte, error) {
	if _, err := io.WriteString(out, "输入管理员密码（仅本次读取，不记录日志）: "); err != nil {
		return nil, err
	}
	line, err := readLine(in)
	if err != nil {
		return nil, fmt.Errorf("admin init: cannot read password: %w", err)
	}
	if len(line) == 0 {
		return nil, errors.New("admin init: password must not be empty")
	}
	return line, nil
}

// readLine reads one password line with a bounded buffer.
func readLine(in io.Reader) ([]byte, error) {
	const maxPassword = 4096
	buffer := make([]byte, 0, 64)
	one := make([]byte, 1)
	for len(buffer) < maxPassword {
		n, err := in.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			if one[0] != '\r' {
				buffer = append(buffer, one[0])
			}
			continue
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	trimmed := strings.TrimRight(string(buffer), "\r\n")
	return []byte(trimmed), nil
}

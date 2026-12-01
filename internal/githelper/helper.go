// 注意事项：store/erase 不读写任何凭据；错误必须固定脱敏，禁止回显 stdin。
package githelper

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const HelperTimeout = 30 * time.Second

var (
	ErrInvalidRequest = errors.New("githelper: invalid credential request")
	ErrDenied         = errors.New("githelper: short token request denied")
	ErrUnavailable    = errors.New("githelper: short token service unavailable")
	ErrTimeout        = errors.New("githelper: credential request timed out")
	ErrOutput         = errors.New("githelper: credential output failed")
	ErrStore          = errors.New("githelper: credential persistence failed")
	ErrCleanupPending = errors.New("githelper: upstream cleanup and durable recovery failed")
)

// Query contains only Git routing facts. No device ID, action or provider ID is
// accepted from helper input; the server derives authorization independently.
type Query struct {
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Path     string `json:"path"`
}

func (q Query) validate() error {
	if q.Protocol != "https" || len(q.Host) > 255 || len(q.Path) > 2048 || q.Host == "" || q.Path == "" || strings.ContainsAny(q.Host+q.Path, "\r\n\x00\\") {
		return ErrInvalidRequest
	}
	u, err := url.Parse("https://" + q.Host + "/" + q.Path)
	if err != nil || u.User != nil || u.Host != q.Host || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(q.Host, " /\t") {
		return ErrInvalidRequest
	}
	return nil
}
func validToken(token string) bool {
	return token != "" && len(token) <= 64<<10 && strings.IndexFunc(token, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

// ShortToken deliberately redacts incidental JSON/fmt output. The only explicit
// serialization paths are the TLS RPC response and Git credential stdout.
type ShortToken struct {
	Token                  string `json:"-"`
	CredentialID           string
	LocalEnforcementWindow time.Time
	UpstreamExpiresAt      time.Time
}

func (ShortToken) String() string     { return "githelper.ShortToken{credential:[REDACTED]}" }
func (s ShortToken) GoString() string { return s.String() }

type TokenRequester interface {
	RequestToken(context.Context, Query) (ShortToken, error)
}

// Helper never launches another helper or writes files. Timeout may shorten,
// but never extend, Git's 30-second short-token budget.
type Helper struct {
	Requester TokenRequester
	Timeout   time.Duration
	Now       func() time.Time
}

func limitedTimeout(d time.Duration) time.Duration {
	if d <= 0 || d > HelperTimeout {
		return HelperTimeout
	}
	return d
}
func (h *Helper) Run(ctx context.Context, action string, input io.Reader, output io.Writer) error {
	if action == "store" || action == "erase" {
		return nil
	}
	if action != "get" || h == nil || h.Requester == nil || input == nil || output == nil {
		return ErrInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, limitedTimeout(h.Timeout))
	defer cancel()
	q, err := readQuery(input)
	if err != nil {
		return err
	}
	if err = q.validate(); err != nil {
		return err
	}
	token, err := h.Requester.RequestToken(ctx, q)
	if err != nil {
		if ctx.Err() != nil {
			return ErrTimeout
		}
		return ErrDenied
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	if ctx.Err() != nil {
		return ErrTimeout
	}
	if !validToken(token.Token) || !token.LocalEnforcementWindow.After(now()) {
		return ErrDenied
	}
	if _, err := io.WriteString(output, "username=x-access-token\npassword="+token.Token+"\n\n"); err != nil {
		return ErrOutput
	}
	return nil
}
func readQuery(input io.Reader) (Query, error) {
	const maxInput = 64 << 10
	limited := &io.LimitedReader{R: input, N: maxInput + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), maxInput+1)
	q := Query{}
	seen := map[string]bool{}
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return Query{}, ErrInvalidRequest
		}
		switch key {
		case "protocol", "host", "path":
			if seen[key] {
				return Query{}, ErrInvalidRequest
			}
			seen[key] = true
			switch key {
			case "protocol":
				q.Protocol = value
			case "host":
				q.Host = value
			case "path":
				q.Path = value
			}
		}
	}
	if scanner.Err() != nil || limited.N <= 0 {
		return Query{}, ErrInvalidRequest
	}
	return q, nil
}

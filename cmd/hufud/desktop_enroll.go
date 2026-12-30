// desktop_enroll.go lets the desktop console start a local CLI enrollment.
//
// The console already knows the access code, so the operator should not have to
// copy it into a terminal. The desktop process spawns the bundled `hufu` binary
// with `connect <code>` and reports the outcome in the window.
//
// Threat model: this executes a program on the operator's machine, so it is
// deliberately narrow. The only command ever run is `connect`, the arguments are
// produced by the server process rather than the page, and the resolved
// executable must be the sibling `hufu` binary that shipped with this build. A
// page cannot ask for an arbitrary program or extra flags, and the HTTP API
// cannot reach this path at all: it is driven only by a trusted desktop IPC
// message.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// enrollmentTimeout bounds the CLI run so a hung child cannot wedge the window.
const enrollmentTimeout = 90 * time.Second

// errEnrollmentUnavailable reports that this build or host cannot enroll.
var errEnrollmentUnavailable = errors.New("desktop: local enrollment is unavailable")

// enrollmentResult is what the console displays. ApprovalCode carries the
// server-issued one-time approval code, which exists only in the CLI's output:
// the server stores just its HMAC, so it can never be read back from the UI. The
// window must show it, or the operator has to go find a terminal to approve the
// device it just enrolled.
type enrollmentResult struct {
	OK           bool
	Message      string
	ApprovalCode string
}

// enrollViaCLI runs the sibling hufu binary against the supplied access code and
// returns a short, code-free status. The caller must have validated the code.
func enrollViaCLI(ctx context.Context, hufuPath, accessCode, dataDir string) enrollmentResult {
	if hufuPath == "" || accessCode == "" {
		return enrollmentResult{Message: "本机未找到命令行工具，请手动复制接入码"}
	}
	ctx, cancel := context.WithTimeout(ctx, enrollmentTimeout)
	defer cancel()
	// --json is load-bearing: the human output is prose, while the approval code
	// is a field the window can display verbatim and prefill into the approval
	// form. Parsing prose would break on any wording change.
	args := []string{"connect", accessCode, "--json"}
	if dataDir != "" {
		args = append([]string{"--data-dir", dataDir}, args...)
	}
	cmd := exec.CommandContext(ctx, hufuPath, args...)
	// The child must never inherit the server's KEK: it is a client process and
	// has no business holding key material for the service's database.
	cmd.Env = clientEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return enrollmentResult{Message: "接入超时，请在终端手动执行"}
	}
	if err != nil {
		return enrollmentResult{Message: "接入未完成：" + firstLine(out)}
	}
	// The CLI already redacts secrets; the access code itself is never echoed.
	return enrollmentResult{OK: true, Message: firstLine(out), ApprovalCode: approvalCodeFromJSON(out)}
}

// approvalCodeFromJSON extracts the 8-digit approval code from `connect --json`.
// A malformed payload yields "", which the console renders as "read it from the
// CLI" rather than inventing a code that would fail after five wrong tries.
func approvalCodeFromJSON(out []byte) string {
	var payload struct {
		Code string `json:"code"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(string(out))), &payload) != nil {
		return ""
	}
	code := strings.TrimSpace(payload.Code)
	if len(code) != 8 {
		return ""
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return code
}

// clientEnv strips service-only variables before handing the environment to the
// client process.
func clientEnv(base []string) []string {
	drop := map[string]bool{"HUFU_KEK": true, "HUFU_KEK_FILE": true, "HUFU_KEK_VERSION": true, "HUFU_IDENTITY_FILE": true, "HUFU_IDENTITY_PASSPHRASE": true, "HUFU_DATA_DIR": true, "HUFU_DATABASE_PATH": true}
	out := make([]string, 0, len(base))
	for _, kv := range base {
		name, _, ok := strings.Cut(kv, "=")
		if ok && drop[strings.ToUpper(name)] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// firstLine keeps a multi-line child output from flooding the window.
func firstLine(out []byte) string {
	text := strings.TrimSpace(string(out))
	if text == "" {
		return "命令行工具未返回输出"
	}
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		text = text[:idx]
	}
	if len(text) > 240 {
		text = text[:240] + "…"
	}
	return text
}

// locateCLI finds the hufu binary that shipped beside this executable, so the
// desktop never runs a program from an arbitrary path.
// locateCLI resolves an installed CLI through the shared discovery order, so
// this path and the message shown to the operator can never disagree.
func locateCLI() string {
	path, _ := discoverCLI()
	return path
}

// enrollment expects at most one enrollment at a time so repeated clicks cannot
// spawn parallel CLI runs against the same server.
type enrollment struct {
	mu sync.Mutex
}

func (e *enrollment) start(fn func() enrollmentResult) enrollmentResult {
	// The guard must refuse quickly rather than queue: holding the mutex for the
	// whole CLI run would make a second click block up to the enrollment timeout
	// instead of returning the "already running" message it exists to produce.
	if !e.mu.TryLock() {
		return enrollmentResult{Message: "已有接入正在进行，请稍候"}
	}
	defer e.mu.Unlock()
	return fn()
}

// accessCodeShape validates a code before it is handed to the child process. It
// mirrors the wire format rather than duplicating the full codec, and rejecting
// anything else keeps a page from smuggling extra arguments through this path.
func accessCodeShape(code string) bool {
	if len(code) < 12 || len(code) > 512 || !strings.HasPrefix(code, "HU1-") {
		return false
	}
	for _, r := range code {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'A' && r <= 'Z':
		case r == '-':
		default:
			return false
		}
	}
	return true
}

// describeEnrollment renders the result for the console without the code.
func describeEnrollment(result enrollmentResult) string {
	if result.OK {
		return "已在服务端申请接入；请用下面的短码在「设备」页批准"
	}
	return result.Message
}

var _ = fmt.Sprintf

// 注意事项：测试只用临时目录与进程内生成的假指纹，绝不接触真实部署凭据。
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/tunnel"
)

func TestConnectHumanResultShowsOnlyDeviceApprovalCode(t *testing.T) {
	result := connectResult{Server: "example.test:9443", Pin: "sha256:synthetic-pin", Code: "01234567", Status: "pending"}
	display := connectResultText(result)
	if !strings.Contains(display, "已验证服务器身份") ||
		!strings.Contains(display, "8 位设备审批码：01234567") ||
		!strings.Contains(display, "管理台的「设备」") ||
		strings.Count(display, result.Code) != 1 ||
		strings.Contains(display, result.Pin) || strings.Contains(display, result.Server) {
		t.Fatalf("ambiguous CLI output: %q", display)
	}
}

func TestConnectCommandRequiresOneArgument(t *testing.T) {
	deps, _ := testDependencies(t)
	if _, _, err := executeCLI(deps, "", "connect"); err == nil {
		t.Fatal("connect without access code must fail")
	}
}

func TestConnectRejectsBadAccessCodeWithoutTouchingDisk(t *testing.T) {
	deps, _ := testDependencies(t)
	dir := t.TempDir()
	for _, bad := range []string{"not-a-code", "HU1-", "HU1-0000-0000"} {
		_, _, err := executeCLI(deps, "", "--data-dir", dir, "connect", bad)
		if err == nil {
			t.Fatalf("bad access code %q accepted", bad)
		}
	}
	entries, readErr := os.ReadDir(filepath.Join(dir, "trust"))
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatal("failed connect must not write trust records")
	}
}

func TestConnectRefusesPinChangeForKnownServer(t *testing.T) {
	deps, _ := testDependencies(t)
	dir := t.TempDir()
	server := "127.0.0.1:19443"
	first := "sha256:" + strings.Repeat("a", 64)
	if _, _, err := executeCLI(deps, "", "--data-dir", dir, "trust", "add", "--server", server, "--pin", first); err != nil {
		t.Fatal(err)
	}
	code, err := tunnel.EncodeConnectCode(server, "sha256:"+strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = executeCLI(deps, "", "--data-dir", dir, "connect", code)
	if err == nil || !strings.Contains(err.Error(), "不同的服务器指纹") {
		t.Fatal("connect must refuse to silently replace an established pin")
	}
}

// TestConnectWrongPinWritesNoTrust proves the code's fingerprint is verified
// against the live handshake before any local trust record is created.
func TestConnectWrongPinWritesNoTrust(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	server, _ := testPeer(t, device, nil, nil)
	code, err := tunnel.EncodeConnectCode(server, "sha256:"+strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = executeCLI(deps, "", "--data-dir", dir, "connect", code)
	if err == nil || !strings.Contains(err.Error(), "SPKI 指纹") {
		t.Fatal("connect must abort on a fingerprint mismatch")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "trust")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("a failed fingerprint check must not persist trust")
	}
}

// TestConnectOneCommandTrustAndBind covers the whole single-command flow: the
// code supplies endpoint and pin, connect binds, and only the short approval
// code is printed for the human decision. It also proves the pin survives for
// later commands.
func TestConnectOneCommandTrustAndBind(t *testing.T) {
	deps, device := testDependencies(t)
	dir := t.TempDir()
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	server, pin := testPeer(t, device, func(request protocol.ControlFrame) protocol.ControlFrame {
		response := protocol.ControlFrame{ID: request.ID, Method: request.Method}
		var phase struct {
			Phase string `json:"phase"`
		}
		_ = json.Unmarshal(request.Payload, &phase)
		if request.Method != "BindRequest" {
			response.Error = protocol.ErrPermissionDenied
			return response
		}
		if phase.Phase == "challenge" {
			response.Payload, _ = json.Marshal(struct {
				Challenge []byte `json:"challenge"`
			}{nonce})
			return response
		}
		var payload bind.Payload
		fingerprint, _ := device.Fingerprint()
		publicKey, _ := device.Public().(ed25519.PublicKey)
		if err := json.Unmarshal(request.Payload, &payload); err != nil ||
			payload.Fingerprint != fingerprint ||
			!bytes.Equal(payload.PubkeyEd25519, publicKey) ||
			!ed25519.Verify(publicKey, nonce, payload.Signature) {
			response.Error = protocol.ErrPermissionDenied
			return response
		}
		response.Payload = json.RawMessage(`{"code":"01234567"}`)
		return response
	}, nil)
	code, err := tunnel.EncodeConnectCode(server, pin)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := executeCLI(deps, "", "--data-dir", dir, "connect", code, "--json")
	if err != nil {
		t.Fatalf("single-command connect failed: %v", err)
	}
	var result connectResult
	if err = json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal("connect --json must emit structured output")
	}
	if result.Code != "01234567" || result.Status != "pending" || result.Server != server || result.Pin != pin {
		t.Fatal("connect result is incomplete")
	}
	if _, err = os.Stat(filepath.Join(dir, "trust")); err != nil {
		t.Fatal("connect must persist the verified pin")
	}
	status, _, err := executeCLI(deps, "", "--data-dir", dir, "--server", server, "status", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var report statusReport
	if err = json.Unmarshal([]byte(status), &report); err != nil || !report.Trusted {
		t.Fatal("connect must leave the server trusted for later commands")
	}
}

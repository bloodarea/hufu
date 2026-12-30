//go:build windows && !nogui && hufu_desktop_release

// Desktop port recovery tests cover conflict detection, confirmation and listener changes.
package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestPortConflictAddressAndCandidates(t *testing.T) {
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 48443}
	e := fmt.Errorf("bind: %w", &net.OpError{Op: "listen", Net: "tcp", Addr: addr, Err: windows.WSAEADDRINUSE})
	if got := portConflictAddress(e); got != addr {
		t.Fatalf("address %v", got)
	}
	if portConflictAddress(windows.WSAEADDRINUSE) != nil {
		t.Fatal("bare error cannot identify listener")
	}
	rows := []tcpOwner{
		{net.ParseIP("127.0.0.1"), 48443, 101},
		{net.ParseIP("0.0.0.0"), 48443, 101},
		{net.ParseIP("127.0.0.2"), 48443, 102},
		{net.ParseIP("::"), 48443, 103},
		{net.ParseIP("127.0.0.1"), 49443, 104},
	}
	if got := candidateOwners(addr, rows); len(got) != 1 || got[0] != 101 {
		t.Fatalf("candidates %v", got)
	}
	if _, err := openVerifiedProcess(windows.GetCurrentProcessId()); err == nil {
		t.Fatal("self must never be terminable")
	}
	if _, err := openVerifiedProcess(4); err == nil {
		t.Fatal("system must never be terminable")
	}
}

// The only process this regression may ever stop is the isolated child of this
// test binary, listening on its own ephemeral loopback socket.
func TestPortRecoveryListenerChild(t *testing.T) {
	if os.Getenv("HUFU_PORT_RECOVERY_TEST_CHILD") != "1" {
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println(ln.Addr().String())
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	ln.Close()
	fmt.Println("released")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func TestPortRecoveryRealFixture(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestPortRecoveryListenerChild$")
	cmd.Env = append(os.Environ(), "HUFU_PORT_RECOVERY_TEST_CHILD=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr, err := net.ResolveTCPAddr("tcp4", strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the actual Windows bind error produced by the fixture, not
	// just a synthetic net.OpError.
	unexpected, bindErr := net.ListenTCP("tcp4", addr)
	if unexpected != nil {
		unexpected.Close()
		t.Fatal("second listener unexpectedly bound occupied port")
	}
	if got := portConflictAddress(bindErr); got == nil || got.Port != addr.Port {
		t.Fatalf("real conflict address %v, error %v", got, bindErr)
	}
	pids, err := listenerOwners(addr)
	if err != nil || len(pids) != 1 || pids[0] != uint32(cmd.Process.Pid) {
		t.Fatalf("unexpected real listener PID %v: %v", pids, err)
	}
	declined := false
	if recoverDesktopPort(context.Background(), addr, func(message string, question bool) bool {
		if !question || !strings.Contains(message, fmt.Sprintf("PID %d", cmd.Process.Pid)) || !strings.Contains(message, fmt.Sprint(addr.Port)) {
			t.Fatalf("unexpected confirmation: %v %s", question, message)
		}
		declined = true
		return false
	}) || !declined {
		t.Fatal("No must preserve fixture process")
	}
	pids, err = listenerOwners(addr)
	if err != nil || len(pids) != 1 || pids[0] != uint32(cmd.Process.Pid) {
		t.Fatalf("No changed listener: %v %v", pids, err)
	}
	// The mock confirmation is affirmative only after independently checking
	// that the displayed PID is our exact disposable fixture.
	confirmed := false
	if !recoverDesktopPort(context.Background(), addr, func(message string, question bool) bool {
		if !question || !strings.Contains(message, fmt.Sprintf("PID %d", cmd.Process.Pid)) {
			t.Fatalf("unexpected confirmation: %v %s", question, message)
		}
		confirmed = true
		return true
	}) || !confirmed {
		t.Fatal("confirmed fixture port did not release")
	}
	ln, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		t.Fatalf("port was not released: %v", err)
	}
	ln.Close()
}

func TestPortRecoveryListenerChangesDuringConfirmation(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestPortRecoveryListenerChild$")
	cmd.Env = append(os.Environ(), "HUFU_PORT_RECOVERY_TEST_CHILD=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr, err := net.ResolveTCPAddr("tcp4", strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	confirmed := false
	if recoverDesktopPort(context.Background(), addr, func(message string, question bool) bool {
		if !question {
			return false
		}
		if !strings.Contains(message, fmt.Sprintf("PID %d", cmd.Process.Pid)) {
			t.Fatal("unexpected PID")
		}
		confirmed = true
		_, _ = stdin.Write([]byte("\n"))
		line, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "released" {
			t.Fatalf("fixture failed release: %q %v", line, err)
		}
		time.Sleep(50 * time.Millisecond)
		return true
	}) || !confirmed {
		t.Fatal("must abandon stale confirmation")
	}
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatal("fixture terminated despite stale confirmation", err)
	}
	defer windows.CloseHandle(process)
	result, err := windows.WaitForSingleObject(process, 0)
	if err != nil || result != 258 {
		t.Fatal("fixture no longer running")
	}
}

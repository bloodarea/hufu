//go:build windows && !nogui && hufu_desktop_release

// Desktop port recovery identifies conflicting listeners and offers to clear them.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"github.com/bloodarea/hufu/internal/runtime"
	"golang.org/x/sys/windows"
)

var errPortRecoveryHandled = errors.New("desktop port conflict decision handled")

var extendedTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")
var isProcessCritical = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessCritical")

type tcpOwner struct {
	ip   net.IP
	port int
	pid  uint32
}

// Read owner-PID TCP listeners directly from Windows; never parse localized
// netstat/tasklist strings or execute a shell command based on an error.
func tcpListeners(family uintptr) ([]tcpOwner, error) {
	if err := extendedTCPTable.Find(); err != nil {
		return nil, err
	}
	var sz uint32
	const ownerPIDListener = 3
	for tries := 0; tries < 3; tries++ {
		if sz < 4 {
			r, _, _ := extendedTCPTable.Call(0, uintptr(unsafe.Pointer(&sz)), 0, family, ownerPIDListener, 0)
			if r != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r != 0 {
				return nil, fmt.Errorf("TCP listener enumeration: %d", r)
			}
		}
		if sz < 4 || sz > 64<<20 {
			return nil, errors.New("TCP listener table size invalid")
		}
		data := make([]byte, sz)
		r, _, _ := extendedTCPTable.Call(uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&sz)), 0, family, ownerPIDListener, 0)
		if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if r != 0 {
			return nil, fmt.Errorf("TCP listener enumeration: %d", r)
		}
		if sz < 4 || int(sz) > len(data) {
			return nil, errors.New("TCP listener table truncated")
		}
		rows := binary.LittleEndian.Uint32(data[:4])
		size := 24
		if family == windows.AF_INET6 {
			size = 56
		}
		if uint64(rows)*uint64(size) > uint64(sz-4) {
			return nil, errors.New("TCP listener rows invalid")
		}
		out := make([]tcpOwner, 0, rows)
		for i := 0; i < int(rows); i++ {
			row := data[4+i*size : 4+(i+1)*size]
			if family == windows.AF_INET {
				if binary.LittleEndian.Uint32(row[0:4]) != 2 {
					continue
				}
				out = append(out, tcpOwner{net.IPv4(row[4], row[5], row[6], row[7]), int(binary.BigEndian.Uint16(row[8:10])), binary.LittleEndian.Uint32(row[20:24])})
			} else {
				if binary.LittleEndian.Uint32(row[48:52]) != 2 {
					continue
				}
				out = append(out, tcpOwner{append(net.IP(nil), row[:16]...), int(binary.BigEndian.Uint16(row[20:22])), binary.LittleEndian.Uint32(row[52:56])})
			}
		}
		return out, nil
	}
	return nil, errors.New("TCP listener table changed repeatedly")
}

// Do not blame a different interface or family. A wildcard v6 listener may be
// v6-only or dual-stack; it is not sufficient proof for killing on a v4 bind.
// An unspecified-family bind is ambiguous when several candidate PIDs exist.
func candidateOwners(addr *net.TCPAddr, rows []tcpOwner) []uint32 {
	found := make(map[uint32]bool)
	for _, row := range rows {
		if row.port != addr.Port {
			continue
		}
		if addr.IP == nil || len(addr.IP) == 0 {
			found[row.pid] = true
			continue
		}
		if addr.IP.To4() != nil {
			if row.ip.To4() == nil {
				continue
			}
		} else if row.ip.To4() != nil {
			if !addr.IP.IsUnspecified() {
				continue
			}
			// :: may reserve IPv4 too when the socket is dual-stack.
			found[row.pid] = true
			continue
		}
		if addr.IP.IsUnspecified() || row.ip.IsUnspecified() || addr.IP.Equal(row.ip) {
			found[row.pid] = true
		}
	}
	pids := make([]uint32, 0, len(found))
	for pid := range found {
		pids = append(pids, pid)
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	return pids
}

func listenerOwners(addr *net.TCPAddr) ([]uint32, error) {
	v4, err := tcpListeners(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	v6, err := tcpListeners(windows.AF_INET6)
	if err != nil {
		return nil, err
	}
	return candidateOwners(addr, append(v4, v6...)), nil
}

func portConflictAddress(err error) *net.TCPAddr {
	if !errors.Is(err, windows.WSAEADDRINUSE) {
		return nil
	}
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "listen" {
		return nil
	}
	addr, ok := op.Addr.(*net.TCPAddr)
	if !ok || addr.Port <= 0 || addr.Port > 65535 || addr.Zone != "" {
		return nil
	}
	return addr
}

type processIdentity struct {
	handle  windows.Handle
	pid     uint32
	image   string
	created windows.Filetime
}

func readProcessImage(h windows.Handle) (string, error) {
	b := make([]uint16, 32768)
	n := uint32(len(b))
	if err := windows.QueryFullProcessImageName(h, 0, &b[0], &n); err != nil || n == 0 {
		return "", errors.New("process image unavailable")
	}
	return windows.UTF16ToString(b[:n]), nil
}

func processCreated(h windows.Handle) (windows.Filetime, error) {
	var created, exit, kernel, user windows.Filetime
	err := windows.GetProcessTimes(h, &created, &exit, &kernel, &user)
	return created, err
}

func processDescription(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Sprintf("PID %d", pid)
	}
	defer windows.CloseHandle(h)
	image, err := readProcessImage(h)
	if err != nil {
		return fmt.Sprintf("PID %d", pid)
	}
	return fmt.Sprintf("%s (PID %d)", filepath.Base(image), pid)
}

func validateProcess(h windows.Handle, pid uint32) (string, windows.Filetime, error) {
	fail := func() (string, windows.Filetime, error) {
		return "", windows.Filetime{}, errors.New("process is protected or cannot be verified")
	}
	if pid <= 4 || pid == windows.GetCurrentProcessId() {
		return fail()
	}
	id, err := windows.GetProcessId(h)
	if err != nil || id != pid {
		return fail()
	}
	status, err := windows.WaitForSingleObject(h, 0)
	if err != nil || status != 258 {
		return fail()
	} // WAIT_TIMEOUT: still alive
	var ownSession, targetSession uint32
	if windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &ownSession) != nil ||
		windows.ProcessIdToSessionId(pid, &targetSession) != nil || ownSession == 0 || ownSession != targetSession {
		return fail()
	}
	own, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fail()
	}
	defer own.Close()
	var target windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &target) != nil {
		return fail()
	}
	defer target.Close()
	ourUser, err := own.GetTokenUser()
	if err != nil {
		return fail()
	}
	theirUser, err := target.GetTokenUser()
	if err != nil || !ourUser.User.Sid.Equals(theirUser.User.Sid) {
		return fail()
	}
	image, err := readProcessImage(h)
	if err != nil || !filepath.IsAbs(image) {
		return fail()
	}
	winDir, err := windows.GetWindowsDirectory()
	if err != nil {
		return fail()
	}
	// Windows executables may include essential shell/security components.
	p := strings.ToLower(filepath.Clean(image))
	root := strings.ToLower(filepath.Clean(winDir))
	if p == root || strings.HasPrefix(p, root+string(filepath.Separator)) {
		return fail()
	}
	if isProcessCritical.Find() != nil {
		return fail()
	}
	var critical int32
	ok, _, _ := isProcessCritical.Call(uintptr(h), uintptr(unsafe.Pointer(&critical)))
	if ok == 0 || critical != 0 {
		return fail()
	}
	created, err := processCreated(h)
	if err != nil {
		return fail()
	}
	return image, created, nil
}

func openVerifiedProcess(pid uint32) (*processIdentity, error) {
	if pid <= 4 || pid == windows.GetCurrentProcessId() {
		return nil, errors.New("protected process")
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil, err
	}
	image, created, err := validateProcess(h, pid)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &processIdentity{h, pid, image, created}, nil
}

func (p *processIdentity) stillOwnsPort(addr *net.TCPAddr) bool {
	// Held process handle prevents PID reuse between confirmation and action.
	// Check image, creation time, elevated/system status and listener ownership
	// again immediately before stopping it.
	image, created, err := validateProcess(p.handle, p.pid)
	if err != nil || image != p.image || created != p.created {
		return false
	}
	pids, err := listenerOwners(addr)
	return err == nil && len(pids) == 1 && pids[0] == p.pid
}

type portRecoveryDialog func(message string, question bool) bool

func nativePortRecoveryDialog(message string, question bool) bool {
	flags := uint32(windows.MB_OK | windows.MB_ICONWARNING | windows.MB_SETFOREGROUND)
	if question {
		flags = windows.MB_YESNO | windows.MB_DEFBUTTON2 | windows.MB_ICONWARNING | windows.MB_SETFOREGROUND
	}
	answer, err := windows.MessageBox(0, windows.StringToUTF16Ptr(message), windows.StringToUTF16Ptr("Hufu"), flags)
	return err == nil && answer == 6 // IDYES
}

func recoverDesktopPort(ctx context.Context, addr *net.TCPAddr, dialog portRecoveryDialog) bool {
	pids, err := listenerOwners(addr)
	if err != nil || len(pids) != 1 {
		descriptions := make([]string, 0, len(pids))
		for _, pid := range pids {
			descriptions = append(descriptions, processDescription(pid))
		}
		dialog(fmt.Sprintf("\u672c\u5730\u7aef\u53e3 %d \u88ab\u5360\u7528\u3002\r\n%s\r\n\u65e0\u6cd5\u5b89\u5168\u786e\u8ba4\u552f\u4e00\u5360\u7528\u8fdb\u7a0b\uff0c\u672a\u7ed3\u675f\u4efb\u4f55\u7a0b\u5e8f\u3002", addr.Port, strings.Join(descriptions, "\r\n")), false)
		return false
	}
	p, err := openVerifiedProcess(pids[0])
	if err != nil {
		dialog(fmt.Sprintf("\u672c\u5730\u7aef\u53e3 %d \u88ab %s \u5360\u7528\u3002\r\n\u8be5\u8fdb\u7a0b\u53d7\u4fdd\u62a4\u6216\u65e0\u6cd5\u5b89\u5168\u9a8c\u8bc1\uff0c\u672a\u7ed3\u675f\u8fdb\u7a0b\u3002", addr.Port, processDescription(pids[0])), false)
		return false
	}
	defer windows.CloseHandle(p.handle)
	if !p.stillOwnsPort(addr) {
		return false
	}
	message := fmt.Sprintf("\u672c\u5730\u7aef\u53e3 %d \u88ab %s (PID %d) \u5360\u7528\u3002\r\n\r\n\u662f\u5426\u7ed3\u675f\u8be5\u8fdb\u7a0b\u5e76\u91cd\u8bd5\uff1f\r\n\u7ed3\u675f\u8fdb\u7a0b\u53ef\u80fd\u4e22\u5931\u672a\u4fdd\u5b58\u7684\u5de5\u4f5c\u3002\r\n\u201c\u5426\u201d\u4fdd\u7559\u539f\u8fdb\u7a0b\u5e76\u53d6\u6d88\u672c\u6b21\u542f\u52a8\u3002", addr.Port, filepath.Base(p.image), p.pid)
	if !dialog(message, true) {
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	if !p.stillOwnsPort(addr) || windows.TerminateProcess(p.handle, 1) != nil {
		dialog("\u5360\u7528\u8fdb\u7a0b\u5df2\u53d8\u5316\u6216\u65e0\u6cd5\u7ed3\u675f\uff0c\u672a\u91cd\u8bd5\u542f\u52a8\u3002", false)
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		status, err := windows.WaitForSingleObject(p.handle, 100)
		if err == nil && status == 0 {
			owners, err := listenerOwners(addr)
			if err == nil && len(owners) == 0 {
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
	dialog("\u7aef\u53e3\u672a\u5728\u89c4\u5b9a\u65f6\u95f4\u5185\u91ca\u653e\u3002\u8bf7\u68c0\u67e5\u540e\u91cd\u65b0\u542f\u52a8\u3002", false)
	return false
}

func startDesktopServiceWithPortRecovery(ctx context.Context, cfg runtime.Config) (*runtime.DesktopService, error) {
	for attempt := 0; ; attempt++ {
		service, err := runtime.StartDesktopService(ctx, cfg)
		addr := portConflictAddress(err)
		if err == nil || addr == nil || attempt >= 2 || desktopBackgroundRequested() || !desktopServeLaunch(os.Args[1:]) {
			return service, err
		}
		if !recoverDesktopPort(ctx, addr, nativePortRecoveryDialog) {
			return nil, errors.Join(err, errPortRecoveryHandled)
		}
	}
}

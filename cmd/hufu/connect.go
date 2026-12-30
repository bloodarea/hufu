// connect.go 实现单命令接入：解析带外接入码 → 固定 SPKI 指纹 → 设备绑定。
// 红线：指纹必须先自验通过再落盘；握手失败绝不写入信任记录，也不静默降级校验。
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"time"

	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/tunnel"
	"github.com/spf13/cobra"
)

// codePinStorage is an in-memory pin set used only for the duration of one
// handshake. It lets connect prove the code's fingerprint before persisting it.
type codePinStorage struct{ pins tunnel.PinSet }

func (s codePinStorage) LoadPins(context.Context, string) (tunnel.PinSet, error) {
	return s.pins, nil
}

func (s codePinStorage) StorePins(context.Context, string, tunnel.PinSet) error { return nil }

type connectResult struct {
	Server      string `json:"server"`
	Pin         string `json:"spki_pin"`
	Code        string `json:"code"`
	Status      string `json:"status"`
	Instruction string `json:"instruction"`
}

func newConnectCommand(cfg *clientConfig) *cobra.Command {
	var asJSON bool
	command := &cobra.Command{
		Use:   "connect <access-code>",
		Short: "Trust and enroll this client with one out-of-band access code",
		Long: "Adds the server SPKI pin carried by the access code, then requests device\n" +
			"enrollment. The access code must be copied out of band from the server's\n" +
			"local display; it is the only trust source. Approval stays manual.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			code, err := tunnel.ParseConnectCode(args[0])
			if err != nil {
				return connectCodeError(err)
			}
			ctx, cancel := cfg.controlContext(cmd.Context())
			defer cancel()
			result, err := runConnect(ctx, cfg, code)
			if err != nil {
				return err
			}
			if asJSON {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
			}
			_, err = fmt.Fprint(cmd.OutOrStdout(), connectResultText(result))
			return err
		},
	}
	command.Flags().BoolVar(&asJSON, "json", false, "emit the access result as JSON")
	return command
}

// The normal terminal flow only needs the short code; automation can still
// use --json for the server and its validated fingerprint.
func connectResultText(result connectResult) string {
	return fmt.Sprintf("已验证服务器身份，设备申请已发送。\n8 位设备审批码：%s\n下一步：回到虎符管理台的「设备」，核对设备名称并填写上面的 8 位数字。\n", result.Code)
}

// connectCodeError keeps diagnostics free of the submitted code value.
func connectCodeError(err error) error {
	switch {
	case errors.Is(err, tunnel.ErrConnectCodeChecksum):
		return errors.New("接入码校验失败：疑似抄错字符，请逐字核对后重试")
	case errors.Is(err, tunnel.ErrInvalidServer):
		return errors.New("接入码中的地址无效（需要 IP 或主机名 + 端口）")
	default:
		return errors.New("接入码无效：请从服务端本地界面重新抄录完整接入码")
	}
}

// runConnect performs the whole enrollment in the fixed order trust → bind.
func runConnect(ctx context.Context, cfg *clientConfig, code tunnel.ConnectCode) (connectResult, error) {
	device, err := cfg.loadDevice(true)
	if err != nil {
		return connectResult{}, err
	}
	existing, err := existingPins(ctx, cfg, code.Server)
	switch {
	case err == nil && existing.Primary != code.Pin:
		// A different pin already has authority: never rotate silently.
		return connectResult{}, errors.New("本地已固定了不同的服务器指纹，接入码可能已被伪造或服务器已更换证书；如确属轮换，请显式执行 hufu trust add")
	case err != nil && !errors.Is(err, tunnel.ErrNoPins):
		return connectResult{}, errors.New("无法读取本地信任记录")
	}
	conn, err := dialWithCode(ctx, cfg, code, device)
	if err != nil {
		return connectResult{}, err
	}
	defer conn.Close()
	if err = persistPin(ctx, cfg, code); err != nil {
		return connectResult{}, err
	}
	session, err := tunnel.NewClientSession(conn, tunnel.SessionOptions{})
	if err != nil {
		return connectResult{}, errors.New("无法建立 Hufu 隧道会话（TLS 校验已通过，但会话协商失败）")
	}
	defer session.Close()
	binding, err := requestBindCode(ctx, session, device)
	if err != nil {
		return connectResult{}, err
	}
	return connectResult{
		Server: code.Server, Pin: code.Pin, Code: binding,
		Status:      "pending",
		Instruction: "请在服务端桌面端批准该设备（或执行 hufud admin device approve " + binding + "）",
	}, nil
}

func existingPins(ctx context.Context, cfg *clientConfig, server string) (tunnel.PinSet, error) {
	root, err := clientDataDir(cfg.dataDir)
	if err != nil {
		return tunnel.PinSet{}, err
	}
	store := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: trustDirectory(root)})
	return store.Pins(ctx, server)
}

// trustDirectory is the single client-side pin location shared with trust add.
func trustDirectory(root string) string { return filepath.Join(root, "trust") }

func persistPin(ctx context.Context, cfg *clientConfig, code tunnel.ConnectCode) error {
	root, err := clientDataDir(cfg.dataDir)
	if err != nil {
		return err
	}
	store := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: trustDirectory(root)})
	if err = store.Add(ctx, code.Server, code.Pin); err != nil {
		return errors.New("无法写入本地信任记录")
	}
	return nil
}

// dialWithCode verifies the code's pin against the live handshake before any
// trust is written, and turns a hostname-only failure into explicit guidance.
func dialWithCode(ctx context.Context, cfg *clientConfig, code tunnel.ConnectCode, device *identity.Device) (*tls.Conn, error) {
	if cfg.server != "" && cfg.server != code.Server {
		return nil, errors.New("--server/HUFU_SERVER 与接入码中的地址不一致；请只使用接入码，或移除该环境变量")
	}
	memory := tunnel.NewTrustStore(codePinStorage{pins: tunnel.PinSet{Primary: code.Pin}})
	tlsConfig, err := tunnel.ClientTLSConfig(ctx, code.Server, device, memory, tunnel.ClientOptions{SPKIPinOnly: cfg.pinOnly})
	if err != nil {
		return nil, errors.New("无法准备 TLS 客户端配置")
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.DialContext(ctx, "tcp", code.Server)
	if err != nil {
		return nil, fmt.Errorf("无法连接 %s（网络不可达或被防火墙拦截）", code.Server)
	}
	conn := tls.Client(raw, tlsConfig)
	if err = conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, handshakeError(err, code.Server, cfg.pinOnly)
	}
	return conn, nil
}

// handshakeError maps TLS causes to actionable, secret-free messages. It never
// retries with a weaker mode on its own.
func handshakeError(err error, server string, pinOnly bool) error {
	host, _, _ := net.SplitHostPort(server)
	switch {
	case errors.Is(err, tunnel.ErrPinMismatch):
		return errors.New("服务器 SPKI 指纹与接入码不一致：已中止，信任记录未写入（可能连接到冒充服务器）")
	case errors.Is(err, tunnel.ErrServerCertificate):
		if pinOnly {
			return errors.New("服务器证书不符合 Hufu 隧道要求（有效期、用途或算法不安全）")
		}
		if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
			return errors.New("指纹已校验通过，但服务器证书未包含该地址的 SAN；确认该接入码可信后，显式加 --spki-pin-only 重试")
		}
		return errors.New("服务器证书与地址不匹配：已中止，未写入信任记录")
	default:
		return errors.New("TLS 握手失败：已中止，未写入信任记录")
	}
}

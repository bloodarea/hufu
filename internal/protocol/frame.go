// 注意事项：先检查长度再分配内存；错误只返回固定代码，不回显协议载荷。
package protocol

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"unicode/utf8"
)

const (
	Version         byte = 1
	ALPN                 = "hufu/1"
	MaxControlFrame      = 1 << 20
	MaxProxyHeader       = 64 << 10
)

type StreamType byte

const (
	ControlStream StreamType = 0x01
	ProxyStream   StreamType = 0x02
)

type ErrorCode string

const (
	ErrInvalidFrame       ErrorCode = "INVALID_FRAME"
	ErrUnsupportedVersion ErrorCode = "UNSUPPORTED_VERSION"
	ErrUnknownStreamType  ErrorCode = "UNKNOWN_STREAM_TYPE"
	ErrFrameTooLarge      ErrorCode = "FRAME_TOO_LARGE"
	ErrUnauthenticated    ErrorCode = "UNAUTHENTICATED"
	ErrPermissionDenied   ErrorCode = "PERMISSION_DENIED"
	ErrGlobalKillSwitch   ErrorCode = "GLOBAL_KILL_SWITCH"
	ErrDeviceInactive     ErrorCode = "DEVICE_INACTIVE"
	ErrProviderInactive   ErrorCode = "PROVIDER_INACTIVE"
	ErrInvalidResource    ErrorCode = "INVALID_RESOURCE"
	ErrNoMatchingPolicy   ErrorCode = "NO_MATCHING_POLICY"
	ErrInvalidPolicy      ErrorCode = "INVALID_POLICY"
	ErrAmbiguousPolicy    ErrorCode = "AMBIGUOUS_POLICY"
	ErrSourceError        ErrorCode = "SOURCE_ERROR"
	ErrResourceExhausted  ErrorCode = "RESOURCE_EXHAUSTED"
	ErrDeadlineExceeded   ErrorCode = "DEADLINE_EXCEEDED"
	ErrInternal           ErrorCode = "INTERNAL"
)

func (e ErrorCode) Error() string { return string(e) }

// Failed defaults to deny: unknown nonempty remote codes are failures too.
func (e ErrorCode) Failed() bool { return e != "" }

// ControlFrame is an RPC envelope; Payload remains opaque to the transport.
type ControlFrame struct {
	ID      string          `json:"id"`
	Method  string          `json:"method"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   ErrorCode       `json:"error,omitempty"`
}

type ProxyRequest struct {
	ProviderID     string              `json:"provider_id"`
	Method         string              `json:"method"`
	NormalizedPath string              `json:"normalized_path"`
	Headers        map[string][]string `json:"headers,omitempty"`
}
type ProxyResponse struct {
	StatusCode int                 `json:"status_code"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Error      ErrorCode           `json:"error,omitempty"`
}

func validType(t StreamType) bool { return t == ControlStream || t == ProxyStream }
func WriteStreamHeader(w io.Writer, t StreamType) error {
	if !validType(t) {
		return ErrUnknownStreamType
	}
	return writeFull(w, []byte{Version, byte(t)})
}
func ReadStreamHeader(r io.Reader) (StreamType, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, err
	}
	if h[0] != Version {
		return 0, ErrUnsupportedVersion
	}
	t := StreamType(h[1])
	if !validType(t) {
		return 0, ErrUnknownStreamType
	}
	return t, nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
func writeJSON(w io.Writer, v any, limit int) error {
	data, err := json.Marshal(v)
	if err != nil {
		return ErrInvalidFrame
	}
	if len(data) > limit {
		return ErrFrameTooLarge
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(data)))
	if err = writeFull(w, h[:]); err != nil {
		return err
	}
	return writeFull(w, data)
}
func readJSON(r io.Reader, v any, limit int) error {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > uint32(limit) {
		return ErrFrameTooLarge
	}
	if n == 0 {
		return ErrInvalidFrame
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	if !utf8.Valid(data) || json.Unmarshal(data, v) != nil {
		return ErrInvalidFrame
	}
	return nil
}
func WriteControlFrame(w io.Writer, f ControlFrame) error {
	if f.ID == "" || f.Method == "" {
		return ErrInvalidFrame
	}
	return writeJSON(w, f, MaxControlFrame)
}
func ReadControlFrame(r io.Reader) (ControlFrame, error) {
	var f ControlFrame
	err := readJSON(r, &f, MaxControlFrame)
	if err == nil && (f.ID == "" || f.Method == "") {
		err = ErrInvalidFrame
	}
	return f, err
}
func WriteProxyRequest(w io.Writer, h ProxyRequest) error {
	if h.ProviderID == "" || h.Method == "" || h.NormalizedPath == "" {
		return ErrInvalidFrame
	}
	return writeJSON(w, h, MaxProxyHeader)
}
func ReadProxyRequest(r io.Reader) (ProxyRequest, error) {
	var h ProxyRequest
	err := readJSON(r, &h, MaxProxyHeader)
	if err == nil && (h.ProviderID == "" || h.Method == "" || h.NormalizedPath == "") {
		err = ErrInvalidFrame
	}
	return h, err
}
func WriteProxyResponse(w io.Writer, h ProxyResponse) error {
	if h.StatusCode < 100 || h.StatusCode > 599 {
		return ErrInvalidFrame
	}
	return writeJSON(w, h, MaxProxyHeader)
}
func ReadProxyResponse(r io.Reader) (ProxyResponse, error) {
	var h ProxyResponse
	err := readJSON(r, &h, MaxProxyHeader)
	if err == nil && (h.StatusCode < 100 || h.StatusCode > 599) {
		err = ErrInvalidFrame
	}
	return h, err
}

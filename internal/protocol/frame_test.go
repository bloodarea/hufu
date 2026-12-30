// 注意事项：测试只使用内存载荷；边界长度必须在分配正文前拒绝。
package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestStreamHeaderContract(t *testing.T) {
	for _, typ := range []StreamType{ControlStream, ProxyStream} {
		var b bytes.Buffer
		if err := WriteStreamHeader(&b, typ); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b.Bytes(), []byte{1, byte(typ)}) {
			t.Fatal("wire preface changed")
		}
		got, err := ReadStreamHeader(&b)
		if err != nil || got != typ {
			t.Fatalf("%v %v", got, err)
		}
	}
	for _, tc := range []struct {
		wire []byte
		want error
	}{{[]byte{2, 1}, ErrUnsupportedVersion}, {[]byte{1, 3}, ErrUnknownStreamType}, {[]byte{1}, io.ErrUnexpectedEOF}} {
		_, err := ReadStreamHeader(bytes.NewReader(tc.wire))
		if !errors.Is(err, tc.want) {
			t.Fatalf("got %v want %v", err, tc.want)
		}
	}
	if !errors.Is(WriteStreamHeader(io.Discard, 3), ErrUnknownStreamType) {
		t.Fatal("unknown type accepted")
	}
}
func TestControlFrameRoundTrip(t *testing.T) {
	f := ControlFrame{ID: "1", Method: "Ping", Payload: json.RawMessage(`{"echo":"ok"}`)}
	var b bytes.Buffer
	for range 2 {
		if err := WriteControlFrame(&b, f); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		got, err := ReadControlFrame(&b)
		if err != nil || got.ID != f.ID || got.Method != f.Method || !bytes.Equal(got.Payload, f.Payload) {
			t.Fatalf("roundtrip: %+v %v", got, err)
		}
	}
}
func TestControlFrameLimitAndMalformed(t *testing.T) {
	f := ControlFrame{ID: "1", Method: "Ping", Payload: json.RawMessage(`""`)}
	base, _ := json.Marshal(f)
	f.Payload = json.RawMessage(`"` + strings.Repeat("x", MaxControlFrame-len(base)) + `"`)
	var b bytes.Buffer
	if err := WriteControlFrame(&b, f); err != nil {
		t.Fatal(err)
	}
	if b.Len() != MaxControlFrame+4 {
		t.Fatal("limit contract drift")
	}
	if _, err := ReadControlFrame(&b); err != nil {
		t.Fatal(err)
	}
	f.Payload = json.RawMessage(`"` + strings.Repeat("x", MaxControlFrame) + `"`)
	if err := WriteControlFrame(io.Discard, f); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversize writer: %v", err)
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], MaxControlFrame+1)
	if _, err := ReadControlFrame(bytes.NewReader(h[:])); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("oversize reader must fail without body: %v", err)
	}
	for _, data := range [][]byte{nil, []byte(`null`), []byte(`{}`), []byte(`{"id":"1","method":"Ping"}junk`), {0xff}} {
		var wire bytes.Buffer
		binary.Write(&wire, binary.BigEndian, uint32(len(data)))
		wire.Write(data)
		if _, err := ReadControlFrame(&wire); !errors.Is(err, ErrInvalidFrame) {
			t.Fatalf("malformed accepted: %v", err)
		}
	}
	if err := WriteControlFrame(io.Discard, ControlFrame{}); !errors.Is(err, ErrInvalidFrame) {
		t.Fatal("missing envelope accepted")
	}
}
func TestProxyHeadersRoundTripAndLimit(t *testing.T) {
	req := ProxyRequest{ProviderID: "p1", Method: "POST", NormalizedPath: "/@scope/pkg", Headers: map[string][]string{"Content-Type": {"application/json"}}}
	var b bytes.Buffer
	if err := WriteProxyRequest(&b, req); err != nil {
		t.Fatal(err)
	}
	b.WriteString("streaming-body")
	got, err := ReadProxyRequest(&b)
	if err != nil || got.ProviderID != req.ProviderID || b.String() != "streaming-body" {
		t.Fatalf("request %v %v", got, err)
	}
	b.Reset()
	response := ProxyResponse{StatusCode: 403, Error: ErrNoMatchingPolicy}
	if err = WriteProxyResponse(&b, response); err != nil {
		t.Fatal(err)
	}
	r, err := ReadProxyResponse(&b)
	if err != nil || r.Error != ErrNoMatchingPolicy {
		t.Fatalf("response %v %v", r, err)
	}
	req.Headers = map[string][]string{"X-Large": {strings.Repeat("x", MaxProxyHeader)}}
	if err := WriteProxyRequest(io.Discard, req); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], MaxProxyHeader+1)
	if _, err := ReadProxyRequest(bytes.NewReader(h[:])); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
	if _, err := ReadProxyResponse(bytes.NewReader(h[:])); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatal(err)
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }
func TestShortWritesFail(t *testing.T) {
	if err := WriteControlFrame(shortWriter{}, ControlFrame{ID: "1", Method: "Ping"}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}
func TestUnknownRemoteErrorCodeFailsClosed(t *testing.T) {
	for _, code := range []ErrorCode{"", ErrPermissionDenied, "FUTURE_SERVER_ERROR"} {
		var wire bytes.Buffer
		if err := WriteControlFrame(&wire, ControlFrame{ID: "1", Method: "Ping", Error: code}); err != nil {
			t.Fatal(err)
		}
		decoded, err := ReadControlFrame(&wire)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Error.Failed() != (code != "") {
			t.Fatalf("remote control error %q treated incorrectly", code)
		}
		if err := WriteProxyResponse(&wire, ProxyResponse{StatusCode: 200, Error: code}); err != nil {
			t.Fatal(err)
		}
		response, err := ReadProxyResponse(&wire)
		if err != nil {
			t.Fatal(err)
		}
		if response.Error.Failed() != (code != "") {
			t.Fatalf("unknown proxy error %q became success", code)
		}
	}
}

func TestErrorCodesFrozen(t *testing.T) {
	codes := []ErrorCode{ErrInvalidFrame, ErrUnsupportedVersion, ErrUnknownStreamType, ErrFrameTooLarge, ErrUnauthenticated, ErrPermissionDenied, ErrGlobalKillSwitch, ErrDeviceInactive, ErrProviderInactive, ErrInvalidResource, ErrNoMatchingPolicy, ErrInvalidPolicy, ErrAmbiguousPolicy, ErrSourceError, ErrResourceExhausted, ErrDeadlineExceeded, ErrInternal}
	want := []string{"INVALID_FRAME", "UNSUPPORTED_VERSION", "UNKNOWN_STREAM_TYPE", "FRAME_TOO_LARGE", "UNAUTHENTICATED", "PERMISSION_DENIED", "GLOBAL_KILL_SWITCH", "DEVICE_INACTIVE", "PROVIDER_INACTIVE", "INVALID_RESOURCE", "NO_MATCHING_POLICY", "INVALID_POLICY", "AMBIGUOUS_POLICY", "SOURCE_ERROR", "RESOURCE_EXHAUSTED", "DEADLINE_EXCEEDED", "INTERNAL"}
	for i, c := range codes {
		if c.Error() != want[i] {
			t.Fatalf("code changed: %v", c)
		}
	}
}

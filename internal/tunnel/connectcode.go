// 注意事项：接入码是带外信任根。它承载地址与 SPKI 指纹，必须由服务端本地
// 界面显示、由人手工抄录或扫码，绝不允许经由网络传输或从连接本身推导。
// 码内含 CRC 只用于发现抄录错误，不提供任何认证能力。
package tunnel

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"strconv"
	"strings"
)

// ConnectCodePrefix marks the human-readable envelope of an access code.
const ConnectCodePrefix = "HU1"

const (
	connectCodeVersion       = 1
	connectCodeGroup         = 5 // dash grouping used only for display
	connectCodeHostMax       = 253
	maxConnectCodeLen        = 512
	connectCodePayloadFixed  = 2 + 2 + 32 // version+hostlen, port, pin
	connectCodeChecksumBytes = 4
)

const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// crockfordDecode maps Crockford base32 characters, including the documented
// transcription aliases (I/L to 1, O to 0), to their numeric value.
var crockfordDecode = map[byte]byte{}

func init() {
	for i := 0; i < len(crockfordAlphabet); i++ {
		crockfordDecode[crockfordAlphabet[i]] = byte(i)
	}
	for _, alias := range []byte{'I', 'L'} {
		crockfordDecode[alias] = 1
	}
	crockfordDecode['O'] = 0
}

// ConnectCode is a parsed access code: a pinned tunnel endpoint. Pin is the
// normalized sha256:<hex> SPKI fingerprint of the server certificate.
type ConnectCode struct {
	Server string
	Pin    string
}

// ErrInvalidConnectCode reports a structurally invalid or unsupported code.
var ErrInvalidConnectCode = errors.New("invalid access code")

// ErrConnectCodeChecksum reports a transcription error detected by CRC.
var ErrConnectCodeChecksum = errors.New("access code checksum mismatch (check for a mistyped character)")

// EncodeConnectCode serializes server and pin into one transferable code. Both
// values are canonicalized first, so an encoded code always decodes back to
// exactly the same endpoint and pin.
func EncodeConnectCode(server, pin string) (string, error) {
	key, err := canonicalServer(server)
	if err != nil {
		return "", ErrInvalidServer
	}
	normalized, err := normalizePin(pin)
	if err != nil {
		return "", ErrInvalidPin
	}
	host, port, err := splitCanonicalServer(key)
	if err != nil || len(host) > connectCodeHostMax {
		return "", ErrInvalidServer
	}
	pinBytes, err := hex.DecodeString(normalized[len("sha256:"):])
	if err != nil || len(pinBytes) != 32 {
		return "", ErrInvalidPin
	}
	payload := make([]byte, 0, connectCodePayloadFixed+len(host)+connectCodeChecksumBytes)
	payload = append(payload, connectCodeVersion, byte(len(host)))
	payload = append(payload, host...)
	payload = binary.BigEndian.AppendUint16(payload, uint16(port))
	payload = append(payload, pinBytes...)
	payload = append(payload, crc32Checksum(payload)...)
	return ConnectCodePrefix + "-" + groupBase32(encodeBase32(payload)), nil
}

// ParseConnectCode validates and decodes a code. It rejects unknown versions,
// malformed envelopes, host/port errors, bad pins, and checksum mismatches; it
// never derives trust from the network.
func ParseConnectCode(code string) (ConnectCode, error) {
	compact, err := compactConnectCode(code)
	if err != nil {
		return ConnectCode{}, err
	}
	raw, err := decodeBase32(compact)
	if err != nil {
		return ConnectCode{}, ErrInvalidConnectCode
	}
	if len(raw) < connectCodePayloadFixed+1+connectCodeChecksumBytes {
		return ConnectCode{}, ErrInvalidConnectCode
	}
	body, checksum := raw[:len(raw)-connectCodeChecksumBytes], raw[len(raw)-connectCodeChecksumBytes:]
	if subtle.ConstantTimeCompare(checksum, crc32Checksum(body)) != 1 {
		return ConnectCode{}, ErrConnectCodeChecksum
	}
	if body[0] != connectCodeVersion {
		return ConnectCode{}, ErrInvalidConnectCode
	}
	hostLen := int(body[1])
	if hostLen == 0 || hostLen > connectCodeHostMax || len(body) != connectCodePayloadFixed+hostLen {
		return ConnectCode{}, ErrInvalidConnectCode
	}
	host := string(body[2 : 2+hostLen])
	port := int(binary.BigEndian.Uint16(body[2+hostLen : 4+hostLen]))
	pinBytes := body[4+hostLen:]
	key, err := canonicalServer(joinHostPort(host, port))
	if err != nil {
		return ConnectCode{}, ErrInvalidServer
	}
	pin, err := normalizePin("sha256:" + hex.EncodeToString(pinBytes))
	if err != nil {
		return ConnectCode{}, ErrInvalidConnectCode
	}
	return ConnectCode{Server: key, Pin: pin}, nil
}

func splitCanonicalServer(server string) (string, int, error) {
	var host, portText string
	if strings.HasPrefix(server, "[") {
		closing := strings.LastIndex(server, "]:")
		if closing < 0 {
			return "", 0, ErrInvalidServer
		}
		host, portText = server[1:closing], server[closing+2:]
	} else {
		idx := strings.LastIndex(server, ":")
		if idx < 0 {
			return "", 0, ErrInvalidServer
		}
		host, portText = server[:idx], server[idx+1:]
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, ErrInvalidServer
	}
	return host, port, nil
}

func joinHostPort(host string, port int) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

func compactConnectCode(code string) (string, error) {
	if len(code) > maxConnectCodeLen*2 {
		return "", ErrInvalidConnectCode
	}
	trimmed := strings.TrimSpace(code)
	trimmed = strings.ReplaceAll(trimmed, " ", "")
	trimmed = strings.ReplaceAll(trimmed, "-", "")
	trimmed = strings.ToUpper(trimmed)
	if !strings.HasPrefix(trimmed, ConnectCodePrefix) {
		return "", ErrInvalidConnectCode
	}
	body := trimmed[len(ConnectCodePrefix):]
	if body == "" || len(body) > maxConnectCodeLen {
		return "", ErrInvalidConnectCode
	}
	return body, nil
}

func encodeBase32(data []byte) []byte {
	out := make([]byte, 0, (len(data)*8+4)/5)
	buffer, bits := 0, 0
	for _, value := range data {
		buffer = buffer<<8 | int(value)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, crockfordAlphabet[(buffer>>bits)&31])
		}
		buffer &= (1 << bits) - 1
	}
	if bits > 0 {
		out = append(out, crockfordAlphabet[(buffer<<(5-bits))&31])
	}
	return out
}

func decodeBase32(text string) ([]byte, error) {
	out := make([]byte, 0, len(text)*5/8)
	buffer, bits := 0, 0
	for i := 0; i < len(text); i++ {
		value, ok := crockfordDecode[text[i]]
		if !ok {
			return nil, ErrInvalidConnectCode
		}
		buffer = buffer<<5 | int(value)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(buffer>>bits))
			buffer &= (1 << bits) - 1
		}
	}
	// Trailing bits must be zero padding; otherwise the text is not canonical.
	if bits > 0 && buffer != 0 {
		return nil, ErrInvalidConnectCode
	}
	return out, nil
}

func groupBase32(text []byte) string {
	var builder strings.Builder
	builder.Grow(len(text) + len(text)/connectCodeGroup)
	for i, char := range text {
		if i > 0 && i%connectCodeGroup == 0 {
			builder.WriteByte('-')
		}
		builder.WriteByte(char)
	}
	return builder.String()
}

func crc32Checksum(data []byte) []byte {
	table := crc32.MakeTable(crc32.Castagnoli)
	sum := crc32.Checksum(data, table)
	return []byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)}
}

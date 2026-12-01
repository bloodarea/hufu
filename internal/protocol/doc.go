// 注意事项：遵循 AGENTS.md；协议错误不得回显密钥、令牌或不可信载荷。
//
// Package protocol freezes concurrency contract C4 for ALPN hufu/1.
// All integers on the wire use network byte order. Each yamux stream begins
// with exactly two bytes: protocol_version:u8=1, stream_type:u8 (0x01 Control,
// 0x02 Proxy). Unknown versions/types fail closed; there is no auto-detection.
//
// Control carries repeated frames: payload_length:u32be followed by exactly
// payload_length bytes of UTF-8 JSON, at most 1 MiB (length prefix excluded).
// An empty, malformed or oversize payload is rejected before dispatch. The JSON
// envelope is {"id":string,"method":string,"payload":any?,"error":ErrorCode?}.
// Requests use method Ping, Heartbeat, DeviceStatus, IssueShortToken,
// ResolveRoute or BindRequest; a response echoes id/method and may set error.
// New RPC methods require explicit handler registration; decoding is not allow.
// Control admission has its own semaphore, independent of Proxy admission.
//
// Proxy request metadata is payload_length:u32be + JSON (at most 64 KiB), with
// provider_id, method, normalized_path and headers. It is followed by streamed
// body bytes, never a control frame. Response metadata uses the same framing
// and limit, with status_code, headers and optional error. Body boundaries and
// duplex HTTP semantics are the higher-level proxy adapter's responsibility.
// ProxyRequest.Headers is restricted to an adapter-defined header allowlist.
// The server must independently enforce that allowlist, parse the resource and
// action, and authorize every request before opening upstream access. Client
// claims about action/resource are never authorization facts (contract C7).
//
// ErrorCode is a stable string enum: INVALID_FRAME, UNSUPPORTED_VERSION,
// UNKNOWN_STREAM_TYPE, FRAME_TOO_LARGE, UNAUTHENTICATED, PERMISSION_DENIED,
// GLOBAL_KILL_SWITCH, DEVICE_INACTIVE, PROVIDER_INACTIVE, INVALID_RESOURCE,
// NO_MATCHING_POLICY, INVALID_POLICY, AMBIGUOUS_POLICY, SOURCE_ERROR,
// RESOURCE_EXHAUSTED, DEADLINE_EXCEEDED, INTERNAL. Empty means success.
// Every nonempty error, including an unknown remote string, means failure.
// Consumers must check ErrorCode.Failed(), not enumerate only known failures;
// parsing an error response successfully does not make the RPC successful.
package protocol

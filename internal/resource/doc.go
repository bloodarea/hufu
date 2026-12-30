// Package resource resolves server-authoritative, canonical resource/action pairs.
// 注意事项：先完整解码再归一和判定；未知路径、动作、过深编码及歧义输入默认拒绝。
//
// The stable C7 API is:
//
//	Resolve(kind string, method string, rawPath string, rawQuery string) (Resource, Action, error)
//
// Resource and Action are string-backed types. Kinds npm and registry resolve npm
// package identifiers; genericgit resolves owner/repo identifiers. Unknown kinds
// (including githubapp until its own intent contract is implemented) fail closed.
// rawPath must be the origin-relative escaped path (HTTP URL.EscapedPath), without
// a query or fragment; rawQuery must be URL.RawQuery. Callers must not strip a
// provider path prefix until they have independently validated that prefix.
//
// Paths are percent-decoded to a fixed point (at most eight rounds), backslashes
// become slashes, dot segments and repeated slashes are normalized, and ASCII
// case is folded before resource/action recognition. Root-escaping traversal,
// malformed escapes, controls, non-ASCII names and unknown routes are rejected.
// Encoded separators and traversal therefore cannot retain an earlier resource's
// authorization. Authorization consumers must use the returned resource/action,
// never client-supplied hint headers. Canonicalization does not authorize a path
// and does not itself construct an upstream URL.
package resource

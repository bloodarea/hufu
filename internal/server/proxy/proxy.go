// Package proxy implements the streaming credential proxy for upstream platforms.
//
// ## 文件头注意事项
// - 必须：使用 io.Copy 或等价的流式传输，逐块转发请求和响应 body。
// - 必须：转发前验证目标 URL 匹配已注册的上游平台白名单。
// - 必须：设置连接超时、读超时、空闲超时，防止资源泄漏。
// - 绝对不要：使用 io.ReadAll 或 bytes.Buffer 一次性读取完整请求/响应 body。
// - 绝对不要：将上游返回的 Set-Cookie 或 Authorization 头透传给客户端。
// - 绝对不要：允许客户端指定任意目标 URL（SSRF 防护）。
package proxy

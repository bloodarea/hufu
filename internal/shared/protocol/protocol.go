// Package protocol defines the wire protocol between client and server.
//
// ## 文件头注意事项
// - 必须：协议版本号在每个请求中携带，服务端据此做兼容性判断。
// - 必须：新增字段使用 optional 语义，保持向后兼容。
// - 绝对不要：在协议消息中传输上游长效凭据明文。
package protocol

// Package session manages client-server communication and token refresh.
//
// ## 文件头注意事项
// - 必须：与服务端的所有通信使用 TLS，验证服务端证书。
// - 必须：session token 过期前主动刷新，避免业务请求因认证过期而失败。
// - 绝对不要：在重试逻辑中无限循环，必须有最大重试次数和退避策略。
package session

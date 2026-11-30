// Package auth handles device authentication and session management.
//
// ## 文件头注意事项
// - 必须：所有认证失败都返回统一的错误格式，不泄漏内部实现细节（如"密钥类型不匹配"应统一为"认证失败"）。
// - 必须：认证通过后颁发的 session token 有明确有效期和绑定的设备 ID。
// - 绝对不要：在认证错误日志中记录客户端提交的凭据内容。
package auth

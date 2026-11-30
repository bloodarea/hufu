// Package credential manages upstream credential storage and lifecycle.
//
// ## 文件头注意事项
// - 必须：上游凭据在数据库中加密存储（envelope encryption），解密密钥不与数据库同机存储或有独立保护。
// - 必须：凭据 CRUD 操作记录到审计日志（记录操作类型和目标平台，不记录凭据值）。
// - 绝对不要：提供批量导出凭据明文的 API。
// - 绝对不要：在凭据更新/删除的响应体中回显旧的凭据值。
package credential

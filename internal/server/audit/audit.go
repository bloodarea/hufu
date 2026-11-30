// Package audit implements access event logging and querying.
//
// ## 文件头注意事项
// - 必须：每条审计记录包含时间戳(UTC)、设备ID、平台、资源、操作类型、结果、原因码。
// - 必须：审计写入失败时 fail-open（不阻塞业务请求），但必须通过备用通道（stderr/metrics）报告写入失败。
// - 绝对不要：在审计记录中包含凭据明文、Token 值或可用于重放的认证材料。
// - 绝对不要：提供批量删除审计记录的 API。
package audit

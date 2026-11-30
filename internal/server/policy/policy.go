// Package policy implements the permission evaluation engine.
//
// ## 文件头注意事项
// - 必须：评估结果只有 allow / deny 两种，不可返回"未知"或"跳过"。无匹配规则 = deny。
// - 必须：deny 规则优先于 allow 规则。
// - 绝对不要：将 read 权限隐式扩展为 write 或 publish。
// - 绝对不要：缓存权限评估结果超过单次请求生命周期（设备撤销需立即生效）。
package policy

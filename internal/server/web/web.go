// Package web implements the admin console API and embedded SPA.
//
// ## 文件头注意事项
// - 必须：所有管理 API 要求管理员认证，session 有明确有效期。
// - 必须：Web 界面上凭据值始终以 mask 形式展示（如 ghp_****xxxx），不提供"显示完整值"功能。
// - 绝对不要：在 API 响应中返回上游凭据明文。
// - 绝对不要：管理 API 的错误响应中泄漏内部路径、堆栈或数据库结构信息。
package web

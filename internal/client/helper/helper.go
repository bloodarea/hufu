// Package helper implements credential helpers for Git, npm, and other tools.
//
// ## 文件头注意事项
// - 必须：Git credential helper 响应时间控制在 30 秒内，超时返回错误而非无限等待。
// - 必须：credential helper 进程退出时清理所有临时监听端口和临时文件。
// - 绝对不要：将从服务端获取的短期 Token 缓存到磁盘文件中。
// - 绝对不要：在 stderr 输出中打印 Token 值（Git 会将 stderr 展示给用户）。
package helper

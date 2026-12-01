// Package gui implements the shared console host boundary for web and Windows desktop.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；桌面桥接不改变 API 授权，
// Wails 只能由 windows && !nogui 文件导入，无头构建必须保持纯 Go、无桌面依赖。
// Windows 桌面壳复用同一 Admin HTTPS 页面，提供窗框、WebView2 检查与托盘。
// 托盘熔断项仅唤起并定位控制台，不得直接修改 kill_switch：托盘不是认证主体，
// 不持有会话与五分钟 step-up 凭证；实际变更必须经过 C9 校验并持久化审计。
package gui

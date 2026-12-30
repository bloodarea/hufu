// Package admin implements the isolated Admin HTTPS listener, authentication and APIs.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；默认只监听回环地址，
// 与业务隧道物理分离，认证和 CSRF 校验失败必须拒绝，不返回上游长效凭据。
package admin

// Package proxy reserves loopback bridges and bounded streaming upstream forwarding.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；必须流式处理大流量，
// 固定上游白名单、防止 SSRF 与跨域认证头泄漏，回环桥接只监听 127.0.0.1:0。
package proxy

// Package bridge provides a short-lived loopback bridge for managed npm scopes.
// 注意事项：只监听 127.0.0.1:0；local_cap 是一次性本地凭据，必须及时作废，
// 上游长效凭据只由服务端转发器持有，且请求体/响应体应保持流式转发。
package bridge

// Package npm reserves managed-scope registry routing and upstream authentication.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；仅代理显式受管 Scope，
// 上游长效凭据只在服务端注入，npm:install 与 npm:publish 必须独立授权。
package npm

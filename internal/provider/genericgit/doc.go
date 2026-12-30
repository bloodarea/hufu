// Package genericgit reserves fixed-origin Git Smart HTTP credential injection.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；PAT 不下发客户端，
// 固定上游白名单并隔离认证头，git:pull 不得隐含 git:push，Packfile 必须流式传输。
package genericgit

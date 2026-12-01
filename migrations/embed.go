// Package migrations embeds the frozen database schema migrations.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；001_init.sql 的权威来源为
// hufu_v2_1.html 的 FULL_SQLITE_DDL；不得擅改列名、CHECK、外键或只追加审计触发器。
package migrations

import "embed"

// Files contains the executable SQL migrations in filename order.
//
//go:embed *.sql
var Files embed.FS

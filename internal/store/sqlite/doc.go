// Package sqlite opens pure-Go SQLite connection pools and applies embedded migrations.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；每条连接都须启用外键，
// 并配置 WAL、synchronous=FULL 与 busy_timeout=5000，审计链只能追加。
package sqlite

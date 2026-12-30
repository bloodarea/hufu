//go:build !hufu_external_web

// Package web embeds the shared browser and desktop console.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释。
// 静态资源不得包含凭据、服务端秘密；仅通过同源 C9 API 访问管理数据。
package web

import "embed"

// Assets is the complete, immutable bundle used by browser and desktop hosts.
//
//go:embed index.html assets
var Assets embed.FS

// FS returns the same rooted bundle; Assets remains exported for existing hosts.
func FS() embed.FS { return Assets }

// ValidateRuntimeAssets verifies the selected packaging mode before serving.
func ValidateRuntimeAssets() error { return nil }

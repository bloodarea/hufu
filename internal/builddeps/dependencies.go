//go:build tools

// Package builddeps retains the approved v0.1 dependency set during go mod tidy.
// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；这里只声明依赖，不承载业务逻辑。
// tools 标签仅供依赖维护，普通构建不导入本包；Wails 只由 Windows 桌面宿主导入。
package builddeps

import (
	_ "github.com/go-webauthn/webauthn/webauthn"
	_ "github.com/golang-jwt/jwt/v5"
	_ "github.com/google/uuid"
	_ "github.com/hashicorp/yamux"
	_ "github.com/pquerna/otp"
	_ "github.com/spf13/cobra"
	_ "github.com/zalando/go-keyring"
	_ "golang.org/x/crypto/argon2"
	_ "golang.org/x/crypto/hkdf"
	_ "modernc.org/sqlite"
)

// Schema metadata helpers shared by `hufud db version` and the upgrade path.
// 注意事项：只读嵌入迁移清单，不打开数据库、不触发迁移。
package sqlite

import (
	"io/fs"

	"github.com/bloodarea/hufu/migrations"
)

// LatestSchemaVersion reports how many embedded migrations this build applies.
// It is the highest PRAGMA user_version the binary understands.
func LatestSchemaVersion() (int, error) {
	files, err := fs.Glob(migrations.Files, "*.sql")
	if err != nil {
		return 0, err
	}
	return len(files), nil
}

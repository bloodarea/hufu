//go:build !windows || nogui || !hufu_desktop_release || !hufu_external_web

// Non-Windows builds keep portable desktop defaults as a no-op.
package main

import "github.com/bloodarea/hufu/internal/runtime"

func applyPortableDesktopDefaults(*runtime.Config, bool, string) error { return nil }

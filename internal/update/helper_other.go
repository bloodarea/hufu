//go:build !windows

// helper_other.go keeps managed installation limited to the native Windows edition.
package update

import "errors"

func startHelper(_, _ string) error { return errors.New("update_manual_only") }
func Run(_ []string) error          { return errors.New("update_manual_only") }
func MarkReady()                    {}

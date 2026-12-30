// Service launch tests cover Explorer-launched service command handling.
package main

import (
	"github.com/spf13/cobra"
	"testing"
)

func TestServiceCommandAllowsExplorerLaunch(t *testing.T) {
	original := cobra.MousetrapHelpText
	t.Cleanup(func() { cobra.MousetrapHelpText = original })
	cobra.MousetrapHelpText = "default"
	configureServiceCommand()
	if cobra.MousetrapHelpText != "" {
		t.Fatal("desktop and Web service must allow intentional Explorer launches")
	}
}

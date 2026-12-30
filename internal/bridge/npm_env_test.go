// NPM environment tests cover portable lockfile defaults in managed commands.
package bridge

import (
	"reflect"
	"testing"
)

func TestNPMCommandEnvPortableLockfileDefault(t *testing.T) {
	b := &Bridge{npmrcPath: "temporary-config"}
	for _, tc := range []struct {
		name     string
		in, want []string
	}{
		{"default", []string{"UNCHANGED=yes", "npm_config_userconfig=old"}, []string{"UNCHANGED=yes", "NPM_CONFIG_OMIT_LOCKFILE_REGISTRY_RESOLVED=true", "NPM_CONFIG_USERCONFIG=temporary-config"}},
		{"explicit override", []string{"npm_config_omit_lockfile_registry_resolved=false"}, []string{"npm_config_omit_lockfile_registry_resolved=false", "NPM_CONFIG_USERCONFIG=temporary-config"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := b.CommandEnv(tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("CommandEnv = %v, want %v", got, tc.want)
			}
		})
	}
}

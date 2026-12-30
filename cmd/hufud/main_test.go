// main_test.go pins the delegated admin argument handling.
//
// `hufud admin` disables flag parsing so each sub-command keeps its own shape.
// That design means a delegated `--data-dir` must be extracted here and removed
// before the sub-command sees it; when this was missing, `admin init` silently
// wrote to the default directory and login failed against the service's
// database. These cases fail if that extraction regresses.
package main

import (
	"reflect"
	"testing"
)

func TestAdminDataDirArgExtractsAndRemovesFlag(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantValue string
		wantRest  []string
	}{
		{
			name:      "separate value form",
			args:      []string{"init", "--username", "admin", "--data-dir", "/tmp/data"},
			wantValue: "/tmp/data",
			wantRest:  []string{"init", "--username", "admin"},
		},
		{
			name:      "equals form",
			args:      []string{"init", "--data-dir=/tmp/data", "--username", "admin"},
			wantValue: "/tmp/data",
			wantRest:  []string{"init", "--username", "admin"},
		},
		{
			name:      "flag first",
			args:      []string{"--data-dir", "/tmp/data", "device", "list"},
			wantValue: "/tmp/data",
			wantRest:  []string{"device", "list"},
		},
		{
			name:      "absent leaves arguments untouched",
			args:      []string{"device", "approve", "12345678"},
			wantValue: "",
			wantRest:  []string{"device", "approve", "12345678"},
		},
		{
			name:      "trailing flag without value is left for cobra to reject",
			args:      []string{"init", "--data-dir"},
			wantValue: "",
			wantRest:  []string{"init", "--data-dir"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value, rest := adminDataDirArg(tc.args)
			if value != tc.wantValue {
				t.Fatalf("value=%q, want %q", value, tc.wantValue)
			}
			if !reflect.DeepEqual(rest, tc.wantRest) {
				t.Fatalf("rest=%v, want %v", rest, tc.wantRest)
			}
			// The caller's slice must not be mutated: cobra still owns the original.
			if len(tc.args) > 0 && len(rest) > 0 && &rest[0] == &tc.args[0] && len(rest) != len(tc.args) {
				t.Fatal("helper modified the caller's argument slice in place")
			}
		})
	}
}

// TestAdminDataDirArgDoesNotMutateCaller guards the aliasing behaviour explicitly:
// returning a fresh slice is what keeps the delegated arguments reusable.
func TestAdminDataDirArgDoesNotMutateCaller(t *testing.T) {
	original := []string{"init", "--data-dir", "/tmp/data", "--username", "admin"}
	snapshot := append([]string{}, original...)
	value, rest := adminDataDirArg(original)
	if value != "/tmp/data" {
		t.Fatalf("value=%q", value)
	}
	if !reflect.DeepEqual(original, snapshot) {
		t.Fatalf("caller slice mutated: %v, want %v", original, snapshot)
	}
	if reflect.DeepEqual(rest, snapshot) {
		t.Fatal("flag was not removed from the returned arguments")
	}
}

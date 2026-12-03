// The desktop window can only approve a device if it learns the one-time code.
// The server persists just an HMAC of that code, so the CLI's JSON output is the
// single place it exists; these cases pin the parser that surfaces it.
package main

import "testing"

func TestApprovalCodeFromCLIJSON(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string
	}{
		{"normal", `{"server":"127.0.0.1:9443","spki_pin":"sha256:aa","code":"12345678","status":"pending","instruction":"approve"}`, "12345678"},
		{"with leading newline", "\n{\"code\":\"87654321\"}\n", "87654321"},
		{"human output", "服务器：127.0.0.1:9443\n绑定短码：73733022\n", ""},
		{"missing code", `{"server":"127.0.0.1:9443"}`, ""},
		{"too short", `{"code":"123"}`, ""},
		{"not digits", `{"code":"abcd1234"}`, ""},
		{"empty output", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := approvalCodeFromJSON([]byte(tc.out)); got != tc.want {
				t.Fatalf("approvalCodeFromJSON(%q)=%q, want %q", tc.out, got, tc.want)
			}
		})
	}
}

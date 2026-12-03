// A policy refusal must reach the child tool as a refusal, not as a broken
// upstream. These cases pin the mapping that keeps the operator's diagnostics
// truthful; nothing here exposes policy contents.
package main

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bloodarea/hufu/internal/protocol"
)

func TestDenialResponseMapsRefusalsToHTTP(t *testing.T) {
	cases := []struct {
		code   protocol.ErrorCode
		status int
		body   string
	}{
		{protocol.ErrNoMatchingPolicy, http.StatusForbidden, "NO_MATCHING_POLICY"},
		{protocol.ErrPermissionDenied, http.StatusForbidden, "PERMISSION_DENIED"},
		{protocol.ErrDeviceInactive, http.StatusForbidden, "DEVICE_INACTIVE"},
		{protocol.ErrGlobalKillSwitch, http.StatusServiceUnavailable, "GLOBAL_KILL_SWITCH"},
		{protocol.ErrInvalidResource, http.StatusBadRequest, "INVALID_RESOURCE"},
	}
	for _, tc := range cases {
		t.Run(string(tc.code), func(t *testing.T) {
			response, ok := denialResponse(tc.code)
			if !ok {
				t.Fatalf("%s was treated as a transport failure", tc.code)
			}
			if response.StatusCode != tc.status {
				t.Fatalf("status=%d, want %d", response.StatusCode, tc.status)
			}
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), tc.body) {
				t.Fatalf("body=%q does not name %s", body, tc.body)
			}
			if response.ContentLength != int64(len(body)) {
				t.Fatalf("Content-Length=%d, body=%d", response.ContentLength, len(body))
			}
		})
	}
}

// An upstream failure stays an upstream failure: mapping it to 403 would hide a
// real outage behind a policy message.
func TestUpstreamFailureIsNotReportedAsDenial(t *testing.T) {
	for _, code := range []protocol.ErrorCode{protocol.ErrSourceError, protocol.ErrInternal, ""} {
		if _, ok := denialResponse(code); ok {
			t.Fatalf("%q was reported as a policy denial", code)
		}
	}
}

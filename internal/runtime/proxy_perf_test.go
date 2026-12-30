// Local performance evidence only: no external dependency, production account,
// TLS upstream latency, or benchmark threshold.
package runtime

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/bloodarea/hufu/internal/protocol"
)

func TestLocalProxyPerformance(t *testing.T) {
	if os.Getenv("HUFU_LOCAL_PROXY_PERF") != "1" {
		t.Skip("opt in with HUFU_LOCAL_PROXY_PERF=1")
	}
	const requests = 96
	const path = "/perf-package"
	r := verificationRuntime(t, true)
	device := credentialTestDevice(t, r)
	pat := credentialTestValue(t)
	payload := bytes.Repeat([]byte("offline-perf-data"), 4096)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != path || req.Header.Get("Authorization") != "Bearer "+pat {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()
	credentialTestProvider(t, r, "perf", "registry", upstream.URL, `{"driver":"npm","allow_private_network":true}`)
	credentialTestPolicy(t, r, "perf", "perf-package", `["npm:install"]`, "proxy")
	setProviderTestCredential(t, r, "perf", pat)
	session, err := tunnelTestSession(t, r, device)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	direct := upstream.Client()
	direct.Timeout = 10 * time.Second

	readBody := func(body io.Reader) error {
		got, err := io.ReadAll(io.LimitReader(body, int64(len(payload))+1))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, payload) {
			return fmt.Errorf("unexpected payload or size")
		}
		return nil
	}
	directGet := func() error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, upstream.URL+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+pat)
		resp, err := direct.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("direct HTTP %d", resp.StatusCode)
		}
		return readBody(resp.Body)
	}
	tunnelGet := func() error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		stream, err := session.OpenProxy(ctx)
		if err != nil {
			return err
		}
		defer stream.Close()
		_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
		err = protocol.WriteProxyRequest(stream, protocol.ProxyRequest{
			ProviderID: "perf", NormalizedPath: path, Method: http.MethodGet,
			Headers: map[string][]string{"Content-Length": {"0"}},
		})
		if err != nil {
			return err
		}
		resp, err := protocol.ReadProxyResponse(stream)
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("tunnel HTTP %d (%s)", resp.StatusCode, resp.Error)
		}
		return readBody(newChunkedBody(stream))
	}
	run := func(name string, concurrency int, call func() error) {
		for range 8 {
			if err := call(); err != nil {
				t.Fatalf("%s warmup: %v", name, err)
			}
		}
		times := make([]time.Duration, requests)
		var wg sync.WaitGroup
		errs := make(chan error, requests)
		start := time.Now()
		for i := range concurrency {
			wg.Go(func() {
				for j := i; j < requests; j += concurrency {
					begin := time.Now()
					err := call()
					times[j] = time.Since(begin)
					if err != nil {
						errs <- err
					}
				}
			})
		}
		wg.Wait()
		elapsed := time.Since(start)
		close(errs)
		for err := range errs {
			t.Errorf("%s: %v", name, err)
		}
		if t.Failed() {
			return
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		t.Logf("PERF path=%s parallel=%d n=%d bytes_per_response=%d p50_us=%.1f p95_us=%.1f req_per_sec=%.1f elapsed_ms=%.1f",
			name, concurrency, requests, len(payload), float64(times[requests/2])/1e3, float64(times[(requests*95+99)/100-1])/1e3, float64(requests)/elapsed.Seconds(), float64(elapsed)/1e6)
	}
	for _, c := range []int{1, 8} {
		run("direct_http", c, directGet)
		run("hufu_mtls", c, tunnelGet)
	}
}

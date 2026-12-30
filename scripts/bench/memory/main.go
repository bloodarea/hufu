// Command memory is a loopback-only benchmark harness. It drives the production
// internal/proxy implementation directly; it is NOT the hufud tunnel dispatcher.
// BENCH_PAT is synthetic, stays in the server environment and is never logged.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bloodarea/hufu/internal/proxy"
)

var active, maximum, completed, written atomic.Int64

type counter struct{ http.ResponseWriter }

func (w counter) Write(p []byte) (int, error) {
	n, e := w.ResponseWriter.Write(p)
	written.Add(int64(n))
	return n, e
}
func (w counter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func main() {
	upstream := flag.String("upstream", "", "fixed loopback fixture origin")
	flag.Parse()
	pat := os.Getenv("BENCH_PAT")
	if *upstream == "" || pat == "" {
		fmt.Fprintln(os.Stderr, "upstream and synthetic BENCH_PAT required")
		os.Exit(2)
	}
	p, e := proxy.New(proxy.Config{BaseURL: *upstream, AllowPrivateNetwork: true})
	if e != nil {
		panic(e)
	}
	defer p.CloseIdleConnections()
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		v := map[string]any{"heap_alloc": m.HeapAlloc, "heap_sys": m.HeapSys, "heap_inuse": m.HeapInuse, "heap_idle": m.HeapIdle, "heap_released": m.HeapReleased, "stack_inuse": m.StackInuse, "sys": m.Sys, "total_alloc": m.TotalAlloc, "heap_objects": m.HeapObjects, "num_gc": m.NumGC, "goroutines": runtime.NumGoroutine(), "active": active.Load(), "max_active": maximum.Load(), "completed": completed.Load(), "bytes_written": written.Load()}
		if r.URL.Query().Get("full") == "1" {
			v["memstats"] = m
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
	mux.HandleFunc("/gc", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			return
		}
		runtime.GC()
		w.WriteHeader(204)
	})
	mux.HandleFunc("/payload.tar", func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		for old := maximum.Load(); n > old; old = maximum.Load() {
			if maximum.CompareAndSwap(old, n) {
				break
			}
		}
		defer active.Add(-1)
		defer completed.Add(1)
		// Benchmark-only adapter supplies a server-held synthetic PAT. No real ACL or
		// device registration is implied; the external fixture checks PAT arrival.
		r.Header.Set("Authorization", "Bearer "+pat)
		p.ServeHTTP(counter{w}, r.WithContext(proxy.ContextWithDeviceID(r.Context(), "memory-benchmark")))
	})
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		panic(e)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(os.Stderr, err)
		}
	}()
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"pid": os.Getpid(), "url": "http://" + listener.Addr().String(), "scope": "component-level internal/proxy"})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e = srv.Shutdown(shutdown); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

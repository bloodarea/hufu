// Proxy adaptation streams request/response bodies over one C4 proxy stream.
// Only public HTTP metadata crosses this boundary; local capabilities are stripped.
package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"strconv"
	"sync"

	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/tunnel"
)

type tunnelForwarder struct{ session *tunnel.Session }

var forwardedHeaders = []string{"Accept", "Accept-Encoding", "Content-Type", "Content-Encoding", "Git-Protocol", "Range", "If-None-Match", "If-Modified-Since", "Npm-Command", "Npm-Scope"}

func (f tunnelForwarder) Forward(ctx context.Context, provider string, req *http.Request) (*http.Response, error) {
	stream, err := f.session.OpenProxy(ctx)
	if err != nil {
		return nil, errors.New("proxy connection unavailable")
	}
	closeRequest := func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Close(); closeRequest() })
	fail := func() { stop(); _ = stream.Close(); closeRequest() }
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	headers := make(http.Header)
	for _, name := range forwardedHeaders {
		for _, value := range req.Header.Values(name) {
			headers.Add(name, value)
		}
	}
	length := req.ContentLength
	if req.Body == nil || req.Body == http.NoBody {
		length = 0
	}
	if length >= 0 {
		headers.Set("Content-Length", strconv.FormatInt(length, 10))
	} else {
		headers.Set("Transfer-Encoding", "chunked")
	}
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if req.URL.RawQuery != "" {
		path += "?" + req.URL.RawQuery
	}
	if protocol.WriteProxyRequest(stream, protocol.ProxyRequest{ProviderID: provider, Method: req.Method, NormalizedPath: path, Headers: headers}) != nil {
		fail()
		return nil, errors.New("cannot send proxy metadata")
	}
	go func() {
		var copyErr error
		if length > 0 {
			_, copyErr = io.CopyN(stream, req.Body, length)
		} else if length < 0 {
			writer := httputil.NewChunkedWriter(stream)
			_, copyErr = io.Copy(writer, req.Body)
			if copyErr == nil {
				copyErr = writer.Close()
			}
			if copyErr == nil {
				_, copyErr = io.WriteString(stream, "\r\n")
			}
		}
		if copyErr != nil {
			_ = stream.Close()
		}
	}()
	response, err := protocol.ReadProxyResponse(stream)
	if err != nil || response.Error.Failed() {
		fail()
		return nil, errors.New("server rejected proxy request")
	}
	responseHeaders := http.Header(response.Headers)
	var body io.Reader = stream
	contentLength := int64(-1)
	if value := responseHeaders.Get("Content-Length"); value != "" {
		contentLength, err = strconv.ParseInt(value, 10, 64)
		if err != nil || contentLength < 0 {
			fail()
			return nil, errors.New("invalid proxy response")
		}
		body = io.LimitReader(stream, contentLength)
	}
	if responseHeaders.Get("Transfer-Encoding") == "chunked" {
		body = httputil.NewChunkedReader(stream)
		responseHeaders.Del("Transfer-Encoding")
		contentLength = -1
	}
	if req.Method == http.MethodHead || response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusNotModified {
		body = io.LimitReader(stream, 0)
	}
	return &http.Response{StatusCode: response.StatusCode, Header: responseHeaders, ContentLength: contentLength, Body: &proxyBody{Reader: body, close: func() { fail() }}}, nil
}

type proxyBody struct {
	io.Reader
	once  sync.Once
	close func()
}

func (b *proxyBody) Close() error { b.once.Do(b.close); return nil }

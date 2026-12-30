// 注意事项：遵循 AGENTS.md > skills/ > 文件头注释；测试只用动态 RSA 密钥、
// 随机伪造 Token 和 httptest 环回服务，绝不访问真实 GitHub，断言不得打印敏感值。
package githubapp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func testKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("generate ephemeral RSA key failed")
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func fakeToken(t *testing.T) string {
	t.Helper()
	var value [24]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatal("generate random synthetic credential failed")
	}
	return "offline-test-" + hex.EncodeToString(value[:])
}

func testClient(t *testing.T, handler http.HandlerFunc, httpClient *http.Client) *Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := NewClient(server.URL, httpClient)
	if err != nil {
		t.Fatal("create loopback client failed")
	}
	return client
}

func writeToken(w http.ResponseWriter, token string, expires time.Time) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"token": token, "expires_at": expires.Format(time.RFC3339)})
}

func validRequest() TokenRequest {
	return TokenRequest{InstallationID: 42, RepositoryID: 7001, Contents: ContentsRead, TTL: time.Hour}
}

func TestA_JWTStructureClaimsAndRS256Signature(t *testing.T) {
	key, privatePEM := testKey(t)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal("marshal ephemeral PKCS8 failed")
	}
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"PKCS1", privatePEM},
		{"PKCS8", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := time.Now().UTC()
			signed, err := NewAppJWT("123456", tc.key)
			after := time.Now().UTC()
			if err != nil || len(strings.Split(signed, ".")) != 3 {
				t.Fatal("App JWT must have three segments")
			}
			claims := &jwt.RegisteredClaims{}
			parsed, err := jwt.ParseWithClaims(signed, claims, func(token *jwt.Token) (any, error) {
				if token.Method != jwt.SigningMethodRS256 {
					t.Error("JWT algorithm must be exactly RS256")
				}
				return &key.PublicKey, nil
			}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("123456"), jwt.WithExpirationRequired())
			if err != nil || !parsed.Valid || claims.Issuer != "123456" || claims.IssuedAt == nil || claims.ExpiresAt == nil {
				t.Fatal("App JWT signature or claims are invalid")
			}
			if claims.IssuedAt.Before(before.Add(-61*time.Second)) || claims.IssuedAt.After(after.Add(-60*time.Second)) {
				t.Error("iat must be backdated sixty seconds")
			}
			if claims.ExpiresAt.Before(before.Add(9*time.Minute-time.Second)) || claims.ExpiresAt.After(after.Add(9*time.Minute)) || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > 10*time.Minute {
				t.Error("exp must be in range and token lifetime must not exceed ten minutes")
			}
		})
	}
	if _, err := NewAppJWT("", privatePEM); !errors.Is(err, ErrInvalidAppID) {
		t.Fatal("empty app ID must fail closed")
	}
	if _, err := NewAppJWT("123", nil); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatal("missing private key must fail closed")
	}
}

func TestB_InstallationRequestSingleRepositoryPermissionsAndResponse(t *testing.T) {
	_, privatePEM := testKey(t)
	appJWT, err := NewAppJWT("123456", privatePEM)
	if err != nil {
		t.Fatal("sign test App JWT failed")
	}
	for _, permission := range []ContentsPermission{ContentsRead, ContentsWrite} {
		t.Run(string(permission), func(t *testing.T) {
			token := fakeToken(t)
			expires := time.Now().UTC().Add(59 * time.Minute).Truncate(time.Second)
			client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != "/app/installations/42/access_tokens" {
					t.Error("wrong installation token method/path")
				}
				if r.Header.Get("Authorization") != "Bearer "+appJWT || r.Header.Get("X-GitHub-Api-Version") != APIVersion || r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("Content-Type") != "application/json" {
					t.Error("missing expected authentication/API headers")
				}
				var payload map[string]json.RawMessage
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload) != 2 {
					t.Error("request must contain exactly repository_ids and permissions")
				}
				var ids []int64
				var permissions map[string]string
				if err := json.Unmarshal(payload["repository_ids"], &ids); err != nil || len(ids) != 1 || ids[0] != 7001 {
					t.Error("request must scope exactly one repository ID")
				}
				if err := json.Unmarshal(payload["permissions"], &permissions); err != nil || len(permissions) != 1 || permissions["contents"] != string(permission) {
					t.Error("request must have only explicit contents permission")
				}
				writeToken(w, token, expires)
			}, nil)
			req := validRequest()
			req.Contents = permission
			result, err := client.CreateInstallationToken(context.Background(), appJWT, req, time.Hour)
			if err != nil || result.Token != token || !result.ExpiresAt.Equal(expires) || !result.LocalEnforcementWindow.Equal(expires) {
				t.Fatal("token/actual expiration/local deadline response mismatch")
			}
		})
	}
}

func TestC_TTLRejectsOverLimitAndSeparatesLocalWindow(t *testing.T) {
	for _, tc := range []struct {
		name      string
		requested time.Duration
		maximum   time.Duration
		want      time.Duration
		wantErr   error
	}{
		{"over_policy", 31 * time.Minute, 30 * time.Minute, 0, ErrTTLExceeded},
		{"over_hard_cap", time.Hour + time.Nanosecond, 2 * time.Hour, 0, ErrTTLExceeded},
		{"zero_uses_policy", 0, 15 * time.Minute, 15 * time.Minute, nil},
		{"zero_uses_one_hour_cap", 0, 2 * time.Hour, time.Hour, nil},
		{"short_explicit", 15 * time.Minute, 30 * time.Minute, 15 * time.Minute, nil},
		{"negative_requested", -1, time.Hour, 0, ErrInvalidTTL},
		{"zero_policy_denied", 0, 0, 0, ErrInvalidTTL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			expires := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
			client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				writeToken(w, fakeToken(t), expires)
			}, nil)
			req := validRequest()
			req.TTL = tc.requested
			before := time.Now().UTC()
			result, err := client.CreateInstallationToken(context.Background(), fakeToken(t), req, tc.maximum)
			after := time.Now().UTC()
			if !errors.Is(err, tc.wantErr) {
				t.Fatal("unexpected TTL validation error")
			}
			if tc.wantErr != nil {
				if calls.Load() != 0 || result.Token != "" {
					t.Fatal("invalid TTL must fail before issuing an upstream token")
				}
				return
			}
			if calls.Load() != 1 || !result.ExpiresAt.Equal(expires) {
				t.Fatal("successful issuance must preserve upstream expiration")
			}
			lower, upper := before.Add(tc.want), after.Add(tc.want)
			if expires.Before(lower) {
				lower = expires
			}
			if expires.Before(upper) {
				upper = expires
			}
			if result.LocalEnforcementWindow.Before(lower) || result.LocalEnforcementWindow.After(upper) || result.LocalEnforcementWindow.After(result.ExpiresAt) {
				t.Fatal("local enforcement window must be bounded by effective TTL and upstream expiry")
			}
			if tc.want < time.Hour && !result.LocalEnforcementWindow.Before(result.ExpiresAt) {
				t.Fatal("sub-hour window must not falsify upstream expiry")
			}
		})
	}
}

func TestD_RevocationSuccessPermanentRetryableAndTimeout(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   RevokeResult
	}{
		{204, RevokeSucceeded}, {401, RevokePermanentFailure}, {403, RevokePermanentFailure},
		{422, RevokePermanentFailure}, {500, RevokeRetryableFailure}, {503, RevokeRetryableFailure},
		{408, RevokeRetryableFailure}, {429, RevokeRetryableFailure},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			token := fakeToken(t)
			client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodDelete || r.URL.Path != "/installation/token" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("revocation must use the installation token itself and the official endpoint")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(token))
			}, nil)
			result, err := client.RevokeInstallationToken(context.Background(), token)
			if result != tc.want || (err == nil) != (tc.want == RevokeSucceeded) {
				t.Fatal("incorrect revocation outcome")
			}
			if err != nil {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != tc.status || apiErr.Retryable != (tc.want == RevokeRetryableFailure) {
					t.Fatal("missing actionable revocation error classification")
				}
				if strings.Contains(err.Error(), token) {
					t.Fatal("revocation error leaked token")
				}
			}
		})
	}
	t.Run("timeout", func(t *testing.T) {
		client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}, &http.Client{Timeout: 20 * time.Millisecond})
		result, err := client.RevokeInstallationToken(context.Background(), fakeToken(t))
		var apiErr *APIError
		if result != RevokeRetryableFailure || !errors.As(err, &apiErr) || !apiErr.Timeout || !apiErr.Retryable {
			t.Fatal("timeout must be classified as retryable")
		}
	})
	t.Run("canceled", func(t *testing.T) {
		client := testClient(t, func(w http.ResponseWriter, r *http.Request) { t.Error("canceled request reached upstream") }, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		result, err := client.RevokeInstallationToken(ctx, fakeToken(t))
		if result != RevokeRetryableFailure || err == nil {
			t.Fatal("cancellation must preserve revocation for retry with a fresh context")
		}
	})
}

func TestGitHubRateLimitedRevocationStaysRetryable(t *testing.T) {
	for _, header := range []struct{ key, value string }{
		{"X-RateLimit-Remaining", "0"}, {"Retry-After", "60"},
	} {
		t.Run(header.key, func(t *testing.T) {
			client := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(header.key, header.value)
				w.WriteHeader(http.StatusForbidden)
			}, nil)
			result, err := client.RevokeInstallationToken(t.Context(), fakeToken(t))
			var apiErr *APIError
			if result != RevokeRetryableFailure || !errors.As(err, &apiErr) || !apiErr.Retryable || apiErr.StatusCode != 403 {
				t.Fatal("explicit throttling was not preserved for retry")
			}
		})
	}
}

func TestE_ErrorsAndLogsNeverContainPrivateKeyOrToken(t *testing.T) {
	_, privatePEM := testKey(t)
	token := fakeToken(t)
	appJWT, err := NewAppJWT("123", privatePEM)
	if err != nil {
		t.Fatal("sign test JWT failed")
	}
	var output bytes.Buffer
	oldWriter, oldSlog := log.Writer(), slog.Default()
	log.SetOutput(&output)
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(oldSlog); log.SetOutput(oldWriter) })

	assertSafe := func(text string) {
		t.Helper()
		pemLines := strings.Split(string(privatePEM), "\n")
		for _, sensitive := range []string{string(privatePEM), pemLines[1], token, appJWT} {
			if strings.Contains(text, sensitive) {
				t.Fatal("credential appeared in error or logging output")
			}
		}
	}
	checkError := func(err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected deliberately failed request")
		}
		assertSafe(err.Error())
		assertSafe(fmt.Sprintf("%v %+v %#v", err, err, err))
		log.Print(err)
		slog.Error("adapter failure", "error", err)
	}

	malformedDER := append(append([]byte(token), privatePEM...), []byte(token)...)
	_, err = NewAppJWT("123", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: malformedDER}))
	checkError(err)
	_, err = NewClient("https://"+token+"@invalid.local", nil)
	checkError(err)

	for _, status := range []int{401, 503} {
		client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write(append(append([]byte{}, privatePEM...), []byte(token)...))
		}, nil)
		_, err = client.CreateInstallationToken(context.Background(), appJWT, validRequest(), time.Hour)
		checkError(err)
		_, err = client.RevokeInstallationToken(context.Background(), token)
		checkError(err)
	}

	brokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("hijack loopback response failed")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(brokenServer.Close)
	brokenClient, err := NewClient(brokenServer.URL+"/"+token, nil)
	if err != nil {
		t.Fatal("create network failure test client failed")
	}
	_, err = brokenClient.CreateInstallationToken(context.Background(), appJWT, validRequest(), time.Hour)
	checkError(err)
	result, err := brokenClient.RevokeInstallationToken(context.Background(), token)
	checkError(err)
	if result != RevokeRetryableFailure {
		t.Fatal("connection failure must remain retryable")
	}

	var cleanups atomic.Int64
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			cleanups.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"token": token, "expires_at": token})
	}, nil)
	_, err = client.CreateInstallationToken(context.Background(), appJWT, validRequest(), time.Hour)
	checkError(err)
	var responseErr *TokenResponseError
	if !errors.As(err, &responseErr) || !errors.Is(err, ErrInvalidResponse) || cleanups.Load() != 1 || responseErr.CleanupResult != RevokeRetryableFailure || responseErr.PendingRevocationToken() != token {
		t.Fatal("failed cleanup must preserve a revocation handle for the lifecycle layer")
	}
	encoded, err := json.Marshal(responseErr)
	if err != nil {
		t.Fatal("marshal safe error metadata failed")
	}
	assertSafe(string(encoded))
	assertSafe(fmt.Sprintf("%v %+v %#v", *responseErr, *responseErr, *responseErr))
	credential := InstallationToken{Token: token}
	assertSafe(fmt.Sprintf("%v %+v %#v", credential, credential, credential))
	encoded, err = json.Marshal(credential)
	if err != nil {
		t.Fatal("marshal safe credential metadata failed")
	}
	assertSafe(string(encoded))
	log.Print(credential)
	slog.Info("safe credential metadata", "credential", credential)
	assertSafe(output.String())
}

func TestClientFixedOriginRedirectAndDefaultDeny(t *testing.T) {
	for _, address := range []string{"http://example.invalid", "file:///tmp/key", "https://user:password@example.invalid", "https://example.invalid?x=1", "https://example.invalid#fragment", "//example.invalid", "://"} {
		if _, err := NewClient(address, nil); !errors.Is(err, ErrInvalidConfig) {
			t.Error("invalid origin accepted")
		}
	}
	original := &http.Client{}
	defaultClient, err := NewClient("", original)
	if err != nil || defaultClient.baseURL != DefaultBaseURL || defaultClient.httpClient.Timeout != 30*time.Second || original.Timeout != 0 || original.CheckRedirect != nil {
		t.Fatal("constructor must safely copy client and provide bounded defaults")
	}
	var destinationCalls atomic.Int64
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { destinationCalls.Add(1) }))
	defer destination.Close()
	client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}, nil)
	if _, err := client.CreateInstallationToken(context.Background(), fakeToken(t), validRequest(), time.Hour); err == nil {
		t.Error("issuance redirect accepted")
	}
	if result, err := client.RevokeInstallationToken(context.Background(), fakeToken(t)); result != RevokePermanentFailure || err == nil {
		t.Error("revocation redirect accepted")
	}
	if destinationCalls.Load() != 0 {
		t.Fatal("redirect forwarded credentials to another endpoint")
	}

	var calls atomic.Int64
	client = testClient(t, func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }, nil)
	for _, change := range []func(*TokenRequest){
		func(r *TokenRequest) { r.RepositoryID = 0 },
		func(r *TokenRequest) { r.InstallationID = -1 },
		func(r *TokenRequest) { r.Contents = "" },
		func(r *TokenRequest) { r.Contents = "admin" },
	} {
		req := validRequest()
		change(&req)
		if _, err := client.CreateInstallationToken(context.Background(), fakeToken(t), req, time.Hour); !errors.Is(err, ErrInvalidRequest) {
			t.Error("invalid permission/repository accepted")
		}
	}
	if _, err := client.CreateInstallationToken(context.Background(), "invalid\ncredential", validRequest(), time.Hour); !errors.Is(err, ErrInvalidAuth) {
		t.Error("invalid credential accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached upstream")
	}
	var nilClient *Client
	if _, err := nilClient.CreateInstallationToken(context.Background(), "", validRequest(), time.Hour); !errors.Is(err, ErrInvalidConfig) {
		t.Error("nil client must not panic")
	}
}

func TestInvalidResponsesAreRejectedAndCleanedUp(t *testing.T) {
	for _, tc := range []struct {
		name        string
		response    func(string) string
		wantCleanup bool
	}{
		{"malformed_JSON", func(string) string { return "{" }, false},
		{"missing_token", func(string) string { return `{"expires_at":"2099-01-01T00:00:00Z"}` }, false},
		{"expired", func(s string) string { return fmt.Sprintf(`{"token":%q,"expires_at":"2000-01-01T00:00:00Z"}`, s) }, true},
		{"over_one_hour", func(s string) string {
			return fmt.Sprintf(`{"token":%q,"expires_at":%q}`, s, time.Now().UTC().Add(2*time.Hour).Format(time.RFC3339))
		}, true},
		{"trailing_JSON", func(s string) string {
			return fmt.Sprintf(`{"token":%q,"expires_at":%q} {}`, s, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
		}, true},
		{"oversized", func(s string) string {
			return fmt.Sprintf(`{"token":%q,"expires_at":%q}`, s, time.Now().UTC().Add(time.Hour).Format(time.RFC3339)) + strings.Repeat(" ", maxResponseSize)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := fakeToken(t)
			var cleanupCalls atomic.Int64
			client := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					if r.Header.Get("Authorization") != "Bearer "+token {
						t.Error("wrong cleanup credential")
					}
					cleanupCalls.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(tc.response(token)))
			}, nil)
			result, err := client.CreateInstallationToken(context.Background(), fakeToken(t), validRequest(), time.Hour)
			if !errors.Is(err, ErrInvalidResponse) || result.Token != "" {
				t.Fatal("invalid issuance response was accepted")
			}
			if (cleanupCalls.Load() == 1) != tc.wantCleanup {
				t.Fatal("unexpected active cleanup attempt")
			}
			var responseErr *TokenResponseError
			if errors.As(err, &responseErr) && responseErr.PendingRevocationToken() != "" {
				t.Fatal("successful cleanup must not retain token")
			}
		})
	}
}

// M3-04's test-only driver provisions an isolated administrator and sends real C4
// frames to hufud. Device keys live only in memory; credentials never enter logs.
package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bloodarea/hufu/internal/admin"
	"github.com/bloodarea/hufu/internal/bind"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/protocol"
	"github.com/bloodarea/hufu/internal/secret"
	storesql "github.com/bloodarea/hufu/internal/store/sqlite"
	"github.com/bloodarea/hufu/internal/tunnel"
	"github.com/pquerna/otp/totp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "e2e driver:", err)
		os.Exit(1)
	}
}
func run() error {
	ctx := context.Background()
	db, err := storesql.Open(ctx, os.Getenv("HUFU_E2E_DB"))
	if err != nil {
		return err
	}
	defer db.Close()
	if len(os.Args) > 1 && os.Args[1] == "seed-admin" {
		key, err := base64.StdEncoding.DecodeString(os.Getenv("HUFU_KEK"))
		if err != nil {
			return err
		}
		defer clear(key)
		hash, err := admin.HashPassword([]byte(os.Getenv("HUFU_E2E_PASSWORD")))
		if err != nil {
			return err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return err
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err = rand.Read(nonce); err != nil {
			return err
		}
		aad, err := secret.NewAAD(secret.TableAdminAuth, "m3-e2e", "admin", "totp", 1)
		if err != nil {
			return err
		}
		ciphertext := aead.Seal(nil, nonce, []byte(os.Getenv("HUFU_E2E_TOTP")), []byte(aad.String()))
		_, err = db.ExecContext(ctx, `INSERT INTO admin_auth(id,username,password_hash,totp_secret_ciphertext,totp_nonce,totp_kek_version,updated_at) VALUES('m3-e2e','m3-e2e',?,?,?,?,?)`, hash, ciphertext, nonce, 1, time.Now().UnixMilli())
		if err != nil {
			return err
		}
		fmt.Println(`{"seeded":true,"credential_source":"ephemeral random env"}`)
		return nil
	}
	device, err := identity.GenerateDevice("m3-04-e2e", time.Hour)
	if err != nil {
		return err
	}
	fingerprint, err := device.Fingerprint()
	if err != nil {
		return err
	}
	pins := tunnel.NewTrustStore(tunnel.FilePinStorage{Directory: os.Getenv("HUFU_E2E_TRUST")})
	if err = pins.Add(ctx, os.Getenv("HUFU_E2E_TUNNEL"), os.Getenv("HUFU_E2E_PIN")); err != nil {
		return err
	}
	// Only the registered upstream is a fixture. hufud, its authz, mTLS, DB and SSE are real.
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"name":"@m3e2e/pkg","version":"1.0.0"}`)
	}))
	defer upstream.Close()
	connect := func() (*tunnel.Session, error) {
		c, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		conn, e := tunnel.DialTLS(c, os.Getenv("HUFU_E2E_TUNNEL"), device, pins, tunnel.ClientOptions{SPKIPinOnly: true})
		if e != nil {
			return nil, e
		}
		s, e := tunnel.NewClientSession(conn, tunnel.SessionOptions{})
		if e != nil {
			conn.Close()
		}
		return s, e
	}
	call := func(s *tunnel.Session, method string, payload any) (protocol.ControlFrame, error) {
		stream, e := s.OpenControl(ctx)
		if e != nil {
			return protocol.ControlFrame{}, e
		}
		defer stream.Close()
		stream.SetDeadline(time.Now().Add(8 * time.Second))
		raw, _ := json.Marshal(payload)
		if e = protocol.WriteControlFrame(stream, protocol.ControlFrame{ID: "m3-04", Method: method, Payload: raw}); e != nil {
			return protocol.ControlFrame{}, e
		}
		return protocol.ReadControlFrame(stream)
	}
	encoder := json.NewEncoder(os.Stdout)
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		var q struct {
			Op       string `json:"op"`
			Provider string `json:"provider"`
			Method   string `json:"method"`
		}
		if err = json.Unmarshal(scanner.Bytes(), &q); err != nil {
			return err
		}
		result := map[string]any{"op": q.Op}
		switch q.Op {
		case "totp":
			code, e := totp.GenerateCode(os.Getenv("HUFU_E2E_TOTP"), time.Now())
			if e != nil {
				return e
			}
			result["code"] = code
		case "bind":
			s, e := connect()
			if e != nil {
				return e
			}
			challenge, e := call(s, "BindRequest", map[string]string{"phase": "challenge"})
			if e != nil {
				s.Close()
				return e
			}
			var c struct {
				Challenge []byte `json:"challenge"`
			}
			if e = json.Unmarshal(challenge.Payload, &c); e != nil || len(c.Challenge) != 32 {
				return fmt.Errorf("invalid bind challenge")
			}
			signature, e := device.Sign(rand.Reader, c.Challenge, crypto.Hash(0))
			if e != nil {
				return e
			}
			response, e := call(s, "BindRequest", bind.Payload{PubkeyEd25519: device.Public().(ed25519.PublicKey), Fingerprint: fingerprint, Hostname: "m3-04-browser-device", OS: runtime.GOOS, Arch: runtime.GOARCH, Challenge: c.Challenge, Signature: signature})
			s.Close()
			if e != nil {
				return e
			}
			var b struct {
				Code string `json:"code"`
			}
			json.Unmarshal(response.Payload, &b)
			if len(b.Code) != 8 {
				return fmt.Errorf("binding not issued: %s", response.Error)
			}
			var id, status string
			var size int
			if e = db.QueryRow(`SELECT id,status,length(code_hash) FROM device_bind_requests WHERE fingerprint=?`, fingerprint).Scan(&id, &status, &size); e != nil {
				return e
			}
			result["code"] = b.Code
			result["id"] = id
			result["status"] = status
			result["code_hash_bytes"] = size
			result["fingerprint"] = fingerprint
		case "ping":
			s, e := connect()
			if e != nil {
				return e
			}
			response, e := call(s, "Ping", map[string]any{})
			s.Close()
			if e != nil {
				return e
			}
			result["error"] = response.Error
			result["success"] = !response.Error.Failed()
		case "device":
			var id, status string
			e := db.QueryRow(`SELECT id,status FROM devices WHERE fingerprint=?`, fingerprint).Scan(&id, &status)
			if e != nil {
				result["absent"] = true
			} else {
				result["id"] = id
				result["status"] = status
				var count int
				db.QueryRow(`SELECT count(*) FROM policies WHERE device_id=?`, id).Scan(&count)
				result["policies"] = count
			}
		case "audit-fixture":
			// Diagnostic setup only: requires the same device to be approved through real Admin CLI first.
			var id string
			if e := db.QueryRow(`SELECT id FROM devices WHERE fingerprint=? AND status='active'`, fingerprint).Scan(&id); e != nil {
				return e
			}
			_, e := db.Exec(`INSERT INTO providers(id,name,kind,base_url,config_json,created_at,updated_at) VALUES('m3-audit-fixture','m3-audit-fixture','registry',?,'{"allow_private_network":true}',0,0)`, upstream.URL)
			if e != nil {
				return e
			}
			_, e = db.Exec(`INSERT INTO policies(id,device_id,provider_id,resource_pattern,actions_json,route_mode,created_at,updated_at) VALUES('m3-audit-fixture',?,'m3-audit-fixture','@m3e2e/pkg','["npm:install"]','proxy',0,0)`, id)
			if e != nil {
				return e
			}
			result["provider"] = "m3-audit-fixture"
			result["upstream"] = upstream.URL
			result["setup"] = "SQL fixture after real CLI approval; not UI policy evidence"
		case "audit-evidence":
			rows, e := db.Query(`SELECT id,ts,correlation_id,decision,action FROM audit_logs WHERE provider_id=? ORDER BY id DESC LIMIT 10`, q.Provider)
			if e != nil {
				return e
			}
			events := []map[string]any{}
			for rows.Next() {
				var id, ts int64
				var correlation, decision, action string
				if e = rows.Scan(&id, &ts, &correlation, &decision, &action); e != nil {
					return e
				}
				events = append(events, map[string]any{"id": id, "time": ts, "correlation_id": correlation, "decision": decision, "action": action})
			}
			rows.Close()
			result["events"] = events
		case "fixture-upstream":
			// Change ONLY the isolated test provider's transport endpoint after the UI has saved it.
			// Preserve the policy and encrypted PAT written via the actual UI/API.
			res, e := db.Exec(`UPDATE providers SET base_url=?,config_json='{"allow_private_network":true}' WHERE id=?`, upstream.URL, q.Provider)
			if e != nil {
				return e
			}
			n, _ := res.RowsAffected()
			result["updated"] = n
			result["upstream"] = upstream.URL
		case "proxy":
			before := hits.Load()
			s, e := connect()
			if e != nil {
				return e
			}
			stream, e := s.OpenProxy(ctx)
			if e != nil {
				s.Close()
				return e
			}
			stream.SetDeadline(time.Now().Add(8 * time.Second))
			method := strings.ToUpper(q.Method)
			if method == "" {
				method = "GET"
			}
			e = protocol.WriteProxyRequest(stream, protocol.ProxyRequest{ProviderID: q.Provider, Method: method, NormalizedPath: "/@m3e2e/pkg", Headers: map[string][]string{"Content-Length": {"0"}}})
			if e != nil {
				return e
			}
			response, e := protocol.ReadProxyResponse(stream)
			stream.Close()
			s.Close()
			if e != nil {
				return e
			}
			result["status"] = response.StatusCode
			result["error"] = response.Error
			result["upstream_hits"] = hits.Load() - before
		default:
			return fmt.Errorf("unknown operation")
		}
		if err = encoder.Encode(result); err != nil {
			return err
		}
	}
	return scanner.Err()
}

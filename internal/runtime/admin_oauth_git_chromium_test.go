// Opt-in real Chromium navigation across origins, with the production Strict
// admin cookie and shipped console, and an isolated compliant HTTPS issuer.
package runtime

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	webassets "github.com/bloodarea/hufu/web"
)

func TestOAuthGitBrowserChromium(t *testing.T) {
	chromiumPackage := os.Getenv("HUFU_CHROMIUM_PACKAGE")
	playwrightPackage := os.Getenv("HUFU_PLAYWRIGHT_PACKAGE")
	if chromiumPackage == "" || playwrightPackage == "" {
		t.Skip("opt in with HUFU_CHROMIUM_PACKAGE and HUFU_PLAYWRIGHT_PACKAGE")
	}
	c := newAdminWireClient(t)
	c.step(t, true)
	c.r.cfg.Assets = webassets.FS()
	var challenge string
	var tokenCalls int
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/authorize" {
			q := r.URL.Query()
			challenge = q.Get("code_challenge")
			if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != c.r.adminURL+oauthGitCallback {
				w.WriteHeader(400)
				return
			}
			http.Redirect(w, r, q.Get("redirect_uri")+"?"+(url.Values{"state": {q.Get("state")}, "code": {"chromium-local-code"}}).Encode(), 302)
			return
		}
		if r.URL.Path != "/oauth/token" || r.ParseForm() != nil {
			w.WriteHeader(400)
			return
		}
		digest := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if r.Form.Get("code") != "chromium-local-code" || challenge != base64.RawURLEncoding.EncodeToString(digest[:]) {
			w.WriteHeader(400)
			return
		}
		tokenCalls++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "chromium-local-access", "refresh_token": "chromium-local-refresh", "token_type": "Bearer", "expires_in": 60})
	}))
	defer issuer.Close()
	c.r.oauthGitHTTPClient = issuer.Client()
	adminServer := httptest.NewUnstartedServer(nil)
	c.r.adminURL = "https://localhost:" + strings.Split(adminServer.Listener.Addr().String(), ":")[1]
	handler, e := c.r.adminHandler(c.r.adminURL)
	if e != nil {
		t.Fatal(e)
	}
	adminServer.Config.Handler = handler
	c.h = handler
	adminServer.StartTLS()
	defer adminServer.Close()
	begin := wireJSON(t, map[string]any{"authorization_url": issuer.URL + "/oauth/authorize", "provider": map[string]any{"kind": "oauth2git", "name": "chromium-fixture", "base_url": issuer.URL, "config": map[string]any{"client_id": "chromium-local-client", "token_url": issuer.URL + "/oauth/token", "scopes": []string{"read_repository"}}}})
	var out map[string]string
	res := c.call(t, "POST", "/api/v1/providers/oauth/git/begin", begin, 200)
	if json.Unmarshal(res.Body.Bytes(), &out) != nil {
		t.Fatal("bad auth URL")
	}
	runOAuthGitChromium(t, c, out["authorization_url"], "", "")
	if tokenCalls != 1 {
		t.Fatal("expected one exchange")
	}
}

func runOAuthGitChromium(t *testing.T, c *adminWireClient, authorization, user, password string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"authorization": authorization, "user": user, "password": password, "origin": c.r.adminURL, "sidName": c.sid.Name, "sid": c.sid.Value, "csrfName": c.csrf.Name, "csrf": c.csrf.Value})
	const script = `
const fs=require('node:fs');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
(async()=>{
 const chromiumModule=await import(process.env.HUFU_CHROMIUM_PACKAGE);
 const chromium=chromiumModule.default;
 const {chromium:launcher}=require(process.env.HUFU_PLAYWRIGHT_PACKAGE);
 const browser=await launcher.launch({args:chromium.args,executablePath:await chromium.executablePath(),headless:true});
 try {
   const context=await browser.newContext({ignoreHTTPSErrors:true});
   await context.addCookies([{name:input.sidName,value:input.sid,url:input.origin,secure:true,httpOnly:true,sameSite:'Strict'},
      {name:input.csrfName,value:input.csrf,url:input.origin,secure:true,sameSite:'Strict'}]);
   const page=await context.newPage();
   const finished=page.waitForResponse(x=>x.url().endsWith('/api/v1/providers/oauth/git/finish'),{timeout:25000});
   finished.catch(()=>{});
   await page.goto(input.authorization);
   if(input.user){
     await page.locator('input[name=user_name]').fill(input.user);
     await page.locator('input[name=password]').fill(input.password);
     await page.locator('input[name=password]').press('Enter');
     const allow=page.locator('form[action$="/login/oauth/grant"] :is(button,input)[type=submit]').first();
     const next=await Promise.race([finished.then(()=>null),allow.waitFor({timeout:6000}).then(()=>allow).catch(()=>null)]);
     if(next) await next.click();
   }
   const response=await finished.catch(async()=>{throw new Error('OAuth completion not observed at '+new URL(page.url()).pathname+' ('+await page.title()+')');});
   if(response.status()!==201||new URL(page.url()).search)throw new Error('OAuth finish did not persist credential and remove callback query: '+response.status());
 } finally { await browser.close(); }
})().catch(e=>{console.error(e.message);process.exitCode=1});
`
	path := filepath.Join(t.TempDir(), "browser.cjs")
	if e := os.WriteFile(path, []byte(script), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(t.Context(), "node", path)
	cmd.Stdin = strings.NewReader(string(payload))
	if log, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(fmt.Errorf("Chromium OAuth fixture: %w: %s", e, log))
	}
}

// Gitea is a real disposable process. TLS terminates at the loopback fixture;
// no insecure TLS option is passed to Hufu's production OAuth transport.
func TestOAuthGitBrowserChromiumGitea(t *testing.T) {
	bin := os.Getenv("HUFU_GITEA_TEST_BINARY")
	if bin == "" || os.Getenv("HUFU_CHROMIUM_PACKAGE") == "" || os.Getenv("HUFU_PLAYWRIGHT_PACKAGE") == "" {
		t.Skip("opt in with Gitea and Chromium fixtures")
	}
	c := newAdminWireClient(t)
	c.step(t, true)
	c.r.cfg.Assets = webassets.FS()
	adminServer := httptest.NewUnstartedServer(nil)
	c.r.adminURL = "https://localhost:" + strings.Split(adminServer.Listener.Addr().String(), ":")[1]
	handler, e := c.r.adminHandler(c.r.adminURL)
	if e != nil {
		t.Fatal(e)
	}
	adminServer.Config.Handler = handler
	c.h = handler
	adminServer.StartTLS()
	defer adminServer.Close()
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	ln.Close()
	target, e := url.Parse("http://" + addr)
	if e != nil {
		t.Fatal(e)
	}
	reverse := httputil.NewSingleHostReverseProxy(target)
	reverse.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(502) }
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.Header.Set("X-Forwarded-Proto", "https")
		reverse.ServeHTTP(w, req)
	}))
	defer issuer.Close()
	c.r.oauthGitHTTPClient = issuer.Client()
	dir := t.TempDir()
	ini := fmt.Sprintf("APP_NAME = Fixture\nRUN_MODE = prod\nWORK_PATH = %s\n[server]\nHTTP_ADDR = 127.0.0.1\nHTTP_PORT = %s\nROOT_URL = %s/\nAPP_DATA_PATH = %s\nDISABLE_SSH = true\n[database]\nDB_TYPE = sqlite3\nPATH = %s\n[security]\nINSTALL_LOCK = true\n[service]\nDISABLE_REGISTRATION = true\n[actions]\nENABLED = false\n[log]\nLEVEL = Critical\n", dir, strings.Split(addr, ":")[1], issuer.URL, filepath.Join(dir, "data"), filepath.Join(dir, "gitea.db"))
	cfg := filepath.Join(dir, "app.ini")
	if e := os.WriteFile(cfg, []byte(ini), 0600); e != nil {
		t.Fatal(e)
	}
	run := func(args ...string) *exec.Cmd {
		p := exec.CommandContext(t.Context(), bin, append([]string{"--work-path", dir, "--config", cfg}, args...)...)
		p.Dir = dir
		p.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "USER=agent", "GITEA_WORK_DIR=" + dir, "GITEA_CUSTOM=" + dir}
		return p
	}
	server := run("web")
	if e := server.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	for n := 0; ; n++ {
		res, e := issuer.Client().Get(issuer.URL + "/api/v1/version")
		if e == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		if n >= 100 {
			t.Fatal("Gitea did not start")
		}
		time.Sleep(100 * time.Millisecond)
	}
	const user = "fixtureowner"
	password := "Az!" + fmt.Sprintf("%x", rand.Text())
	if e := run("admin", "user", "create", "--username", user, "--email", "fixture@example.invalid", "--password", password, "--admin", "--must-change-password=false").Run(); e != nil {
		t.Fatal("fixture user setup failed")
	}
	appBody, _ := json.Marshal(map[string]any{"name": "Hufu fixture", "redirect_uris": []string{c.r.adminURL + oauthGitCallback}, "confidential_client": true, "skip_secondary_authorization": true})
	req, e := http.NewRequestWithContext(t.Context(), "POST", issuer.URL+"/api/v1/user/applications/oauth2", bytes.NewReader(appBody))
	if e != nil {
		t.Fatal(e)
	}
	req.SetBasicAuth(user, password)
	req.Header.Set("Content-Type", "application/json")
	res, e := issuer.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	var app struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	if res.StatusCode != 201 || json.NewDecoder(res.Body).Decode(&app) != nil || app.ID == "" || app.Secret == "" {
		t.Fatalf("fixture app setup failed: %d", res.StatusCode)
	}
	res.Body.Close()
	begin := wireJSON(t, map[string]any{"authorization_url": issuer.URL + "/login/oauth/authorize", "client_secret": app.Secret, "provider": map[string]any{"kind": "oauth2git", "name": "gitea-oauth-fixture", "base_url": issuer.URL, "config": map[string]any{"client_id": app.ID, "token_url": issuer.URL + "/login/oauth/access_token", "scopes": []string{"read:repository"}}}})
	var out map[string]string
	if json.Unmarshal(c.call(t, "POST", "/api/v1/providers/oauth/git/begin", begin, 200).Body.Bytes(), &out) != nil {
		t.Fatal("bad auth URL")
	}
	runOAuthGitChromium(t, c, out["authorization_url"], user, password)
}

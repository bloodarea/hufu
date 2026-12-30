// manager.go implements explicit, authenticated update checks and preparation.
// The GitHub owner/repository and asset names are fixed; no request-supplied URL or credential is used.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bloodarea/hufu/internal/version"
)

const feed = "https://api.github.com/repos/bloodarea/hufu/releases?per_page=30"
const feedPageSize = 30
const feedMaxPages = 10
const releases = "https://github.com/bloodarea/hufu/releases/"

type asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
}
type release struct {
	Tag        string  `json:"tag_name"`
	Name       string  `json:"name"`
	Published  string  `json:"published_at"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []asset `json:"assets"`
}
type CheckResult struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion"`
	UpdateAvailable bool   `json:"updateAvailable"`
	CanInstall      bool   `json:"canInstall"`
	ReleaseName     string `json:"releaseName"`
	PublishedAt     string `json:"publishedAt"`
	Channel         string `json:"channel"`
	ReleaseURL      string `json:"releaseUrl"`
}
type Plan struct {
	Current     string `json:"current"`
	Target      string `json:"target"`
	SHA256      string `json:"sha256"`
	DataVersion int    `json:"dataVersion"`
}
type Manager struct {
	mu           sync.Mutex
	client       *http.Client
	root         string
	schema       int
	readyDir     string
	readyVersion string
	applying     bool
	cached       release
	checked      time.Time
}

func New(desktop bool, schema int) *Manager {
	m := &Manager{schema: schema, client: &http.Client{Timeout: 5 * time.Minute, CheckRedirect: redirectPolicy}}
	if desktop {
		exe, e := os.Executable()
		if e == nil && strings.EqualFold(filepath.Base(exe), desktopExe) {
			// Only the default portable desktop startup is restartable. Customized or
			// headless listeners are updated manually via the deployment mechanism.
			args := os.Args[1:]
			if len(args) == 0 || (len(args) == 1 && args[0] == "serve") {
				if os.Getenv("HUFU_DATA_DIR") == "" && os.Getenv("HUFU_ADMIN_ADDR") == "" && os.Getenv("HUFU_TUNNEL_ADDR") == "" {
					m.root = filepath.Dir(exe)
				}
			}
		}
	}
	return m
}
func redirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" {
		return errors.New("update_redirect_rejected")
	}
	if len(via) > 0 && via[0].URL.Host == "api.github.com" {
		return errors.New("update_redirect_rejected")
	}
	switch req.URL.Host {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com":
		return nil
	}
	return errors.New("update_redirect_rejected")
}
func (m *Manager) request(ctx context.Context, raw string) (*http.Response, error) {
	q, e := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if e != nil {
		return nil, errors.New("update_request_failed")
	}
	q.Header.Set("User-Agent", "Hufu/"+version.Version)
	q.Header.Set("Accept", "application/octet-stream,application/vnd.github+json")
	r, e := m.client.Do(q)
	if e != nil {
		return nil, errors.New("update_network_failed")
	}
	if r.StatusCode != http.StatusOK {
		r.Body.Close()
		return nil, errors.New("update_feed_failed")
	}
	return r, nil
}
func channelRank(c string) int {
	switch c {
	case "alpha":
		return 0
	case "beta":
		return 1
	case "rc":
		return 2
	case "stable":
		return 3
	}
	return -1
}
func pick(list []release, current string) (release, bool) {
	var best release
	found := false
	currentChannel, e := version.Channel(current)
	if e != nil {
		return best, false
	}
	for _, r := range list {
		if r.Draft || !strings.HasPrefix(r.Tag, "v") {
			continue
		}
		v := strings.TrimPrefix(r.Tag, "v")
		ch, e := version.Channel(v)
		if e != nil || channelRank(ch) < channelRank(currentChannel) || r.Prerelease != (ch != "stable") {
			continue
		}
		if !found {
			best = r
			found = true
			continue
		}
		c, e := version.Compare(v, strings.TrimPrefix(best.Tag, "v"))
		if e == nil && c > 0 {
			best = r
		}
	}
	return best, found
}
func (m *Manager) latest(ctx context.Context) (release, error) {
	if !m.checked.IsZero() && time.Since(m.checked) < time.Minute {
		return m.cached, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Generate page URLs from the fixed repository feed; never follow a server-
	// supplied Link URL. Bound the scan and fail rather than report an
	// incomplete search as the latest release.
	var l []release
	for page := 1; page <= feedMaxPages; page++ {
		raw := feed
		if page > 1 {
			raw += "&page=" + strconv.Itoa(page)
		}
		r, e := m.request(ctx, raw)
		if e != nil {
			return release{}, e
		}
		b, e := readBounded(r.Body, 1<<20)
		r.Body.Close()
		if e != nil {
			return release{}, e
		}
		var rows []release
		if json.Unmarshal(b, &rows) != nil || rows == nil || len(rows) > feedPageSize {
			return release{}, errors.New("update_feed_invalid")
		}
		l = append(l, rows...)
		if len(rows) < feedPageSize {
			break
		}
		if page == feedMaxPages {
			return release{}, errors.New("update_feed_page_limit")
		}
	}
	best, ok := pick(l, version.Version)
	if !ok {
		return release{}, errors.New("update_no_release")
	}
	m.cached, m.checked = best, time.Now()
	return best, nil
}
func assetURL(r release, name string) (string, bool) {
	expected := releases + "download/" + r.Tag + "/" + name
	count := 0
	for _, a := range r.Assets {
		if a.Name == name && a.URL == expected {
			count++
		}
	}
	u, e := url.Parse(expected)
	return expected, count == 1 && e == nil && u.Host == "github.com"
}
func (m *Manager) installed() (Manifest, error) {
	if m.root == "" || m.schema <= 0 {
		return Manifest{}, errors.New("update_manual_only")
	}
	fi, e := os.Lstat(m.root)
	if e != nil || !fi.IsDir() || isReparse(m.root, fi) {
		return Manifest{}, errors.New("update_manual_only")
	}
	f, e := safePath(m.root, manifestName)
	if e != nil {
		return Manifest{}, e
	}
	x, e := readManifest(f)
	if e != nil {
		return Manifest{}, errors.New("update_manual_only")
	}
	if e = x.validate(version.Version, m.schema); e != nil {
		return Manifest{}, e
	}
	for _, n := range []string{desktopExe, helperName} {
		if e = verifyFiles(m.root, x, []string{n}); e != nil {
			return Manifest{}, errors.New("update_manual_only")
		}
	}
	return x, nil
}
func (m *Manager) Check(ctx context.Context) (CheckResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o := CheckResult{CurrentVersion: version.Version}
	r, e := m.latest(ctx)
	if e != nil {
		return o, e
	}
	v := strings.TrimPrefix(r.Tag, "v")
	o.LatestVersion = v
	o.ReleaseName = v
	o.PublishedAt = r.Published
	o.Channel, _ = version.Channel(v)
	o.ReleaseURL = releases + "tag/" + r.Tag
	c, e := version.Compare(v, version.Version)
	if e != nil {
		return o, e
	}
	o.UpdateAvailable = c > 0
	_, a := assetURL(r, packageName(v))
	_, b := assetURL(r, packageName(v)+".sha256")
	_, e = m.installed()
	o.CanInstall = a && b && e == nil
	return o, nil
}
func (m *Manager) Prepare(ctx context.Context, target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applying {
		return errors.New("update_busy")
	}
	if _, e := m.installed(); e != nil {
		return e
	}
	r, e := m.latest(ctx)
	if e != nil {
		return e
	}
	v := strings.TrimPrefix(r.Tag, "v")
	c, e := version.Compare(v, version.Version)
	if e != nil || c <= 0 || target != v {
		return errors.New("update_version_mismatch")
	}
	name := packageName(v)
	zipURL, a := assetURL(r, name)
	sumURL, b := assetURL(r, name+".sha256")
	if !a || !b {
		return errors.New("update_assets_missing")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	res, e := m.request(ctx, sumURL)
	if e != nil {
		return e
	}
	sums, e := readBounded(res.Body, 4096)
	res.Body.Close()
	if e != nil {
		return e
	}
	fields := strings.Fields(string(sums))
	if len(fields) != 2 || !validHash(fields[0]) || fields[1] != name {
		return errors.New("update_checksum_invalid")
	}
	stage, e := os.MkdirTemp(m.root, ".hufu-update-")
	if e != nil {
		return errors.New("update_storage_unavailable")
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(stage)
		}
	}()
	res, e = m.request(ctx, zipURL)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	f, e := os.OpenFile(filepath.Join(stage, "package.zip"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	sum := sha256.New()
	n, copyE := io.Copy(io.MultiWriter(f, sum), io.LimitReader(res.Body, maxZip+1))
	closeE := f.Close()
	if n <= 0 || n > maxZip || copyE != nil || closeE != nil || hex.EncodeToString(sum.Sum(nil)) != fields[0] {
		return errors.New("update_checksum_failed")
	}
	if _, e = extract(filepath.Join(stage, "package.zip"), filepath.Join(stage, "payload"), v, m.schema); e != nil {
		return e
	}
	plan := Plan{Current: version.Version, Target: v, SHA256: fields[0], DataVersion: m.schema}
	p, _ := json.Marshal(plan)
	if e = os.WriteFile(filepath.Join(stage, "plan.json"), p, 0600); e != nil {
		return e
	}
	if m.readyDir != "" {
		_ = os.RemoveAll(m.readyDir)
	}
	m.readyDir, m.readyVersion = stage, v
	success = true
	return nil
}
func (m *Manager) Arm(target string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.applying || m.readyDir == "" || target != m.readyVersion {
		return errors.New("update_not_prepared")
	}
	if _, e := m.installed(); e != nil {
		return e
	}
	if e := startHelper(m.root, m.readyDir); e != nil {
		return e
	}
	m.applying = true
	return nil
}

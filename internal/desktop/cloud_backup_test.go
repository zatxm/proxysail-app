package desktop

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/zalando/go-keyring"
	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/ruledata"
)

func TestSSHSyncUsesAppKnownHosts(t *testing.T) {
	a := testApp(t)
	for _, kind := range []string{"SSH", "SFTP"} {
		target := cloudbackup.Target{Kind: kind, Endpoint: "sync.example", User: "demo", KnownHostsFile: "other-file"}
		if err := a.SaveSyncTarget(t.Context(), target, "", "", SyncTargetOptions{}); err != nil {
			t.Fatal(err)
		}
		prefs, err := a.SyncPreferences()
		if err != nil {
			t.Fatal(err)
		}
		saved := prefs.Targets[len(prefs.Targets)-1]
		if saved.KnownHostsFile != "" {
			t.Fatal("trust path persisted in sync settings")
		}
		for _, p := range []cloudbackup.Target{target, saved} {
			routed, err := a.proxySyncTarget(p)
			if err != nil || routed.KnownHostsFile != filepath.Join(filepath.Dir(a.path), "known_hosts") {
				t.Fatalf("%s should use the app data directory: %v", kind, err)
			}
		}
	}
}

func TestEncryptedBackupRoundTrip(t *testing.T) {
	a := seedBackupApp(t)
	preset := profile.WindowSize{Width: 1280, Height: 720}
	settings := a.GetState().Config.Settings
	settings.Appearance, settings.WindowPreset = "black-gold", preset
	settings.AutoCheckUpdates = true
	settings.UpdateViaProxy = true
	if err := a.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	root := a.ruleDataDir()
	if err := ruledata.Ensure(root); err != nil {
		t.Fatal(err)
	}
	originalGeneration, err := ruledata.Current(root)
	if err != nil {
		t.Fatal(err)
	}
	path, err := a.ExportEncryptedBackup(t.TempDir(), "test-backup-password")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, []byte("backup.test")) {
		t.Fatalf("backup should be encrypted: %v", err)
	}
	b := testApp(t)
	if err := b.RestoreEncryptedBackup(path, "incorrect-password"); err == nil || len(b.GetState().Config.Nodes) != 0 {
		t.Fatalf("wrong password changed the destination: %v", err)
	}
	if err := b.RestoreEncryptedBackup(path, "test-backup-password"); err != nil {
		t.Fatal(err)
	}
	got := b.snapshotConfig()
	if len(got.Nodes) != 1 || got.Nodes[0].Password != "private" || got.Settings.Appearance != "black-gold" ||
		got.Settings.WindowPreset != preset || !got.Settings.AutoCheckUpdates || !got.Settings.UpdateViaProxy ||
		got.ActiveFile != a.GetState().Config.ActiveFile {
		t.Fatal("missing node, active route or general preferences after restore")
	}
	destination, err := ruledata.Current(b.ruleDataDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rules-index.json", "sources.json"} {
		expected, err := os.ReadFile(filepath.Join(originalGeneration, name))
		if err != nil && name == "sources.json" && os.IsNotExist(err) {
			continue
		}
		actual, readErr := os.ReadFile(filepath.Join(destination, name))
		if err != nil || readErr != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("active rule data file %s changed: %v %v", name, err, readErr)
		}
	}
}

func TestDataSettingsBackupScope(t *testing.T) {
	a := testApp(t)
	settings := a.GetState().Config.Settings
	settings.ProxyLog, settings.DNSLog, settings.LogRetention = true, true, 7
	if err := a.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	b := testApp(t)
	other := b.GetState().Config.Settings
	other.Appearance = "dark"
	if err := b.SaveSettings(other); err != nil {
		t.Fatal(err)
	}
	const password = "test-backup-password"
	for _, category := range []string{"data", "settings"} {
		if err := a.SetSyncCategories([]string{category}); err != nil {
			t.Fatal(err)
		}
		path, err := a.ExportEncryptedBackup(t.TempDir(), password)
		if err != nil {
			t.Fatal(err)
		}
		if err = b.RestoreEncryptedBackup(path, password); err != nil {
			t.Fatal(err)
		}
		got := b.GetState().Config.Settings
		if !got.ProxyLog || !got.DNSLog || got.LogRetention != 7 {
			t.Fatalf("%s restore missed or overwrote log settings", category)
		}
		wantAppearance := other.Appearance
		if category == "settings" {
			wantAppearance = settings.Appearance
		}
		if got.Appearance != wantAppearance {
			t.Fatalf("%s restore changed the wrong appearance setting", category)
		}
	}
}

func TestApplicationAndConnectionBackupScopes(t *testing.T) {
	source := testApp(t)
	s := source.snapshotConfig().Settings
	preset := profile.WindowSize{Width: 1280, Height: 720}
	s.Language, s.Appearance, s.StartupWindow, s.Display = "en", "dark", "last", "wayland"
	s.WindowSizes, s.WindowPreset = []profile.WindowSize{preset}, preset
	s.AutoCheckUpdates, s.UpdateViaProxy = true, true
	s.SpeedURL, s.TestURL, s.TestTimeout, s.TestConcurrency = "https://speed.example", "https://latency.example", 123, 9
	s.Port, s.Mode = 32108, "global"
	s.Proxy = profile.ProxySettings{
		AllowLAN: true, Authentication: true, Username: "lan-user", Password: "lan-password",
		Upstream: profile.UpstreamProxy{Enabled: true, Type: "socks5", Server: "proxy.example", Port: 1080, Username: "upstream-user", Password: "upstream-password"},
	}
	unlimited, disabled := 0, false
	s.TCP = profile.TCPSettings{Fingerprint: "Firefox120", MaxRead: &unlimited}
	s.UDP = profile.UDPSettings{Relay: &disabled, BlockSTUN: true, Ports: "53,443", Timeout: 47}
	dns := profile.DefaultDNS()
	dns.Bootstrap, dns.Direct, dns.Proxy = "1.1.1.1", "tcp://1.0.0.1", "https://1.1.1.1/dns-query"
	dns.Policy, dns.Timeout, dns.Capacity = "DOMAIN-SUFFIX,example.org,direct", 12, 8192
	dns.FakeIP, dns.Persist = true, true
	s.DNS = &dns
	s.RuleAutoUpdate, s.RuleUpdateDays, s.RuleRegion = &disabled, 6, "us"
	if err := source.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		category string
		want     func(*profile.Settings)
	}{
		{cloudbackup.AppCategory, func(out *profile.Settings) {
			out.Language, out.Appearance, out.StartupWindow, out.Display = s.Language, s.Appearance, s.StartupWindow, s.Display
			out.WindowSizes, out.WindowPreset = s.WindowSizes, s.WindowPreset
			out.AutoCheckUpdates, out.UpdateViaProxy = s.AutoCheckUpdates, s.UpdateViaProxy
			out.SpeedURL, out.TestURL, out.TestTimeout, out.TestConcurrency = s.SpeedURL, s.TestURL, s.TestTimeout, s.TestConcurrency
		}},
		{cloudbackup.ProxyCategory, func(out *profile.Settings) { out.Port, out.Mode, out.Proxy = s.Port, s.Mode, s.Proxy }},
		{cloudbackup.TransportCategory, func(out *profile.Settings) { out.TCP, out.UDP = s.TCP, s.UDP }},
		{cloudbackup.DNSCategory, func(out *profile.Settings) { out.DNS = s.DNS }},
		{cloudbackup.RulesCategory, func(out *profile.Settings) {
			out.RuleAutoUpdate, out.RuleUpdateDays, out.RuleRegion = s.RuleAutoUpdate, s.RuleUpdateDays, s.RuleRegion
		}},
	} {
		t.Run(test.category, func(t *testing.T) {
			if err := source.SetSyncCategories([]string{test.category}); err != nil {
				t.Fatal(err)
			}
			const pass = "scope-test-password"
			path, err := source.ExportEncryptedBackup(t.TempDir(), pass)
			if err != nil {
				t.Fatal(err)
			}
			target := testApp(t)
			want := target.snapshotConfig().Settings
			test.want(&want)
			if err := target.RestoreEncryptedBackup(path, pass); err != nil {
				t.Fatal(err)
			}
			if got := target.snapshotConfig().Settings; !reflect.DeepEqual(got, want) {
				t.Fatal("restoring a single category lost settings or changed another category")
			}
		})
	}
}

func TestLegacySyncScopeIncludesFormerConnectionSettings(t *testing.T) {
	a := testApp(t)
	if err := os.WriteFile(a.syncPath(), []byte(`{"Categories":["settings","data"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	prefs, err := a.SyncPreferences()
	if err != nil {
		t.Fatal(err)
	}
	for _, category := range []string{cloudbackup.AppCategory, cloudbackup.ProxyCategory, cloudbackup.TransportCategory, cloudbackup.DNSCategory, cloudbackup.DataCategory} {
		if !prefs.Includes(category) {
			t.Fatalf("legacy settings lost %s", category)
		}
	}
	if err := a.SetSyncCategories([]string{cloudbackup.AppCategory}); err != nil {
		t.Fatal(err)
	}
	prefs, err = a.SyncPreferences()
	if err != nil || len(prefs.Categories) != 1 || prefs.Categories[0] != cloudbackup.AppCategory {
		t.Fatalf("new explicit scope was expanded: %+v %v", prefs.Categories, err)
	}
}

func TestSaveSyncTargetUsesStagedAuthorization(t *testing.T) {
	keyring.MockInit()
	a := testApp(t)
	p := cloudbackup.Target{Kind: cloudbackup.GoogleDrive, User: "fixture-client", File: "ProxySail/backup.psbak", GoogleVisible: true}
	options := SyncTargetOptions{Authorization: &SyncAuthorization{target: p, secret: "fixture-oauth-credential", account: "fixture-account"}}
	other := p
	other.User = "another-client"
	if err := a.SaveSyncTarget(t.Context(), other, "", "", options); err == nil {
		t.Fatal("authorization for a different OAuth client was accepted")
	}
	prefs, err := a.SyncPreferences()
	if err != nil || len(prefs.Targets) != 0 {
		t.Fatal("a rejected authorization wrote a target", err)
	}
	if err := a.SaveSyncTarget(t.Context(), p, "", "", options); err != nil {
		t.Fatal(err)
	}
	prefs, err = a.SyncPreferences()
	if err != nil {
		t.Fatal(err)
	}
	saved := prefs.Active()
	secret, err := cloudbackup.ReadSecret(saved.KeyRef)
	if err != nil || saved.Account != "fixture-account" || secret != options.Authorization.secret {
		t.Fatal("staged OAuth account was not committed to the keyring", err)
	}
}

func TestWebDAVSyncPreservesUncheckedDataAndDetectsConflicts(t *testing.T) {
	keyring.MockInit()
	var mu sync.Mutex
	var data []byte
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		user, password, ok := r.BasicAuth()
		if !ok || user != "fixture" || password != "access-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tag := fmt.Sprintf("\"v%d\"", writes)
		switch r.Method {
		case http.MethodGet:
			if data == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("ETag", tag)
			_, _ = w.Write(data)
		case http.MethodPut:
			if (data == nil && r.Header.Get("If-None-Match") != "*") ||
				(data != nil && r.Header.Get("If-Match") != tag) {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			content, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			data = content
			writes++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()
	a, b := seedBackupApp(t), testApp(t)
	var requests atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counter := requests.Add(1)
		w.Header().Set("Subscription-Userinfo", fmt.Sprintf("download=%d;total=1000", counter))
		fmt.Fprintf(w, "proxies:\n  - {name: fresh-node, type: ss, server: 127.0.0.1, port: 443, cipher: aes-256-gcm, password: feed-secret-%d}\nproxy-groups:\n  - {name: feed-policy, type: select, proxies: [fresh-node]}\nrules:\n  - DOMAIN,feed-rule.example,feed-policy\n", counter)
	}))
	defer feed.Close()
	if _, err := a.ImportSubscriptionOptions(profile.Subscription{URL: feed.URL, KeepRules: true, UserAgent: "fixture", Filter: "fresh"}); err != nil {
		t.Fatal(err)
	}
	a.config.Selected = a.config.Nodes[1].ID
	a.config.Subscriptions[0].UpdatedAt = "2023-01-02T03:04:05Z"
	preset := profile.WindowSize{Width: 1280, Height: 720}
	for _, app := range []*App{a, b} {
		if err := app.SaveSyncTarget(t.Context(), cloudbackup.Target{
			Kind: "WebDAV", URL: server.URL + "/backup.psbak", User: "fixture",
		}, "access-key", "backup-password", SyncTargetOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := app.RunBackupSync(t.Context(), "", "test", ""); err != nil {
			t.Fatal(err)
		}
	}
	setSettings := func(app *App, theme string, size profile.WindowSize) {
		t.Helper()
		settings := app.GetState().Config.Settings
		settings.Appearance, settings.WindowPreset = theme, size
		if err := app.SaveSettings(settings); err != nil {
			t.Fatal(err)
		}
	}
	syncApp := func(app *App) {
		t.Helper()
		if err := app.RunBackupSync(t.Context(), "", "sync", ""); err != nil {
			t.Fatal(err)
		}
	}
	remotePreset := profile.WindowSize{Width: 1440, Height: 900}
	setSettings(a, "dark", remotePreset)
	setSettings(b, "", preset)
	localPort := b.GetState().Config.Settings.Port
	remoteSettings := a.GetState().Config.Settings
	remoteSettings.Port, remoteSettings.Proxy.AllowLAN = 32108, true
	if err := a.SaveSettings(remoteSettings); err != nil {
		t.Fatal(err)
	}
	syncApp(a)
	mu.Lock()
	sealed := bytes.Clone(data)
	mu.Unlock()
	remote, err := cloudbackup.Open(sealed, "backup-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{nodesRecord, rulesRecord} {
		for _, cached := range []string{"feed-secret", "fresh-node", "feed-policy", "feed-rule.example", "usedBytes", "totalBytes", a.config.Subscriptions[0].UpdatedAt} {
			if bytes.Contains(remote[key], []byte(cached)) {
				t.Fatalf("%s leaked %s", key, cached)
			}
		}
	}
	if err := b.SetSyncCategories([]string{"nodes"}); err != nil {
		t.Fatal(err)
	}
	syncApp(b)
	if cfg := b.snapshotConfig(); len(cfg.Nodes) != 2 || cfg.Nodes[1].Password != "feed-secret-2" || cfg.Selected != a.config.Selected || len(cfg.PolicyGroups) != 1 || len(cfg.RuleOverlays) != 1 || cfg.Settings.Appearance == "dark" || cfg.Settings.WindowPreset != preset {
		t.Fatal("selective sync changed unchecked settings or missed the node")
	}
	syncApp(b)
	if requests.Load() != 2 {
		t.Fatal("ordinary sync re-downloaded the feed")
	}
	setSettings(b, "light", preset)
	if err := b.SetSyncCategories([]string{"nodes", "settings"}); err != nil {
		t.Fatal(err)
	}
	err = b.RunBackupSync(t.Context(), "", "sync", "")
	if err == nil || !strings.Contains(err.Error(), "同步冲突") {
		t.Fatalf("unsynced local preferences should conflict, got %v", err)
	}
	mu.Lock()
	count := writes
	mu.Unlock()
	if count != 1 {
		t.Fatalf("selective sync or conflict unexpectedly wrote remote data %d times", count)
	}
	if err := b.RunBackupSync(t.Context(), "", "restore", ""); err != nil {
		t.Fatal(err)
	}
	if cfg := b.GetState().Config; cfg.Settings.Appearance != "dark" || cfg.Settings.WindowPreset != remotePreset || cfg.Settings.Port != localPort {
		t.Fatal("cloud restore missed the general settings or changed the unchecked proxy")
	}
	if err := b.SetSyncCategories([]string{cloudbackup.ProxyCategory}); err != nil {
		t.Fatal(err)
	}
	syncApp(b)
	if cfg := b.GetState().Config; cfg.Settings.Port != remoteSettings.Port || !cfg.Settings.Proxy.AllowLAN || cfg.Settings.WindowPreset != remotePreset {
		t.Fatal("cloud sync missed the proxy settings or changed the unchecked resolution")
	}
	prefs, err := b.SyncPreferences()
	if err != nil || prefs.Active().KeyRef == "" {
		t.Fatalf("could not retrieve the saved key reference: %v", err)
	}
	target := prefs.Active()
	oldRef := target.KeyRef
	target.URL = server.URL + "/another-backup.psbak"
	if err = b.SaveSyncTarget(t.Context(), target, "", "", SyncTargetOptions{}); err != nil {
		t.Fatal(err)
	}
	prefs, err = b.SyncPreferences()
	if err != nil || prefs.Active().KeyRef != "" {
		t.Fatalf("a changed server target reused its old credentials: %v", err)
	}
	if _, err = cloudbackup.ReadSecret(oldRef); err == nil {
		t.Fatal("replaced target key was left in the keyring")
	}
}

func TestEncryptedBackupRebuildsSubscriptionReferences(t *testing.T) {
	var offline atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if offline.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/groups" {
			fmt.Fprint(w, `proxies:
  - {name: unique, type: ss, server: 127.0.0.1, port: 445, cipher: aes-256-gcm, password: feed-secret}
proxy-groups:
  - {name: entry, type: select, proxies: [unique]}
rules:
  - DOMAIN,live.example,entry`)
			return
		}
		fmt.Fprint(w, `proxies:
  - {name: duplicated, type: ss, server: 127.0.0.1, port: 443, cipher: aes-256-gcm, password: feed-secret}
  - {name: duplicated, type: ss, server: 127.0.0.1, port: 444, cipher: aes-256-gcm, password: feed-secret}
`)
	}))
	defer server.Close()
	a := testApp(t)
	if count, err := a.ImportSubscription(server.URL+"/?token=HIDDEN", false); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	if _, err := a.ImportSubscription(server.URL+"/groups", true); err != nil {
		t.Fatal(err)
	}
	first, second := a.config.Nodes[0].ID, a.config.Nodes[1].ID
	a.config.Selected = second
	a.config.Nodes[0].Favorite = true
	dns := profile.DefaultDNS()
	a.config.Settings.DNS = &dns
	a.config.Settings.DNS.ProxyRoute, a.config.Settings.DNS.ProxyNode = "node", first
	policy := a.config.PolicyGroups[0].Ref()
	a.config.Rules = []profile.Rule{{ID: "custom", Type: "domain", Value: "manual.test", Action: policy}}
	path, err := a.ExportEncryptedBackup(t.TempDir(), "fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := cloudbackup.Open(data, "fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range records {
		if bytes.Contains(v, []byte("feed-secret")) || bytes.Contains(v, []byte("duplicated")) || bytes.Contains(v, []byte("live.example")) {
			t.Fatal("encrypted backup includes cached subscription data")
		}
	}
	b := seedBackupApp(t)
	before := b.snapshotConfig()
	offline.Store(true)
	if err := b.RestoreEncryptedBackup(path, "fixture-password"); err == nil || strings.Contains(err.Error(), "HIDDEN") || !reflect.DeepEqual(b.snapshotConfig(), before) {
		t.Fatalf("failed restore must be atomic and redact URLs: %v", err)
	}
	offline.Store(false)
	if err := b.RestoreEncryptedBackup(path, "fixture-password"); err != nil {
		t.Fatal(err)
	}
	c := b.snapshotConfig()
	if len(c.Nodes) != 3 || c.Nodes[0].ID != first || !c.Nodes[0].Favorite || c.Nodes[1].ID != second || c.Selected != second || c.Settings.DNS.ProxyNode != first || len(c.PolicyGroups) != 1 || c.PolicyGroups[0].Ref() != policy || c.Rules[0].Action != policy {
		t.Fatal("lost favorite, selection, DNS or policy group references")
	}
	offline.Store(true)
	if err := b.RestoreEncryptedBackup(path, "fixture-password"); err != nil {
		t.Fatal("unchanged subscription should use local data", err)
	}
}

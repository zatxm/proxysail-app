package desktop

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestRefreshPreservesTLSOverride(t *testing.T) {
	n := profile.Node{ID: "keep", Type: "hysteria2", Name: "node", Server: "example.com", Port: 443, Password: "before"}
	updated := n.Clone()
	updated.Password = "rotated"
	n.SetOption("fragment-mode", "custom")
	n.SetOption("fragment", true)
	n.SetOption("mixed-sni-case", true)
	n.SetOption("enable-padding", true)
	n.SetOption("padding-size", "1-500")
	n.SetOption("fragment-opts.length-min", 64)
	n.SetOption("fragment-opts.length-max", 128)
	next := []profile.Node{updated}
	reconcileSubscription([]profile.Node{n}, next, nil)
	if next[0].TextOption("mixed-sni-case") != "true" || next[0].TextOption("enable-padding") != "true" || next[0].TextOption("padding-size") != "1-500" {
		t.Fatal("TLS padding or SNI override lost")
	}
	if next[0].Password != "rotated" || next[0].TextOption("fragment-opts.length-max") != "128" || next[0].TextOption("fragment") != "true" {
		t.Fatal("TLS override lost or credential update blocked")
	}
	n.SetOption("fragment-opts.length-max", 256)
	if next[0].TextOption("fragment-opts.length-max") != "128" {
		t.Fatal("shared option map")
	}
}

func TestRefreshDuplicateAndReferencedNodes(t *testing.T) {
	sub := profile.Subscription{ID: "sub", Name: "fixture", URL: "https://fixture.invalid"}
	makeNode := func(id, name, pass string) profile.Node {
		return profile.Node{ID: id, Name: name, Type: "trojan", Password: pass, Server: "127.0.0.1", Port: 443, Source: sub.ID}
	}
	c := profile.Default()
	c.Nodes = []profile.Node{makeNode("first", "same", "1"), makeNode("active", "same", "1"), makeNode("dns", "dns", "2"), makeNode("rule", "rule", "3"), makeNode("removed", "obsolete", "4")}
	c.Selected = "active"
	c.Settings.DNS = &profile.DNSSettings{ProxyRoute: "node", ProxyNode: "dns"}
	c.Rules = []profile.Rule{{Type: "domain", Value: "example.org", Action: "node:rule"}}
	next := []profile.Node{makeNode("new", "same", "1")}
	n, del, err := replaceSubscriptionNodes(&c, sub, next, "", "active", profile.ImportReport{})
	if err != nil || n != 2 || len(c.Nodes) != 3 || c.Nodes[0].ID != "active" || c.Nodes[1].ID != "dns" || c.Nodes[2].ID != "rule" || !reflect.DeepEqual(del, []string{"first", "removed"}) {
		t.Fatalf("active or referenced nodes lost, retained=%d invalidated=%v err=%v", n, del, err)
	}
	// A repeated unchanged feed must not duplicate or steal either ID.
	dup := []profile.Node{makeNode("n1", "same", "1"), makeNode("n2", "same", "1")}
	old := []profile.Node{makeNode("a", "same", "1"), makeNode("b", "same", "1")}
	reconcileSubscription(old, dup, nil)
	if dup[0].ID != "a" || dup[1].ID != "b" {
		t.Fatal("identical rows lost their IDs")
	}
}

func TestRefreshLiveRotationAndRollback(t *testing.T) {
	a := autoSelectApp(t)
	upstream := httptest.NewServer(http.HandlerFunc(autoProxyTunnel))
	defer upstream.Close()
	n := autoHTTPNode("active", upstream.URL)
	var data atomic.Value
	data.Store(profile.URI(n))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, data.Load().(string)) }))
	defer srv.Close()
	a.client = srv.Client()
	if _, err := a.SaveSubscription("fixture", srv.URL); err != nil {
		t.Fatal(err)
	}
	id := a.config.Subscriptions[0].ID
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	before := a.GetStatus()
	n.Password = "rotated"
	n.SetOption("username", "user")
	data.Store(profile.URI(n))
	if count, err := a.RefreshSubscription(id); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	saved, err := profile.Load(a.path)
	if err != nil || len(saved.Nodes) != 1 || saved.Nodes[0].ID != before.ActiveNode || saved.Nodes[0].Password != "rotated" || !a.GetStatus().Connected {
		t.Fatal("live rotation did not persist", err)
	}
	// Force the final atomic rename to fail after the live engine has
	// applied another update. Only a successful save may replace the revision.
	n.Password = "not-committed"
	data.Store(profile.URI(n))
	original := a.path
	occupied := t.TempDir()
	a.mu.Lock()
	a.path = occupied
	a.mu.Unlock()
	count, saveErr := a.RefreshSubscription(id)
	a.mu.Lock()
	a.path = original
	unchanged := a.config.Nodes[0].Password == "rotated" && a.config.Subscriptions[0].UpdatedAt == saved.Subscriptions[0].UpdatedAt
	a.mu.Unlock()
	if count != 0 || saveErr == nil || !strings.Contains(saveErr.Error(), "保存配置失败") || !unchanged || !a.GetStatus().Connected || a.GetStatus().ActiveNode != before.ActiveNode {
		t.Fatal("failed save did not roll back the live configuration", saveErr)
	}
	data.Store("invalid subscription")
	if _, err = a.RefreshSubscription(id); err == nil {
		t.Fatal("invalid update succeeded")
	}
	after, err := profile.Load(a.path)
	if err != nil || !reflect.DeepEqual(saved, after) || !a.GetStatus().Connected {
		t.Fatal("failed refresh changed saved state or connection", err)
	}
}

func TestRefreshRejectsLateResponse(t *testing.T) {
	a := testApp(t)
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := calls.Add(1)
		if request == 1 {
			close(started)
			<-release
		}
		fmt.Fprintf(w, "trojan://pass%d@127.0.0.1:443#fixture", request)
	}))
	defer srv.Close()
	a.client = srv.Client()
	a.config.Subscriptions = []profile.Subscription{{Name: "fixture", URL: srv.URL, ID: "sub"}}
	first := make(chan error, 1)
	go func() { _, err := a.RefreshSubscription("sub"); first <- err }()
	<-started
	_, err := a.RefreshSubscription("sub")
	close(release)
	if late := <-first; err != nil || late == nil || !strings.Contains(late.Error(), "其他操作") || a.config.Nodes[0].Password != "pass2" {
		t.Fatal("stale update was not rejected", late, err)
	}
}

func TestRefreshPolicyOnlyRestartsForReferencedChanges(t *testing.T) {
	c := profile.Default()
	c.Settings.Mode = "rule"
	c.Rules = []profile.Rule{{Type: "domain", Value: "example.org", Action: "node:rule"}}
	a := profile.Node{ID: "rule", Name: "used"}
	b := profile.Node{ID: "other", Name: "unrelated"}
	c.Nodes = []profile.Node{a, b}
	next := c
	b.Name = "updated"
	next.Nodes = []profile.Node{b, a}
	if policyNodesChanged(c, next) {
		t.Fatal("unrelated update restarted routing")
	}
	next.Nodes[1].Port = 8080
	if !policyNodesChanged(c, next) {
		t.Fatal("referenced rule endpoint not reloaded")
	}
}

func TestSubscriptionProxyAndDownloadErrors(t *testing.T) {
	a := testApp(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "trojan://pass@127.0.0.1:443#edge")
	}))
	defer srv.Close()
	sub := profile.Subscription{Name: "sub", URL: srv.URL + "/?token=private", UseAppProxy: true}
	if _, err := a.SaveSubscriptionOptions(sub); err == nil || !strings.Contains(err.Error(), "请先连接") || hits.Load() != 0 {
		t.Fatal("proxy option fell back to a direct request", err)
	}
	refused := &url.Error{Op: "Get", URL: "https://fixture.invalid/?token=private", Err: &net.OpError{Op: "dial", Addr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 443}, Err: syscall.ECONNREFUSED}}
	if msg := subscriptionDownloadError(refused).Error(); !strings.Contains(msg, "解析到了本机") || strings.Contains(msg, "private") {
		t.Fatal("wrong refusal diagnosis or exposed credentials")
	}
}

func TestSubscriptionDownloadThroughCurrentProxy(t *testing.T) {
	a := autoSelectApp(t)
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		autoProxyTunnel(w, r)
	}))
	defer upstream.Close()
	node := autoHTTPNode("active", upstream.URL)
	a.config.Nodes = []profile.Node{node}
	a.config.Selected = node.ID
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "trojan://pass@127.0.0.1:443#edge")
	}))
	defer srv.Close()
	a.client = srv.Client()
	sub := profile.Subscription{Name: "fixture", URL: srv.URL, UseAppProxy: true}
	if _, err := a.ImportSubscriptionOptions(sub); err != nil {
		t.Fatal(err)
	}
	if hits.Load() == 0 || !a.config.Subscriptions[0].UseAppProxy {
		t.Fatal("app proxy skipped on import")
	}
	if err := a.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RefreshSubscription(a.config.Subscriptions[0].ID); err == nil {
		t.Fatal("proxied subscription fell back to direct")
	}
}

func TestRefreshReplacesRulesWithoutDuplicatingRotatedNode(t *testing.T) {
	a := testApp(t)
	var password atomic.Value
	password.Store("first")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proxies:\n  - {name: edge, type: trojan, server: 127.0.0.1, port: 443, password: %s}\nproxy-groups:\n  - {name: choose, type: select, proxies: [edge]}\nrules: [\"DOMAIN,example.org,choose\"]", password.Load())
	}))
	defer srv.Close()
	a.client = srv.Client()
	if _, err := a.SaveSubscriptionOptions(profile.Subscription{Name: "fixture", URL: srv.URL, KeepRules: true}); err != nil {
		t.Fatal(err)
	}
	before := a.config
	id := before.Selected
	a.activeNode = id
	a.connectionCtx, a.connectionCancel = context.WithCancel(t.Context())
	password.Store("second")
	if _, err := a.RefreshSubscription(before.Subscriptions[0].ID); err != nil {
		t.Fatal(err)
	}
	if len(a.config.Nodes) != 1 || a.config.Nodes[0].ID != id || a.config.Nodes[0].Password != "second" || a.config.Selected != id || !reflect.DeepEqual(a.config.PolicyGroups, before.PolicyGroups) {
		t.Fatal("rotating a password duplicated the active node or lost a group reference")
	}
	if _, err := profile.EffectiveRouting(a.config); err != nil {
		t.Fatal(err)
	}
}

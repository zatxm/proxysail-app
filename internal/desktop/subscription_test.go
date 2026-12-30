package desktop

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/engine"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-core/v26"
)

func TestSubscriptionFormatsReachCoreThroughEveryEntry(t *testing.T) {
	const pinHex = "b0088370d6c8e02d6e38c443abf81be2aaf1e18f00435aaf0b39852c338f7aaa"
	const vmess = `{"v":"2","ps":"fixture","add":"proxy.example","port":"443","id":"12345678-1234-4234-8234-123456789012","aid":"0","net":"ws","host":"edge.example","path":"/bridge?ed=64&other=1","tls":"tls","clientFingerprint":"safari16","sni":"edge.example","allowInsecure":false}`
	for _, fixture := range []struct {
		name, format, agent, content string
		want                         map[string]string
	}{
		{"Clash Hysteria auth", "clashmeta", "ClashMeta", "proxies: [{name: fixture, type: hysteria, server: proxy.example, port: 443, auth-str: fixture, auth_str: fixture, protocol: udp, up: 11 Mbps, down: 55 Mbps}]", map[string]string{"up": "11", "down": "55"}},
		{"Clash Hysteria2 metadata", "clashmeta", "ClashMeta", "proxies: [{name: fixture, type: hy2, server: proxy.example, port: 443, auth: fixture, tls: false, x-toolall-mihomo: true, sub_tag: group, sni: edge.example}]", map[string]string{"sni": "edge.example"}},
		{"Clash custom ID", "clashmeta", "ClashMeta", "proxies: [{name: fixture, type: vless, server: proxy.example, port: 443, uuid: test-user, network: tcp%23label, xudp: true, ws-opts: {path: /}}]", map[string]string{"network": "tcp", "packet-encoding": "xudp", "uuid": "ebf60aed-2fea-54fb-a7f2-49898ad18b8c"}},
		{"VLESS native TLS", "shadowrocket", "Shadowrocket/1.0", base64.StdEncoding.EncodeToString([]byte("vless://12345678-1234-4234-8234-123456789012@proxy.example:443?security=tls&type=ws&sni=edge.example&fp=unsafe#fixture")), map[string]string{"client-fingerprint": "unsafe", "network": "ws"}},
		{"VLESS Reality QQ", "shadowrocket", "Shadowrocket/1.0", "vless://12345678-1234-4234-8234-123456789012@proxy.example:443?security=reality&sni=edge.example&pbk=GXqCcRr2jj63s0iEf-VsVqgL0klG_ATVi3rs3KEmGHM&sid=ab12&flow=xtls-rprx-vision&fp=qq#fixture", map[string]string{"client-fingerprint": "qq", "reality-opts.short-id": "ab12"}},
		{"VLESS Reality hybrid", "v2ray", "v2ray", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("#\n", 87) + "vless://12345678-1234-4234-8234-123456789012@proxy.example:443?type=tcp&security=reality&sni=edge.example&pbk=GXqCcRr2jj63s0iEf-VsVqgL0klG_ATVi3rs3KEmGHM&sid=ab12&flow=xtls-rprx-vision&fp=chrome&support-x25519mlkem768=true#fixture")), map[string]string{"reality-opts.support-x25519mlkem768": "true", "skip-cert-verify": "false"}},
		{"Trojan certificate pin", "shadowrocket", "Shadowrocket/1.0", "trojan://fixture@proxy.example:443?pcs=" + pinHex + "&sni=edge.example#fixture", map[string]string{"tls-sha256": pinHex}},
		{"Clash pin and profile", "clashmeta", "ClashMeta", "proxies:\n  - {name: fixture, type: trojan, server: proxy.example, port: 443, password: pass, fp: HelloQQ_11_1, fingerprint: " + pinHex + "}", map[string]string{"client-fingerprint": "HelloQQ_11_1", "tls-sha256": pinHex}},
		{"Quantumult X profile", "quantumultx", "Quantumult%20X/1.0", "[server_local]\ntrojan=proxy.example:443,password=fixture,over-tls=true,tls-profile=edge,tag=fixture", map[string]string{"client-fingerprint": "edge"}},
		{"Quantumult X local profile", "quantumultx", "Quantumult%20X/1.0", "[server_local]\ntrojan=proxy.example:443,password=fixture,over-tls=true,tls-profile=provider-local,tag=fixture", map[string]string{"client-fingerprint": "Default"}},
		{"Reality authenticated TLS", "shadowrocket", "Shadowrocket/1.0", "vless://12345678-1234-4234-8234-123456789012@proxy.example:443?security=reality&serverName=edge.example&allowInsecure=1&pbk=GXqCcRr2jj63s0iEf-VsVqgL0klG_ATVi3rs3KEmGHM&sid=ab12&fp=chrome&type=raw#fixture", map[string]string{"sni": "edge.example", "skip-cert-verify": "false", "network": "tcp", "tls": "true"}},
		{"Shadowrocket hopping", "shadowrocket", "Shadowrocket/1.0", "hy2://fixture@proxy.example:443,4500-4600/?hop_interval=12s-24s&obfs=salamander&obfs_password=mask&alpn=h3&udp=1&udp=1#fixture", map[string]string{"ports": "443,4500-4600", "hop-interval": "12s", "hop-interval-max": "24s", "udp": "true", "obfs-password": "mask"}},
		{"AnyTLS URI", "shadowrocket", "Shadowrocket/1.0", base64.StdEncoding.EncodeToString([]byte("anytls://fixture@proxy.example:443/?sni=edge.example&insecure=0&fp=chrome&udp=1&idle-session-check-interval=12&idle-session-timeout=1m&min-idle-session=0#fixture")), map[string]string{"idle-timeout": "12,60,0", "sni": "edge.example", "client-fingerprint": "chrome", "udp": "true", "skip-cert-verify": "false"}},
		{"Snell URI", "v2ray", "v2ray", "snell://fixture@proxy.example:443?version=4&idle_session_timeout=2m#fixture", map[string]string{"idle-timeout": "120"}},
		{"Quantumult X AnyTLS", "quantumultx", "Quantumult%20X/1.0", "[server_local]\nanytls=proxy.example:443,password=pass,idle_session_check_interval=5s,idle_session_timeout=1m,min_idle_session=2,disable_session_reuse=0,tag=fixture", map[string]string{"idle-timeout": "5,60,2", "disable-session-reuse": "false"}},
		{"Clash legacy WS", "clashmeta", "ClashMeta", `proxies:
  - {name: fixture, type: trojan, server: proxy.example, port: 443, password: 123456, tcp-fast-open: 1, ws-path: /entry, ws-headers: {Host: edge.example}, smux: {enabled: false, protocol: h2mux}}`, map[string]string{"network": "ws", "transport-host": "edge.example", "transport-path": "/entry", "tfo": "true"}},
		{"Clash AnyTLS", "clashmeta", "ClashMeta", `- {name: fixture, type: anytls, server: proxy.example, port: 443, password: pass, idle-session-check-interval: 12, idle-session-timeout: 60, min-idle-session: 3}`, map[string]string{"idle-timeout": "12,60,3"}},
		{"AnyTLS mixed keys", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"anytls","tag":"fixture","server":"proxy.example","server_port":443,"password":"pass","idle-session-check-interval":"15s","idleSessionTimeout":"1m","min_idle_session":0,"tls":{"enabled":true}}]}`, map[string]string{"idle-timeout": "15,60,0"}},
		{"sing-box AnyTLS", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"anytls","tag":"fixture","server":"proxy.example","server_port":443,"password":"pass","tcp_fast_open":true,"idle_session_check_interval":"12s","idle_session_timeout":"1m","min_idle_session":3,"tls":{"enabled":true,"server_name":"edge.example","certificate_public_key_sha256":["` + pinHex + `"]}}]}`, map[string]string{"idle-timeout": "12,60,3", "tls-pubkey-sha256": pinHex, "tfo": "true"}},
		{"sing-box TUIC", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"tuic","tag":"fixture","server":"proxy.example","server_port":443,"uuid":"12345678-1234-4234-8234-123456789012","password":"pass","congestion_control":"new_reno","udp_relay_mode":"quic","tls":{"enabled":true}}]}`, map[string]string{"congestion-controller": "new_reno", "udp-relay-mode": "quic"}},
		{"SOCKS4a", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"socks","version":"4a","tag":"fixture","server":"proxy.example","server_port":1080,"username":"client"}]}`, map[string]string{"username": "client"}},
		{"SOCKS UOT v1", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"socks","version":"5","tag":"fixture","server":"proxy.example","server_port":1080,"udp_over_tcp":{"enabled":true,"version":1}}]}`, map[string]string{"uot-version": "1"}},
		{"Naive QUIC UOT", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"naive","tag":"fixture","server":"proxy.example","server_port":443,"username":"fixture","password":"pass","quic":true,"extra_headers":{"X-Test":["demo"]},"udp_over_tcp":true,"udp_over_tcp_version":1}]}`, map[string]string{"uot-version": "1", "transport": "quic", "extra-headers": "X-Test: demo"}},
		{"Clash SS UOT", "clashmeta", "ClashMeta", `- {name: fixture, type: ss, server: proxy.example, port: 443, cipher: aes-256-gcm, password: pass, udp-over-tcp: true, udp-over-tcp-version: 1}`, map[string]string{"uot-version": "1"}},
		{"Loon SS UOT", "loon", "Loon/1.0", "[Proxy]\nfixture = Shadowsocks,proxy.example,443,aes-256-gcm,pass,udp-over-tcp=sp.v2", map[string]string{"uot-version": "2"}},
		{"Quantumult X SS UOT", "quantumultx", "Quantumult%20X/1.0", "[server_local]\nshadowsocks=proxy.example:443,method=aes-256-gcm,password=pass,udp-over-tcp=sp.v1,tag=fixture", map[string]string{"uot-version": "1"}},
		{"Shadowrocket SS UOT", "shadowrocket", "Shadowrocket/1.0", "ss://YWVzLTI1Ni1nY206cGFzcw@proxy.example:443?udp-over-tcp=true#fixture", map[string]string{"uot-version": "2"}},
		{"sing-box UOT", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"naive","tag":"fixture","server":"proxy.example","server_port":443,"username":"fixture","password":"pass","udp_over_tcp":{"enabled":true,"version":2}}]}`, map[string]string{"uot-version": "2"}},
		{"Xray compact VLESS", "v2fly", "v2ray", `{"outbounds":[{"protocol":"vless","tag":"fixture","settings":{"address":"proxy.example","port":443,"id":"12345678-1234-4234-8234-123456789012","encryption":"none"},"streamSettings":{"security":"tls","network":"raw","tlsSettings":{"serverName":"edge.example"}}}]}`, map[string]string{"sni": "edge.example", "network": "tcp"}},
		{"Loon AnyTLS", "loon", "Loon/1.0", "[Proxy]\nfixture = AnyTLS,proxy.example,443,pass,idle-session-timeout=1m,tfo=1,udp-relay=true,sni=edge.example,tls-host=legacy.example", map[string]string{"idle-timeout": "30,60,1", "sni": "edge.example", "tfo": "true", "udp": "true"}},
		{"Quantumult X TLS switches", "quantumultx", "Quantumult%20X/1.0", "[server_local]\ntrojan=proxy.example:443,password=fixture,over-tls=1,tls-verification=FALSE,fast-open=1,udp-relay=0,tag=fixture", map[string]string{"skip-cert-verify": "true", "tfo": "true", "udp": "false"}},
		{"ClashMeta", "clashmeta", "ClashMeta", `proxies:
  - {name: fixture, type: hysteria2, server: proxy.example, port: 443, ports: "443,4500-4600", hop-interval: "15-30", password: fixture, up: "30 Mbps", down: "200 Mbps", obfs: gecko, obfs-password: mask, obfs-min-packet-size: 512, obfs-max-packet-size: 1200, sni: edge.example, skip-cert-verify: false}
rules: ["DOMAIN,fixture.example,fixture"]`, map[string]string{"up": "30", "down": "200", "hop-interval": "15s", "hop-interval-max": "30s", "obfs": "gecko", "obfs-min-packet-size": "512", "sni": "edge.example", "skip-cert-verify": "false"}},
		{"sing-box", "sing-box", "sing-box 1.14.0", `{"outbounds":[{"type":"hysteria2","tag":"fixture","server":"proxy.example","server_ports":["4500:4600"],"hop_interval":"15s","hop_interval_max":"30s","password":"fixture","obfs":{"type":"gecko","password":"mask","min_packet_size":512,"max_packet_size":1200},"tls":{"enabled":true,"server_name":"edge.example","insecure":false}}]}`, map[string]string{"ports": "4500:4600", "hop-interval-max": "30s", "obfs": "gecko", "obfs-max-packet-size": "1200", "skip-cert-verify": "false"}},
		{"V2Fly JSON", "v2fly", "v2ray", `{"outbounds":[{"protocol":"vmess","tag":"fixture","settings":{"vnext":[{"address":"proxy.example","port":443,"users":[{"id":"12345678-1234-4234-8234-123456789012","security":"auto"}]}]},"mux":{"enabled":false},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"edge.example","allowInsecure":false},"wsSettings":{"path":"/bridge","maxEarlyData":64,"earlyDataHeaderName":"Sec-WebSocket-Protocol"}}}]}`, map[string]string{"network": "ws", "transport-path": "/bridge", "ws-opts.max-early-data": "64", "ws-opts.early-data-header-name": "Sec-WebSocket-Protocol", "sni": "edge.example", "skip-cert-verify": "false"}},
		{"V2Ray Base64", "v2ray", "v2ray", base64.StdEncoding.EncodeToString([]byte("vmess://" + base64.StdEncoding.EncodeToString([]byte(vmess)))), map[string]string{"client-fingerprint": "safari16", "transport-path": "/bridge?other=1", "ws-opts.max-early-data": "64", "skip-cert-verify": "false"}},
		{"Quantumult X", "quantumultx", "Quantumult%20X/1.0", "[server_local]\ntrojan=proxy.example:443,password=fixture,over-tls=true,tls-host=edge.example,tls-verification=true,tls-alpn=02683208687474702f312e31,tls-cert-sha256=" + pinHex + ",tag=fixture\n[filter_local]\nhost,fixture.example,fixture", map[string]string{"alpn": "h2,http/1.1", "tls-sha256": pinHex, "skip-cert-verify": "false"}},
		{"Loon", "loon", "Loon/1.0", "[Proxy]\nfixture = Hysteria2,proxy.example,443,fixture,gecko-password-base64=bWFzaw,server-ports=\"4500:4600\",hop-interval=15,sni=edge.example,skip-cert-verify=false,tls-cert-sha256=" + pinHex + "\n[Rule]\nDOMAIN,fixture.example,fixture", map[string]string{"obfs": "gecko", "obfs-password": "mask", "ports": "4500:4600", "hop-interval": "15s", "tls-sha256": pinHex, "skip-cert-verify": "false"}},
		{"Karing", "karing", profile.SubscriptionUserAgents[0], `{"outbounds":[{"type":"shadowsocks","tag":"fixture","server":"proxy.example","server_port":443,"method":"aes-256-gcm","password":"fixture"}]}`, nil},
		{"Shadowsocks SIP008", "shadowsocks", "ProxySail/" + appmeta.Version, `{"version":1,"servers":[{"id":"12345678-1234-4234-8234-123456789012","remarks":"fixture","server":"proxy.example","server_port":443,"method":"aes-256-gcm","password":"fixture","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=edge.example"}]}`, nil},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			a := testApp(t)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.UserAgent() != fixture.agent {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				fmt.Fprint(w, fixture.content)
			}))
			defer server.Close()
			a.client = server.Client()
			address := server.URL + "/?format=" + fixture.format
			if fixture.format == "karing" {
				address = "karing://install-config?url=" + url.QueryEscape(address) + "&name=fixture"
			}
			sub := profile.Subscription{Name: "fixture", URL: address, KeepRules: true}
			check := func() string {
				t.Helper()
				a.mu.Lock()
				c := a.config
				a.mu.Unlock()
				n := c.Nodes[len(c.Nodes)-1]
				for key, expected := range fixture.want {
					if got := n.TextOption(key); got != expected {
						t.Fatalf("%s = %q, want %q", key, got, expected)
					}
				}
				if n.Server != "proxy.example" || n.Port == 0 {
					t.Fatal("server parameters were lost")
				}
				if fixture.format == "shadowsocks" && (n.Plugin != "obfs-local" || n.PluginOpts != "obfs=http;obfs-host=edge.example") {
					t.Fatal("SIP008 plugin configuration was lost")
				}
				if strings.Contains(fixture.content, "fixture.example") {
					hasRule := false
					for _, overlay := range c.RuleOverlays {
						for _, id := range overlay.NodeIDs {
							hasRule = hasRule || id == n.ID && strings.Contains(overlay.Content, "fixture.example")
						}
					}
					if !hasRule {
						t.Fatal("subscription routing rule was lost")
					}
				}
				c.Selected, c.Settings.Mode = n.ID, "global"
				out := engine.BuildConfig(c, "", "")["outbounds"]
				raw, err := json.Marshal(map[string]any{"outbounds": out, "route": map[string]any{"final": "proxy"}})
				if err != nil {
					t.Fatal(err)
				}
				if err := proxysail.Check(context.Background(), raw); err != nil {
					t.Fatal(err)
				}
				return n.ID
			}
			if count, err := a.SaveSubscriptionOptions(sub); count != 1 || err != nil {
				t.Fatalf("add: %d, %v", count, err)
			}
			id := check()
			if count, err := a.RefreshSubscription(a.GetState().Config.Subscriptions[0].ID); count != 1 || err != nil {
				t.Fatalf("refresh: %d, %v", count, err)
			}
			if check() != id {
				t.Fatal("refresh changed the unchanged node's ID")
			}
			if count, err := a.ImportSubscriptionOptions(sub); count != 1 || err != nil {
				t.Fatalf("import subscription: %d, %v", count, err)
			}
			check()
			path := filepath.Join(t.TempDir(), "profile.txt")
			if err := os.WriteFile(path, []byte(fixture.content), 0600); err != nil {
				t.Fatal(err)
			}
			if count, err := a.Import(path); count != 1 || err != nil {
				t.Fatalf("import file: %d, %v", count, err)
			}
			check()
		})
	}
}

func TestMixedSubscriptionRefreshWithAnyTLS(t *testing.T) {
	a := testApp(t)
	var feed strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&feed, "https://127.0.0.1:%d/?allowInsecure=0#node%d\n", 8000+i, i)
	}
	const pool = "anytls://fixture@127.0.0.1:8443/?idle-session-check-interval=30&idle-session-timeout=30&min-idle-session="
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := feed.String()
		switch calls.Add(1) {
		case 2:
			content += pool + "1"
		case 3:
			content = strings.Replace(content, "8001", "9011", 1) + pool + "65"
		case 4:
			content = pool + "65"
		}
		fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(content)))
	}))
	defer server.Close()
	a.client = server.Client()
	if n, err := a.SaveSubscription("mixed", server.URL); n != 10 || err != nil {
		t.Fatalf("add: %d, %v", n, err)
	}
	sub := a.GetState().Config.Subscriptions[0]
	if n, err := a.RefreshSubscription(sub.ID); n != 11 || err != nil {
		t.Fatalf("refresh: %d, %v", n, err)
	}
	var report profile.ImportReport
	oldID := a.GetState().Config.Nodes[10].ID
	if count, err := a.RefreshSubscription(sub.ID, &report); err != nil || count != 10 || report.Skipped != 1 || !strings.Contains(report.Summary(), "第 11 行") {
		t.Fatalf("partial refresh %d: %v, %+v", count, err, report)
	}
	if nodes := a.GetState().Config.Nodes; len(nodes) != 11 || nodes[0].Port != 9011 || nodes[10].ID != oldID {
		t.Fatal("expected one updated and one retained node")
	}
	before, err := os.ReadFile(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := a.RefreshSubscription(sub.ID); n != 0 || err == nil || !strings.Contains(err.Error(), "第 1 行") {
		t.Fatalf("all-invalid pool was not rejected: %v", err)
	}
	after, err := os.ReadFile(a.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("invalid subscription overwrote the previous snapshot", err)
	}
	c := a.GetState().Config
	if len(c.Nodes) != 11 || c.Nodes[10].TextOption("idle-timeout") != "30,30,1" || c.Subscriptions[0].URL != server.URL {
		t.Fatal("in-memory subscription changed after a failed update")
	}
}

func TestSubscriptionPreservesNodeOptionsOnAddRefreshAndImport(t *testing.T) {
	a := testApp(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`proxies:
  - {name: provider-on, type: trojan, server: 127.0.0.1, port: 443, password: fixture, udp: true, skip-cert-verify: true, tfo: true}
  - {name: provider-off, type: trojan, server: 127.0.0.1, port: 443, password: fixture, udp: false, skip-cert-verify: false, tfo: false}
`))
	}))
	defer server.Close()
	a.client = server.Client()
	sub := profile.Subscription{Name: "fixture", URL: server.URL, UDP: "false", Insecure: "false", FastOpen: "false"}
	options := []string{"udp", "skip-cert-verify", "tfo"}
	check := func(id string) []profile.Node {
		t.Helper()
		var owned []profile.Node
		for _, n := range a.GetState().Config.Nodes {
			if n.Source != id {
				continue
			}
			want := "false"
			if n.Name == "provider-on" {
				want = "true"
			}
			for _, option := range options {
				if got := n.TextOption(option); got != want {
					t.Errorf("%s %s = %q", n.Name, option, got)
				}
			}
			owned = append(owned, n)
		}
		if len(owned) != 2 {
			t.Fatalf("subscription has %d nodes, want 2", len(owned))
		}
		return owned
	}
	if _, err := a.SaveSubscriptionOptions(sub); err != nil {
		t.Fatal(err)
	}
	id := a.GetState().Config.Subscriptions[0].ID
	initial := check(id)
	// Simulate nodes already saved by the legacy overrides.
	for _, n := range initial {
		for _, option := range options {
			n.SetOption(option, false)
		}
		if err := a.SaveNode(n); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.RefreshSubscription(id); err != nil {
		t.Fatal(err)
	}
	for i, n := range check(id) {
		if n.ID != initial[i].ID {
			t.Fatal("refresh replaced an existing node ID")
		}
	}
	if _, err := a.ImportSubscriptionOptions(sub); err != nil {
		t.Fatal(err)
	}
	check(a.GetState().Config.Subscriptions[1].ID)
}

func TestSubscriptionOptionsPersistRefreshAndAtomicFailure(t *testing.T) {
	a := testApp(t)
	fixture, err := os.ReadFile("../profile/testdata/karing-subscription.txt")
	if err != nil {
		t.Fatal(err)
	}
	content := string(fixture)

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.UserAgent() != "Provider-Agent/1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("subscription-encryption", "true")
		_, _ = w.Write([]byte(content))
	}))
	defer server.Close()
	sub := profile.Subscription{Name: "notes", URL: server.URL, Password: "decrypt-secret", UserAgent: "Provider-Agent/1", Insecure: "true", UDP: "false", FastOpen: "true", Filter: "hk", MaxNodes: 1, KeepRules: true}
	if count, err := a.SaveSubscriptionOptions(sub); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	c, err := profile.Load(a.path)
	if err != nil {
		t.Fatal(err)
	}
	stored := c.Subscriptions[0]
	if stored.Password != sub.Password || stored.Filter != sub.Filter || !stored.KeepRules || stored.UDP != "false" {
		t.Fatal("options not persisted")
	}
	if a.GetState().Config.Subscriptions[0].Password != "" {
		t.Fatal("password exposed in UI state")
	}
	if c.ActiveFile != "default" || len(c.Files) != 1 || len(c.RuleOverlays) != 1 || c.RuleOverlays[0].SubscriptionID != stored.ID || !strings.Contains(c.RuleOverlays[0].Content, "sub.proxysail.test") {
		t.Fatal("subscription rules not kept separately")
	}
	nodeID := c.Nodes[0].ID
	if _, err := a.RefreshSubscription(stored.ID); err != nil {
		t.Fatal(err)
	}
	if a.GetState().Config.Nodes[0].ID != nodeID {
		t.Fatal("refresh lost stable node ID")
	}
	for _, change := range []func(*profile.Subscription){func(s *profile.Subscription) { s.Filter = "nomatch" }, func(s *profile.Subscription) { s.Insecure = "false" }, func(s *profile.Subscription) { s.Password = "wrong-password" }} {
		s := stored
		change(&s)
		before, _ := os.ReadFile(a.path)
		if _, err := a.SaveSubscriptionOptions(s); err == nil {
			t.Fatal("invalid update accepted")
		}
		after, _ := os.ReadFile(a.path)
		if string(before) != string(after) {
			t.Fatal("failed update changed original")
		}
	}
	if err := a.CopyConfigFile(c.ActiveFile); err != nil {
		t.Fatal(err)
	}
	state := a.GetState()
	copy := state.Config.Files[1]
	if err := a.ActivateConfigFile(copy.ID); err != nil {
		t.Fatal(err)
	}
	stored.Password = "" // UI edits preserve the masked decryption password.
	stored.Name, stored.KeepRules = "new notes", false
	if _, err := a.SaveSubscriptionOptions(stored); err != nil {
		t.Fatal(err)
	}
	c = a.GetState().Config
	if len(c.Files) != 2 || len(c.RuleOverlays) != 0 || c.ActiveFile != copy.ID || c.Files[1] != copy || c.Files[0].ID != "default" {
		t.Fatal("disabling retained rules changed user's configuration")
	}
	if err := a.DeleteSubscription(stored.ID); err != nil {
		t.Fatal(err)
	}
	if len(a.GetState().Config.Nodes) != 0 || len(a.GetState().Config.Files) != 2 {
		t.Fatal("subscription removal lost user copy")
	}
}

func TestSubscriptionSelectsUserAgentFromLink(t *testing.T) {
	app := testApp(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if want := r.URL.Query().Get("want"); !strings.HasPrefix(r.UserAgent(), want) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("socks5://proxy.example:1080#Test"))
	}))
	defer server.Close()

	flagged := server.URL + "/?flag=Shadowrocket&want=Shadowrocket%2F"
	if count, err := app.ImportSubscription(flagged, false); err != nil || count != 1 {
		t.Fatalf("import flagged link: count %d, error %v", count, err)
	}
	id := app.GetState().Config.Subscriptions[0].ID
	if count, err := app.RefreshSubscription(id); err != nil || count != 1 {
		t.Fatalf("refresh flagged link: count %d, error %v", count, err)
	}
	for _, test := range []struct{ query, agent string }{
		{"?want=ProxySail%2F", ""},
		{"?flag=shadowrocket&want=Provider-Agent", "Provider-Agent"},
	} {
		sub := profile.Subscription{Name: "test", URL: server.URL + "/" + test.query, UserAgent: test.agent}
		if count, err := app.SaveSubscriptionOptions(sub); err != nil || count != 1 {
			t.Fatalf("save subscription %s: count %d, error %v", test.query, count, err)
		}
	}
}

func TestClashMetaSubscriptionRetriesCompatibleEndpoint(t *testing.T) {
	app := testApp(t)
	agents := make(chan string, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agents <- r.UserAgent()
		if r.UserAgent() != "ClashMeta" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("proxies:\n  - {name: Test, type: socks5, server: proxy.example, port: 1080}\n"))
	}))
	defer server.Close()
	app.client.Transport = server.Client().Transport
	address := server.URL + "/api/v1/client/subscribe?token=fixture"
	if count, err := app.ImportSubscription(address, false); err != nil || count != 1 {
		t.Fatalf("ClashMeta import: %d nodes, %v", count, err)
	}
	if len(agents) != 2 || !strings.HasPrefix(<-agents, "ProxySail/") || <-agents != "ClashMeta" {
		t.Fatal("expected fallback to ClashMeta on an HTTP 403")
	}
	if _, err := app.ImportSubscriptionOptions(profile.Subscription{URL: address, UserAgent: "Explicit"}); err == nil {
		t.Fatal("automatic fallback overrode the configured user agent")
	}
	if len(agents) != 1 || <-agents != "Explicit" {
		t.Fatal("explicit user agent triggered an automatic retry")
	}
}

// Saving a subscription with certificate checks enabled must negotiate HTTP/2
// just like importing the URL directly. The optional insecure path must keep it.
func TestSubscriptionSaveAndImportUseHTTP2(t *testing.T) {
	app := testApp(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusHTTPVersionNotSupported)
			return
		}
		_, _ = w.Write([]byte("socks5://proxy.example:1080#HTTP2"))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	certs := x509.NewCertPool()
	certs.AddCert(server.Certificate())
	app.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: certs}

	address := server.URL + "/subscription?flag=Shadowrocket"
	if count, err := app.ImportSubscription(address, false); err != nil || count != 1 {
		t.Fatalf("HTTP/2 import: count %d, error %v", count, err)
	}
	for _, insecure := range []string{"false", "true"} {
		sub := profile.Subscription{Name: "HTTP/2", URL: address, Insecure: insecure, UserAgent: "Shadowrocket/1.0"}
		if count, err := app.SaveSubscriptionOptions(sub); err != nil || count != 1 {
			t.Fatalf("HTTP/2 save, insecure %s: count %d, error %v", insecure, count, err)
		}
	}
}

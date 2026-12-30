package profile

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSubscriptionAuthAcrossFormats(t *testing.T) {
	for _, text := range []string{
		"proxies: [{name: one, type: hysteria, server: example.com, port: 443, auth-str: fixture, auth_str: fixture, up: 11 Mbps, down: 55 Mbps, protocol: udp, tls: true}]",
		"proxies: [{name: one, type: hysteria, server: example.com, port: 443, auth: Zml4dHVyZQ==, up_mbps: 11, downmbps: 55}]",
		"outbounds: [{type: hysteria, server: example.com, server_port: 443, auth_str: fixture, up_mbps: 11, down_mbps: 55}]",
		"hysteria://example.com:443?auth=fixture&upmbps=11&downmbps=55",
		"proxies: [{name: one, type: hy2, server: example.com, port: 443, auth: fixture, password: fixture, tls: false, up: 11Mbps, down: 55, sub_tag: batch, x-toolall-mihomo: true}]",
		"hy2://example.com:443?auth_str=fixture&up_mbps=11&down_mbps=55",
		"[Proxy]\none = Hysteria2,example.com,443,auth-str=fixture,upload-bandwidth=11,download-bandwidth=55",
	} {
		nodes, err := ParseImport(text)
		if err != nil || len(nodes) != 1 {
			t.Errorf("%.30s: %v", text, err)
			continue
		}
		n := nodes[0]
		if n.Password != "fixture" || n.TextOption("up") != "11" || n.TextOption("down") != "55" || !NodeTLSEnabled(n) || n.TextOption("skip-cert-verify") == "true" {
			t.Errorf("lost authentication, speed or TLS options for %.30s", text)
		}
		round, err := ParseURI(ShareURI(n))
		if err != nil || round.Password != n.Password {
			t.Errorf("share round trip %.30s: %v", text, err)
		}
	}
}

func TestSubscriptionCustomIDAndPacketEncoding(t *testing.T) {
	const id = "ebf60aed-2fea-54fb-a7f2-49898ad18b8c"
	for _, text := range []string{
		"proxies: [{name: one, type: vless, server: example.com, port: 443, uuid: test-user, network: tcp%2523tag, ws-opts: {path: /}, xudp: true, country: JP}]",
		"proxies: [{name: one, type: vmess, server: example.com, port: 443, uuid: test-user, network: tcp#, h2-opts: {}, http-opts: {}, xudp: true}]",
		"outbounds: [{type: vless, server: example.com, server_port: 443, uuid: test-user, xudp: true}]",
		"vless://test-user@example.com:443?type=tcp%2523label&xudp=1",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"example.com","port":443,"id":"test-user","net":"tcp","xudp":true}`)),
		"[server_local]\nvless=example.com:443, password=test-user, xudp=true, tag=one",
	} {
		for _, body := range []string{text, base64.StdEncoding.EncodeToString([]byte(text))} {
			nodes, err := ParseImport(body)
			if err != nil || len(nodes) != 1 {
				t.Errorf("%.30s: %v", text, err)
				continue
			}
			n := nodes[0]
			if n.TextOption("uuid") != id || n.PacketEncoding() != "xudp" || n.EffectiveOption("network", "tcp") != "tcp" || n.Option("ws-opts") != nil {
				t.Errorf("lost options for %.30s", text)
			}
			if strings.Contains(text, "country: JP") && n.Flag != "🇯🇵" {
				t.Error("country metadata lost")
			}
		}
	}
}

func TestClashImportRejectsConflictsAndUnresolvedHops(t *testing.T) {
	const base = "type: trojan, server: example.com, port: 443, password: password"
	text := "proxies:\n" +
		"  - {name: via, dialer-proxy: ok, " + base + "}\n" +
		"  - {name: ok, " + base + "}\n" +
		"  - {name: missing, dialer-proxy: absent, " + base + "}\n" +
		"  - {name: self, dialer-proxy: self, " + base + "}\n" +
		"  - {type: hysteria2, server: example.com, port: 443, password: first, auth-str: second}\n" +
		"  - {type: vless, server: example.com, port: 443, uuid: fixture, xudp: true, packet_encoding: stream}\n" +
		"  - {name: unknown, " + base + ", unknown-transport: true}\n"
	var r ImportReport
	nodes, _, err := r.ParseSubscription(text, Subscription{Name: "test", URL: "https://example.com"}, "[Rule]\n")
	if err != nil || len(nodes) != 2 || r.Skipped != 5 || nodes[0].Dialer == nil || nodes[0].Dialer.Nodes[0].Name != "ok" || nodes[0].Masked().Dialer != nil {
		t.Fatal(err, r.Summary())
	}
	if strings.Contains(r.Summary(), "second") {
		t.Fatal("credential in error")
	}
}

func TestOversizeClashGroupsKeepNodes(t *testing.T) {
	text := "proxies: [{name: one, type: trojan, server: example.com, port: 443, password: pass}]\nproxy-groups: [{name: speed, type: url-test, lazy: true, proxies: [" + strings.Repeat("one,", 200) + "one]}]\nrules: ['MATCH,speed']"
	var r ImportReport
	nodes, rules, err := r.ParseImportWithRules(text, "[Rule]\n")
	if err != nil || len(nodes) != 1 || rules != "" || !r.RulesSkipped || r.Skipped != 0 || r.Summary() == "" {
		t.Fatal(err, r.Summary())
	}
}

func TestSingBoxDialerAndCustomUser(t *testing.T) {
	text := `outbounds:
  - {tag: one, type: hysteria, protocol: udp, server: example.com, server_port: 443, auth: Zml4dHVyZQ==, detour: speed}
  - {tag: speed, type: urltest, outbounds: [via], url: https://example.com/, interval: 5m}
  - {tag: via, type: vless, server: example.com, server_port: 443, uuid: test-user}`
	nodes, err := ParseImport(text)
	if err != nil || len(nodes) != 2 || nodes[0].Password != "fixture" || nodes[0].Dialer == nil || nodes[0].Dialer.Interval != 300 || nodes[0].Dialer.Nodes[0].TextOption("uuid") != "ebf60aed-2fea-54fb-a7f2-49898ad18b8c" {
		t.Fatal("lost sing-box outbound options", err)
	}
}

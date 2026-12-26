package engine

import (
	"context"
	"testing"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/routing"
	"github.com/zatxm/proxysail-core/v26"
)

func TestNetworkSettingsReachCore(t *testing.T) {
	c := profile.Default()
	c.Nodes = []profile.Node{{ID: "n", Type: "ss", Server: "127.0.0.1", Port: 1080, Name: "example", Method: "aes-256-gcm", Password: "test"}}
	c.Selected = "n"
	c.Settings.Mode = "rule"
	c.Settings.BypassLAN = true
	c.Settings.UDP.BlockNetworks = "cellular"
	c.Settings.UDP.BlockQUIC = true
	c.Settings.Sniff = true
	c.Settings.SniffExclude = "host.test"
	c.Settings.TCP = profile.TCPSettings{KeepAlive: 30, KeepAliveInterval: 10, Mux: true, FastOpen: true, Connections: 3, Streams: 4}
	req := routing.Request{Process: "app", Path: "/bin/app", Package: "org.example.app", SSID: "example", NetworkType: "wifi"}
	parsed, err := routing.Parse("[Rule]\nPROCESS-NAME,app,DIRECT\nPROCESS-PATH,/bin/app,DIRECT\nPROCESS-PATH-REGEX,^/bin/,DIRECT\nPACKAGE-NAME,org.example.app,DIRECT\nWIFI-SSID,example,DIRECT\nNETWORK-TYPE,wifi,DIRECT\nFINAL,PROXY")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range parsed.Rules {
		if !routing.MatchRule(r, req) || routing.MatchRule(r, routing.Request{}) {
			t.Fatal(r)
		}
	}
	c.Routing = &parsed
	config := BuildConfig(c, "127.0.0.1:15892", "test")
	out := config["outbounds"].([]any)[1].(map[string]any)
	if out["multiplex"] == nil || out["tcp_keep_alive"] != "30s" || out["tcp_fast_open"] != true {
		t.Fatal(out)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := proxysail.New(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	svc.Close()
}

func TestOversizedDNSPool(t *testing.T) {
	rules := make([]any, 65)
	for i := range rules {
		rules[i] = map[string]any{"action": "evaluate"}
	}
	if _, _, err := configureDNSChecks(map[string]any{"dns": map[string]any{"rules": rules}}); err == nil {
		t.Fatal("accepted more than 64 evaluations")
	}
}

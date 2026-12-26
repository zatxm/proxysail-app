package engine

import (
	"testing"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-core/v26"
)

func TestSubscriptionUDPAndFastOpenReachCores(t *testing.T) {
	c := profile.Default()
	n := profile.Node{ID: "sub", Type: "ss", Name: "sub", Server: "example.com", Port: 443, Method: "aes-256-gcm", Password: "secret"}
	n.SetOption("udp", false)
	n.SetOption("tfo", true)
	c.Nodes, c.Selected = []profile.Node{n}, n.ID
	sing := BuildConfig(c, "127.0.0.1:19090", "test")
	raw, err := json.Marshal(sing)
	if err != nil {
		t.Fatal(err)
	}
	if err := proxysail.Check(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	out := sing["outbounds"].([]any)[1].(map[string]any)
	if out["network"] != nil || out["tcp_fast_open"] != true {
		t.Fatal("invalid Shadowsocks network option or missing TCP fast open")
	}
	found := false
	for _, raw := range sing["route"].(map[string]any)["rules"].([]any) {
		rule := raw.(map[string]any)
		if rule["action"] == "reject" && rule["network"] == "udp" {
			found = true
		}
	}
	if !found {
		t.Fatal("UDP forwarding still allowed")
	}
}

func TestSubscriptionRuntimeOptions(t *testing.T) {
	n, err := profile.ParseURI("anytls://fixture@example.org:443?idle-session-check-interval=12&idle-session-timeout=90s&min-idle-session=4")
	if err != nil {
		t.Fatal(err)
	}
	out := coreOutbound(n)
	if out["idle_session_check_interval"] != "12s" || out["idle_session_timeout"] != "90s" || out["min_idle_session"] != 4 {
		t.Fatal("AnyTLS idle settings did not reach the correct core fields")
	}
	n = profile.Node{Type: "naive", Name: "node", Server: "example.org", Port: 443, Password: "fixture"}
	n.SetOption("uot-version", "2")
	if coreOutbound(n)["udp_over_tcp"] != true {
		t.Fatal("Naive UoT v2 did not use the core boolean flag")
	}
	n = profile.Node{Type: "vless", Name: "node", Server: "example.org", Port: 443}
	n.SetOption("tls", true)
	n.SetOption("skip-cert-verify", true)
	n.SetOption("reality-opts.public-key", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if coreTLS(n)["insecure"] == true {
		t.Fatal("stored insecure flag broke Reality authentication")
	}
}

func TestPacketRoutesUseSelectedNode(t *testing.T) {
	for _, uri := range []string{
		"socks5s://proxy.example?uot-version=1",
		"http2://proxy.example?uot-version=1",
		"naive+https://tester:pass@proxy.example?uot-version=2",
		"naive+quic://tester:pass@proxy.example?uot-version=1",
		"brook://server?server=proxy.example:443&password=pass&udpovertcp=true",
		"brook://quicserver?quicserver=quic://proxy.example:443&password=pass&udpoverstream=true&withoutBrookProtocol=true",
		"vless://12345678-1234-4234-8234-123456789012@proxy.example:443?packetEncoding=xudp&security=none",
	} {
		n, err := profile.ParseURI(uri)
		if err != nil {
			t.Fatal(err)
		}
		for _, tun := range []bool{false, true} {
			mode := "global"
			c := profile.Default()
			c.Nodes, c.Selected, c.Settings.Mode, c.Settings.TUN = []profile.Node{n}, n.ID, mode, tun
			config := BuildConfig(c, "127.0.0.1:0", "test")
			raw, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			if err := proxysail.Check(t.Context(), raw); err != nil {
				t.Fatal(mode, n.Kind(), err)
			}
			out := config["outbounds"].([]any)[1].(map[string]any)
			if n.TextOption("uot-version") == "1" && out["udp_over_tcp_version"] != 1 {
				t.Fatal("lost UoT v1")
			}
			if n.Kind() == "brook" && out["udp_over_tcp"] != true && out["udp_over_stream"] != true {
				t.Fatal("lost Brook UDP mode")
			}
			for _, v := range config["route"].(map[string]any)["rules"].([]any) {
				rule := v.(map[string]any)
				if rule["network"] == "udp" && (rule["outbound"] == "direct" || rule["action"] == "reject") {
					t.Fatal(n.Kind(), mode, rule)
				}
			}
		}
	}
}

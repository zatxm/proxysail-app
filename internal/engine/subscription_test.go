package engine

import (
	"testing"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestSubscriptionUDPAndFastOpenReachCores(t *testing.T) {
	c := profile.Default()
	n := profile.Node{ID: "sub", Type: "ss", Name: "sub", Server: "example.com", Port: 443, Method: "aes-256-gcm", Password: "secret"}
	n.SetOption("udp", false)
	n.SetOption("tfo", true)
	c.Nodes, c.Selected = []profile.Node{n}, n.ID
	sing := BuildConfig(c, "127.0.0.1:19090", "test")
	out := sing["outbounds"].([]any)[1].(map[string]any)
	if out["network"] != "tcp" || out["tcp_fast_open"] != true {
		t.Fatal("sing-box ignored subscription options")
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
	n := profile.Node{Type: "anytls", Name: "node", Server: "example.org", Port: 443, Password: "fixture"}
	n.SetOption("idle-timeout", "12,90,4")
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

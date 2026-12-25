package engine

import (
	"testing"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestTLSFragmentInheritance(t *testing.T) {
	c := profile.Default()
	c.Settings.Mode = "global"
	c.Settings.TLS = profile.TLSSettings{Enabled: true, Length: "10-30", Interval: "2-8", Packets: "1-3", FallbackDelay: "20ms", RecordFragment: true}
	if err := c.Settings.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"trojan", "hysteria2", "tuic", "http3"} {
		p, _ := profile.ProtocolByID(kind)
		n := protocolFixture(t, p)
		c.Nodes, c.Selected = []profile.Node{n}, n.ID
		tls := BuildConfig(c, "", "")["outbounds"].([]any)[1].(map[string]any)["tls"].(map[string]any)
		if kind == "http3" {
			if tls["fragment"] != nil || tls["record_fragment"] != nil {
				t.Fatal("enabled unsupported fragmentation")
			}
			continue
		}
		if n.TextOption("fragment") != "" || tls["fragment"] != true || tls["fragment_length"] != "10-30" || tls["fragment_interval"] != "2-8" {
			t.Fatal("failed to inherit without mutating the node", kind, tls)
		}
		if kind == "trojan" {
			if tls["fragment_packets"] != "1-3" || tls["record_fragment"] != true || tls["fragment_fallback_delay"] != "20ms" {
				t.Fatal("missing TCP options", tls)
			}
		} else if tls["fragment_packets"] != nil || tls["record_fragment"] != nil || tls["fragment_fallback_delay"] != nil {
			t.Fatal("TCP-only options passed to QUIC", tls)
		}
		n.TLS = &c.Settings.TLS
		n.SetOption("fragment-mode", "custom")
		n.SetOption("fragment", true)
		n.SetOption("fragment-opts.interval-min", 0)
		n.SetOption("fragment-opts.interval-max", 0)
		c.Settings.TLS.Enabled = false
		tls = coreOutbound(n)["tls"].(map[string]any)
		if tls["fragment_interval"] != "0" || tls["fragment_length"] != nil || tls["record_fragment"] != nil {
			t.Fatal("custom settings not independent", tls)
		}
		c.Settings.TLS.Enabled = true
		n.SetOption("fragment-mode", "off")
		if tls = coreOutbound(n)["tls"].(map[string]any); tls["fragment"] != nil || tls["fragment_interval"] != nil || tls["enabled"] != true {
			t.Fatal("invalid opt-out", tls)
		}
	}
}

func TestTLSFragmentImportShare(t *testing.T) {
	for _, input := range []string{
		`{"outbounds":[{"type":"hysteria2","tag":"test","server":"example.com","server_port":443,"password":"test","tls":{"enabled":true,"fragment":true,"fragment_length":"32-64","fragment_interval":"0"}}]}`,
		`tuic://12345678-1234-4234-8234-123456789012:test@example.com:443?fragment=1&fragment_length=32-64&fragment_interval=0#test`,
		`trojan://test@example.com:443?fragment=true&fragment-length=32-64&fragment-interval=0&record_fragment=true&fragment_fallback_delay=20ms&fragment_packets=1-2#test`,
		`proxies:
  - {name: test, type: vmess, server: example.com, port: 443, uuid: 12345678-1234-4234-8234-123456789012, tls: true, fragment: true, fragment-opts: {length-min: 32, length-max: 64, interval-min: 0, interval-max: 0}}`,
	} {
		nodes, err := profile.ParseImport(input)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("import: %v", err)
		}
		n, err := profile.ParseURI(profile.ShareURI(nodes[0]))
		if err != nil {
			t.Fatal(nodes[0].Kind(), err)
		}
		tls := coreOutbound(n)["tls"].(map[string]any)
		if tls["fragment"] != true || tls["fragment_length"] != "32-64" || tls["fragment_interval"] != "0" {
			t.Fatal(n.Kind(), tls)
		}
		if n.Kind() == "trojan" && (tls["record_fragment"] != true || tls["fragment_fallback_delay"] != "20ms" || tls["fragment_packets"] != "1-2") {
			t.Fatal(tls)
		}
	}
}

func TestTLSHelloOptions(t *testing.T) {
	for _, kind := range []string{"trojan", "tuic", "hysteria2", "http3"} {
		p, _ := profile.ProtocolByID(kind)
		n := protocolFixture(t, p)
		n.TLS = &profile.TLSSettings{MixedSNICase: true, Padding: true, RecordFragment: true}
		tls := coreOutbound(n)["tls"].(map[string]any)
		if kind == "http3" {
			if tls["padding_size"] != nil || tls["mixed_sni_case"] != nil {
				t.Fatal("unsupported QUIC options", tls)
			}
			continue
		}
		if !n.TLS.Active() || tls["mixed_sni_case"] != true || tls["padding_size"] != "1-1500" || tls["fragment"] != nil || tls["record_fragment"] != nil {
			t.Fatal("independent defaults", kind, tls)
		}
		n.SetOption("fragment-mode", "custom")
		n.SetOption("enable-padding", true)
		n.SetOption("padding-size", "128")
		tls = coreOutbound(n)["tls"].(map[string]any)
		if tls["mixed_sni_case"] != nil || tls["padding_size"] != "128" {
			t.Fatal("custom padding", kind, tls)
		}
		n.SetOption("fragment-mode", "off")
		if tls = coreOutbound(n)["tls"].(map[string]any); tls["mixed_sni_case"] != nil || tls["padding_size"] != nil || tls["enabled"] != true {
			t.Fatal("opt out", kind, tls)
		}
	}
}

func TestTLSHelloImportShare(t *testing.T) {
	for _, input := range []string{
		`{"outbounds":[{"type":"hysteria2","tag":"test","server":"example.com","server_port":443,"password":"test","tls":{"enabled":true,"mixed_sni_case":true,"padding_size":"20-50"}}]}`,
		`tuic://12345678-1234-4234-8234-123456789012:test@example.com:443?mixed_sni_case=1&padding_size=20-50#test`,
		`trojan://test@example.com:443?mixed-sni-case=true&enable-padding=true&padding-size=20-50#test`,
		`proxies:
  - {name: test, type: vmess, server: example.com, port: 443, uuid: 12345678-1234-4234-8234-123456789012, tls: true, mixed-sni-case: true, enable-padding: true, padding-size: 20-50}`,
	} {
		nodes, err := profile.ParseImport(input)
		if err != nil || len(nodes) != 1 {
			t.Fatalf("import: %v", err)
		}
		n, err := profile.ParseURI(profile.ShareURI(nodes[0]))
		if err != nil {
			t.Fatal(nodes[0].Kind(), err)
		}
		tls := coreOutbound(n)["tls"].(map[string]any)
		if tls["mixed_sni_case"] != true || tls["padding_size"] != "20-50" || tls["fragment"] != nil {
			t.Fatal(n.Kind(), tls)
		}
	}
}

func TestTLSFragmentProbe(t *testing.T) {
	s := profile.Default().Settings
	s.TLS = profile.TLSSettings{Enabled: true, Length: "64", MixedSNICase: true, Padding: true, PaddingSize: "64-128"}
	p, _ := profile.ProtocolByID("tuic")
	raw, err := probeConfig(protocolFixture(t, p), s)
	var doc struct {
		Outbounds []struct{ TLS map[string]any }
	}
	if err != nil || json.Unmarshal(raw, &doc) != nil || len(doc.Outbounds) == 0 || doc.Outbounds[0].TLS["fragment_length"] != "64" {
		t.Fatal("probe did not use TLS defaults", err)
	}
	if tls := doc.Outbounds[0].TLS; tls["mixed_sni_case"] != true || tls["padding_size"] != "64-128" {
		t.Fatal("probe omitted handshake options")
	}
}

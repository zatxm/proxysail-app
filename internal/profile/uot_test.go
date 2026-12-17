package profile

import "testing"

func TestPacketOptionsRoundTrip(t *testing.T) {
	for _, tc := range []struct{ uri, kind, key, value string }{
		{"socks4a://tester@proxy.example", "socks4a", "username", "tester"},
		{"socks5://proxy.example?udp_over_tcp=true&udp_over_tcp_version=1", "socks5", "uot-version", "1"},
		{"socks5s://proxy.example?uot=sp.v2", "socks5s", "uot-version", "2"},
		{"naive+quic://tester:pass@proxy.example?uot-version=1", "naive", "transport", "quic"},
		{"http2://proxy.example?uot-version=2", "http2", "uot-version", "2"},
		{"ss://YWVzLTI1Ni1nY206cGFzcw@proxy.example:443?udp-over-tcp=sp.v1", "ss", "uot-version", "1"},
		{"brook://server?server=proxy.example:443&password=pass&udpovertcp=true", "brook", "udp-over-tcp", "true"},
		{"brook://quicserver?quicserver=quic://proxy.example:443&password=pass&udpoverstream=true&withoutBrookProtocol=true", "brook", "udp-over-stream", "true"},
		{"vless://12345678-1234-4234-8234-123456789012@proxy.example:443?packetEncoding=xudp&security=none", "vless", "packet-encoding", "xudp"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			n, err := ParseURI(tc.uri)
			if err != nil {
				t.Fatal(err)
			}
			for _, uri := range []string{ShareURI(n), URI(n)} {
				got, err := ParseURI(uri)
				if err != nil || got.Kind() != tc.kind || got.TextOption(tc.key) != tc.value || got.TextOption("uot-version") != n.TextOption("uot-version") {
					t.Fatalf("round trip %s = %q (%v)", tc.key, got.TextOption(tc.key), err)
				}
			}
		})
	}
}

func TestInvalidPacketOptions(t *testing.T) {
	const ss = "ss://YWVzLTI1Ni1nY206cGFzcw@proxy.example:443?"
	for _, input := range []string{
		ss + "udp-over-tcp=bad", ss + "uot-version=3", ss + "uot-version=1&packet_encoding=stream",
		ss + "udp-over-tcp=sp.v1&uot-version=2", ss + "udp-over-tcp=true&udp_over_tcp=false",
		"socks4://proxy.example?udp=true", "socks4a://user:pass@proxy.example",
		"brook://server?server=proxy.example:443&password=pass&udpoverstream=true",
		"socks5://proxy.example?packet_encoding=xudp",
	} {
		if _, err := ParseURI(input); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	n, err := ParseURI(ss + "udp-over-tcp=false&udp-over-tcp-version=2")
	if err != nil || n.UOTEnabled() {
		t.Fatal("disabled UoT enabled", err)
	}
	n.SetOption("uot-version", "1")
	n.SetOption("mux", true)
	if n.Validate() == nil {
		t.Fatal("editor accepted mux and UoT together")
	}
}

func TestSingNetworkAndUOTDefaults(t *testing.T) {
	const prefix = `{"outbounds":[{"type":"shadowsocks","server":"proxy.example","server_port":443,"method":"aes-256-gcm","password":"test",`
	for _, tc := range []struct{ options, udp, version string }{
		{`"network":"tcp"`, "false", "0"},
		{`"network":["tcp"],"udp_over_tcp":{"version":1}`, "false", "0"},
		{`"network":["udp","tcp"],"udp_over_tcp":{"enabled":true,"version":0}`, "true", "2"},
	} {
		nodes, err := ParseImport(prefix + tc.options + `}]}`)
		if err != nil || len(nodes) != 1 || nodes[0].TextOption("udp") != tc.udp || nodes[0].EffectiveOption("uot-version", "0") != tc.version {
			t.Errorf("%s: nodes=%v err=%v", tc.options, nodes, err)
		}
	}
	nodes, err := ParseImport(prefix + `"network":"udp"}]}`)
	if err != nil || len(nodes) != 1 || !nodes[0].Masked().UDPOnly {
		t.Fatal("lost UDP restriction", err)
	}
	shared, err := ParseURI(ShareURI(nodes[0]))
	if err != nil || !shared.UDPOnly {
		t.Fatal("shared node lost UDP restriction", err)
	}
	for _, network := range []string{`"other"`, `["tcp","other"]`} {
		if _, err := ParseImport(prefix + `"network":` + network + `}]}`); err == nil {
			t.Errorf("accepted network=%s without preserving restrictions", network)
		}
	}
}

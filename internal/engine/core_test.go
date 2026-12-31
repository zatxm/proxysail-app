package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"github.com/goccy/go-json"
	"github.com/miekg/dns"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/routing"
	"github.com/zatxm/proxysail-app/internal/traffic"
	"github.com/zatxm/proxysail-core/v26"
	"go.uber.org/zap"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
func protocolFixture(t *testing.T, p profile.Protocol) profile.Node {
	t.Helper()
	n := profile.Node{ID: "test", Type: p.ID, Name: p.Label, Server: "127.0.0.1", Port: 443, Password: "protocol-test-secret", Method: "aes-256-gcm", Options: map[string]any{}}
	if p.ID == "socks4" || p.ID == "socks4a" {
		n.Password = ""
	}
	for _, field := range p.Fields {
		if field.Default != "" {
			n.SetOption(field.Key, field.Default)
		}
	}
	values := map[string]string{"username": "test", "uuid": "12345678-1234-4234-8234-123456789012", "ip": "10.0.0.2", "private-key": base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...)), "public-key": base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...)), "ss-method": "aes-256-gcm", "ss-password": "test-inner", "protocol": "origin", "obfs": "plain", "key": "sudoku-test-key-16bytes", "auth-key": "tskey-auth-test", "exit-node": "100.64.0.1", "script": profile.LuaHTTPExample}
	for _, field := range p.Fields {
		if field.Required {
			n.SetOption(field.Key, values[field.Key])
		}
	}
	if p.ID == "socks5" || p.ID == "socks5s" || p.ID == "http" || p.ID == "https" || p.ID == "http2" || p.ID == "openconnect" {
		n.SetOption("username", "test")
	}
	if p.ID == "ssr" {
		n.SetOption("cipher", "aes-256-cfb")
	}
	if p.ID == "tuic" {
		n.SetOption("uuid", values["uuid"])
	}
	if p.ID == "masque" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, _ := x509.MarshalECPrivateKey(key)
		pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		n.SetOption("private-key", base64.StdEncoding.EncodeToString(priv))
		n.SetOption("public-key", base64.StdEncoding.EncodeToString(pub))
	}
	if err := n.Validate(); err != nil {
		t.Fatalf("invalid fixture %s: %v", p.ID, err)
	}
	return n
}
func TestAllProtocolsUseUnifiedCore(t *testing.T) {
	for _, p := range profile.Protocols {
		t.Run(p.ID, func(t *testing.T) {
			n := protocolFixture(t, p)
			raw, err := json.Marshal(map[string]any{"outbounds": []any{coreOutbound(n)}, "route": map[string]any{"final": "proxy"}})
			if err != nil {
				t.Fatal(err)
			}
			if err = proxysail.Check(context.Background(), raw); err != nil {
				t.Fatalf("%v\n%s", err, raw)
			}
		})
	}
}
func TestEmbeddedProxyRequestLogging(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if len(body) != 100000 {
			t.Errorf("body was truncated during forwarding: %d", len(body))
		}
		io.WriteString(w, "complete")
	}))
	defer origin.Close()
	c := profile.Default()
	c.Settings.Mode = "direct"
	c.Settings.Port = freePort(t)
	c.Settings.ProxyLog = true
	store := traffic.New(t.TempDir())
	store.SetEnabled(true, false)
	e := New("", t.TempDir(), zap.NewNop())
	e.SetTrafficStore(store)
	if err := e.Start(c); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	proxy, _ := url.Parse("http://127.0.0.1:" + fmt.Sprint(c.Settings.Port))
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	for i := range 2 {
		e.SetRequestLogging(true)
		target := fmt.Sprintf("%s/search?q=core&request=%d", origin.URL, i)
		req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(strings.Repeat("x", 100000)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Analysis", "present")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}

		entry := waitProxyRequestLog(t, store, http.MethodPost, target)
		if len(entry.Headers) != 0 || len(entry.Body) != 0 || entry.BodyTruncated {
			t.Fatalf("request %d: details recorded while disabled (headers=%d body=%d truncated=%t)", i, len(entry.Headers), len(entry.Body), entry.BodyTruncated)
		}
	}
	if !e.State().Connected {
		t.Fatal("log toggle restarted the core")
	}
}

func waitProxyRequestLog(t *testing.T, store *traffic.Store, method, target string) traffic.Entry {
	t.Helper()
	// Runtime callbacks and disk writes may finish after the client reads the response.
	deadline := time.Now().Add(3 * time.Second)
	for {
		page, err := store.Page("proxy", 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range page.Entries {
			if entry.Method == method && entry.URL == target {
				return entry
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("missing proxy request log for %s %s", method, target)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUnifiedProtocolRoundTrips(t *testing.T) {
	// Cross multiple relay buffers and protocol frames, not just the handshake.
	payload := strings.Repeat("native payload", 16<<10)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, payload) }))
	defer target.Close()
	cert := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	pair := cert.TLS.Certificates[0]
	cert.Close()
	key, _ := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	tlsServer := map[string]any{"enabled": true, "certificate": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))}, "key": []string{string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}}
	for _, label := range []string{"ss", "ssr", "socks4", "socks4a", "socks5", "socks5s", "http", "https", "http2", "vmess", "vless", "trojan", "trojan/ios", "trojan/unsafe", "trojan/qq", "trojan/ipv6", "trojan/ipv6-detour", "trojan/quantumult-pin", "trojan/v2fly-earlydata", "hysteria", "hysteria2", "hysteria2/ipv6", "hysteria2/loon-gecko", "tuic", "juicity", "anytls", "anytls/uri-pool", "snell", "snell/default", "snell/unshaped", "snell/unsafe-raw", "relay", "brook"} {
		t.Run(label, func(t *testing.T) {
			kind, mode, _ := strings.Cut(label, "/")
			p, _ := profile.ProtocolByID(kind)
			n := protocolFixture(t, p)
			n.SetOption("username", "client")
			n.SetOption("skip-cert-verify", true)
			if kind == "vmess" || kind == "vless" {
				n.SetOption("tls", false)
			}
			if label == "trojan/ios" {
				n.SetOption("client-fingerprint", "ios")
			}
			snellMode := kind == "snell" && mode != ""
			if snellMode {
				n.Password = "fixture-snell-psk"
				n.SetOption("version", "6")
				n.SetOption("mode", mode)
				n.SetOption("mux", true)
				n.SetOption("idle-timeout", "30")
			}
			listen := "127.0.0.1"
			if strings.HasPrefix(mode, "ipv6") {
				l, err := net.Listen("tcp6", "[::1]:0")
				if err != nil {
					t.Skip("IPv6 loopback unavailable")
				}
				l.Close()
				listen = "::1"
			}
			out := coreOutbound(n)
			typ := out["type"].(string)
			in := map[string]any{"type": typ, "tag": "peer", "listen": listen, "listen_port": 0, "password": n.Password, "method": out["method"], "users": []any{map[string]any{"username": "client", "password": n.Password, "uuid": n.TextOption("uuid")}}}
			if kind == "brook" {
				delete(in, "users")
			}
			if in["method"] == nil {
				delete(in, "method")
			}
			for _, field := range []string{"protocol", "protocol_param", "obfs", "obfs_param", "version", "http_version", "up_mbps", "down_mbps"} {
				if v, ok := out[field]; ok {
					in[field] = v
				}
			}
			if kind == "socks4" || kind == "socks4a" {
				delete(in, "version")
				delete(in, "users")
			}
			if snellMode {
				in["version"], in["mode"] = "6", mode
				if out["idle_session_timeout"] != "30s" {
					t.Fatal("Snell v6 idle timeout did not reach core options")
				}
			}
			if out["tls"] != nil {
				in["tls"] = tlsServer
			}
			if mode == "v2fly-earlydata" {
				in["transport"] = map[string]any{"type": "ws", "path": "/bridge", "max_early_data": 256, "early_data_header_name": "Sec-WebSocket-Protocol"}
			}
			if mode == "loon-gecko" {
				in["obfs"] = map[string]any{"type": "gecko", "password": "mask"}
			}
			inbounds := []any{in}
			if mode == "ipv6-detour" {
				inbounds = append(inbounds, map[string]any{"type": "socks", "tag": "front", "listen": "127.0.0.1"})
			}
			raw, _ := json.Marshal(map[string]any{"inbounds": inbounds, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}, "route": map[string]any{"final": "direct"}, "log": map[string]any{"disabled": true}})
			server, err := proxysail.New(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			if err = server.Start(); err != nil {
				t.Fatal(err)
			}
			host, port, _ := net.SplitHostPort(server.Address("peer"))
			n.Server = host
			n.Port, _ = strconv.Atoi(port)
			var text string
			switch mode {
			case "qq", "unsafe":
				text = fmt.Sprintf("trojan://%s@%s?fp=%s&pinSHA256=%x#fixture", url.User(n.Password), server.Address("peer"), mode, sha256.Sum256(pair.Certificate[0]))
			case "uri-pool":
				text = fmt.Sprintf("anytls://%s@%s/?pinSHA256=%x&idle-session-check-interval=30&idle-session-timeout=30&min-idle-session=1#fixture", url.User(n.Password), server.Address("peer"), sha256.Sum256(pair.Certificate[0]))
			case "quantumult-pin":
				text = fmt.Sprintf("trojan=%s,password=%s,over-tls=true,tls-verification=true,tls-cert-sha256=%x,tag=fixture", server.Address("peer"), n.Password, sha256.Sum256(pair.Certificate[0]))
			case "v2fly-earlydata":
				text = fmt.Sprintf(`{"outbounds":[{"protocol":"trojan","tag":"fixture","settings":{"servers":[{"address":%q,"port":%d,"password":%q}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"allowInsecure":true},"wsSettings":{"path":"/bridge","maxEarlyData":256,"earlyDataHeaderName":"Sec-WebSocket-Protocol"}}}]}`, host, n.Port, n.Password)
			case "loon-gecko":
				text = fmt.Sprintf("fixture = Hysteria2,%s,%d,%q,gecko-password=mask,server-ports=%d,hop-interval=15,skip-cert-verify=false,tls-cert-sha256=%x", host, n.Port, n.Password, n.Port, sha256.Sum256(pair.Certificate[0]))
			}
			if text != "" {
				imported, err := profile.ParseImport(text)
				if err != nil || len(imported) != 1 {
					t.Fatalf("import: %d nodes, %v", len(imported), err)
				}
				n = imported[0]
			}
			if mode == "ipv6-detour" {
				host, port, err := net.SplitHostPort(server.Address("front"))
				if err != nil {
					t.Fatal(err)
				}
				frontPort, _ := strconv.Atoi(port)
				n.DialProxy = &profile.UpstreamProxy{Enabled: true, Type: "socks5", Server: host, Port: frontPort}
			}
			engine := New("", t.TempDir(), zap.NewNop())
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			probe, err := engine.ProbeClient(ctx, n)
			if err != nil {
				t.Fatal(err)
			}
			defer probe.Close()
			tr := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return probe.DialContext(ctx, address)
			}}
			defer tr.CloseIdleConnections()
			client := http.Client{Transport: tr, Timeout: 5 * time.Second}
			resp, err := client.Get(target.URL + "/actual")
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(body) != payload {
				t.Fatalf("received %d of %d bytes: %v", len(body), len(payload), err)
			}
			if snellMode {
				udp, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				go func() {
					buf := make([]byte, 64)
					if n, addr, err := udp.ReadFrom(buf); err == nil {
						_, _ = udp.WriteTo(buf[:n], addr)
					}
				}()
				conn, err := probe.runtime.Dial(ctx, "udp", udp.LocalAddr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := conn.Write([]byte("snell datagram")); err != nil {
					t.Fatal(err)
				}
				reply := make([]byte, 64)
				count, err := conn.Read(reply)
				if err != nil || string(reply[:count]) != "snell datagram" {
					t.Fatalf("Snell v6 UDP reply %q: %v", reply[:count], err)
				}
			}
		})
	}
}

func TestRoutingAndHTTPFrontUseEmbeddedCore(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "routed") }))
	defer origin.Close()
	parsed, err := routing.Parse("[Rule]\nUSER-AGENT,blocked*,REJECT\nDOMAIN,127.0.0.1,DIRECT\nFINAL,REJECT\n")
	if err != nil {
		t.Fatal(err)
	}
	c := profile.Default()
	c.Settings.Mode = "rule"
	c.Settings.Port = freePort(t)
	c.Routing = &parsed
	c.Nodes = []profile.Node{{ID: "unused", Name: "fixture", Type: "http", Server: "127.0.0.1", Port: 9}}
	c.Selected = "unused"
	e := New("", t.TempDir(), zap.NewNop())
	if err = e.Start(c); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	proxy, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", c.Settings.Port))
	transport := &http.Transport{Proxy: http.ProxyURL(proxy)}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second}
	for _, blocked := range []bool{false, true} {
		req, _ := http.NewRequest("GET", origin.URL, nil)
		if blocked {
			req.Header.Set("User-Agent", "blocked-client")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !blocked && string(body) != "routed" || blocked && resp.StatusCode != 403 {
			t.Fatal(resp.StatusCode, string(body))
		}
	}
}

func TestSubscriptionFingerprints(t *testing.T) {
	for name, want := range map[string]string{
		"unsafe": "", "none": "", "HelloGolang": "", "Default": "chrome140",
		"qq": "chrome100", "HelloQQ_11_1": "chrome100", "HelloEdge_106": "chrome100",
		"HelloAndroid_11_OkHttp": "chrome100", "Hello360_7_5": "chrome100",
		"HelloChrome_120": "chrome120", "chrome-155": "chrome155", "HelloFirefox_105": "firefox",
		"chrome_pq_psk": "chrome140", "chrome_padding_psk_shuffle": "chrome110",
		"HelloRandomizedNoALPN": "random", "safari16": "safari16_0", "iOS": "safari15_3",
	} {
		t.Run(name, func(t *testing.T) {
			n, err := profile.ParseURI("trojan://fixture@proxy.example:443?fp=" + name)
			if err != nil {
				t.Fatal(err)
			}
			n, err = profile.ParseURI(profile.ShareURI(n))
			if err != nil || n.TextOption("client-fingerprint") != name {
				t.Fatalf("lost fingerprint on round trip: %v", err)
			}
			n.TCP = &profile.TCPSettings{Fingerprint: "Chrome140"}
			out := coreOutbound(n)
			tls := out["tls"].(map[string]any)
			utls, _ := tls["utls"].(map[string]any)
			if tls["insecure"] == true || want == "" && utls != nil || want != "" && utls["fingerprint"] != want {
				t.Fatalf("unexpected TLS settings: %v", tls)
			}
			raw, _ := json.Marshal(map[string]any{"outbounds": []any{out}})
			if err := proxysail.Check(t.Context(), raw); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, name := range []string{"hello", "chrome_bad", "invalid", "chrome%0Aunsafe"} {
		if _, err := profile.ParseURI("trojan://fixture@proxy.example:443?fp=" + name); err == nil {
			t.Errorf("accepted invalid fingerprint %s", name)
		}
	}
}

func TestTransportAndFingerprintConversion(t *testing.T) {
	for _, kind := range []string{"vmess", "vless", "trojan"} {
		for _, network := range []string{"tcp", "http", "h2", "ws", "httpupgrade", "mkcp", "grpc", "quic", "xhttp"} {
			t.Run(kind+"/"+network, func(t *testing.T) {
				p, _ := profile.ProtocolByID(kind)
				n := protocolFixture(t, p)
				n.SetOption("network", network)
				n.SetOption("tls", false)
				n.SetOption("transport-path", "/wire")
				n.SetOption("transport-host", "front.test")
				if kind == "trojan" && network == "mkcp" || kind == "trojan" && network == "quic" {
					return
				}
				raw, _ := json.Marshal(map[string]any{"outbounds": []any{coreOutbound(n)}})
				if err := proxysail.Check(context.Background(), raw); err != nil {
					t.Fatalf("%v\n%s", err, raw)
				}
			})
		}
	}
	for _, obfs := range []string{"none", "http", "tls", "ssl", "h1", "h2", "wss", "websocket", "httpupgrade", "xhttp"} {
		t.Run("ss/"+obfs, func(t *testing.T) {
			n := profile.Node{ID: "ss", Name: "ss", Type: "ss", Server: "127.0.0.1", Port: 443, Method: "aes-256-gcm", Password: "private"}
			n.SetOption("obfs", obfs)
			n.SetOption("obfs-host", "front.test")
			raw, _ := json.Marshal(map[string]any{"outbounds": []any{coreOutbound(n)}})
			if err := proxysail.Check(context.Background(), raw); err != nil {
				t.Fatalf("%v\n%s", err, raw)
			}
		})
	}
	for _, fp := range profile.TLSFingerprints {
		t.Run(fp, func(t *testing.T) {
			n := profile.Node{Type: "trojan", Server: "127.0.0.1", Port: 443, Password: "private"}
			n.SetOption("client-fingerprint", fp)
			raw, _ := json.Marshal(map[string]any{"outbounds": []any{coreOutbound(n)}})
			if err := proxysail.Check(context.Background(), raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestQUICDoesNotSendTCPFingerprint(t *testing.T) {
	for _, tc := range []struct {
		kind, network, alpn string
		wantProfile         bool
	}{
		{kind: "hysteria2"},
		{kind: "tuic"},
		{kind: "vless", network: "quic"},
		{kind: "vless", network: "xhttp", alpn: "h3"},
		{kind: "vless", network: "xhttp", alpn: "h2,h3", wantProfile: true},
		{kind: "trojan", wantProfile: true},
	} {
		t.Run(tc.kind+"/"+tc.network+"/"+tc.alpn, func(t *testing.T) {
			p, _ := profile.ProtocolByID(tc.kind)
			n := protocolFixture(t, p)
			n.SetOption("tls", true)
			n.SetOption("client-fingerprint", "Chrome140")
			n.SetOption("network", tc.network)
			n.SetOption("alpn", tc.alpn)
			out := coreOutbound(n)
			tls := out["tls"].(map[string]any)
			if (tls["utls"] != nil) != tc.wantProfile {
				t.Fatalf("unexpected fingerprint in TLS config: %v", tls["utls"])
			}
			raw, err := json.Marshal(map[string]any{"outbounds": []any{out}})
			if err != nil {
				t.Fatal(err)
			}
			if err := proxysail.Check(context.Background(), raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestImportedTLSKeepsDisabledOptions(t *testing.T) {
	raw := `{"outbounds":[{"type":"vless","tag":"fixture","server":"example.com","server_port":443,"uuid":"12345678-1234-4234-8234-123456789012","tls":{"enabled":true,"utls":{"enabled":false,"fingerprint":"ios"},"reality":{"enabled":false,"public_key":"unused","short_id":"ab"}}}]}`
	nodes, err := profile.ParseImport(raw)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("imported %d nodes: %v", len(nodes), err)
	}
	n := nodes[0]
	n.TCP = &profile.TCPSettings{Fingerprint: "Chrome140"}
	tls := coreOutbound(n)["tls"].(map[string]any)
	if tls["enabled"] != true || tls["reality"] != nil || tls["utls"] != nil {
		t.Fatalf("wrong TLS options: %v", tls)
	}
}

func TestProbeUsesConfiguredBootstrapDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packets.Close()
	const proxyHost = "proxysail-probe.test"
	dnsServer := &dns.Server{PacketConn: packets, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		reply := new(dns.Msg).SetReply(q)
		question := q.Question[0]
		if question.Name == proxyHost+"." {
			if question.Qtype != dns.TypeA {
				t.Errorf("probe ignored ipv4_only: query type %d", question.Qtype)
			} else {
				reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.IPv4(127, 0, 0, 1)}}
			}
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	})}
	done := make(chan error, 1)
	go func() { done <- dnsServer.ActivateAndServe() }()
	defer func() {
		_ = dnsServer.Shutdown()
		_ = packets.Close()
		<-done
	}()
	raw := []byte(`{"log":{"disabled":true},"inbounds":[{"type":"socks","tag":"peer","listen":"127.0.0.1","users":[{"username":"client","password":"fixture"}]}],"outbounds":[{"type":"direct","tag":"direct"}]}`)
	proxy, err := proxysail.New(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	_, portText, err := net.SplitHostPort(proxy.Address("peer"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	node := profile.Node{Type: "socks5", Name: "fixture", Server: proxyHost, Port: port, Password: "fixture"}
	node.SetOption("username", "client")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	resolver := profile.DefaultDNS()
	resolver.Bootstrap = "udp://" + packets.LocalAddr().String()
	resolver.Strategy = "ipv4_only"
	settings := profile.Settings{TestURL: target.URL, DNS: &resolver}
	latency, err := New("", t.TempDir(), zap.NewNop()).ProbeHTTP(ctx, node, settings)
	if err != nil || latency <= 0 {
		t.Fatalf("probe latency = %d, error = %v", latency, err)
	}
}

func TestImportedTrojanIOSFingerprint(t *testing.T) {
	for _, fixture := range []struct{ name, content string }{
		{"URI", "trojan://private@127.0.0.1:443?fp=ios#fixture"},
		{"Clash", "proxies:\n  - {name: fixture, type: trojan, server: 127.0.0.1, port: 443, password: private, client-fingerprint: ios}\n"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			nodes, err := profile.ParseImport(fixture.content)
			if err != nil || len(nodes) != 1 {
				t.Fatalf("import returned %d nodes: %v", len(nodes), err)
			}
			if got := nodes[0].TextOption("client-fingerprint"); got != "ios" {
				t.Fatalf("stored fingerprint = %q", got)
			}
			raw, err := json.Marshal(map[string]any{"outbounds": []any{coreOutbound(nodes[0])}})
			if err != nil {
				t.Fatal(err)
			}
			if err := proxysail.Check(context.Background(), raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDNSProbeUsesDistinctExecutablePath(t *testing.T) {
	source := filepath.Join(t.TempDir(), "client")
	if err := os.WriteFile(source, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	path, cleanup, err := prepareDNSProbe(source, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if path == source {
		t.Fatal("diagnostic would bypass TUN")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "#!/bin/sh\nexit 0\n" {
		t.Fatal(err)
	}
	cleanup()
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("diagnostic executable not removed")
	}
}

func TestHTTPSLogDoesNotInventDecryptedRequests(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "TLS response")
	}))
	defer origin.Close()
	c := profile.Default()
	c.Settings.Mode = "direct"
	c.Settings.Port = freePort(t)
	c.Settings.ProxyLog = true
	c.Settings.Proxy.Authentication = true
	c.Settings.Proxy.Username = "client"
	c.Settings.Proxy.Password = "proxy-secret"
	store := traffic.New(t.TempDir())
	store.SetEnabled(true, false)
	e := New("", t.TempDir(), zap.NewNop())
	e.SetTrafficStore(store)
	if err := e.Start(c); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	proxy, _ := url.Parse(fmt.Sprintf("http://client:proxy-secret@127.0.0.1:%d", c.Settings.Port))
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 3 * time.Second}
	req, _ := http.NewRequest("POST", origin.URL+"/secret?token=encrypted", strings.NewReader("private-body"))
	req.Header.Set("Authorization", "private-origin-token")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	waitProxyRequestLog(t, store, http.MethodConnect, strings.TrimPrefix(origin.URL, "https://"))
	page, err := store.Page("proxy", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range page.Entries {
		raw, _ := json.Marshal(entry)
		for _, secret := range []string{"proxy-secret", "private-origin-token", "private-body", "token=encrypted"} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("encrypted request or proxy credential exposed")
			}
		}
		if entry.Method == "POST" {
			t.Fatal("encrypted method was invented")
		}
	}
}

func TestUnexpectedBackendExitStopsProxy(t *testing.T) {
	c := profile.Default()
	c.Settings.Mode = "direct"
	c.Settings.Port = freePort(t)
	e := New("", t.TempDir(), zap.NewNop())
	if err := e.Start(c); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	process, err := os.FindProcess(e.runtime.PID())
	if err != nil {
		t.Fatal(err)
	}
	if err = process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.runtime.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("backend did not exit")
	}
	if state := e.State(); state.Connected || state.Error == "" {
		t.Fatal(state)
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", c.Settings.Port))
	if err != nil {
		t.Fatal("orphaned local proxy", err)
	}
	listener.Close()
}

func TestEveryProtocolBuildsWithAppDefaults(t *testing.T) {
	for _, p := range profile.Protocols {
		t.Run(p.ID, func(t *testing.T) {
			n := protocolFixture(t, p)
			c := profile.Default()
			c.Settings.Mode = "global"
			c.Nodes = []profile.Node{n}
			c.Selected = n.ID
			raw, _ := json.Marshal(BuildConfig(c, "127.0.0.1:0", "secret"))
			if err := proxysail.Check(context.Background(), raw); err != nil {
				t.Fatalf("%v\n%s", err, raw)
			}
		})
	}
}

func TestProfileIPRulesKeepProxyHostname(t *testing.T) {
	// IP predicates are resolved by the core when evaluated. An explicit resolve
	// action also replaces the destination hostname before it reaches HY2.
	rules, _ := coreProfileRules(&routing.Parsed{Rules: []routing.Rule{{Type: "IP-CIDR", Value: "192.0.2.0/24", Action: "direct"}}})
	if len(rules) != 1 || rules[0].(map[string]any)["ip_cidr"] == nil {
		t.Fatalf("unexpected route actions: %v", rules)
	}
}

func TestShadowTLSFingerprintProfiles(t *testing.T) {
	for _, kind := range []string{"ss", "shadowtls"} {
		n := profile.Node{Name: "test", Type: kind, Server: "proxy.example", Port: 443, Password: "fixture"}
		if kind == "ss" {
			n.Method, n.Plugin = "aes-256-gcm", "shadow-tls"
		}
		prefix := profile.ShadowTLSPrefix(n)
		n.SetOption(prefix+"version", "3")
		n.SetOption(prefix+"host", "tls.example")
		n.SetOption(prefix+"client-fingerprint", "HelloQQ_11_1")
		if err := n.Validate(); err != nil {
			t.Fatal(kind, err)
		}
		out := coreOutbound(n)
		tls := out["tls"].(map[string]any)
		utls, _ := tls["utls"].(map[string]any)
		if tls["server_name"] != "tls.example" || tls["insecure"] == true || utls["fingerprint"] != "chrome100" {
			t.Fatal(kind, tls)
		}
		raw, _ := json.Marshal(map[string]any{"outbounds": []any{out}})
		if err := proxysail.Check(t.Context(), raw); err != nil {
			t.Fatal(kind, err)
		}
	}
}

func TestImportWireGuardDualStackAndReserved(t *testing.T) {
	key := url.QueryEscape(base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...)))
	link := "wireguard://" + key + "@127.0.0.1:51820?publickey=" + key + "&address=10.0.0.2/32/32,fd00::2/128/128&reserved=11,22,33&mtu=1280"
	n, err := profile.ParseURI(link)
	if err != nil || n.TextOption("ip") != "10.0.0.2/32" || n.TextOption("ipv6") != "fd00::2/128" {
		t.Fatalf("failed to split dual-stack addresses: %v", err)
	}
	for _, invalid := range []string{"10.0.0.2/32/24", "10.0.0.2/33", "10.0.0.2/32,10.0.0.3/32"} {
		if _, err := profile.ParseURI(strings.Replace(link, "10.0.0.2/32/32", invalid, 1)); err == nil {
			t.Errorf("accepted %s", invalid)
		}
	}
	c := profile.Default()
	c.Nodes, c.Selected, c.Settings.Mode = []profile.Node{n}, n.ID, "global"
	config := BuildConfig(c, "127.0.0.1:9999", "fixture")
	normal, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := probeConfig(n, c.Settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{normal, probe} {
		if err := proxysail.Check(context.Background(), raw); err != nil {
			t.Fatal(err)
		}
		var got struct {
			Endpoints []struct{ Peers []struct{ Reserved []byte } }
		}
		if err := json.Unmarshal(raw, &got); err != nil || len(got.Endpoints) != 1 || len(got.Endpoints[0].Peers) != 1 || string(got.Endpoints[0].Peers[0].Reserved) != "\x0b\x16\x21" {
			t.Fatal("WireGuard peer lost its reserved bytes", err)
		}
	}
}

func TestImportCertificatePinAndRelativeWebSocketPath(t *testing.T) {
	pin := sha256.Sum256([]byte("fixture"))
	n, err := profile.ParseURI(fmt.Sprintf("trojan://fixture@proxy.example:443?pcs=%x&type=ws&path=bridge%%3Fed%%3D2048", pin))
	if err != nil {
		t.Fatal(err)
	}
	if n.TextOption("transport-path") != "/bridge" || n.TextOption("ws-opts.max-early-data") != "2048" {
		t.Fatal("relative WebSocket path or early data was lost")
	}
	tls := coreOutbound(n)["tls"].(map[string]any)
	if tls["insecure"] != false || tls["certificate_sha256"].([]string)[0] != base64.StdEncoding.EncodeToString(pin[:]) {
		t.Fatal("missing certificate pin")
	}
}

func TestClashWireGuardDialerAndDNS(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
	text := fmt.Sprintf(`proxies:
  - {name: wg, type: wireguard, server: 192.0.2.2, port: 51820, public-key: '%[1]s', private-key: '%[1]s', ip: 10.0.0.2, ipv6: 'fd00::2', reserved: [1,2,3], dns: [192.0.2.53, 192.0.2.54], remote-dns-resolve: true, dialer-proxy: speed}
  - {name: first, type: trojan, server: 192.0.2.3, port: 443, password: fixture, udp: true}
  - {name: second, type: trojan, server: 192.0.2.4, port: 443, password: fixture, udp: true}
proxy-groups:
  - {name: speed, type: url-test, proxies: [first, second], url: https://example.com/, interval: 300, tolerance: 15, lazy: true}`, key)
	nodes, _, err := profile.ParseSubscription(text, profile.Subscription{URL: "https://example.com", Name: "fixture", Filter: "^wg$"}, "[Rule]\n")
	if err != nil || len(nodes) != 1 || nodes[0].Dialer == nil {
		t.Fatal("missing filtered dependency", err)
	}
	n, err := profile.ParseURI(profile.URI(nodes[0]))
	if err != nil || n.Dialer == nil || n.TextOption("dns") != "192.0.2.53,192.0.2.54" {
		t.Fatal("lost dialer or DNS on export", err)
	}
	c := profile.Default()
	c.Nodes, c.Selected, c.Settings.Mode = []profile.Node{n}, n.ID, "global"
	normal, err := json.Marshal(BuildConfig(c, "127.0.0.1:9999", "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	probe, err := probeConfig(n, c.Settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{normal, probe} {
		if err := proxysail.Check(context.Background(), raw); err != nil {
			t.Fatal(err)
		}
		var v struct {
			Endpoints []struct {
				Detour  string
				Address []string
			}
			Outbounds []struct {
				Tag, Type, URL, Interval string
				Tolerance                int
				Outbounds                []string
			}
			DNS struct {
				Servers []struct{ Tag, Server, Detour string }
			}
		}
		if err := json.Unmarshal(raw, &v); err != nil || len(v.Endpoints) != 1 || v.Endpoints[0].Detour != "proxy-via" || len(v.Endpoints[0].Address) != 2 {
			t.Fatal("lost endpoint", err)
		}
		var group, dns bool
		for _, out := range v.Outbounds {
			if out.Tag == "proxy-via" {
				group = out.Type == "urltest" && out.URL == "https://example.com/" && out.Interval == "300s" && out.Tolerance == 15 && len(out.Outbounds) == 2
			}
		}
		for _, s := range v.DNS.Servers {
			if s.Tag == "dns-proxy" {
				dns = s.Server == "192.0.2.53" && s.Detour == "proxy"
			}
		}
		if !group || !dns {
			t.Fatalf("group=%t remote DNS=%t", group, dns)
		}
	}
}

package desktop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"github.com/zatxm/proxysail-app/internal/profile"
)

// Use an independent proxy on loopback. Feed exactly the reference client's
// outbound to the subscription parser, including its versioned UoT object.
func TestSubscriptionReference(t *testing.T) {
	binary := os.Getenv("PROXYSAIL_TEST_REFERENCE")
	if binary == "" {
		t.Skip("set PROXYSAIL_TEST_REFERENCE to the sing-box CLI")
	}
	cert := httptest.NewTLSServer(nil)
	pair := cert.TLS.Certificates[0]
	cert.Close()
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := map[string]any{"enabled": true, "certificate": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))}, "key": []string{string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))}}
	for _, kind := range []string{"socks4", "socks4a", "socks", "http", "vmess", "vless", "vmess/xudp", "vless/xudp", "trojan", "anytls", "hysteria2", "tuic"} {
		t.Run(kind, func(t *testing.T) {
			kind, encoding, _ := strings.Cut(kind, "/")
			port := autoSelectPort(t)
			in := map[string]any{"type": kind, "tag": "peer", "listen": "127.0.0.1", "listen_port": port}
			out := map[string]any{"type": kind, "tag": "node", "server": "127.0.0.1", "server_port": port}
			if encoding != "" {
				out["packet_encoding"] = encoding
			}
			user := map[string]any{}
			udp := true
			switch kind {
			case "socks4", "socks4a":
				in["type"], out["type"], out["version"] = "socks", "socks", kind[5:]
				udp = false
			case "http", "socks":
				user["username"], user["password"] = "tester", "pass"
				udp = kind != "http"
			case "vmess", "vless", "tuic":
				user["uuid"] = "12345678-1234-4234-8234-123456789012"
				if kind == "tuic" {
					user["password"] = "pass"
				}
				if kind == "vmess" {
					out["security"] = "auto"
				}
			default:
				user["password"] = "pass"
			}
			if len(user) > 0 {
				in["users"] = []any{user}
				for k, v := range user {
					out[k] = v
				}
			}
			switch kind {
			case "trojan", "anytls", "hysteria2", "tuic":
				in["tls"] = serverTLS
				out["tls"] = map[string]any{"enabled": true, "server_name": "example.com", "insecure": true}
			}
			checkReferenceNode(t, binary, in, out, udp)
		})
	}
	t.Run("udp-only", func(t *testing.T) {
		port := autoSelectPort(t)
		in := map[string]any{"type": "socks", "tag": "peer", "listen": "127.0.0.1", "listen_port": port}
		out := map[string]any{"type": "socks", "tag": "node", "server": "127.0.0.1", "server_port": port, "network": "udp", "udp_over_tcp": true}
		checkReferenceNode(t, binary, in, out, true)
	})
	for _, kind := range []string{"socks", "shadowsocks", "ss2022"} {
		for _, version := range []int{0, 1, 2} {
			name := kind + "/native"
			if version != 0 {
				name = fmt.Sprintf("%s/v%d", kind, version)
			} else if kind == "socks" {
				continue // already tested above
			}
			t.Run(name, func(t *testing.T) {
				port := autoSelectPort(t)
				in := map[string]any{"type": kind, "tag": "peer", "listen": "127.0.0.1", "listen_port": port}
				out := map[string]any{"type": kind, "tag": "node", "server": "127.0.0.1", "server_port": port}
				if version != 0 {
					out["udp_over_tcp"] = map[string]any{"enabled": true, "version": version}
				} else {
					out["network"] = []string{"tcp", "udp"}
				}
				if kind == "socks" {
					in["users"] = []any{map[string]any{"username": "tester", "password": "pass"}}
					out["username"], out["password"] = "tester", "pass"
				} else {
					method, password := "aes-256-gcm", "pass"
					if kind == "ss2022" {
						method, password = "2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString([]byte("test-key-16bytes"))
					}
					for _, m := range []map[string]any{in, out} {
						m["type"], m["method"], m["password"] = "shadowsocks", method, password
					}
				}
				checkReferenceNode(t, binary, in, out, true)
			})
		}
	}
}

func checkReferenceNode(t *testing.T, binary string, in, out map[string]any, udp bool) {
	t.Helper()
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if c.RemoteAddr().(*net.TCPAddr).IP.Equal(net.IPv4(127, 0, 0, 2)) {
					_, _ = io.Copy(c, c)
				}
			}()
		}
	}()
	if udp {
		p, err := net.ListenPacket("udp", target.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		go func() {
			var b [8192]byte
			for {
				n, addr, err := p.ReadFrom(b[:])
				if err != nil {
					return
				}
				// Only the reference outbound binds this loopback address.
				// An accidental direct UDP route must not pass the test.
				if addr.(*net.UDPAddr).IP.Equal(net.IPv4(127, 0, 0, 2)) {
					_, _ = p.WriteTo(b[:n], addr)
				}
			}
		}()
	}
	// Route the reference's local port through its own proxy client and server.
	local := autoSelectPort(t)
	front := map[string]any{"type": "direct", "tag": "local", "listen": "127.0.0.1", "listen_port": local, "override_address": "127.0.0.1", "override_port": target.Addr().(*net.TCPAddr).Port}
	cfg := map[string]any{
		"log": map[string]any{"level": "error"}, "inbounds": []any{in, front},
		"outbounds": []any{out, map[string]any{"type": "direct", "tag": "direct", "inet4_bind_address": "127.0.0.2"}},
		"route":     map[string]any{"rules": []any{map[string]any{"inbound": "local", "action": "route", "outbound": "node"}}, "final": "direct"},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ref.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	cmd := exec.CommandContext(t.Context(), binary, "run", "-c", path)
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
		}
	}()
	listen := fmt.Sprintf("127.0.0.1:%d", local)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var tcp net.Conn
	for {
		tcp, err = (&net.Dialer{}).DialContext(ctx, "tcp", listen)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	udpOnly := out["network"] == "udp"
	if udpOnly {
		tcp.Close()
	} else {
		checkSubscriptionEcho(t, tcp)
	}
	if udp {
		conn, err := net.Dial("udp", listen)
		if err != nil {
			t.Fatal(err)
		}
		checkSubscriptionEcho(t, conn)
	}

	sub, err := json.Marshal(map[string]any{"outbounds": []any{out}})
	if err != nil {
		t.Fatal(err)
	}
	feed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(sub) }))
	defer feed.Close()
	a := testApp(t)
	a.client = feed.Client()
	defer a.Shutdown(context.Background())
	settings := a.GetState().Config.Settings
	settings.Mode, settings.SystemProxy, settings.Port = "global", false, autoSelectPort(t)
	if err := a.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SaveSubscriptionOptions(profile.Subscription{Name: "local", URL: feed.URL + "/?format=sing-box"}); err != nil {
		t.Fatal(err)
	}
	state := a.GetState().Config
	if len(state.Nodes) != 1 {
		t.Fatal("expected one node")
	}
	if state.Nodes[0].UDPOnly != udpOnly {
		t.Fatal("lost payload restriction")
	}
	if err := a.SelectNode(state.Nodes[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	defer a.Disconnect()

	dest := M.SocksaddrFromNet(target.Addr())
	checkAppProxy(t, settings.Port, dest, !udpOnly, udp)
	if count, err := a.RefreshSubscription(state.Subscriptions[0].ID); err != nil || count != 1 {
		t.Fatalf("refresh while connected: count=%d, err=%v", count, err)
	}
	if a.GetState().Config.Selected != state.Nodes[0].ID {
		t.Fatal("subscription refresh lost node selection")
	}
	checkAppProxy(t, settings.Port, dest, !udpOnly, udp)
}

func checkAppProxy(t *testing.T, port int, dest M.Socksaddr, tcp, udp bool) {
	t.Helper()
	open := func() net.Conn {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		return c
	}
	if tcp {
		web := open()
		if _, err := fmt.Fprintf(web, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dest, dest); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(web), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(resp.Status)
		}
		checkSubscriptionEcho(t, web)
		conn := open()
		if _, err := socks.ClientHandshake5(conn, socks5.CommandConnect, dest, "", ""); err != nil {
			t.Fatal(err)
		}
		checkSubscriptionEcho(t, conn)
	}
	if udp {
		ctrl := open()
		resp, err := socks.ClientHandshake5(ctrl, socks5.CommandUDPAssociate, M.ParseSocksaddr("0.0.0.0:0"), "", "")
		if err != nil {
			t.Fatal(err)
		}
		packet, err := net.Dial("udp", resp.Bind.String())
		if err != nil {
			t.Fatal(err)
		}
		checkSubscriptionEcho(t, socks.NewAssociatePacketConn(packet, dest, ctrl))
	}
}

func checkSubscriptionEcho(t *testing.T, c net.Conn) {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	want := []byte("subscription payload")
	if _, err := c.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2048)
	var n int
	var err error
	if c.LocalAddr().Network() == "udp" {
		n, err = c.Read(got)
	} else {
		n, err = io.ReadFull(c, got[:len(want)])
	}
	got = got[:n]
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal(c.LocalAddr().Network(), err, got)
	}
}

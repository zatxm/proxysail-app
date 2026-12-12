package engine

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"testing"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/profile"
	proxysail "github.com/zatxm/proxysail-core/v26"
)

func TestCoreNewProtocolOptions(t *testing.T) {
	cases := []struct {
		node profile.Node
		key  string
		want any
	}{
		{profile.Node{Type: "anytls", Options: map[string]any{"disable-session-reuse": true}}, "disable_session_reuse", true},
		{profile.Node{Type: "socks5", Options: map[string]any{"username": "fixture", "packet-encoding": "stream"}}, "packet_encoding", "stream"},
		{profile.Node{Type: "vmess", Options: map[string]any{"uuid": "12345678-1234-4234-8234-123456789012", "packet-encoding": "stream"}}, "packet_encoding", "stream"},
		{profile.Node{Type: "trusttunnel", Options: map[string]any{"username": "fixture", "quic": true, "client-random-auth-key": "cafe"}}, "client_random_auth_key", "cafe"},
	}
	for _, tc := range cases {
		t.Run(tc.node.Kind(), func(t *testing.T) {
			n := tc.node
			n.Name, n.Server, n.Port, n.Password = "test", "example.com", 443, "test-only"
			raw, err := probeConfig(n, profile.Settings{})
			if err != nil {
				t.Fatal(err)
			}
			if err = proxysail.Check(t.Context(), raw); err != nil {
				t.Fatal(err)
			}
			if got := coreOutbound(n)[tc.key]; got != tc.want {
				t.Fatalf("%s = %v, want %v", tc.key, got, tc.want)
			}
		})
	}
}

func TestAppVLESSXDriveTransfersData(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.RawURLEncoding.EncodeToString
	dir := t.TempDir()
	const id = "12345678-1234-4234-8234-123456789012"
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{
			"type": "vless", "tag": "peer", "users": []any{map[string]any{"uuid": id}},
			"transport":  map[string]any{"type": "xdrive", "xdrive": map[string]any{"remote_folder": dir, "poll_interval_ms": 5}},
			"decryption": "mlkem768x25519plus.random.120-120s." + encode(key.Bytes()),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := proxysail.New(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}

	node := profile.Node{
		Type: "vless", Name: "storage",
		Options: map[string]any{"uuid": id, "network": "xdrive", "xdrive": map[string]any{"remote_folder": dir, "poll_interval_ms": 5},
			"encryption": "mlkem768x25519plus.random.0rtt." + encode(key.PublicKey().Bytes())},
	}
	config, err := probeConfig(node, profile.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := proxysail.New(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.Start(); err != nil {
		t.Fatal(err)
	}

	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for range 2 {
		conn, err := client.Dial(ctx, "tcp", echo.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = io.WriteString(conn, "hello")
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		var reply [5]byte
		_, err = io.ReadFull(conn, reply[:])
		conn.Close()
		if err != nil || string(reply[:]) != "hello" {
			t.Fatalf("XDRIVE echo %q: %v", reply, err)
		}
	}
}

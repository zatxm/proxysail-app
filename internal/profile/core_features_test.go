package profile

import (
	"encoding/base64"
	"fmt"
	"testing"
)

func TestNodeImportXDriveRoundTrip(t *testing.T) {
	key := "mlkem768x25519plus.random.0rtt." + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	text := fmt.Sprintf(`{"outbounds":[{"tag":"storage","protocol":"vless",
	  "settings":{"id":"12345678-1234-4234-8234-123456789012","encryption":%q},
	  "streamSettings":{"network":"xdrive","xdriveSettings":{"service":"s3","remoteFolder":"fixture",
	    "pollIntervalMs":15,"secrets":["test-id","test-secret","test-token"],
	    "s3":{"endpoint":"https://s3.example.com","bucket":"fixture","pathStyle":true}}},
	  "mux":{"enabled":true,"concurrency":4}}]}`, key)
	nodes, err := ParseImport(text)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("XDRIVE import: %v", err)
	}
	n := nodes[0]
	if !n.UsesXDrive() || n.Server != "" || n.Port != 0 || n.TextOption("mux") != "true" {
		t.Fatal("XDRIVE import incorrectly used a server address or lost multiplexing")
	}
	if n.Masked().TextOption("xdrive.secret_key") != "" || n.Masked().TextOption("encryption") != "" {
		t.Fatal("XDRIVE credentials exposed in UI state")
	}
	shared, err := ParseURI(ShareURI(n))
	if err != nil {
		t.Fatal(err)
	}
	if got := shared.TextOption("xdrive.session_token"); got != "test-token" || shared.TextOption("encryption") != key {
		t.Fatal("XDRIVE share did not preserve settings")
	}
}

func TestNewCoreProfileOptionsRoundTrip(t *testing.T) {
	text := `{"outbounds":[
	  {"type":"trusttunnel","tag":"trust","server":"example.com","server_port":443,
	   "username":"fixture","password":"test","http_version":3,"client_random_auth_key":"cafe"},
	  {"type":"anytls","tag":"any","server":"example.com","server_port":443,
	   "password":"test","disable_session_reuse":true},
	  {"type":"vmess","tag":"vmess","server":"example.com","server_port":443,
	   "uuid":"12345678-1234-4234-8234-123456789012","packet_encoding":"Stream"},
	  {"type":"shadowsocks","tag":"ss","server":"example.com","server_port":443,
	   "method":"aes-256-gcm","password":"test","packet_encoding":"stream"}
	]}`
	nodes, err := ParseImport(text)
	if err != nil || len(nodes) != 4 {
		t.Fatalf("Core import: %v", err)
	}
	for i, field := range []string{"client-random-auth-key", "disable-session-reuse", "packet-encoding", "packet-encoding"} {
		if nodes[i].Kind() == "ss" {
			nodes[i].SetOption("udp", true)
			nodes[i].SetOption("tfo", false)
			nodes[i].SetOption("obfs", "none")
		}
		n, err := ParseURI(ShareURI(nodes[i]))
		if err != nil {
			t.Fatal(err)
		}
		if n.TextOption(field) != []string{"cafe", "true", "stream", "stream"}[i] {
			t.Fatalf("lost %s on share and re-import", field)
		}
	}
	if !nodes[0].UsesQUIC() {
		t.Fatal("lost TrustTunnel HTTP/3")
	}
}

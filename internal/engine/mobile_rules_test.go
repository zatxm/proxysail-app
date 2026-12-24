package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	json "github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/mobilevpn"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/routing"
	"github.com/zatxm/proxysail-core/v26"
)

func TestPacketTunnelDefaultRules(t *testing.T) {
	app, tunnel := t.TempDir(), t.TempDir()
	c := profile.Default()
	c.Nodes = []profile.Node{{ID: "http", Name: "test", Type: "http", Server: "127.0.0.1", Port: 8080}}
	c.Selected = "http"
	f := profile.DefaultFile()
	c.Files, c.ActiveFile = []profile.ConfigFile{f}, f.ID
	p, err := profile.EffectiveRouting(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = routing.ResolveSets(t.Context(), &p, "", filepath.Join(app, "runtime")); err != nil {
		t.Fatal(err)
	}
	c.Routing = &p
	cfg := buildConfig(c, "127.0.0.1:1085", "fixture", true)
	route := cfg["route"].(map[string]any)
	if err = mobilevpn.PackRuleSets(route, filepath.Join(app, "rules-data")); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	start, err := json.Marshal(coreipc.Request{Op: "start", Config: raw, TUN: true})
	if err != nil || len(start) > 1<<20 || bytes.Contains(start, []byte(app)) {
		t.Fatal("invalid packet tunnel request", len(start), err)
	}
	t.Log("VPN setup bytes", len(start))
	restored, err := mobilevpn.TunnelConfig(raw, tunnel, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(tunnel)
	if err != nil || len(files) == 0 {
		t.Fatal("missing local tunnel rules", err)
	}
	if err = proxysail.Check(t.Context(), restored); err != nil {
		t.Fatal(err)
	}
	route["rule_set"] = []any{map[string]any{"path": filepath.Join(tunnel, "0.srs")}}
	if mobilevpn.PackRuleSets(route, app) == nil {
		t.Fatal("read rules outside the app rule directory")
	}
}

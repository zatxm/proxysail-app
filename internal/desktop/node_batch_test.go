package desktop

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/skip2/go-qrcode"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestNodeQRBatchAndRefresh(t *testing.T) {
	a := testApp(t)
	n := profile.Node{ID: "a", Name: "local", Server: "127.0.0.1", Port: 8080, Type: "ss", Method: "aes-256-gcm", Password: "pass"}
	data, err := qrcode.Encode(profile.URI(n), qrcode.Medium, 256)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "image")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if count, err := a.Import(path); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	list := a.GetState().Config.Nodes
	id := list[0].ID
	if err = a.ChangeNodes([]string{id, "missing"}, "delete"); err == nil || len(a.config.Nodes) != 1 {
		t.Fatal("partial change")
	}
	if err = a.ChangeNodes([]string{id}, "favorite"); err != nil {
		t.Fatal(err)
	}
	n.Port++
	updated := []profile.Node{n}
	reconcileSubscription(a.config.Nodes, updated, nil)
	if !updated[0].Favorite || updated[0].ID != id {
		t.Fatal("favorite lost on rotation")
	}
	if err = a.CopyNode(id); err != nil {
		t.Fatal(err)
	}
	if err = a.ChangeNodes([]string{id, a.config.Nodes[1].ID}, "delete"); err != nil || len(a.config.Nodes) != 0 {
		t.Fatal(err)
	}
}
func TestFeedUsage(t *testing.T) {
	var sub profile.Subscription
	subscriptionUsage(&sub, "Upload=100; download=20; total=250; expire=1800000000")
	if sub.UsedBytes != 120 || sub.TotalBytes != 250 || sub.Expires != 1800000000 {
		t.Fatal("quota")
	}
	subscriptionUsage(&sub, "invalid=3; upload=-2")
	if sub.UsedBytes != 0 || sub.Expires != 0 || sub.TotalBytes != 0 {
		t.Fatal("stale quota")
	}
}

func TestRecentNodeSelections(t *testing.T) {
	a := testApp(t)
	defer a.Shutdown(nil)
	for _, name := range []string{"alpha", "beta"} {
		if err := a.SaveNode(profile.Node{Name: name, Type: "socks5", Server: "127.0.0.1", Port: 1080}); err != nil {
			t.Fatal(err)
		}
	}
	x, y := a.config.Nodes[0].ID, a.config.Nodes[1].ID
	for _, id := range []string{x, y, x, x} {
		if err := a.SelectNode(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.SelectNode("missing"); err == nil {
		t.Fatal("invalid node selected")
	}
	a.GetState().Config.RecentNodes[0] = "invalid"
	saved, err := profile.Load(a.path)
	if err != nil || len(saved.RecentNodes) != 2 || saved.RecentNodes[0] != x || saved.RecentNodes[1] != y || a.config.RecentNodes[0] != x {
		t.Fatal("invalid recent nodes", saved.RecentNodes, err)
	}
	for range 40 {
		rememberNode(&saved, profile.ID())
	}
	if len(saved.RecentNodes) != 30 {
		t.Fatal("unbounded history")
	}
}

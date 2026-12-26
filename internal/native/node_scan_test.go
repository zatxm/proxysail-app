package native

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/skip2/go-qrcode"
	"github.com/zatxm/fego/v26/qr"
)

func TestNodeScanPreviewAndSave(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	u.importNodes()
	v.flush()
	var scan *widget
	for _, c := range v.controls {
		if c.widget.icon == "scan" && c.widget.visible {
			scan = c.widget
			break
		}
	}
	if scan == nil || !slices.Equal(scan.menuLabels(), []string{"相机扫码", "选择图片", "扫描屏幕"}) {
		t.Fatal("desktop scan menu")
	}
	v.mobile = true
	if !slices.Equal(scan.menuLabels(), []string{"相机扫码", "从相册选择"}) {
		t.Fatal("phone scan menu")
	}
	const node = "socks5://127.0.0.1:1080#QR-Preview"
	dir := filepath.Join(t.TempDir(), "import-test.dir")
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "code.png")
	if err = qrcode.WriteFile(node, qrcode.Medium, 256, file); err != nil {
		t.Fatal(err)
	}
	v.mobile = false
	v.importNodeFile(file)
	waitJob(t, u)
	if u.field("content").Text() != node || u.err != "" {
		t.Fatal("desktop file did not preview", u.err)
	}
	u.field("content").SetText("")
	v.mobile = true
	old := mobileFile
	defer func() { mobileFile = old }()
	mobileFile = func(path string, photo bool) (string, error) {
		if !photo || path != "" {
			return "", qr.ErrImage
		}
		return file, nil
	}
	scan.choose(t, "从相册选择")
	waitJob(t, u)
	v.flush()
	if _, err = os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("photo cache retained")
	}
	if u.err != "" || u.field("content").Text() != node || len(u.backend.GetState().Config.Nodes) != 0 {
		t.Fatal("expected preview only", u.err)
	}
	for _, e := range []error{context.Canceled, qr.ErrNotFound, nil} {
		u.previewScan("not a node", e)
		if u.field("content").Text() != node || (u.err == "") != (e == context.Canceled) {
			t.Fatal("draft changed or missing error", e)
		}
	}
	u.previewScan(node, nil)
	v.flush()
	v.save.click()
	waitJob(t, u)
	if nodes := u.backend.GetState().Config.Nodes; u.err != "" || len(nodes) != 1 || nodes[0].Name != "QR-Preview" {
		t.Fatal("save scanned node", u.err)
	}
}

func TestScanSubscriptionRequiresSave(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		io.WriteString(w, "socks5://127.0.0.1:1080#QR-Sub")
	}))
	defer server.Close()
	u := testUI(t)
	u.importNodes()
	u.field("nodeImportRules").SetText("true")
	u.field("nodeImportUA").SetText("ScanFixture")
	u.previewScan(server.URL+"/sub", nil)
	if hits.Load() != 0 || u.field("nodeImportMethod").Text() != "subscription" || u.field("nodeImportURL").Text() != server.URL+"/sub" {
		t.Fatal("expected offline preview", u.err)
	}
	u.saveEditor()
	waitJob(t, u)
	subs := u.backend.GetState().Config.Subscriptions
	if hits.Load() != 1 || len(subs) != 1 || !subs[0].KeepRules || subs[0].UserAgent != "ScanFixture" {
		t.Fatal("save scanned subscription", u.err)
	}
}

package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-json"
	"github.com/miekg/dns"
	"github.com/zatxm/proxysail-app/internal/traffic"
	"go.uber.org/zap"
)

func TestSavedDNSAndExport(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, "", zap.NewNop(), &Logs{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Shutdown(nil)
	path := a.dnsCachePath()
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg).SetQuestion("cache.test.", dns.TypeAAAA)
	reply, _ := msg.Pack()
	data, _ := json.Marshal(map[string]any{"reply": reply, "until": time.Now().Add(time.Hour)})
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if text, err := a.SavedDNSCache(); err != nil || !strings.Contains(text, "cache.test.") {
		t.Fatal(text, err)
	}
	if err = a.ClearDNSCache(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	a.networkLogs.SetEnabled(true, true)
	if err = a.networkLogs.RecordBatch([]traffic.Entry{{Kind: "proxy", URL: "hidden"}, {Kind: "dns", Domain: "included"}}); err != nil {
		t.Fatal(err)
	}
	out, err := a.ExportLogs(dir, "dns")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil || strings.Contains(string(b), "hidden") || !strings.Contains(string(b), "included") {
		t.Fatal(string(b), err)
	}
}

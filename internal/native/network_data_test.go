package native

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/traffic"
)

func TestNativeWindowNetworkDataAndDNSQuery(t *testing.T) {
	root := t.TempDir()
	logger, logs, closeLog := desktop.NewLogger(root)
	t.Cleanup(func() { _ = closeLog() })
	u := testUIWithLogger(t, root, logger, logs)
	u.notify = requestIdle
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	clickPage := pageClicker(t, v)
	active = v
	defer func() { active = nil; v.dispose() }()
	find := func(text string) *widget {
		t.Helper()
		for _, c := range v.controls {
			if c.widget.text == text {
				return c.widget
			}
		}
		t.Fatal("missing", text)
		return nil
	}
	u.navigate("data")
	pump()
	for _, w := range v.widgets {
		if w.text == "服务器节点" || w.text == "代理" || w.text == "DNS" || strings.HasPrefix(w.text, "覆盖现有") {
			t.Fatal("removed data controls", w.text)
		}
	}
	find("记录代理日志").click()
	waitJob(t, u)
	pump()
	find("记录DNS日志").click()
	waitJob(t, u)
	pump()
	if !u.state.Config.Settings.ProxyLog || !u.state.Config.Settings.DNSLog {
		t.Fatal("recording switches")
	}
	for _, c := range v.controls {
		if strings.HasPrefix(c.widget.text, "完整请求日志") {
			t.Fatal("obsolete log setting")
		}
	}
	// Disk fixtures ensure the UI can reach records older than the previous 200-entry ring.
	dir := filepath.Join(u.state.DataDir, "logs")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var data []byte
	for i := 0; i < 617; i++ {
		b, _ := json.Marshal(traffic.Entry{Kind: "proxy", Time: time.Now().Format(time.RFC3339Nano), URL: fmt.Sprintf("request-%03d.invalid:443", i), Network: "TCP", Policy: "direct", Rule: "FINAL"})
		data = append(data, append(b, '\n')...)
	}
	proxyFile := filepath.Join(dir, "proxy-2026-10-27.jsonl")
	if err = os.WriteFile(proxyFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	dns, _ := json.Marshal(traffic.Entry{Kind: "dns", Domain: "retained.invalid"})
	if err = os.WriteFile(filepath.Join(dir, "dns-2026-10-27.jsonl"), append(dns, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for i := range traffic.PageSize + 2 {
		logger.Info(fmt.Sprintf("app-fixture-%02d", i))
	}
	find("查看日志").click()
	waitJob(t, u)
	pump()
	if u.networkPage.Total != 617 || len(u.networkPage.Entries) != 40 || v.logContainer == nil || u.networkPolling.Load() != true {
		t.Fatal("network log first page")
	}
	body, list := v.body, v.logContainer
	pager := v.logPager.pointer.Bounds()
	v.editorScroll.scrollPosition(250)
	pump()
	if v.editorScroll.scrollPosition(-1) <= 0 || v.logPager.pointer.Bounds() != pager {
		t.Fatal("long logs must scroll independently of pagination")
	}
	clickPage("Next page")
	waitJob(t, u)
	pump()
	if v.body != body || v.logContainer != list || u.networkPolling.Load() || u.networkPage.Number != 1 || v.editorScroll.scrollPosition(-1) != 0 {
		t.Fatal("log pagination rebuilt page")
	}
	clickPage("Last page")
	waitJob(t, u)
	pump()
	if u.networkPage.Number != 15 || u.networkPage.Entries[len(u.networkPage.Entries)-1].URL != "request-000.invalid:443" {
		t.Fatal("oldest log inaccessible")
	}
	refresh, viewport := find("刷新"), v.editorScroll
	first := data[:strings.IndexByte(string(data), '\n')+1]
	if err = os.WriteFile(proxyFile, append(data, first...), 0600); err != nil {
		t.Fatal(err)
	}
	refresh.click()
	v.flush()
	if u.busy || !refresh.loading || !v.back.enabled || !find("DNS日志").enabled {
		t.Fatal("refresh locked the whole page")
	}
	waitJob(t, u)
	pump()
	if v.logContainer != list || v.editorScroll != viewport || find("刷新") != refresh || u.networkPage.Total != 618 || u.networkPage.Number != 15 {
		t.Fatal("refresh must update only log content on the current page")
	}
	find("日志详情").click()
	pump()
	if u.popup == nil || u.popup.kind != "network-log" {
		t.Fatal("log details")
	}
	u.closePopup()
	pump()
	clearSelected := func(kind, prompt string) {
		t.Helper()
		find("清空日志").click()
		pump()
		if u.confirm == nil || u.confirm.id != kind || u.confirm.prompt != prompt {
			t.Fatal("confirmation must identify the selected log kind", kind)
		}
		find("确认").click()
		waitJob(t, u)
		pump()
		if u.popup != nil || u.notice != "" || v.logPager.visible || u.networkQuery.Load().(logQuery) != (logQuery{Kind: kind}) {
			t.Fatal("clearing a log must keep its tab open and return to the first page", kind)
		}
	}
	checkCount := func(kind string, count int) {
		t.Helper()
		page, err := u.backend.NetworkLogs(kind, 0)
		if err != nil || page.Total != count {
			t.Fatal("unexpected log count", kind, page.Total, err)
		}
	}
	clearSelected("proxy", "清空代理日志？")
	checkCount("proxy", 0)
	checkCount("dns", 1)
	if err := os.WriteFile(proxyFile, first, 0600); err != nil {
		t.Fatal(err)
	}
	find("DNS日志").click()
	waitJob(t, u)
	pump()
	if card, view := v.logContainer.pointer.Bounds(), v.editorScroll.pointer.Bounds(); u.networkPage.Total != 1 || card.H <= 0 || card.H >= view.H/2 || v.logPager.visible {
		t.Fatal("one DNS record should fit without pagination", card, view)
	}
	clearSelected("dns", "清空DNS日志？")
	checkCount("dns", 0)
	checkCount("proxy", 1)
	find("应用日志").click()
	pump()
	if !v.logPager.visible {
		t.Fatal("app history was cleared along with network logs or is missing pagination")
	}
	clickPage("Last page")
	pump()
	if q := u.networkQuery.Load().(logQuery); q.Kind != "app" || q.Page == 0 {
		t.Fatal("app log pagination did not change pages", q)
	}
	var oldest bool
	for _, w := range v.widgets {
		oldest = oldest || w.text == "app-fixture-00"
	}
	if !oldest {
		t.Fatal("the oldest app fixture is unreachable")
	}
	clearSelected("app", "清空应用日志？")
	checkCount("proxy", 1)
	if len(logs.List()) != 0 {
		t.Fatal("clearing app logs left records")
	}
	u.navigate("settings")
	pump()
	u.openDNS()
	pump()
	u.field("dns.bootstrap").SetText("udp://9.9.9.9")
	find("查询诊断").click()
	pump()
	if u.editor != "" || u.detail != "dns-query" || v.title.text != "查询诊断" {
		t.Fatal("DNS query navigation", u.editor, u.detail)
	}
	ix, iy, iw, ih := v.inputs["dnsHost"].bounds()
	bx, by, _, bh := find("查询").bounds()
	if centerDiff := 2*(by-iy) + bh - ih; centerDiff < -2 || centerDiff > 2 || bx <= ix+iw {
		t.Fatal("DNS query controls not aligned")
	}
	var results *widget
	for _, w := range v.widgets {
		if w.kind == "scroll" && w.parent == v.body {
			results = w
			break
		}
	}
	if results == nil || results.visible {
		t.Fatal("DNS query page shows a result before the first lookup")
	}
	v.inputs["dnsHost"].edit("127.0.0.1")
	next := v.next
	find("查询").click()
	waitJob(t, u)
	pump()
	if u.result != "127.0.0.1" || !results.visible || u.popup != nil || v.next != next {
		t.Fatal("DNS query failed to show the result in place", u.err, u.result)
	}
	var card *widget
	for _, w := range v.widgets {
		if w.parent == results {
			card = w
			break
		}
	}
	if card == nil {
		t.Fatal("missing DNS result card")
	}
	short := card.pointer.Bounds()
	bounds := results.pointer.Bounds()
	if short.Y != bounds.Y || short.H >= bounds.H/2 {
		t.Fatal("short DNS result is not compact and top aligned", short, bounds)
	}
	if bounds.X+bounds.W-(short.X+short.W) < scrollbarGutter {
		t.Fatal("scrollbar overlaps the rounded DNS result card", short, bounds)
	}

	u.result = strings.Repeat("2001:db8::1\n", 80)
	pump()
	results.scrollPosition(250)
	pump()
	if card.pointer.Bounds().H <= short.H || results.scrollPosition(-1) <= 0 || v.scroll.scrollPosition(-1) != 0 {
		t.Fatal("long DNS result does not scroll independently")
	}
	find("查询").click()
	waitJob(t, u)
	pump()
	if card.pointer.Bounds().H != short.H || results.scrollPosition(-1) != 0 {
		t.Fatal("a new lookup did not reset result height and scroll")
	}
	u.back()
	pump()
	if u.editor != "dns-settings" || u.field("dns.bootstrap").Text() != "udp://9.9.9.9" {
		t.Fatal("DNS query lost settings draft")
	}
	u.navigate("settings")
	pump()
	u.openProxy()
	pump()
	u.changeSettings(func(s *profile.Settings) {
		s.Proxy.AllowLAN = true
		s.Proxy.Authentication = true
		s.Proxy.Username = "shared-user"
		s.Proxy.Password = "shared-password"
	})
	waitJob(t, u)
	pump()
	found := false
	for _, w := range v.widgets {
		if w.kind == "entry" && w.nativeText() == "shared-password" {
			for p := w; p != nil; p = p.parent {
				if !p.visible {
					t.Fatal("password hidden")
				}
			}
			found = true
		}
	}
	if !found {
		t.Fatal("sharing password not shown as plaintext")
	}
	u.changeSettings(func(s *profile.Settings) { s.Language = "en"; s.Appearance = "dark" })
	waitJob(t, u)
	pump()
	assertEnglishWidgets(t, v)
	for i := 0; i < 45; i++ {
		u.state.Config.Files = append(u.state.Config.Files, profile.ConfigFile{ID: fmt.Sprintf("paged-%d", i), Name: fmt.Sprintf("paged-%d.conf", i), Content: "[Rule]\nFINAL,DIRECT"})
	}
	u.openPage("config")
	pump()
	if u.field("page.config-files").Text() != "0" {
		t.Fatal("config file list is not paginated")
	}
	// Select a numbered page through the Fego control in the English UI.
	clickPage("Page 2")
	pump()
	found = false
	for _, w := range v.widgets {
		if w.text == "paged-44.conf" {
			found = true
		}
	}
	if !found || u.field("page.config-files").Text() != "1" {
		t.Fatal("last configuration inaccessible through pagination")
	}
}

func TestLogTimeAndCorePolicyLabels(t *testing.T) {
	if got := logTime("2026-01-02T03:04:05.006+0000"); !strings.HasPrefix(got, "2026-01-0") || !strings.HasSuffix(got, ":04:05.006") {
		t.Fatal("zap ISO 8601 time not parsed", got)
	}
	u := testUI(t)
	u.state.Config.Nodes = []profile.Node{{ID: "n1", Name: "Tokyo"}}
	for value, want := range map[string]string{"policy-node-n1": "Tokyo", "node:n1": "Tokyo", "policy-group-Streaming": "Streaming", "DIRECT": "直连", "reject": "拒绝"} {
		if got := u.policyLabel(value); got != want {
			t.Errorf("%s: got %q, want %q", value, got, want)
		}
	}
}

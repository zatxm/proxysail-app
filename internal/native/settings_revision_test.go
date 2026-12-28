package native

import (
	"runtime"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"strings"
	"testing"
)

func TestNativeWindowSettingsRevision(t *testing.T) {
	u := testUI(t)
	u.notify = requestIdle
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	button := func(text string) *widget {
		t.Helper()
		for _, c := range v.controls {
			if c.widget.text == text || strings.HasPrefix(c.widget.text, text+"\t") {
				return c.widget
			}
		}
		t.Fatal("missing", text)
		return nil
	}
	u.navigate("settings")
	v.render()
	pump()
	for _, c := range v.controls {
		if strings.HasPrefix(c.widget.text, "诊断\t") {
			t.Fatal("diagnostics remains in settings")
		}
	}
	dns := button("DNS设置")
	icons := map[string]bool{}
	for _, label := range []string{"代理", "网络与TUN", "TCP", "UDP", "TLS设置", "路由规则", "DNS设置"} {
		icon := buttonIcon(button(label).classes)
		if icon == "" || icons[icon] {
			t.Fatalf("missing or repeated icon for %s: %q", label, icon)
		}
		icons[icon] = true
	}
	if !strings.Contains(dns.classes, "settings-align") {
		t.Fatal("DNS row not aligned")
	}
	dx, _, _, _ := dns.bounds()
	if px, _, _, _ := button("代理").bounds(); px != dx {
		t.Fatal("DNS and proxy rows are not aligned")
	}
	if u.snapshot().Memory.Processes != 0 {
		t.Fatal("memory sampled outside About")
	}
	button("关于").click()
	pump()
	wantMemory := runtime.GOOS != "windows"
	if u.memoryVisible.Load() != wantMemory {
		t.Fatal("unexpected memory sampling policy in About")
	}
	found := false
	for _, w := range v.widgets {
		if w.text == "内存" {
			found = true
		}
	}
	if found != wantMemory {
		t.Fatal("unexpected memory row in About")
	}
	u.status.Memory.RSS = 123456789
	v.refresh()
	found = false
	for _, w := range v.widgets {
		if w.text == formatBytes(123456789) {
			found = true
		}
	}
	if found != wantMemory {
		t.Fatal("unexpected memory value in About")
	}
	var versionX, goX int
	for _, w := range v.widgets {
		switch w.text {
		case runtime.Version():
			goX, _, _, _ = w.bounds()
		case appmeta.Version:
			versionX, _, _, _ = w.bounds()
		}
	}
	if versionX == 0 || versionX != goX {
		t.Fatal("About values are not aligned", versionX, goX)
	}
	u.closePopup()
	pump()
	if u.memoryVisible.Load() {
		t.Fatal("memory sampling remained enabled after closing About")
	}
	u.openDNS()
	pump()
	for _, c := range v.controls {
		if c.widget.text == "高级设置" {
			t.Fatal("obsolete advanced switch")
		}
	}
	leak, query, reset := button("泄漏检测"), button("查询诊断"), button("还原默认")
	lx, _, lw, _ := leak.bounds()
	qx, _, qw, _ := query.bounds()
	rx, _, _, _ := reset.bounds()
	if qx-lx-lw > 8 || rx-qx-qw > 8 {
		t.Fatal("DNS toolbar actions too far apart")
	}
	u.field("dns.bootstrap").SetText("udp://9.9.9.9")
	reset.click()
	pump()
	if u.popup == nil || u.popup.kind != "confirm" || u.field("dns.bootstrap").Text() != "udp://9.9.9.9" {
		t.Fatal("DNS reset must ask for confirmation first")
	}
	button("确认").click()
	pump()
	if u.popup != nil || u.notice != "" || u.field("dns.bootstrap").Text() != "system" {
		t.Fatal("DNS reset not quiet")
	}
	u.back()
	pump()
	if err = u.backend.SaveConfigFile("", "delete-me.conf", "[Rule]\nFINAL,DIRECT"); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	u.openPage("config")
	pump()
	moreIn(v, "delete-me.conf").choose(t, "删除")
	pump()
	if u.popup == nil || u.popup.kind != "confirm" {
		t.Fatal("file delete must be a popup")
	}
	for _, name := range []string{"取消", "确认"} {
		if !strings.Contains(button(name).classes, map[string]string{"取消": "secondary", "确认": "danger"}[name]) {
			t.Fatal("confirmation button not filled", name)
		}
	}
	r := button("确认").pointer.Bounds()
	if got := v.tester.Snapshot().RGBAAt(int(r.X+r.W/2), int(r.Y+6)); got != proxysailTheme(v.theme).Danger {
		t.Fatal("delete confirmation must be red")
	}
	button("取消").click()
	pump()
	if len(u.backend.GetState().Config.Files) != 2 {
		t.Fatal("cancel deleted file")
	}
	moreIn(v, "delete-me.conf").choose(t, "删除")
	pump()
	button("确认").click()
	waitJob(t, u)
	pump()
	if u.err != "" || len(u.backend.GetState().Config.Files) != 1 || u.popup != nil {
		t.Fatal("confirmed deletion failed", u.err)
	}
	u.closePopup()
	pump()
	moreIn(v, u.state.Config.Files[0].Name).choose(t, "复制")
	waitJob(t, u)
	pump()
	if len(u.state.Config.Files) != 2 || u.notice != "" {
		t.Fatal("rule copy must refresh quietly", u.err, u.notice)
	}
}

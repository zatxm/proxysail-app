package native

import (
	"strings"
	"testing"
	"time"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestPlainNodeName(t *testing.T) {
	for name, want := range map[string]string{"东京": "东京", "🇯🇵 东京": "[JP] 东京", "🇯🇵": "JP"} {
		if got := plainNodeName(name); got != want {
			t.Errorf("plainNodeName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestNativeWindowSharingPortAndNotifications(t *testing.T) {
	u := testUI(t)
	u.notify = requestIdle
	if err := u.backend.SaveNode(profile.Node{Type: "ss", Name: "分享测试", Server: "example.invalid", Port: 443, Method: "aes-256-gcm", Password: "fixture-secret"}); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	v.render()
	pump()
	wait := func() {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for u.busy && time.Now().Before(deadline) {
			pump()
			time.Sleep(time.Millisecond)
		}
		pump()
		if u.busy || u.err != "" {
			t.Fatal("job failed", u.err)
		}
	}
	u.share("node", u.state.Config.Nodes[0].ID, "🇯🇵 分享测试")
	wait()
	if u.popup == nil || v.popupRoot == nil || !strings.HasPrefix(u.popup.link, "ss://") || u.popup.bitmap == "" {
		t.Fatal("share modal or QR missing")
	}
	var title, flag bool
	for _, w := range v.widgets {
		title = title || w.kind == "label" && w.text == "分享测试"
		flag = flag || hasClass(w.classes, "country-flag") && w.tooltip == "JP"
	}
	if !title || !flag {
		t.Fatal("share title should render the flag separately from the name")
	}
	hasCopy := false
	for _, c := range v.controls {
		if c.widget.text == "复制链接" {
			hasCopy = true
		}
	}
	if !hasCopy {
		t.Fatal("copy action missing")
	}
	u.closePopup()
	pump()
	if v.popupRoot != nil {
		t.Fatal("modal did not close")
	}
	u.navigate("settings")
	pump()
	for _, w := range v.widgets {
		if strings.Contains(w.text, "GNOME") || w.text == "Tailscale" || w.text == "保存端口" {
			t.Fatal("removed connection control remains", w.text)
		}
	}
	if v.inputs["proxy.port"] != nil {
		t.Fatal("inline port input remains")
	}
	u.openProxy()
	pump()
	u.editProxy("port")
	pump()
	v.inputs["proxy.port"].edit("not-a-port")
	u.saveProxySection("port")
	v.refresh()
	if u.popup == nil || u.popup.kind != "message" || u.detail != "proxy-settings" {
		t.Fatal("invalid modal port accepted")
	}
	u.closePopup()
	pump()
	v.inputs["proxy.port"].edit("1088")
	u.saveProxySection("port")
	wait()
	if u.detail != "proxy-settings" || u.state.Config.Settings.Port != 1088 {
		t.Fatal("modal port save failed")
	}
	u.notice = "saved-fixture"
	v.refresh()
	pump()
	if u.popup == nil || u.popup.kind != "message" || v.notice.visible {
		t.Fatal("feedback modal missing")
	}
	u.closePopup()
	pump()
	if v.popupRoot != nil {
		t.Fatal("confirmation did not dismiss feedback")
	}
	u.openPage("config")
	pump()
	var add, more *widget
	for _, c := range v.controls {
		if c.widget.text == "创建" {
			add = c.widget
		}
	}
	more = moreIn(v, "创建")
	if add == nil || more == nil || add.expand || more.expand {
		t.Fatal("routing toolbar stretched")
	}
	a, _, aw, _ := add.bounds()
	m, _, mw, _ := more.bounds()
	bx, _, bw, _ := v.body.bounds()
	if m+mw != bx+bw || a+aw > m || m-(a+aw) > 8 {
		t.Fatal("routing toolbar alignment", a, aw, m, mw, bx, bw)
	}
}

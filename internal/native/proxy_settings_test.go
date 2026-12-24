package native

import (
	"strings"
	"testing"

	"github.com/zatxm/fego/v26"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestNativeWindowProxySettings(t *testing.T) {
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
	clickPointer := func(w *widget) {
		r := w.pointer.Bounds()
		x, y := r.X+r.W/2, r.Y+r.H/2
		v.send(fego.Event{Kind: fego.PointerMove, X: x, Y: y})
		v.send(fego.Event{Kind: fego.PointerDown, X: x, Y: y, Button: 1})
		v.send(fego.Event{Kind: fego.PointerUp, X: x, Y: y, Button: 1})
		pump()
	}
	checkSwitchHint := func(key, title, hintText string) {
		t.Helper()
		toggle := v.inputs["proxy."+key]
		var label, hint *widget
		for _, w := range v.widgets {
			if w.kind == "label" && w.text == title && w.parent == toggle.parent {
				label = w
			} else if w.text == hintText {
				hint = w
			}
		}
		if label == nil || hint == nil || hint.parent != toggle.parent {
			t.Fatal("missing inline proxy switch hint", title, hintText)
		}
		l, r, h := label.pointer.Bounds(), toggle.pointer.Bounds(), hint.pointer.Bounds()
		if l.X != v.popupRoot.pointer.Bounds().X+18 || r.X < l.X+l.W+11 || r.X > l.X+l.W+13 || h.X < r.X+r.W {
			t.Fatalf("proxy switch row has extra spacing or misplaced hint: %v %v %v", l, r, h)
		}
	}
	checkRows := func(keys, labels []string) {
		t.Helper()
		var columnX, width, previousBottom float32
		for i, key := range keys {
			input := v.inputs["proxy."+key]
			if input == nil {
				t.Fatalf("missing proxy input %q", key)
			}
			for parent := input.parent; parent != v.popupRoot; parent = parent.parent {
				if parent == nil || hasClass(parent.classes, "option-group") {
					t.Fatalf("unexpected frame around proxy field %q", key)
				}
			}
			r := input.pointer.Bounds()
			if r.W <= 0 || i > 0 && (r.X != columnX || r.W != width || r.Y < previousBottom) {
				t.Fatalf("proxy input %q is out of its column or row: %+v", key, r)
			}
			if input.fieldTitle != labels[i] || r.X != v.popupRoot.pointer.Bounds().X+18 {
				t.Fatalf("proxy field %q is missing its floating title or full width: %q %+v", key, input.fieldTitle, r)
			}
			columnX, width, previousBottom = r.X, r.W, r.Y+r.H
		}
	}
	u.navigate("settings")
	v.render()
	pump()
	for _, w := range v.widgets {
		if w.text == "本地代理" || w.text == "修改端口" {
			t.Fatal("old inline control remains")
		}
	}
	button("代理").click()
	pump()
	if u.detail != "proxy-settings" || !v.back.visible || v.save.visible || v.inputs["proxy.port"] != nil {
		t.Fatal("proxy summary navigation")
	}
	summary := v.body
	edit := button("修改")
	x, y, width, _ := edit.bounds()
	before := v.tester.Snapshot().RGBAAt(x+width/2, y+3)
	clickPointer(edit)
	checkRows([]string{"port"}, []string{"端口"})
	v.inputs["proxy.port"].edit("1089")
	if u.state.Config.Settings.Port == 1089 {
		t.Fatal("port draft applied")
	}
	button("确定").click()
	waitJob(t, u)
	pump()
	if u.popup != nil || v.body != summary || u.state.Config.Settings.Port != 1089 {
		t.Fatal("port save")
	}
	if after := v.tester.Snapshot().RGBAAt(x+width/2, y+3); after != before {
		t.Fatal("click left a background on the edit icon", before, after)
	}
	u.editProxy("sharing")
	pump()
	checkSwitchHint("lan", "允许局域网设备连接", "仅本机可连接")
	clickPointer(button("允许局域网设备连接"))
	checkSwitchHint("lan", "允许局域网设备连接", "使用本机局域网IP和代理端口连接")
	auth := button("访问认证")
	clickPointer(auth)
	x, y, width, _ = auth.bounds()
	frame := v.tester.Snapshot()
	if !auth.pointer.Checked() || frame.RGBAAt(x+width/2, y+1) != frame.RGBAAt(x-6, y+1) {
		t.Fatal("switch did not toggle or clicking left a focus background")
	}
	checkRows([]string{"username", "password"}, []string{"用户", "密码"})
	v.inputs["proxy.username"].edit("local-user")
	v.inputs["proxy.password"].edit("private-key")
	button("访问认证").click()
	pump()
	button("访问认证").click()
	pump()
	if v.inputs["proxy.password"].nativeText() != "private-key" {
		t.Fatal("toggle lost password")
	}
	u.saveProxySection("sharing")
	waitJob(t, u)
	pump()
	u.editProxy("upstream")
	pump()
	address := v.inputs["proxy.upstreamURL"]
	if address == nil || address.visible || address.nativeText() != "" || address.placeholder != "socks5://127.0.0.1:1081" {
		t.Fatal("the URL input must start empty and hidden")
	}
	button("启用前置代理").click()
	pump()
	checkRows([]string{"upstreamURL"}, []string{"URL"})
	address.edit("socks5://127.0.0.1:0")
	u.saveProxySection("upstream")
	pump()
	if u.popup == nil || u.popup.kind != "message" {
		t.Fatal("invalid upstream accepted")
	}
	u.closePopup()
	pump()
	const upstreamURL = "http://up%40user:up%3Akey@[::1]:65535"
	v.inputs["proxy.upstreamURL"].edit(upstreamURL)
	u.saveProxySection("upstream")
	waitJob(t, u)
	pump()
	s := u.backend.GetState().Config.Settings
	want := profile.UpstreamProxy{Enabled: true, Type: "http", Server: "::1", Port: 65535, Username: "up@user", Password: "up:key"}
	if u.err != "" || u.popup != nil || v.body != summary || s.Port != 1089 || !s.Proxy.AllowLAN || !s.Proxy.Authentication || s.Proxy.Password != "private-key" || s.Proxy.Upstream != want {
		t.Fatal("proxy save", u.err)
	}
	var foundURL bool
	for _, w := range v.widgets {
		if w.kind == "entry" && w.readonly && w.nativeText() == upstreamURL {
			foundURL = true
		}
		if w.text == "地址" {
			t.Fatal("the upstream summary still has a separate address label")
		}
	}
	if !foundURL {
		t.Fatal("upstream proxy summary omitted the URL")
	}
	u.editProxy("upstream")
	pump()
	if address = v.inputs["proxy.upstreamURL"]; !address.visible || address.nativeText() != upstreamURL {
		t.Fatal("opening the proxy dialog did not prefill the existing URL")
	}
	button("启用前置代理").click()
	pump()
	if address.visible {
		t.Fatal("disabling the upstream proxy did not hide its URL")
	}
	u.saveProxySection("upstream")
	waitJob(t, u)
	pump()
	want.Enabled = false
	if u.backend.GetState().Config.Settings.Proxy.Upstream != want {
		t.Fatal("disabling the upstream proxy discarded its URL")
	}
	u.editProxy("sharing")
	pump()
	u.changeSettings(func(s *profile.Settings) { s.Language = "en"; s.Appearance = "dark" })
	waitJob(t, u)
	pump()
	assertEnglishWidgets(t, v)
	if v.inputs["proxy.password"].nativeText() != "private-key" {
		t.Fatal("language update lost draft")
	}
}

func TestMobileListenerRequiresExplicitSharing(t *testing.T) {
	u := testUI(t)
	u.state.Config.Settings.Proxy.AllowLAN = true // Imported from a desktop backup.
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.mobile, v.compact = true, true
	u.navigate("settings")
	u.openProxy()
	v.render()
	u.editProxy("sharing")
	if u.field("proxy.lan").Text() != "false" {
		t.Fatal("inactive LAN sharing inherited from desktop")
	}
	for _, step := range []struct {
		section, key string
		listen, lan  bool
	}{
		{"port", "listen", true, false},
		{"sharing", "lan", true, true},
		{"port", "listen", false, false},
	} {
		u.editProxy(step.section)
		v.flush()
		toggle := v.inputs["proxy."+step.key]
		if toggle == nil {
			t.Fatal("missing mobile switch", step.key)
		}
		toggle.click()
		u.saveProxySection(step.section)
		waitJob(t, u)
		v.flush()
		p := u.backend.GetState().Config.Settings.Proxy
		if p.MobileListener != step.listen || p.AllowLAN != step.lan {
			t.Fatalf("after %s: listener=%t sharing=%t error=%s", step.key, p.MobileListener, p.AllowLAN, u.err)
		}
	}
}

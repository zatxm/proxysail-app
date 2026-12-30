package native

import (
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/i18n"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestThemeSelectorUsesSunAndCrescent(t *testing.T) {
	u := testUI(t)
	u.navigate("settings")
	u.openDetail("general")
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
	v.tester.Step()

	var theme, icon *widget
	for _, w := range v.widgets {
		if w.kind == "select" && slices.Equal(w.options, themeOptions) {
			theme = w
		}
		if w.kind == "icon" && w.icon == "sun" {
			icon = w
		}
	}
	if theme == nil || icon == nil || theme.parent != icon.parent || theme.value != "light" {
		t.Fatal("missing theme choices or light-theme sun icon")
	}
	for _, target := range []struct{ theme, key, icon string }{{"dark", "ArrowDown", "moon"}, {"light", "ArrowUp", "sun"}} {
		bounds := theme.pointer.Bounds()
		v.tester.Click(bounds.X+bounds.W/2, bounds.Y+bounds.H/2)
		v.tester.Key(target.key, false, false)
		v.tester.Key("Enter", false, false)
		waitJob(t, u)
		v.refresh()
		v.tester.Step()
		if v.theme != target.theme || u.backend.GetState().Config.Settings.Appearance != target.theme || icon.icon != target.icon {
			t.Fatalf("choosing %q did not update the theme or its icon", target.theme)
		}
	}
}

func TestPhoneThemeChoices(t *testing.T) {
	u := testUI(t)
	u.navigate("settings")
	u.openDetail("general")
	v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: true, compact: true}
	u.view = v
	v.buildRoot()
	v.tester = ui.NewDocumentTester(v.doc, 320, 680)
	defer v.dispose()
	v.render()
	var theme *widget
	for _, w := range v.widgets {
		if w.kind == "select" && slices.Equal(w.options, themeOptions) {
			theme = w
			break
		}
	}
	if theme == nil || len(theme.options) != 12 || len(themeColors) != len(theme.options) {
		t.Fatal("missing or duplicate theme choices")
	}
	for i, opt := range theme.options {
		colors := proxysailTheme(opt.value)
		if darkColor(colors.Background) != (i%2 == 1) {
			t.Fatalf("expected light/dark pairs, got %s at index %d", opt.value, i)
		}
		if a := colors.DialogBackdrop.A; a == 0 || a >= 128 {
			t.Fatalf("%s needs a fixed backdrop lighter than the default, got %v", opt.value, colors.DialogBackdrop)
		}
		if i18n.Text("en", opt.label) == opt.label {
			t.Fatalf("missing translation for %s", opt.label)
		}
		theme.edit(opt.value)
		waitJob(t, u)
		v.refresh()
		v.tester.Step()
		if v.theme != opt.value || theme.value != opt.value || u.backend.GetState().Config.Settings.Appearance != opt.value {
			t.Fatalf("theme %s not applied and saved: %s", opt.value, u.err)
		}
	}
	for _, lang := range []string{"zh", "en"} {
		u.state.Config.Settings.Language = lang
		v.refresh()
		v.tester.Step()
		r, row := theme.pointer.Bounds(), theme.parent.pointer.Bounds()
		if r.W < 136 || r.X < row.X || r.X+r.W > row.X+row.W {
			t.Fatalf("%s theme selector %v does not fit %v", lang, r, row)
		}
	}
}

func TestNativeWindowPreferences(t *testing.T) {
	t.Setenv("TZ", "Asia/Shanghai")
	u := testUI(t)
	u.notify = requestIdle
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
		deadline := time.Now().Add(5 * time.Second)
		for u.busy && time.Now().Before(deadline) {
			pump()
			time.Sleep(time.Millisecond)
		}
		pump()
		if u.busy || u.err != "" {
			t.Fatalf("job: busy=%v error=%s", u.busy, u.err)
		}
	}
	u.editNode(profile.Node{Type: "ss"})
	u.field("name").SetText("连接")
	u.field("server").SetText("localhost")
	u.field("password").SetText("secret")
	u.saveEditor()
	wait()
	id := u.state.Config.Nodes[0].ID
	u.delays[id] = 188
	u.render()
	pump()
	list, search, delay, next := v.nodeContainer, v.inputs["search"], v.delayLabels[id], v.next
	u.changeSettings(func(s *profile.Settings) { s.Language = "en" })
	wait()
	if v.next != next || list != v.nodeContainer || search != v.inputs["search"] || delay != v.delayLabels[id] {
		t.Fatal("language rebuilt home")
	}
	if v.nav["settings"].displayText() != "Settings" || delay.nativeText() != "188 ms" {
		t.Fatal("language or latency not refreshed")
	}
	found := false
	for _, w := range v.widgets {
		if w.raw && w.text == "连接" {
			found = true
			if w.nativeText() != "连接" {
				t.Fatal("user node name translated")
			}
		}
	}
	if !found {
		t.Fatal("node name missing")
	}
	for _, mode := range []string{"direct", "global", "rule"} {
		v.routing.focus()
		u.settings(mode)
		v.refresh()
		wait()
		if v.inputs["search"].hasFocus() {
			t.Fatal("saving a route moved focus to search")
		}
		if v.next != next || delay != v.delayLabels[id] {
			t.Fatal("route rebuilt list")
		}
	}
	u.toggleAutoSelect("")
	wait()
	if v.next != next {
		t.Fatal("auto select rebuilt home")
	}
	// Data-page settings update their own row, not the page.
	u.navigate("data")
	pump()
	next = v.next
	u.changeSettings(func(s *profile.Settings) { s.ProxyLog = true; s.DNSLog = true; s.LogRetention = 7 })
	wait()
	if v.next != next {
		t.Fatal("data preference rebuilt page")
	}
	for _, w := range v.widgets {
		if w.text == "服务器节点" || strings.HasPrefix(w.text, "覆盖现有") || strings.HasPrefix(w.text, "自动重命名") {
			t.Fatal("removed node data controls remain")
		}
	}
	u.navigate("settings")
	pump()
	u.openProxy()
	pump()
	u.editProxy("port")
	v.refresh()
	pump()
	input := v.inputs["proxy.port"]
	input.edit("1088")
	input.focus()
	v.scroll.scrollPosition(100)
	pump()
	scrollOffset := v.scroll.scrollPosition(-1)
	next = v.next
	u.changeSettings(func(s *profile.Settings) { s.Language = "zh"; s.Appearance = "dark"; s.UpdateOnStart = true })
	wait()
	if v.next != next || v.inputs["proxy.port"] != input || input.nativeText() != "1088" || v.theme != "dark" || !input.hasFocus() || v.scroll.scrollPosition(-1) != scrollOffset || v.nav["settings"].displayText() != "设置" {
		t.Fatal("settings refresh lost controls or unsaved input")
	}
	u.saveProxySection("port")
	wait()
	if u.detail != "proxy-settings" || u.state.Config.Settings.Port != 1088 {
		t.Fatal("port save rebuilt settings")
	}
	// Every form uses English metadata while editable values remain untouched.
	u.changeSettings(func(s *profile.Settings) { s.Language = "en"; s.Appearance = "light" })
	wait()
	for _, page := range []string{"home", "config", "data", "settings"} {
		u.navigate(page)
		pump()
		assertEnglishWidgets(t, v)
		if u.traffic.Load() != (page == "data") {
			t.Fatal("traffic polling does not follow visible data page")
		}
	}
	for _, proto := range profile.Protocols {
		u.navigate("home")
		u.editNode(profile.Node{Type: proto.ID})
		pump()
		assertEnglishWidgets(t, v)
	}
	u.navigate("home")
	u.editNode(profile.Node{Type: "ss"})
	pump()
	input = v.inputs["name"]
	input.edit("保存")
	next = v.next
	u.changeSettings(func(s *profile.Settings) { s.Language = "zh" })
	wait()
	if input != v.inputs["name"] || input.nativeText() != "保存" || next != v.next {
		t.Fatal("language lost draft input")
	}
}

func assertEnglishWidgets(t *testing.T, v *nativeView) {
	t.Helper()
	for _, w := range v.widgets {
		if w.raw || w.kind == "box" || w.kind == "icon" {
			continue
		}
		text := w.nativeText()
		if strings.ContainsFunc(text, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
			t.Errorf("untranslated interface %q => %q", w.text, text)
		}
	}
}

func TestTLSFragmentSettings(t *testing.T) {
	for _, phone := range []bool{false, true} {
		u := testUI(t)
		u.navigate("settings")
		v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: phone, compact: phone}
		u.view = v
		v.buildRoot()
		width := 1050
		if phone {
			width = 360
		}
		v.tester = ui.NewDocumentTester(v.doc, width, 680)
		defer v.dispose()
		v.render()
		v.tester.Step()
		u.editTLS()
		v.refresh()
		v.tester.Step()
		v.inputs["tls.enabled"].click()
		v.inputs["tls.mixedSNI"].click()
		v.inputs["tls.padding"].click()
		v.refresh()
		v.tester.Step()
		for key, value := range map[string]string{"tls.length": "10-30", "tls.interval": "2-8", "tls.packets": "tlshello", "tls.fallback": "50ms", "tls.paddingSize": "20-100"} {
			input := v.inputs[key]
			if input == nil || input.pointer.Bounds().W == 0 {
				t.Fatal("missing input", key, phone)
			}
			input.edit(value)
		}
		v.inputs["tls.record"].click()
		var save *widget
		for _, c := range v.controls {
			if c.widget.text == "确定" {
				save = c.widget
			}
		}
		if save == nil {
			t.Fatal("missing confirmation")
		}
		save.click()
		waitJob(t, u)
		s := u.backend.GetState().Config.Settings.TLS
		if !s.MixedSNICase || !s.Padding || s.PaddingSize != "20-100" {
			t.Fatal("missing SNI/padding settings", phone, u.err, s)
		}
		if u.err != "" || !s.Enabled || s.Length != "10-30" || s.Interval != "2-8" || !s.RecordFragment || s.FallbackDelay != "50ms" || s.Packets != "tlshello" {
			t.Fatal(phone, u.err, s)
		}
	}
}

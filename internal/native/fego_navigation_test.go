package native

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/ruledata"
)

func TestFegoNavigationAndInput(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	v.render()
	v.tester.Step()
	click := func(w *widget) {
		r := w.pointer.Bounds()
		if r.W < 1 || r.H < 1 {
			t.Fatal("control has no bounds", w.text, r)
		}
		x, y := r.X+r.W/2, r.Y+r.H/2
		v.send(fego.Event{Kind: fego.PointerDown, X: x, Y: y, Button: 1})
		v.send(fego.Event{Kind: fego.PointerUp, X: x, Y: y, Button: 1})
		v.tester.Step()
	}
	settings := v.nav["settings"]
	r := settings.pointer.Bounds()
	x, y := int(r.X-2), int(r.Y+r.H/2)
	before := v.tester.Snapshot().RGBAAt(x, y)
	click(settings)
	if u.page != "settings" {
		t.Fatal("sidebar click did not navigate")
	}
	if got := v.tester.Snapshot().RGBAAt(x, y); got != before {
		t.Fatal("sidebar click left a focus ring outside the menu item", got, before)
	}
	v.send(fego.Event{Kind: fego.KeyDown, Key: "Shift"})
	v.tester.Step()
	if got := v.tester.Snapshot().RGBAAt(x, y); got != before {
		t.Fatal("a key press added a thick outline to the selected page", got, before)
	}
	v.send(fego.Event{Kind: fego.KeyDown, Key: "Tab", Shift: true})
	v.tester.Step()
	if !v.nav["data"].pointer.ContainsFocus() {
		t.Fatal("keyboard navigation lost focus")
	}
	v.send(fego.Event{Kind: fego.KeyDown, Key: "Enter"})
	v.tester.Step()
	if u.page != "data" {
		t.Fatal("keyboard activation did not change pages")
	}
	click(settings)
	u.editNode(profile.Node{Type: "ss"})
	v.flush()
	v.tester.Step()
	address := v.inputs["server"]
	click(address)
	v.tester.Type("example.org")
	if u.field("server").Text() != "example.org" {
		t.Fatal("typing did not reach node editor", address.pointer.Bounds())
	}
	u.popup = &popup{kind: "message", title: "Info", link: "test"}
	v.refresh()
	v.tester.Step()
	if v.popupRoot == nil {
		t.Fatal("missing dialog")
	}
	eventView{v.events, v}.Event(fego.Event{Kind: fego.KeyDown, Key: "Escape"})
	if u.popup != nil || v.popupRoot != nil {
		t.Fatal("Escape did not clear modal state")
	}
}

func TestSettingsStayMountedDuringLocalChanges(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	u.navigate("settings")
	for _, tc := range []struct{ detail, toggle string }{{"general", "断开后自动重连"}, {"backups", "数据设置"}} {
		u.openDetail(tc.detail)
		v.flush()
		v.tester.Height = 420
		v.tester.Send(fego.Event{Kind: fego.Resize})
		v.scroll.scrollPosition(180)
		v.tester.Step()
		before := v.scroll.scrollPosition(-1)
		var toggle *widget
		for _, c := range v.controls {
			if c.widget.text == tc.toggle && hasClass(c.widget.classes, "switch") {
				toggle = c.widget
			}
		}
		if toggle == nil || before == 0 {
			t.Fatalf("missing toggle or scroll range for %s", tc.detail)
		}
		wasOn := hasClass(toggle.classes, "switch-on")
		toggle.click()
		waitJob(t, u)
		v.flush()
		v.tester.Step()
		if u.err != "" || !v.containsWidget(toggle) || wasOn == hasClass(toggle.classes, "switch-on") || v.scroll.scrollPosition(-1) != before {
			t.Fatalf("%s toggle did not update in place: %s", tc.detail, u.err)
		}
		next := u.state
		next.Config.Nodes = []profile.Node{{ID: tc.detail}}
		next.Config.Rules = []profile.Rule{{ID: tc.detail}}
		u.post(update{job: true, state: &next})
		u.drain()
		v.flush()
		if !v.containsWidget(toggle) {
			t.Fatalf("unrelated changes rebuilt %s", tc.detail)
		}
		u.back()
		v.flush()
	}
}

func checkHomeAlignment(t *testing.T, v *nativeView) {
	t.Helper()
	search := v.homeList.search.pointer.Bounds()
	toolbar := homeMore(t, v).parent.pointer.Bounds()
	if toolbar.X+toolbar.W != search.X+search.W {
		t.Fatalf("toolbar and search do not line up: %v %v", toolbar, search)
	}
	var row *widget
	if v.mobileNodes != nil {
		i, _ := v.mobileNodes.Visible()
		row = v.mobileRows[i].row
	} else if len(v.nodeEntries) > 0 {
		row = v.nodeEntries[0].row
	}
	if row == nil {
		t.Fatal("no visible node row")
	}
	if r := row.pointer.Bounds(); r.X != search.X+1 || r.W != search.W-2 {
		t.Fatalf("row not aligned with search %v %v", r, search)
	}
}

func TestFegoHomeUsesViewport(t *testing.T) {
	for _, size := range []struct {
		width, height int
		mobile        bool
	}{{1160, 800, false}, {minWindowWidth, minWindowHeight, false}, {800, 560, false}, {390, 620, true}, {320, 640, true}} {
		t.Run(fmt.Sprintf("%dx%d", size.width, size.height), func(t *testing.T) {
			u := testUI(t)
			if size.width == 320 {
				u.state.Config.Settings.Language = "en"
			}
			u.state.Config.Subscriptions = []profile.Subscription{{ID: "feed", Name: "Feed"}}
			u.browser.source = allNodes
			for i := range pageSize + 18 {
				id := fmt.Sprintf("node-%02d", i)
				n := profile.Node{
					ID: id, Name: id, Type: "ss", Method: "aes-256-gcm",
				}
				if i >= pageSize-2 {
					n.Source = "feed"
				}
				u.state.Config.Nodes = append(u.state.Config.Nodes, n)
			}
			u.state.Config.Selected = u.state.Config.Nodes[0].ID
			v, err := newView(u)
			if err != nil {
				t.Fatal(err)
			}
			defer v.dispose()
			v.compact = size.width < 940
			if size.mobile {
				v.mobile = true
				v.buildRoot()
			}
			v.render()
			v.tester.Width, v.tester.Height = size.width, size.height
			v.tester.Send(fego.Event{Kind: fego.Resize})
			checkHomeAlignment(t, v)
			more := homeMore(t, v).pointer.Bounds()
			field := v.homeList.search.pointer.Bounds()
			if more.X+more.W > field.X+field.W {
				t.Fatalf("toolbar actions clipped: more=%v search=%v", more, field)
			}
			scroll := v.nodeScroll.pointer.Bounds()
			nodes := v.nodeContainer.pointer.Bounds()
			if scroll.X+scroll.W-(nodes.X+nodes.W) < scrollbarGutter {
				t.Fatal("scrollbar overlaps the rounded node groups", nodes, scroll)
			}
			search := v.inputs["search"].pointer.Bounds()
			power := v.power.pointer.Bounds()
			first := v.delayLabels["node-00"].pointer.Bounds()
			second := v.delayLabels["node-01"].pointer.Bounds()
			last := u.state.Config.Nodes[len(u.state.Config.Nodes)-1].ID
			if scroll.Y < search.Y+search.H || scroll.H < float32(size.height)/2 || search.Y > 215 ||
				first.Y < scroll.Y || second.Y <= first.Y || second.Y+second.H > scroll.Y+scroll.H {
				t.Fatalf("content does not use the viewport: scroll=%v search=%v first=%v second=%v", scroll, search, first, second)
			}
			if len(v.delayLabels) != len(u.state.Config.Nodes) {
				t.Fatalf("node list is incomplete: %d nodes", len(v.delayLabels))
			}
			var add *widget
			for _, w := range v.widgets {
				if hasClass(w.classes, "page-bar") {
					t.Fatal("home has pagination")
				}
				if w.kind == "button" && w.text == "创建" {
					add = w
				}
			}
			if add == nil || add.buttonCaption != nil || add.icon != "add" {
				t.Fatal("expected icon-only Add node control")
			}
			if b := add.pointer.Bounds(); b.X+b.W > scroll.X+scroll.W {
				t.Fatal("Add button extends beyond the content", b)
			}
			v.tester.Send(fego.Event{Kind: fego.Scroll, X: scroll.X + 20, Y: scroll.Y + scroll.H/2, DY: 240})
			if v.delayLabels["node-00"].pointer.Bounds().Y >= first.Y {
				t.Fatal("node list did not scroll")
			}
			// Clicking the scrollbar track below its thumb must reach the bottom.
			v.tester.Click(scroll.X+scroll.W-4, scroll.Y+scroll.H-2)
			bottom := v.delayLabels[last].pointer.Bounds()
			if bottom.Y < scroll.Y || bottom.Y+bottom.H > scroll.Y+scroll.H {
				t.Fatal("last subscription node is outside the viewport", bottom, scroll)
			}
			if got := v.power.pointer.Bounds(); got != power {
				t.Fatal("connection toolbar moved while scrolling", power, got)
			}
			if got := v.inputs["search"].pointer.Bounds(); got != search {
				t.Fatal("search box moved while scrolling", search, got)
			}
			v.inputs["search"].edit(last)
			v.inputs["search"].dispatch("submit", "")
			v.tester.Step()
			checkHomeAlignment(t, v)
			if got := v.inputs["search"].pointer.Bounds(); got != search {
				t.Fatal("search box moved when the list stopped overflowing", search, got)
			}
			if len(v.delayLabels) != 1 || v.delayLabels[last] == nil || v.nodeScroll.scrollPosition(-1) != 0 {
				t.Fatal("search did not filter all nodes and return the list to the top")
			}
		})
	}
}

func TestFlagEmojiFont(t *testing.T) {
	var r flagRenderer
	if r.glyph("🇯", 22) != nil || r.glyph("🇿🇿", 22) != nil {
		t.Fatal("incomplete or unknown pairs should not render a flag")
	}
	regions := ruledata.Regions("en")
	if len(flagOffsets) != len(regions) {
		t.Fatalf("embedded %d flags for %d supported regions", len(flagOffsets), len(regions))
	}
	for code := range regions {
		emoji := profile.CountryFlag(code)
		if glyph := r.glyph(emoji, 22); glyph == nil || glyph.Bounds().Empty() {
			t.Errorf("%s: %q did not shape into one flag glyph", code, emoji)
		}
	}
	if r.glyph("🇯🇵", 22) != r.glyph("🇯🇵", 22) {
		t.Fatal("repeated rows should reuse the same glyph")
	}
	if glyph := r.glyph("🇯🇵", 44); glyph == nil || glyph.Bounds().Dx() != 44 || len(r.glyphs) != 1 {
		t.Fatal("scale change should replace the old glyph cache")
	}
}

func TestFegoHomeDisplaysOnlySavedNodeFlags(t *testing.T) {
	u := testUI(t)
	u.state.Config.Nodes = []profile.Node{
		{ID: "saved", Name: "Tokyo", Server: "8.8.8.8", Flag: "🇯🇵", Type: "trojan"},
		{ID: "missing", Name: "🇭🇰 Hong Kong", Server: "8.8.8.8", Type: "trojan"},
	}
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
	v.refresh()
	v.tester.Step()
	flags := 0
	for _, w := range v.widgets {
		if hasClass(w.classes, "country-flag") {
			flags++
			if w.tooltip != "JP" || w.update != nil {
				t.Fatal("flag should render from the saved value only")
			}
		}
		if hasClass(w.classes, "node-title") && w.pointer.Text() == "🇭🇰 Hong Kong" {
			t.Fatal("node title should not render the flag as text")
		}
	}
	if flags != 1 || v.flags.glyphs["🇯🇵"] == nil || len(v.flags.glyphs) != 1 {
		t.Fatalf("expected one saved flag, got %d widgets and %d glyphs", flags, len(v.flags.glyphs))
	}
}

func TestRemarkFieldKeepsFlagOutsideText(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		u := testUI(t)
		v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: mobile, compact: mobile}
		u.view = v
		v.buildRoot()
		defer v.dispose()
		const name = "🇺🇸 US-0001 shadowsocks"
		u.editNode(profile.Node{Type: "ss", Name: name, Server: "127.0.0.1"})
		v.render()
		v.tester.Step()
		v.pageScroll().scrollPosition(10000)
		v.tester.Step()
		input := v.inputs["name"]
		if input.nativeText() != "US-0001 shadowsocks" || v.flags.glyphs["🇺🇸"] == nil || u.field("name").Text() != name {
			t.Fatalf("mobile=%t: input %q, draft %q", mobile, input.nativeText(), u.field("name").Text())
		}
		input.edit("US-0002")
		v.inputs["password"].edit("fixture")
		u.saveEditor()
		waitJob(t, u)
		nodes := u.backend.GetState().Config.Nodes
		if len(nodes) != 1 || nodes[0].Name != "🇺🇸 US-0002" || nodes[0].Flag != "🇺🇸" {
			t.Fatalf("mobile=%t: name or flag lost when saving: %s", mobile, u.err)
		}
		u.editNode(nodes[0])
		v.flush()
		if v.inputs["name"].nativeText() != "US-0002" {
			t.Fatal("reopening exposed the flag in the text input")
		}
		u.editSubscription(profile.Subscription{Name: "🇯🇵东京"})
		v.flush()
		input = v.inputs["name"]
		if input.nativeText() != "东京" || u.field("name").Text() != "🇯🇵东京" {
			t.Fatal("subscription remark changed when displayed")
		}
		input.edit("🇸🇬  新加坡")
		u.chooseProtocol("ss")
		v.flush()
		input = v.inputs["name"]
		if input.nativeText() != "新加坡" || u.field("name").Text() != "🇸🇬  新加坡" {
			t.Fatal("pasted prefix or spacing changed on protocol switch")
		}
		input.edit("")
		input.edit("Local")
		if u.field("name").Text() != "Local" {
			t.Fatal("cleared flag returned")
		}
	}
}

func TestNodeEditorSavesFlagWhenAddressChanges(t *testing.T) {
	u := testUI(t)
	u.editNode(profile.Node{})
	u.field("name").SetText("Test node")
	u.field("server").SetText("8.8.8.8")
	u.field("password").SetText("fixture")
	u.saveEditor()
	waitJob(t, u)
	path := filepath.Join(u.state.DataDir, "config.json")
	stored, err := profile.Load(path)
	if err != nil || len(stored.Nodes) != 1 || stored.Nodes[0].Flag != "🇺🇸" {
		t.Fatalf("add did not write the flag: %v (%s)", err, u.err)
	}

	u.editNode(u.state.Config.Nodes[0])
	u.field("name").SetText("🇺🇸 Renamed node")
	u.saveEditor()
	waitJob(t, u)
	stored, err = profile.Load(path)
	if err != nil || stored.Nodes[0].Name != "🇺🇸 Renamed node" || stored.Nodes[0].Flag != "🇺🇸" {
		t.Fatalf("remark edit did not preserve the flag: %v (%s)", err, u.err)
	}

	u.editNode(u.state.Config.Nodes[0])
	u.field("server").SetText("223.5.5.5")
	u.saveEditor()
	waitJob(t, u)
	stored, err = profile.Load(path)
	if err != nil || stored.Nodes[0].Flag != "🇨🇳" {
		t.Fatalf("address edit did not write the new flag: %v (%s)", err, u.err)
	}

	u.editNode(u.state.Config.Nodes[0])
	u.field("server").SetText("127.0.0.1")
	u.saveEditor()
	waitJob(t, u)
	stored, err = profile.Load(path)
	if err != nil || stored.Nodes[0].Flag != "" {
		t.Fatalf("unmapped address retained the old flag: %v (%s)", err, u.err)
	}
}

func TestNavigationFillsCorners(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		u := testUI(t)
		v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: mobile, compact: mobile}
		u.view = v
		v.buildRoot()
		defer v.dispose()
		for _, theme := range []string{"warm-paper", "dark"} {
			u.state.Config.Settings.Appearance = theme
			v.applyTheme()
			v.render()
			v.tester.Step()
			r := v.nav["home"].parent.pointer.Bounds()
			img := v.tester.Snapshot()
			for _, x := range []int{int(r.X), int(r.X+r.W) - 1} {
				for _, y := range []int{int(r.Y), int(r.Y+r.H) - 1} {
					if got, want := img.RGBAAt(x, y), proxysailTheme(theme).Sidebar; got != want {
						t.Errorf("mobile=%t %s navigation corner (%d,%d) got %v want %v", mobile, theme, x, y, got, want)
					}
				}
			}
		}
	}
}

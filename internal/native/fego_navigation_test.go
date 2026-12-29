package native

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/proxysail-app/internal/profile"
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
	search := v.inputs["search"].parent.pointer.Bounds()
	toolbar := homeMore(t, v).parent.pointer.Bounds()
	if toolbar.X != search.X || toolbar.W != search.W {
		t.Fatalf("toolbar and search box differ: %v, %v", toolbar, search)
	}
	panels := 0
	for _, w := range v.widgets {
		if w.parent == v.nodeContainer && hasClass(w.classes, "group") {
			card := w.pointer.Bounds()
			if card.W == 0 {
				continue
			}
			panels++
			if card.X != search.X || card.W != search.W {
				t.Fatalf("node card and search box differ: %v, %v", card, search)
			}
		}
	}
	for _, row := range v.mobileRows {
		for _, w := range row.widgets {
			if hasClass(w.classes, "group-row") {
				header := w.pointer.Bounds()
				if header.W == 0 {
					continue
				}
				panels++
				if header.X != search.X+1 || header.W != search.W-2 {
					t.Fatalf("virtual group and search box differ: %v, %v", header, search)
				}
			}
		}
	}
	if panels == 0 {
		t.Fatal("no node cards laid out")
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
			u.expanded["feed"] = true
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
			field := v.inputs["search"].parent.pointer.Bounds()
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
			if scroll.Y < search.Y+search.H || scroll.H < float32(size.height)/2 || search.Y > 150 ||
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
	if flags != 1 {
		t.Fatalf("expected one saved flag, got %d", flags)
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

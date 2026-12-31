package native

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
	"time"

	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/traffic"
)

func TestLogTabSelectionAndEmptyPadding(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	u.page, u.detail = "data", "network-logs"
	v.render()
	for _, kind := range []string{"proxy", "dns", "app", "proxy"} {
		u.networkQuery.Store(logQuery{Kind: kind})
		u.networkPage = traffic.Page{Kind: kind}
		v.refresh()
		v.tester.Step()
		active := 0
		empty := false
		for _, w := range v.widgets {
			if hasClass(w.classes, "backup-tab") && hasClass(w.classes, "active") {
				active++
				if w.text != map[string]string{"proxy": "代理日志", "dns": "DNS日志", "app": "应用日志"}[kind] {
					t.Fatal(w.text)
				}
			}
			if w.text == "暂无日志" {
				empty = true
				if w.pointer.Bounds().X < v.logContainer.pointer.Bounds().X+15 {
					t.Fatal("missing inset")
				}
			}
		}
		if active != 1 || !empty {
			t.Fatal(kind, active, empty)
		}
		card, viewport := v.logContainer.pointer.Bounds(), v.editorScroll.pointer.Bounds()
		if card.Y != viewport.Y || card.H <= 0 || card.H >= viewport.H/2 || v.logPager.visible {
			t.Fatal("empty logs need a compact top-aligned card without pagination", kind, card, viewport)
		}
	}
}

func TestPhoneLogToolbarFits(t *testing.T) {
	u := testUI(t)
	v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: true, compact: true}
	u.view = v
	v.buildRoot()
	v.tester = ui.NewDocumentTester(v.doc, 320, 680)
	defer v.dispose()
	u.page, u.detail = "data", "network-logs"
	v.render()
	for _, width := range []int{320, 280} {
		v.tester.Width = width
		v.tester.Send(fego.Event{Kind: fego.Resize, Width: width, Height: v.tester.Height, Scale: v.tester.Scale})
		for _, language := range []string{"zh", "en"} {
			u.state.Config.Settings.Language = language
			v.refresh()
			v.tester.Step()
			body := v.body.pointer.Bounds()
			for _, w := range v.widgets {
				if hasClass(w.classes, "backup-tab") || w.text == "刷新" || w.text == "清空日志" {
					r := w.pointer.Bounds()
					if r.W == 0 || r.X < body.X || r.X+r.W > body.X+body.W+1 {
						t.Fatalf("log control %q overflows the %s mobile toolbar at %d px: %v in %v", w.text, language, width, r, body)
					}
				}
			}
		}
	}
}

func TestRulesFrameFitsRows(t *testing.T) {
	u := testUI(t)
	v, e := newView(u)
	if e != nil {
		t.Fatal(e)
	}
	defer v.dispose()
	u.page = "config"
	v.render()
	v.tester.Step()
	for _, w := range v.widgets {
		if hasClass(w.classes, "list-frame") {
			b := w.pointer.Bounds()
			if b.H < 60 || b.H > 90 {
				t.Fatal(b)
			}
			return
		}
	}
	t.Fatal("rules frame missing")
}

func TestRoutingConfigNameRowAndPreviewActivity(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()

	checkName := func() {
		t.Helper()
		v.render()
		v.tester.Step()
		input := v.inputs["fileName"]
		b := input.pointer.Bounds()
		if input.fieldTitle != "名称" || b.W == 0 || b.W != input.parent.pointer.Bounds().W-36 {
			t.Fatalf("name needs a floating caption and full form width: %q %v", input.fieldTitle, b)
		}
	}
	u.openPage("config")
	u.editConfigFile(profile.ConfigFile{ID: "custom", Name: "test.conf"})
	checkName()
	u.importConfig()
	checkName()

	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		_, _ = w.Write([]byte("[Rule]\nFINAL,DIRECT"))
	}))
	defer server.Close()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	v.inputs["importMethod"].edit("url")
	v.inputs["importURL"].edit(server.URL + "/test.conf")
	for _, c := range v.controls {
		button := c.widget
		if button.text != "解析" {
			continue
		}
		button.click()
		if !u.busy || !button.loading || button.enabled || button.activityIcon == nil {
			t.Fatal("preview button did not show activity")
		}
		v.tester.Step()
		iconBounds := button.activityIcon.Bounds()
		iconPixels := func() []byte {
			rect := image.Rect(0, 0, int(iconBounds.W), int(iconBounds.H))
			frame := image.NewRGBA(rect)
			position := image.Pt(int(iconBounds.X), int(iconBounds.Y))
			draw.Draw(frame, rect, v.tester.Snapshot(), position, draw.Src)
			return frame.Pix
		}
		before := iconPixels()
		time.Sleep(130 * time.Millisecond)
		button.activityIcon.Refresh()
		v.tester.Step()
		if bytes.Equal(before, iconPixels()) {
			t.Fatal("activity icon did not rotate")
		}
		close(release)
		released = true
		waitJob(t, u)
		v.flush()
		for _, next := range v.controls {
			if next.widget.text == "解析" && next.widget.enabled && !next.widget.loading {
				return
			}
		}
		t.Fatal("preview button did not reset")
	}
	t.Fatal("preview button missing")
}

func TestHomeSearchRespondsToIconAndExportNoticeWraps(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
	v.tester.Step()

	field := v.inputs["search"].parent
	bounds := field.pointer.Bounds()
	v.tester.Click(bounds.X+18, bounds.Y+bounds.H/2)
	v.tester.Type("fixture")
	if got := u.field("search.draft").Text(); got != "fixture" {
		t.Fatalf("clicking the search icon did not focus the search box, query %q", got)
	}
	if got := u.field("search").Text(); got != "" {
		t.Fatalf("typing applied the search before submitting, query %q", got)
	}
	v.tester.Send(fego.Event{Kind: fego.KeyDown, Key: "Enter"})
	if got := u.field("search").Text(); got != "fixture" {
		t.Fatalf("Enter did not submit the search, query %q", got)
	}
	search := v.inputs["search"].pointer.Bounds()
	photo := v.tester.Snapshot()
	if top := photo.RGBAAt(int(search.X+40), int(search.Y)); top != (color.RGBA{255, 255, 255, 255}) {
		t.Fatalf("focused input draws a second border inside the search field: %v", top)
	}
	top, bottom := photo.Rect.Max.Y, 0
	for y := int(search.Y); y < int(search.Y+search.H); y++ {
		for x := int(search.X + 10); x < int(search.X+52); x++ {
			if pixel := photo.RGBAAt(x, y); pixel.R < 130 && pixel.G < 130 && pixel.B < 130 {
				top, bottom = min(top, y), max(bottom, y+1)
			}
		}
	}
	textCenter := float32(top+bottom) / 2
	if center := bounds.Y + bounds.H/2; textCenter < center-1.5 || textCenter > center+1.5 {
		t.Fatalf("search text center %v does not match field center %v", textCenter, center)
	}

	path := "/tmp/" + strings.Repeat("very-long-directory/", 15) + "nodes.json"
	message := "已导出到：\n" + path
	u.notice = message
	v.refresh()
	v.tester.Step()
	for _, w := range v.widgets {
		if w.kind != "label" || w.text != message {
			continue
		}
		text, panel := w.pointer.Bounds(), v.popupRoot.pointer.Bounds()
		if text.H < 60 || text.X+text.W > panel.X+panel.W-18 {
			t.Fatalf("export path should wrap inside the dialog: text=%v panel=%v", text, panel)
		}
		return
	}
	t.Fatal("missing export notice")
}

func TestConnectionTimerDisplay(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()

	u.navigate("data")
	u.status.Connected = true
	u.status.StartedAt = time.Now().Add(-4*time.Minute - 10500*time.Millisecond).UnixMilli()
	v.render()
	if !strings.HasPrefix(v.uptime.text, "0:04:") {
		t.Fatal("connection time was not displayed", v.uptime.text)
	}
	u.status.Connected = false
	v.refresh()
	if v.uptime.text != "0:00:00" {
		t.Fatal("timer did not reset", v.uptime.text)
	}

}

func TestRoutingSelectionFollowsRoundedFrame(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	u.page = "config"
	const rules = "[Rule]\nFINAL,DIRECT"
	u.state.Config.Files = append(u.state.Config.Files,
		profile.ConfigFile{ID: "middle", Name: "middle.conf", Content: rules},
		profile.ConfigFile{ID: "last", Name: "last.conf", Content: rules})
	for i, f := range u.state.Config.Files {
		u.state.Config.ActiveFile = f.ID
		v.render()
		v.tester.Step()
		photo := v.tester.Snapshot()
		found := false
		for _, w := range v.widgets {
			if w.text != f.Name || !hasClass(w.classes, "node-selected") {
				continue
			}
			found = true
			b := w.pointer.Bounds()
			fill := w.selectedRowColor()
			want := color.RGBA{fill.R, fill.G, fill.B, fill.A}
			for _, x := range []int{int(b.X + 2), int(b.X + b.W - 3)} {
				top := photo.RGBAAt(x, int(b.Y+2)) == want
				bottom := photo.RGBAAt(x, int(b.Y+b.H-3)) == want
				if top != (i != 0) || bottom != (i != len(u.state.Config.Files)-1) {
					t.Fatalf("wrong corners for selected row %d at x=%d, top=%t bottom=%t", i, x, top, bottom)
				}
			}
		}
		if !found {
			t.Fatal("selected row missing", f.ID)
		}
	}
}

func TestHomeNodeSelectionFillsRowCorners(t *testing.T) {
	for _, appearance := range []string{"light", "dark", "dream-blue", "midnight"} {
		t.Run(appearance, func(t *testing.T) {
			u := testUI(t)
			u.state.Config.Settings.Appearance = appearance
			u.state.Config.Nodes = []profile.Node{
				{ID: "first", Name: "First", Type: "ss", Server: "192.0.2.1"},
				{ID: "middle", Name: "Middle", Type: "ss", Server: "192.0.2.2"},
				{ID: "last", Name: "Last", Type: "hysteria2", Server: "192.0.2.3"},
			}
			v, err := newView(u)
			if err != nil {
				t.Fatal(err)
			}
			defer v.dispose()
			v.render()
			for i, node := range u.state.Config.Nodes {
				u.state.Config.Selected = node.ID
				v.refresh()
				var row *widget
				for _, c := range v.controls {
					if hasClass(c.widget.classes, "node-selected") {
						row = c.widget
						break
					}
				}
				if row == nil || row.text != node.Name {
					t.Fatalf("missing selected %s row", node.Name)
				}
				screen := v.tester.Snapshot()
				bounds := row.pointer.Bounds()
				fill := row.selectedRowColor()
				want := color.RGBA{fill.R, fill.G, fill.B, fill.A}
				top, bottom := int(bounds.Y+2), int(bounds.Y+bounds.H-3)
				for _, x := range []int{int(bounds.X + 2), int(bounds.X + bounds.W - 3)} {
					if (screen.RGBAAt(x, top) == want) != (i > 0) || (screen.RGBAAt(x, bottom) == want) != (i < 2) {
						t.Fatalf("selection corners do not follow the group border for %s at x=%d", node.Name, x)
					}
				}
				if screen.RGBAAt(int(bounds.X+bounds.W/2), bottom) != want {
					t.Fatalf("selected background does not reach the bottom of %s", node.Name)
				}
			}
		})
	}
}

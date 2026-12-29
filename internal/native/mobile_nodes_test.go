package native

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestHomeCountColumnFitsLargestSubscription(t *testing.T) {
	v := &nativeView{ui: testUI(t), widgets: map[int]*widget{}}
	local := v.homeGroupHeader(profile.Subscription{Name: "Local"}, 1, false)
	feed := v.homeGroupHeader(profile.Subscription{ID: "feed", Name: "Feed"}, profile.MaxNodes, false)
	tester := ui.NewTester(ui.Column(local.pointer, feed.pointer), 640, 320)
	defer tester.Close()
	for _, scale := range []float32{1, 1.25, 1.5, 2} {
		tester.Scale = scale
		tester.Send(fego.Event{Kind: fego.Resize})
		var widths []float32
		for _, w := range v.widgets {
			if w.parent == nil || !hasClass(w.parent.classes, "node-count") {
				continue
			}
			label, badge := w.pointer.Bounds(), w.parent.pointer.Bounds()
			if label.W == 0 || label.X < badge.X || label.X+label.W > badge.X+badge.W {
				t.Fatalf("count outside badge at scale %g: %v in %v", scale, label, badge)
			}
			widths = append(widths, badge.W)
		}
		if len(widths) != 2 || widths[0] != widths[1] {
			t.Fatalf("count column widths at scale %g: %v", scale, widths)
		}
	}
}

func TestExpandSubscriptionScrollAndCollapse(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run(fmt.Sprintf("mobile=%t", mobile), func(t *testing.T) {
			u := testUI(t)
			c := &u.state.Config
			c.Settings.Appearance = "quiet-light"
			c.Subscriptions = []profile.Subscription{{ID: "feed", Name: "Feed", TotalBytes: 100000000000}}
			c.Nodes = []profile.Node{{ID: "local", Name: "Local", Type: "ss"}}
			c.Selected = "local"
			for i := range 216 {
				id := fmt.Sprintf("node-%d", i)
				c.Nodes = append(c.Nodes, profile.Node{ID: id, Name: id, Source: "feed", Type: "trojan"})
			}
			v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: mobile, compact: mobile}
			u.view = v
			defer v.dispose()
			v.buildRoot()
			v.applyTheme()
			v.render()
			if mobile {
				v.tester.Width = 390
			}
			v.tester.Send(fego.Event{Kind: fego.Resize})
			var feed *widget
			var counts []float32
			for _, w := range v.widgets {
				if hasClass(w.classes, "node-count") {
					b := w.pointer.Bounds()
					counts = append(counts, b.X+b.W/2)
				}
				if w.text == "Feed" && hasClass(w.classes, "disclosure") {
					feed = w
				}
			}
			if len(counts) != 2 || counts[0] != counts[1] {
				t.Fatalf("local and subscription counts must align: %v", counts)
			}
			if feed == nil {
				t.Fatal("missing subscription")
			}
			button := feed.pointer.Bounds()
			list := v.nodeViewport.pointer.Bounds()
			before := v.tester.Snapshot()
			toggle := func() {
				v.tester.Click(button.X+16, button.Y+12)
				v.tester.Step()
			}
			for range 2 {
				toggle()
				if v.mobileNodes == nil {
					t.Fatal("opening subscription did not switch to virtual rows")
				}
				// The whole local card and the gap below it must stay unchanged.
				after := v.tester.Snapshot()
				for y := int(list.Y); y < int(button.Y)-1; y++ {
					start := before.PixOffset(int(list.X), y)
					end := before.PixOffset(int(list.X+list.W-scrollbarGutter), y)
					if !bytes.Equal(before.Pix[start:end], after.Pix[start:end]) {
						t.Fatalf("local group changed on line %d", y)
					}
				}
				for _, dy := range []float32{1400, -1400} {
					v.tester.Send(fego.Event{Kind: fego.Scroll, X: list.X + 50, Y: list.Y + 100, DY: dy})
					v.pruneMobileNodeRows()
					if first, _ := v.mobileNodes.Visible(); dy > 0 && first < 5 || dy < 0 && first != 0 {
						t.Fatalf("unexpected first row %d after scroll %v", first, dy)
					}
				}
				toggle()
				if v.mobileNodes != nil || u.expanded["feed"] {
					t.Fatal("rebuilt header did not collapse the subscription")
				}
			}
		})
	}
}

func TestLargeNodeListKeepsOnlyVisibleWidgets(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run(fmt.Sprintf("mobile=%t", mobile), func(t *testing.T) { checkVisibleNodes(t, mobile) })
	}
}

func TestSubscriptionToggleKeepsPosition(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run(fmt.Sprintf("mobile=%t", mobile), func(t *testing.T) {
			u := testUI(t)
			c := &u.state.Config
			c.Nodes = nil
			c.Subscriptions = nil
			for _, g := range []string{"", "Small", "First", "Second", "Last"} {
				if g != "" {
					c.Subscriptions = append(c.Subscriptions, profile.Subscription{ID: g, Name: g})
				}
				n := 216
				if g == "" || g == "Small" {
					n = 8
				}
				for i := range n {
					id := fmt.Sprintf("%s-%d", g, i)
					c.Nodes = append(c.Nodes, profile.Node{ID: id, Name: id, Source: g, Type: "ss"})
				}
			}
			v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: mobile, compact: mobile}
			u.view = v
			defer v.dispose()
			v.buildRoot()
			v.render()
			if mobile {
				v.tester.Width = 390
			} else {
				v.tester.Scale = 1.25
			}
			v.tester.Height = int(600 * v.tester.Scale)
			v.tester.Send(fego.Event{Kind: fego.Resize})
			list := v.nodeViewport.pointer.Bounds()
			find := func(name string) *widget {
				t.Helper()
				for _, w := range v.widgets {
					if w.text == name && hasClass(w.classes, "disclosure") {
						return w
					}
				}
				for _, row := range v.mobileRows {
					for _, w := range row.widgets {
						if w.text == name && hasClass(w.classes, "disclosure") {
							return w
						}
					}
				}
				t.Fatalf("%s header missing from viewport", name)
				return nil
			}
			toggle := func(name string) {
				t.Helper()
				r := find(name).pointer.Bounds()
				expanded := u.expanded[name]
				v.tester.Click(r.X+16, r.Y+12)
				v.tester.Step()
				v.pruneMobileNodeRows()
				if u.expanded[name] == expanded {
					t.Fatalf("%s was not clicked at %v in %v", name, r, list)
				}
				if y := find(name).pointer.Bounds().Y; y != r.Y {
					t.Fatalf("%s header moved from %v to %v", name, r.Y, y)
				}
			}
			v.nodeScroll.scrollPosition(390)
			v.tester.Step()
			toggle("First")
			toggle("First")
			first := find("First")
			toggle("Small")
			toggle("Small")
			if find("First") != first {
				t.Fatal("toggling a small group replaced an unrelated header")
			}
			toggle("First")
			virtual := v.mobileNodes
			virtual.ScrollTo(len(v.nodeEntries) - 4)
			v.tester.Step()
			v.pruneMobileNodeRows()
			toggle("Second")
			toggle("Second")
			if v.mobileNodes != virtual {
				t.Fatal("expanding another subscription replaced the list")
			}
			virtual.ScrollToEnd()
			v.tester.Step()
			v.pruneMobileNodeRows()
			toggle("Second")
			toggle("Second")
			y := find("Second").pointer.Bounds().Y
			u.editSubscription(c.Subscriptions[2])
			v.flush()
			v.tester.Step()
			u.back()
			v.flush()
			v.tester.Step()
			if got := find("Second").pointer.Bounds().Y; got != y {
				t.Fatalf("returning from details moved subscription from %v to %v", y, got)
			}
			v.inputs["search"].edit("Second-2")
			v.inputs["search"].dispatch("submit", "")
			v.tester.Step()
			if v.mobileNodes != nil || v.nodeScroll.scrollPosition(-1) != 0 {
				t.Fatal("new search retained the previous scroll position")
			}
		})
	}
}

func checkVisibleNodes(t *testing.T, mobile bool) {
	u := testUI(t)
	u.state.Config.Nodes = make([]profile.Node, 2500)
	for i := range u.state.Config.Nodes {
		u.state.Config.Nodes[i] = profile.Node{
			ID: fmt.Sprintf("node-%d", i), Name: fmt.Sprintf("Node %04d", i),
			Type: "socks5", Server: "127.0.0.1", Port: 1080,
		}
	}
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	v.mobile, v.compact = mobile, mobile
	defer v.dispose()
	v.buildRoot()
	v.render()
	v.tester.Width, v.tester.Height, v.tester.Scale = 488, 812, 1.25
	if !mobile {
		v.tester.Width = 1280
	}
	v.tester.Send(fego.Event{Kind: fego.Resize})
	list := v.mobileNodes
	if list == nil {
		t.Fatal("large list should use Fego virtualization")
	}
	checkHomeAlignment(t, v)
	first, last := list.Visible()
	if first != 0 || last <= first || last > 40 || len(v.mobileRows) > 44 {
		t.Fatalf("initial visible rows %d–%d, %d live node rows", first, last, len(v.mobileRows))
	}
	list.ScrollToEnd()
	v.tester.Step()
	v.pruneMobileNodeRows()
	_, last = list.Visible()
	if last != len(u.state.Config.Nodes) || len(v.mobileRows) > 44 {
		t.Fatalf("last visible row %d, %d live node rows", last, len(v.mobileRows))
	}
	// Leaving the viewport evicts the header's row. Returning must build a fresh header.
	list.ScrollTo(0)
	v.tester.Step()
	v.pruneMobileNodeRows()
	if first, _ := list.Visible(); first != 0 {
		t.Fatal("failed to return to the first group")
	}
	checkHomeAlignment(t, v)
	list.ScrollToEnd()
	v.tester.Step()
	v.pruneMobileNodeRows()
	for _, c := range v.mobileRows[last].controls {
		if c.widget.menu != nil {
			c.widget.choose(t, "修改")
			if u.draft.ID != "node-2499" {
				t.Fatalf("opened the wrong node: %s", u.draft.ID)
			}
			return
		}
	}
	t.Fatal("the last row lost its details action")
}

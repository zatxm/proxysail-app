package native

import (
	"fmt"
	"slices"
	"testing"

	"github.com/zatxm/fego/v26"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestLargeNodeListKeepsOnlyVisibleWidgets(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run(fmt.Sprintf("mobile=%t", mobile), func(t *testing.T) { checkVisibleNodes(t, mobile) })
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
	if last != len(u.state.Config.Nodes)-1 || len(v.mobileRows) > 44 {
		t.Fatalf("last visible row %d, %d live node rows", last, len(v.mobileRows))
	}
	// Leaving the viewport evicts the first row. Returning must build a fresh row.
	list.ScrollTo(0)
	v.tester.Step()
	v.pruneMobileNodeRows()
	if first, _ := list.Visible(); first != 0 {
		t.Fatal("failed to return to the first node")
	}
	checkHomeAlignment(t, v)
	list.ScrollToEnd()
	v.tester.Step()
	v.pruneMobileNodeRows()
	for _, c := range v.mobileRows[last].controls {
		if c.widget.menu != nil {
			selected := u.state.Config.Selected
			c.widget.choose(t, "延迟测试")
			waitJob(t, u)
			if _, ok := u.delays["node-2499"]; !ok || len(u.delays) != 1 || u.state.Config.Selected != selected {
				t.Fatal("testing one virtual row must only update that node and keep the selection")
			}
			c.widget.choose(t, "修改")
			if u.draft.ID != "node-2499" {
				t.Fatalf("opened the wrong node: %s", u.draft.ID)
			}
			return
		}
	}
	t.Fatal("the last row lost its details action")
}

func TestSubscriptionBrowserRestoresAnchorAndLocatesCurrent(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run(fmt.Sprintf("mobile=%t", mobile), func(t *testing.T) {
			u := testUI(t)
			c := &u.state.Config
			c.Subscriptions = []profile.Subscription{{ID: "large", Name: "Large"}, {ID: "other", Name: "Other"}}
			c.Nodes = []profile.Node{{ID: "local", Name: "Local"}, {ID: "other", Name: "Other", Source: "other"}}
			for i := range 14520 {
				id := fmt.Sprintf("jp-%05d", i)
				c.Nodes = append(c.Nodes, profile.Node{ID: id, Name: id, Type: "vless", Source: "large", Flag: profile.CountryFlag("jp"), Favorite: i == 0})
			}
			c.Selected = "jp-12500"
			v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: mobile, compact: mobile}
			u.view = v
			v.buildRoot()
			defer v.dispose()
			v.applyTheme()
			v.render()
			v.tester.Width, v.tester.Height = 1280, 802
			if mobile {
				v.tester.Width = 390
			}
			v.tester.Send(fego.Event{Kind: fego.Resize})
			step := func() { v.flush(); v.tester.Step(); v.pruneMobileNodeRows() }
			switchTo := func(key string) { v.chooseSource(key, false); step() }
			const large = localNodes + "large"
			if u.browser.source != large || len(v.nodeEntries) != 14520 || v.mobileNodes == nil {
				t.Fatal("failed to open current subscription")
			}
			search := v.inputs["search"]
			header := v.homeList.header
			var auto, refresh, more *widget
			for _, c := range v.controls {
				w := c.widget
				if w.parent != header {
					continue
				}
				switch w.icon {
				case "auto":
					auto = w
				case "refresh":
					refresh = w
				case "more":
					more = w
				}
			}
			if auto == nil || refresh == nil || more == nil {
				t.Fatal("missing subscription actions")
			}
			ref := more.pointer.Bounds()
			for _, action := range []*widget{auto, refresh} {
				b := action.pointer.Bounds()
				if !action.visible || action.buttonCaption != nil || b.W == 0 || b.W != ref.W || b.H != ref.H || b.Y != ref.Y {
					t.Fatalf("misaligned %s icon: %v, more: %v", action.icon, b, ref)
				}
			}
			search.edit("JP vless")
			search.dispatch("submit", "")
			u.changeNodeFilter(nodeFilter{region: "jp", protocol: "vless"})
			step()
			v.mobileNodes.ScrollTo(12000)
			step()
			start := v.scrollPosition()
			if start.row < 11999 {
				t.Fatal("failed to scroll", start)
			}
			anchor := v.nodeEntries[start.row].node.ID
			u.navigate("settings")
			step()
			u.back()
			step()
			if v.scrollPosition() != start || u.field("search").Text() != "JP vless" {
				t.Fatal("return from settings lost the node or search")
			}
			search, header = v.inputs["search"], v.homeList.header
			for range 3 {
				switchTo(favoriteNodes)
				if v.mobileNodes != nil || len(v.nodeEntries) != 1 || search.value != "" || u.browser.filter != (nodeFilter{}) {
					t.Fatal("previous search or rows leaked into favorites")
				}
				switchTo(large)
				if got := v.scrollPosition(); got != start || search.value != "JP vless" || u.browser.filter.region != "jp" || u.browser.filter.protocol != "vless" {
					t.Fatalf("source lost position or filters, got %+v, want %+v", got, start)
				}
			}
			c.Nodes = append([]profile.Node{{ID: "new", Source: "large", Type: "vless", Flag: profile.CountryFlag("jp")}}, c.Nodes...)
			u.nodesDirty = true
			step()
			if pos := v.scrollPosition(); v.nodeEntries[pos.row].node.ID != anchor || pos.offset != start.offset {
				t.Fatalf("refresh moved anchor to %s at %+v, want %s", v.nodeEntries[pos.row].node.ID, pos, anchor)
			}
			search.edit("jp-00001")
			if len(v.nodeEntries) != 14521 {
				t.Fatal("search ran before submit")
			}
			search.dispatch("submit", "")
			step()
			if len(v.nodeEntries) != 1 || v.nodeEntries[0].node.ID != "jp-00001" {
				t.Fatal("search results", len(v.nodeEntries))
			}
			switchTo(localNodes + "other")
			v.homeList.current.click()
			step()
			if u.browser.source != large || v.mobileNodes == nil || search.value != "" || v.homeList.header != header || v.inputs["search"] != search {
				t.Fatal("locate failed to clear filters or rebuilt the page")
			}
			first, last := v.mobileNodes.Visible()
			found := false
			for i := first; i <= last; i++ {
				if v.nodeEntries[i].node.ID == c.Selected {
					b, r := v.nodeViewport.pointer.Bounds(), v.mobileRows[i].row.pointer.Bounds()
					found = hasClass(v.mobileRows[i].row.classes, "node-selected") && r.Y >= b.Y && r.Y+r.H <= b.Y+b.H
				}
			}
			if !found || len(v.mobileRows) > 44 {
				t.Fatalf("current node not visible or too many rows after locate, visible %d..%d live %d", first, last, len(v.mobileRows))
			}
			t.Logf("current node located in %d..%d with %d mounted rows", first, last, len(v.mobileRows))
		})
	}
}

func TestNodeBrowserSourcesAndFilterScope(t *testing.T) {
	u := testUI(t)
	c := &u.state.Config
	c.Settings.Language = "zh"
	c.Subscriptions = []profile.Subscription{{ID: "west", Name: "West"}, {ID: "east", Name: "East"}}
	c.Nodes = []profile.Node{
		{ID: "b", Name: "Tokyo 2", Source: "east", Flag: profile.CountryFlag("jp"), Type: "vless"},
		{ID: "a", Name: "Tokyo 1", Source: "east", Flag: profile.CountryFlag("jp"), Type: "vless", Favorite: true},
		{ID: "c", Name: "Tokyo 3", Source: "east", Flag: profile.CountryFlag("jp"), Type: "trojan"},
		{ID: "d", Name: "Tokyo 4", Source: "west", Flag: profile.CountryFlag("jp"), Type: "vless", Favorite: true},
		{ID: "e", Name: "Osaka", Source: "missing", Type: "vless"},
	}
	c.RecentNodes = []string{"missing", "c", "d", "b"}
	c.Selected = "b"
	u.delays["a"], u.delays["b"], u.delays["c"] = 40, 50, -1
	u.status.Connected, u.status.ActiveNode, u.connectedProbeID, u.connectedDelay = true, "b", "b", 12
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
	check := func(want string) {
		t.Helper()
		v.flush()
		v.tester.Step()
		var ids string
		for _, e := range v.nodeEntries {
			ids += e.node.ID
		}
		if ids != want {
			t.Fatalf("source %s, got %q, want %q", u.browser.source, ids, want)
		}
	}
	check("abc")
	h := v.homeList
	if h.side == nil || len(h.sources) != 6 || h.sources[0].count != 5 || h.sources[1].count != 2 || h.sources[2].count != 3 || h.sources[3].count != 1 {
		t.Fatal("incorrect source counts", h.sources)
	}
	h.order.edit("delay")
	check("bac")
	h.region.edit("jp")
	h.protocol.edit("vless")
	check("ba")
	if !h.reset.visible {
		t.Fatal("active filters should offer reset")
	}
	v.inputs["search"].edit("Tokyo 1")
	check("ba")
	v.inputs["search"].dispatch("submit", "")
	check("a")
	if matched := u.matchingNodes(u.browser.source); len(matched) != 1 || matched[0].ID != "a" {
		t.Fatal("batch action scope")
	}
	h.clear.click()
	check("ba")
	h.reset.click()
	check("abc")
	if h.reset.visible || h.clear.visible {
		t.Fatal("inactive filters and empty search should hide both actions")
	}
	for _, item := range []struct{ key, ids string }{{allNodes, "adbce"}, {localNodes, "e"}, {recentNodes, "cdb"}, {favoriteNodes, "ad"}} {
		v.chooseSource(item.key, false)
		check(item.ids)
		if item.key == localNodes {
			continue
		}
		menu := moreIn(v, h.header.text)
		if menu == nil || !menu.visible || !slices.Equal(menu.menuLabels(), []string{"延迟测试", "批量操作"}) {
			t.Fatalf("unexpected actions for %s", item.key)
		}
	}
	menu := moreIn(v, h.header.text)
	v.inputs["search"].edit("no matches")
	v.inputs["search"].dispatch("submit", "")
	check("")
	if menu.visible {
		t.Fatal("empty favorites should not offer list actions")
	}
	h.clear.click()
	check("ad")
	menu.choose(t, "批量操作")
	if !menu.visible || u.popup == nil || u.popup.kind != "node-batch" {
		t.Fatal("clearing the search should restore batch actions")
	}
	u.closePopup()
	if len(v.sourceButtons("west", true)) != 3 {
		t.Fatal("subscriber search should return just the section and one match")
	}
	v.chooseSource(localNodes+"west", false)
	check("d")
	c.Subscriptions = c.Subscriptions[1:]
	c.Nodes = append(c.Nodes[:3], c.Nodes[4:]...)
	u.nodesDirty = true
	check("abc")
	if u.browser.source != localNodes+"east" {
		t.Fatal("deleted source did not fall back to the selected node")
	}
}

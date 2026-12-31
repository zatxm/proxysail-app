package native

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
	"go.uber.org/zap"
)

func TestHomeNodeExportAndCopy(t *testing.T) {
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

	more := homeMore(t, v)
	if strings.Join(more.menuLabels(), ",") != "测速,导入" {
		t.Fatalf("home dropdown without nodes: %v", more.menuLabels())
	}
	finish := func() {
		t.Helper()
		waitJob(t, u)
		pump()
		if u.err != "" {
			t.Fatal(u.err)
		}
	}
	u.submit(func() error {
		return u.backend.SaveNode(profile.Node{
			Name: "Local", Server: "example.com", Port: 8388, Method: "aes-256-gcm", Password: "fixture",
		})
	}, nil)
	finish()
	if strings.Join(more.menuLabels(), ",") != "测速,导出节点,导入" || homeMore(t, v) != more {
		t.Fatalf("adding the first node did not offer export in place: %v", more.menuLabels())
	}
	v.inputs["search"].edit("not found")
	v.inputs["search"].dispatch("submit", "")
	if !slices.Contains(more.menuLabels(), "导出节点") {
		t.Fatal("an empty search must leave export available")
	}
	v.inputs["search"].edit("")
	v.inputs["search"].dispatch("submit", "")

	rowActions := func(name string) (actions []string, menu *widget) {
		for _, c := range v.controls {
			w := c.widget
			if w.kind == "button" && w.parent != nil && w.parent.text == name {
				actions = append(actions, w.text)
				if w.menu != nil {
					menu = w
				}
			}
		}
		return actions, menu
	}
	selected := u.state.Config.Selected
	for _, name := range []string{"Local-1", "Local-2"} {
		actions, menu := rowActions("Local")
		if menu == nil || strings.Join(actions, ",") != "收藏,更多" || strings.Join(menu.menuLabels(), ",") != "延迟测试,修改,分享,复制,删除" {
			t.Fatalf("local node actions are out of order: %v", actions)
		}
		menu.choose(t, "复制")
		finish()
		nodes := u.state.Config.Nodes
		duplicate := nodes[len(nodes)-1]
		if duplicate.Name != name || duplicate.ID == selected || duplicate.Source != "" || u.state.Config.Selected != selected {
			t.Fatalf("unexpected duplicate or selection for %q", name)
		}
	}

	v.tester.Step()
	for _, c := range v.controls {
		w := c.widget
		if w.text == "收藏" && w.parent.text == "Local-1" {
			r := w.pointer.Bounds()
			v.tester.Click(r.X+r.W/2, r.Y+r.H/2)
			finish()
			break
		}
	}
	if !u.state.Config.Nodes[1].Favorite || u.state.Config.Selected != selected || homeMore(t, v) != more {
		t.Fatal("star click must only favorite the targeted node and keep the toolbar mounted")
	}

	u.state.Config.Subscriptions = []profile.Subscription{{ID: "sub", Name: "Subscription"}}
	u.state.Config.Nodes = u.state.Config.Nodes[:1]
	u.state.Config.Nodes[0].Source = "sub"
	u.browser.source = localNodes + "sub"
	u.nodesDirty = true
	pump()
	actions, menu := rowActions("Local")
	if menu == nil || strings.Join(actions, ",") != "收藏,更多" || strings.Join(menu.menuLabels(), ",") != "延迟测试,修改,分享,删除" ||
		!slices.Contains(more.menuLabels(), "导出节点") {
		t.Fatalf("subscription nodes must support export without a copy action: %v", actions)
	}

	u.state.Config.Nodes = nil
	if strings.Join(more.menuLabels(), ",") != "测速,导出节点,导入" {
		t.Fatal("subscriptions without cached nodes should still be exportable")
	}
	u.submit(u.backend.DeleteAllNodes, nil)
	finish()
	if slices.Contains(more.menuLabels(), "导出节点") || homeMore(t, v) != more {
		t.Fatal("deleting the last node did not remove export in place")
	}
}

// homeMore is the dropdown at the right of the home toolbar.
func homeMore(t *testing.T, v *nativeView) *widget {
	t.Helper()
	for _, c := range v.controls {
		if c.widget.menu != nil && c.widget.parent != nil && hasClass(c.widget.parent.classes, "home-toolbar") {
			return c.widget
		}
	}
	t.Fatal("home toolbar lacks its dropdown")
	return nil
}

func TestHomeDeleteAllLocalNodes(t *testing.T) {
	dir := t.TempDir()
	c := profile.Default()
	c.Selected = "local"
	for _, row := range []struct{ id, name, source string }{{"local", "Shown", ""}, {"orphan", "Hidden", "old-feed"}, {"remote", "Remote", "feed"}} {
		c.Nodes = append(c.Nodes, profile.Node{ID: row.id, Name: row.name, Source: row.source, Server: "127.0.0.1", Port: 8388, Method: "aes-256-gcm", Password: "fixture"})
	}
	c.Subscriptions = []profile.Subscription{{ID: "feed", Name: "Feed", URL: "https://example.invalid/feed"}}
	c.RuleOverlays = []profile.RuleOverlay{
		{ID: "local-rules", Name: "Local", Content: "[Rule]\nFINAL,DIRECT", NodeIDs: []string{"local"}},
		{ID: "feed", SubscriptionID: "feed", Name: "Feed", Content: "[Rule]\nFINAL,DIRECT", NodeIDs: []string{"remote"}},
	}
	if err := profile.Save(filepath.Join(dir, "config.json"), c); err != nil {
		t.Fatal(err)
	}
	u := testUIWithLogger(t, dir, zap.NewNop(), &desktop.Logs{})
	u.notify = requestIdle
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	v.render()
	pump()
	find := func(text string) *widget {
		for _, c := range v.controls {
			if c.widget.text == text {
				return c.widget
			}
		}
		return nil
	}
	v.inputs["search"].edit("Shown")
	v.inputs["search"].dispatch("submit", "")
	pump()
	local := moreIn(v, "本地节点")
	if local == nil || strings.Join(local.menuLabels(), ",") != "延迟测试,批量操作,删除节点" || find("自动选择") == nil || find("延迟测试") != nil {
		t.Fatal("local header should expose auto select and keep latency testing in the menu")
	}
	local.choose(t, "删除节点")
	pump()
	if u.popup == nil || u.popup.title != "节点" || confirmText(u.confirm) != "确定删除所有本地节点？" || len(u.backend.GetState().Config.Nodes) != 3 {
		t.Fatal("bulk deletion must wait for confirmation")
	}
	find("取消").click()
	pump()
	if u.popup != nil || len(u.backend.GetState().Config.Nodes) != 3 {
		t.Fatal("cancel changed nodes")
	}
	local.choose(t, "删除节点")
	pump()
	confirm := find("确认")
	if confirm == nil || !hasClass(confirm.classes, "danger") {
		t.Fatal("missing destructive confirmation button")
	}
	confirm.click()
	waitJob(t, u)
	pump()
	config := u.backend.GetState().Config
	if u.err != "" || u.popup != nil || len(config.Nodes) != 1 || config.Nodes[0].ID != "remote" || config.Selected != "remote" || len(config.Subscriptions) != 1 {
		t.Fatal("bulk deletion must preserve and select the subscription node", u.err)
	}
	if len(config.RuleOverlays) != 1 || config.RuleOverlays[0].SubscriptionID != "feed" {
		t.Fatal("bulk deletion did not preserve the subscription rule overlay")
	}
	v.inputs["search"].edit("")
	v.inputs["search"].dispatch("submit", "")
	pump()
	if moreIn(v, "本地节点") != nil || moreIn(v, "Feed") == nil || !slices.Contains(moreIn(v, "Feed").menuLabels(), "删除") {
		t.Fatal("only subscription actions should remain")
	}
}

func TestNativeWindow(t *testing.T) {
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
	click := func(label string) {
		t.Helper()
		for _, c := range v.controls {
			if c.widget.text == label || strings.HasPrefix(c.widget.text, label+"\t") {
				c.widget.click()
				pump()
				return
			}
		}
		t.Fatalf("missing control %q", label)
	}
	clickNodeDetail := func() {
		t.Helper()
		for _, c := range v.controls {
			if c.widget.menu != nil && c.widget.parent != nil && strings.Contains(c.widget.parent.classes, "node-row") {
				c.widget.choose(t, "修改")
				pump()
				return
			}
		}
		t.Fatal("missing node dropdown")
	}
	wait := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for u.busy && time.Now().Before(deadline) {
			pump()
			time.Sleep(time.Millisecond)
		}
		pump()
		if u.busy {
			t.Fatal("UI action timed out")
		}
		if u.err != "" {
			t.Fatal(u.err)
		}
	}
	has := func(text string) bool {
		for _, w := range v.widgets {
			if strings.Contains(w.text, text) {
				return true
			}
		}
		return false
	}
	hasExact := func(text string) bool {
		for _, w := range v.widgets {
			if w.text == text {
				return true
			}
		}
		return false
	}
	if len(v.nav) != 3 || v.back.visible || v.title.visible || v.header.visible || has("本地节点") || has("全屏") || has("还没有节点") || has("服务器") {
		t.Fatal("initial home navigation or empty local group")
	}
	if v.theme != "light" || u.state.Config.Settings.Mode != "rule" {
		t.Fatal("white theme or configuration routing is not default")
	}
	for _, w := range v.nav {
		x, _, width, _ := w.bounds()
		if x >= 64 || width != 44 || w.buttonCaption != nil {
			t.Fatal("navigation not in left sidebar")
		}
	}
	u.state.Config.Nodes = []profile.Node{{ID: "sub-node", Name: "only subscribed", Source: "demo"}}
	u.state.Config.Subscriptions = []profile.Subscription{{ID: "demo", Name: "唯一订阅"}, {ID: "second", Name: "第二个订阅"}}
	v.render()
	pump()
	if has("本地节点") || !has("唯一订阅") {
		t.Fatal("subscription-only data showed local section")
	}
	updates := 0
	for _, c := range v.controls {
		if c.widget.text == "更新订阅" {
			if c.widget.icon != "refresh" {
				t.Fatal("subscription update action missing")
			}
			updates++
		}
		if c.widget.text == "测试" || strings.Contains(c.widget.classes, "node-radio") {
			t.Fatal("individual test or radio remained")
		}
		if c.widget.menu != nil && !strings.Contains(c.widget.classes, "icon-only") {
			t.Fatal("dropdown has visible text")
		}
	}
	if updates != 1 {
		t.Fatal("home must show only the active subscription update", updates)
	}
	for _, c := range v.controls {
		if c.widget.text != "更新订阅" {
			continue
		}
		parent := c.widget.parent
		var order []string
		for _, action := range v.controls {
			if action.widget.parent == parent && action.widget.kind == "button" && action.widget.visible {
				order = append(order, action.widget.text)
			}
		}
		if strings.Join(order, ",") != "自动选择,更新订阅,更多" {
			t.Fatal("subscription action order", order)
		}
	}
	if labels := strings.Join(moreIn(v, "唯一订阅").menuLabels(), ","); labels != "延迟测试,批量操作,修改,分享,删除" {
		t.Fatal("subscription dropdown", labels)
	}
	v.chooseSource(localNodes+"second", false)
	pump()
	if labels := strings.Join(moreIn(v, "第二个订阅").menuLabels(), ","); labels != "修改,分享,删除" {
		t.Fatal("an empty subscription cannot be latency tested", labels)
	}
	u.state.Config.Nodes[0].Source = "orphan"
	v.render()
	pump()
	if v.homeList.sources[3].count != 1 {
		t.Fatal("orphan source hid a local node")
	}
	u.state = u.backend.GetState()
	u.browser = nodeBrowser{}
	v.render()
	pump()
	homeMore(t, v).choose(t, "导入")
	pump()
	v.inputs["content"].edit(profile.URI(profile.Node{Name: "Imported SS", Server: "localhost", Port: 8388, Method: "aes-256-gcm", Password: "imported-private"}))
	click("保存")
	wait()
	if u.editor != "" || len(u.state.Config.Nodes) != 1 || u.state.Config.Nodes[0].Source != "" {
		t.Fatal("home import did not create local node")
	}
	click("创建")
	if u.editor != "node" || u.draft.Type != "subscribe" || v.inputs["subURL"] == nil || !v.back.visible {
		t.Fatal("unified subscription form missing")
	}
	v.inputs["name"].edit("HTTP3 local")
	v.inputs["protocol"].edit("http3")
	pump()
	if u.editor != "node" || u.draft.Kind() != "http3" || u.field("name").Text() != "HTTP3 local" {
		t.Fatal("protocol changed page or lost form")
	}
	for k, value := range map[string]string{"server": "example.com", "nodePort": "443", "password": "native-secret", "opt.username": "user"} {
		v.inputs[k].edit(value)
	}
	for _, c := range v.controls {
		if strings.Contains(c.widget.text, "导入") {
			t.Fatal("node form contains import action")
		}
	}
	bx, _, bw, _ := v.body.bounds()
	rx, _, _, _ := v.back.bounds()
	sx, _, sw, _ := v.save.bounds()
	if rx != bx || sx+sw != bx+bw || !strings.Contains(v.save.classes, "icon-check") {
		t.Fatal("header alignment or check icon", bx, bw, rx, sx, sw)
	}
	click("保存")
	wait()
	if u.editor != "" || len(u.state.Config.Nodes) != 2 || v.back.visible || !has("本地节点") {
		t.Fatal("save did not return home")
	}
	v.inputs["search"].edit("HTTP3")
	v.inputs["search"].dispatch("submit", "")
	pump()
	preferred := u.state.Config.Selected
	clickNodeDetail()
	if u.backend.GetState().Config.Selected != preferred {
		t.Fatal("details selected a node")
	}
	v.inputs["protocol"].edit("vless")
	pump()
	v.inputs["opt.uuid"].edit("12345678-1234-4234-8234-123456789012")
	click("保存")
	wait()
	clickNodeDetail()
	v.inputs["name"].edit("Renamed VLESS")
	click("保存")
	wait()
	var saved profile.Node
	for _, n := range u.state.Config.Nodes {
		if n.Kind() == "vless" {
			saved = n
		}
	}
	uri, err := u.backend.ExportNode(saved.ID)
	full, parseErr := profile.ParseURI(uri)
	if err != nil || parseErr != nil || full.TextOption("uuid") == "" {
		t.Fatal("masked edit lost UUID")
	}
	u.field("search").SetText("")
	u.navigate("home")
	pump()
	click("Renamed VLESS")
	wait()
	if u.state.Config.Selected != saved.ID {
		t.Fatal("row click did not select node")
	}
	if u.detail != "" || v.inputs["pickerSearch"] != nil || v.back.visible || !hasExact("代理") {
		t.Fatal("routing controls must stay on home without a routing page")
	}
	if modes[0].value != "rule" || modes[0].label != "规则" || v.inputs["search"] == nil {
		t.Fatal("home routing name or icon search is missing")
	}
	for _, c := range v.controls {
		if c.widget.kind == "select" && c.config {
			if u.state.Config.Settings.Mode != "rule" {
				t.Fatal("default route is not selected")
			}
		}
	}
	click("自动选择")
	wait()
	if !u.state.Config.Settings.AutoSelectEnabled("") || has("回退") || !hasExact("关闭自动选择") {
		t.Fatal("automatic selection not saved or fallback remained")
	}
	u.delays[saved.ID] = 188
	u.render()
	pump()
	list, delay, search, nextID := v.nodeContainer, v.delayLabels[saved.ID], v.inputs["search"], v.next
	x, y, width, height := delay.parent.bounds()
	u.settings("global")
	wait()
	if list != v.nodeContainer || delay != v.delayLabels[saved.ID] || search != v.inputs["search"] || nextID != v.next {
		t.Fatal("routing change rebuilt home widgets")
	}
	nx, ny, nw, nh := delay.parent.bounds()
	if x != nx || y != ny || width != nw || height != nh || delay.text != "188 ms" {
		t.Fatal("routing change moved nodes or discarded latency results")
	}
	if u.state.Config.Settings.Mode != "global" {
		t.Fatal("global route not saved")
	}
	if v.back.visible || u.detail != "" || !hasExact("代理") {
		t.Fatal("changing route left home")
	}
	v.nav["settings"].click()
	pump()
	click("路由规则")
	moreIn(v, "创建").choose(t, "测试规则")
	pump()
	if !v.back.visible {
		t.Fatal("rule test page back missing")
	}
	click("返回")
	if u.page != "config" || u.detail != "" {
		t.Fatal("nested back skipped routing rules")
	}
	click("查看")
	if u.editor != "config-view" || v.save.visible {
		t.Fatal("default configuration is editable")
	}
	if strings.Contains(strings.ToLower(v.inputs["fileContent"].nativeText()), "shadowrocket") {
		t.Fatal("legacy label appeared in configuration editor")
	}
	if !v.back.visible {
		t.Fatal("configuration editor back button missing")
	}
	v.nav["settings"].click()
	pump()
	click("通用")
	var theme *widget
	for _, c := range v.controls {
		if c.widget.kind == "select" && len(c.widget.options) == len(themeOptions) && c.widget.options[0].value == "light" {
			theme = c.widget
			break
		}
	}
	if theme == nil {
		t.Fatal("theme popup selector missing")
	}
	theme.edit("dark")
	wait()
	if u.detail != "general" || v.theme != "dark" {
		t.Fatal("theme should apply within General")
	}
	for _, page := range []string{"home", "data", "settings"} {
		v.nav[page].click()
		pump()
		if v.back.visible || v.title.visible || v.header.visible {
			t.Fatal("root page has a title or back", page)
		}
		for _, c := range v.controls {
			if c.widget.kind == "select" || hasClass(c.widget.classes, "node-current") || hasClass(c.widget.classes, "search-field") {
				continue
			}
			k := c.widget.classes
			if !strings.Contains(k, "icon-") && !strings.Contains(k, "switch") && !strings.Contains(k, "node-row") {
				t.Fatal("action icon missing", c.widget.text)
			}
		}
	}
	v.nav["home"].click()
	pump()
	count := len(v.widgets)
	for range 5 {
		v.nav["settings"].click()
		pump()
		v.nav["home"].click()
		pump()
	}
	if len(v.widgets) != count {
		t.Fatal("navigation leaked widgets")
	}
}

func TestLatePollDoesNotUndoCompletedAction(t *testing.T) {
	u := testUI(t)
	u.submit(func() error { return nil }, func() { u.status.Connected = true })
	staleVersion := u.version.Load()
	waitJob(t, u)
	u.post(update{version: staleVersion})
	u.drain()
	if !u.status.Connected {
		t.Fatal("late disconnected poll undid completed connection")
	}
}

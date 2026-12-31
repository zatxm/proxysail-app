package native

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/profile"
)

var pages = []option{{"home", "首页"}, {"data", "数据"}, {"settings", "设置"}}
var modes = []option{{"rule", "规则"}, {"global", "全局"}}

var ruleTypes = func() []option {
	opts := make([]option, 0, len(routingTypes))
	for _, r := range routingTypes {
		for id, name := range profile.RuleTypeNames {
			if name == r.value {
				opts = append(opts, option{id, r.label})
				break
			}
		}
	}
	return opts
}()
var actions = []option{{"direct", "直连"}, {"proxy", "代理"}, {"reject", "拒绝"}}

func (v *nativeView) box(class string, horizontal bool, gap int, expand bool, children ...*widget) *widget {
	w := v.create("box", props{classes: class, horizontal: horizontal, gap: gap, expand: expand})
	if len(children) != 0 {
		v.pack(w, children...)
	}
	return w
}
func (v *nativeView) label(text, class string) *widget {
	return v.create("label", props{text: text, classes: class})
}

// User content never passes through the UI translation catalog.
func (v *nativeView) dataLabel(text, class string) *widget {
	w := v.create("label", props{classes: class})
	w.raw = true
	w.setText(text)
	return w
}
func (v *nativeView) spacer() *widget { return v.box("", false, 0, true) }
func (v *nativeView) button(text, kind string, config, disabled bool, action func()) *widget {
	w := v.create("button", props{text: text, disabled: disabled, classes: "button " + kind + actionIcon(text, kind)})
	w.event = func(event, value string) {
		if !v.ui.busy {
			action()
		}
	}
	v.controls = append(v.controls, control{w, config, disabled})
	return w
}

func (v *nativeView) filePickerButton(label string, action func()) *widget {
	return v.backupIconButton("folder-open", label, false, action)
}

// moreButton opens a text dropdown. Entries are built on demand, so labels and
// visibility follow the current state.
func (v *nativeView) moreButton(entries func() []menuEntry) *widget {
	return v.menuButton("更多", "more", entries)
}

func (v *nativeView) menuButton(title, icon string, entries func() []menuEntry) *widget {
	w := v.button(title, "link icon-only icon-"+icon, false, false, nil)
	w.menu = entries
	w.event = func(event, value string) {
		if !v.ui.busy {
			w.openMenu()
		}
	}
	return w
}

const menuWidth = 184

func (w *widget) openMenu() {
	v := w.view
	entries := w.menu()
	items := make([]ui.MenuItem, 0, len(entries))
	for _, e := range entries {
		action := e.action
		items = append(items, ui.MenuItem{Label: v.translate(e.label), Action: func() { w.runMenu(action) }})
	}
	r := w.pointer.Bounds()
	v.doc.ContextMenu(w.pointer, r.X+r.W-menuWidth, r.Y+r.H, items...)
}

// runMenu runs a dropdown action as if the dropdown button itself was
// clicked, so busy indicators and focus stay on the visible control.
func (w *widget) runMenu(action func()) {
	v := w.view
	if !w.enabled || v.ui.busy {
		return
	}
	last := v.ui.actionID
	v.ui.actionID = w.id
	action()
	v.ui.actionID = last
	if v.tester != nil {
		v.flush()
	} else {
		requestIdle()
	}
}
func (v *nativeView) input(id, placeholder string, multiline, secret, readOnly bool) *widget {
	kind := "entry"
	if multiline {
		kind = "text"
	}
	w := v.create(kind, props{value: v.ui.field(id).Text(), placeholder: placeholder, secret: secret, readOnly: readOnly, expand: id == "fileContent" || id == "content" && v.ui.editor == "import"})
	w.event = func(event, value string) {
		if !readOnly {
			v.ui.field(id).SetText(value)
		}
	}
	v.inputs[id] = w
	return w
}
func (v *nativeView) field(id, title, placeholder string, secret bool) *widget {
	input := v.input(id, placeholder, false, secret, false)
	return v.formRow(title, input)
}
func (v *nativeView) remarkField(placeholder string) *widget {
	input := v.input("name", placeholder, true, false, false)
	leading := ui.Box().Padding(10, 0, 0, 12).Hidden(true)
	// Leave five pixels of the text area's 12-pixel inset next to the flag.
	input.pointer = ui.InputGroup(input.content.Height(0), leading, nil).Gap(-7).Height(76).AlignItems(ui.Stretch)

	// Keep the original flag and spacing in the draft, outside the plain text editor.
	prefix := ""
	input.event = func(_ string, value string) {
		label, code := profile.SplitNodeFlag(value)
		if emoji := profile.CountryFlag(code); emoji != "" {
			prefix, _, _ = strings.Cut(value, label)
			input.setValue(strings.TrimPrefix(value, prefix))
			leading.Children(v.flagCanvas(emoji, 19)).Hidden(false)
		} else if value == "" {
			prefix = ""
			leading.Hidden(true)
		} else {
			value = prefix + value
		}
		v.ui.field("name").SetText(value)
	}
	input.event("change", input.value)
	return v.formRow("备注", input)
}
func (v *nativeView) selectWidget(current string, options []option, config bool, changed func(string)) *widget {
	w := v.create("select", props{})
	w.setOptions(options, current)
	w.event = func(event, value string) {
		if !v.ui.busy {
			w.value = value
			changed(value)
		}
	}
	v.controls = append(v.controls, control{w, config, false})
	return w
}
func (v *nativeView) selectField(title, current string, options []option, changed func(string)) *widget {
	return v.formRow(title, v.selectWidget(current, options, false, changed))
}
func (v *nativeView) icon(name string) *widget { return v.create("icon", props{text: name}) }

const (
	pageGap = 22
	homeGap = 14
)

func (u *UI) editorDeletion() (*deletion, string) {
	switch u.editor {
	case "node":
		if u.draft.ID == "" {
			break
		}
		if u.draft.Type == "subscribe" {
			return &deletion{kind: "subscription", id: u.draft.ID, name: u.draft.Name}, "删除订阅"
		}
		return &deletion{kind: "node", id: u.draft.ID, name: u.draft.Name}, "删除节点"
	case "config-file":
		if f, ok := u.routingFile(); ok && f.ID != "" && f.ID != "default" && f.ID != u.state.Config.ActiveFile {
			return &deletion{kind: "file", id: f.ID, name: f.Name}, "删除配置"
		}
	}
	return nil, ""
}

func (v *nativeView) buildRoot() {
	u := v.ui
	v.title = v.label("首页", "toolbar-title")
	v.back = v.button("返回", "header-back link", false, false, u.back)
	v.deleteEditor = v.button("", "header-action icon-only icon-delete", true, false, func() {
		u.confirm, _ = u.editorDeletion()
		u.notify()
	})
	v.save = v.button("保存", "header-action icon-only icon-check", true, false, u.saveEditor)
	actions := v.box("", true, 0, false, v.deleteEditor, v.save)
	v.header = v.box("header", true, 16, false, v.back, v.title, v.spacer(), actions)
	v.back.setVisible(false)
	v.deleteEditor.setVisible(false)
	v.save.setVisible(false)
	sidebarClass := "sidebar"
	if v.mobile {
		sidebarClass = "bottom-navigation"
	}
	sidebar := v.box(sidebarClass, v.mobile, 8, false)
	for _, page := range pages {
		p := page
		w := v.create("button", props{text: p.label, classes: "button nav-item icon-only icon-" + p.value})
		w.event = func(event, value string) {
			if !u.busy {
				u.navigate(p.value)
			}
		}
		v.nav[p.value] = w
		v.pack(sidebar, w)
	}
	v.alert = v.label("", "alert-text error")
	v.notice = v.label("", "alert-text success")
	v.coreError = v.label("", "alert-text error")
	for i, w := range []*widget{v.alert, v.notice, v.coreError} {
		index := i
		level := "error"
		if i == 1 {
			level = "success"
		}
		w.setExpand(true)
		row := v.box("alert-row "+level, true, 8, false, w, v.button("关闭提示", "link icon-only icon-close banner-close", false, false, func() { v.dismissBanner(index) }))
		row.setVisible(false)
		w.setVisible(false)
		v.bannerRows[i] = row
	}
	v.body = v.box("", false, pageGap, false)
	v.main = v.box("main", false, 14, true, v.bannerRows[0], v.bannerRows[1], v.bannerRows[2], v.body)
	v.scroll = v.create("scroll", props{expand: true})
	v.pack(v.scroll, v.main)
	v.frame = v.box("", false, 0, true, v.header, v.scroll)
	if v.mobile {
		v.shell = v.box("shell", false, 0, false, v.frame, v.create("separator", props{}), sidebar)
	} else {
		v.shell = v.box("shell", true, 0, false, sidebar, v.create("separator", props{}), v.frame)
	}
	attachWindow(v)
}

func (v *nativeView) setPageScroll(enabled bool) {
	if enabled == (v.main.parent == v.scroll) {
		return
	}
	if enabled {
		v.frame.content.Children(v.header.pointer, v.scroll.pointer)
		v.scroll.parent = v.frame
		v.pack(v.scroll, v.main)
		return
	}
	// Pages with a dedicated list viewport manage scrolling below the toolbar.
	v.scroll.content.Children()
	v.frame.content.Children(v.header.pointer, v.main.pointer)
	v.main.parent, v.scroll.parent = v.frame, nil
}

func serverTypes() []option {
	out := []option{{"subscribe", "Subscribe"}}
	order := []string{"ss", "ssr", "shadowtls", "vmess", "vless", "relay", "socks5", "socks5s", "http", "https", "http2", "http3", "trojan", "hysteria", "hysteria2", "anytls", "tuic", "juicity", "ssh", "wireguard", "openconnect", "trusttunnel", "masque", "snell", "mieru", "brook", "lua"}
	for _, id := range order {
		p, ok := profile.ProtocolByID(id)
		if ok {
			out = append(out, option{id, p.Label})
		}
	}
	for _, id := range []string{"sudoku", "naive", "tailscale"} {
		p, ok := profile.ProtocolByID(id)
		if ok {
			out = append(out, option{id, p.Label})
		}
	}
	return out
}
func (u *UI) chooseProtocol(kind string) {
	n := profile.Node{Type: kind}
	if u.editor == "node" {
		n.ID = u.draft.ID
		n.Name = u.field("name").Text()
		n.Server = u.field("server").Text()
		if u.draft.Type != "subscribe" {
			n.Port, _ = strconv.Atoi(u.field("nodePort").Text())
		}
	}
	u.editNode(n)
}
func (v *nativeView) render() {
	u := v.ui
	u.traffic.Store(u.page == "data" && (u.detail == "" || u.detail == "connections") && u.editor == "")
	query := u.networkQuery.Load().(logQuery)
	showLogs := u.detail == "network-logs" && u.editor == ""
	u.appLogPolling.Store(showLogs && query.Kind == "app")
	u.networkPolling.Store(showLogs && !u.logPending && query.Kind != "app" && query.Page == 0)
	v.applyTheme()
	u.dirty = false
	u.nodesDirty = false
	position := v.scrollPosition()
	if u.scrollTarget != nil {
		position = *u.scrollTarget
		u.scrollTarget = nil
	}
	v.clear(v.body)
	v.editorScroll = nil
	homeNodes := u.page == "home" && u.editor == "" && u.detail == ""
	if homeNodes {
		v.main.setClasses("main home")
		v.body.pointer.Gap(0)
	} else {
		v.main.setClasses("main")
		v.body.pointer.Gap(pageGap)
	}
	customRules := u.page == "rules" && u.editor == ""
	routingControl := u.detail == "routing-control" && u.editor == ""
	v.setPageScroll(!(homeNodes || showLogs || customRules || routingControl))
	v.body.setExpand(homeNodes || u.editor == "node" || u.editor == "config-file" || u.editor == "config-import" || u.editor == "import" || u.editor == "dns-settings" || u.detail == "routing-control" || u.detail == "network-logs" || u.detail == "dns-query" || u.detail == "routing-groups" || u.page == "rules")
	v.controls = []control{{v.back, false, false}, {v.deleteEditor, true, false}, {v.save, true, false}}
	for _, row := range v.bannerRows {
		for _, w := range v.widgets {
			if w.parent == row && w.kind == "button" {
				v.controls = append(v.controls, control{w, false, false})
			}
		}
	}
	v.inputs = map[string]*widget{}
	v.delayLabels = map[string]*widget{}
	v.download = nil
	v.upload = nil
	v.totalDown = nil
	v.totalUp = nil
	v.connections = nil
	v.uptime = nil
	v.connection = nil
	v.power = nil
	v.routing = nil
	v.nodeContainer = nil
	v.homeList = nil
	v.nodeViewport, v.mobileNodes, v.mobileRows, v.nodeEntries = nil, nil, nil, nil
	v.nodeScroll = nil
	v.logContainer = nil
	v.flowList = nil
	if u.detail != "connections" {
		u.flows = nil
		u.flowPage = 0
	}
	v.logSignature = ""
	v.syncControl = nil
	v.updateCheck = nil
	titles := map[string]string{"config": "路由规则", "rules": "自定义规则", "logs": "代理日志"}
	title := titles[u.page]
	if u.editor != "" {
		title = map[string]string{"node": "节点详情", "import": "导入节点", "subscription": "订阅详情", "config-file": "编辑配置", "config-view": "查看配置", "config-import": "新增规则配置", "restore-backup": "恢复备份", "dns-settings": "DNS设置"}[u.editor]
	}
	if u.editor == "node" && u.draft.ID == "" {
		title = "添加节点"
	}
	if u.detail != "" && u.editor == "" {
		if t, ok := map[string]string{"connections": "活动连接", "general": "通用", "rule-test": "测试规则", "routing-control": "分流控制", "routing-groups": "策略组", "dns": "DNS 诊断", "proxy": "代理日志", "backups": "备份和同步", "test-settings": "连通性测试", "tcp-settings": "TCP", "udp-settings": "UDP", "proxy-settings": "代理", "dns-query": "查询诊断", "network-logs": "查看日志", "about": "关于"}[u.detail]; ok {
			title = t
		}
	}
	v.title.setText(title)
	remove, label := u.editorDeletion()
	v.deleteEditor.setText(label)
	v.deleteEditor.setVisible(remove != nil)
	v.save.setVisible(u.editor != "" && u.editor != "config-view")
	child := u.editor != "" || u.detail != "" || u.page == "config" || u.page == "rules" || u.page == "logs"
	if u.page == "settings" && u.detail == "backups" && u.editor == "" {
		child = false // The backup page uses SshSail's own settings header.
	}
	v.back.setVisible(child)
	v.title.setVisible(child)
	v.header.setVisible(child)
	for id, w := range v.nav {
		class := "button nav-item icon-only icon-" + id
		navPage := u.page
		if navPage == "rules" || navPage == "config" {
			navPage = "settings"
		}
		if navPage == "logs" {
			navPage = "data"
		}
		if id == navPage {
			class += " active"
		}
		w.setClasses(class)
	}
	if u.editor != "" {
		v.pack(v.body, v.editor())
	} else {
		switch u.page {
		case "home":
			v.home()
		case "config":
			v.configPage()
		case "data":
			v.dataPage()
		case "rules":
			v.rules()
		case "logs":
			v.networkLogPage()
		case "settings":
			v.settingsPage()
		}
	}

	v.show()
	v.refresh()
	v.restoreScroll(position)
	if w := v.inputs[u.focus]; w != nil {
		w.focus()
	}
	u.focus = ""
}
func (v *nativeView) flush() {
	u := v.ui
	if u.dirty {
		v.render()
		return
	}
	if u.nodesDirty && v.nodeContainer != nil {
		v.renderNodes()
		v.show()
		u.nodesDirty = false
	}
	v.refresh()
}
func (v *nativeView) refresh() {
	u := v.ui
	v.refreshBanners()
	v.syncPopup()
	u.showPendingAppUpdate()
	if v.popupShown != u.popup {
		v.syncPopup()
	}
	v.refreshUpdateProgress()
	v.applyTheme()
	v.refreshLanguage()
	checkingUpdate := u.checkingUpdate || u.updatingApp
	for _, w := range v.widgets {
		w.setLoading(u.busy && w.id == u.busyControl || u.testing && w.id == u.testControl || w.id == u.logControl || w == v.syncControl || checkingUpdate && w == v.updateCheck)
		if w.update != nil && (!u.busy || w.classes == "node-measurement" || v.homeList != nil && w == v.homeList.total) {
			w.update()
		}
	}
	if v.routing != nil && !u.busy {
		v.routing.setOptions(modes, u.state.Config.Settings.Mode)
	}
	for _, c := range v.controls {
		disabled := c.disabled
		disabled = disabled || c.widget.id == u.logControl || c.widget == v.syncControl || checkingUpdate && c.widget == v.updateCheck
		canDismiss := hasClass(c.widget.classes, "banner-close") || hasClass(c.widget.classes, "dialog-dismiss")
		locked := u.editor == "node" && u.nodeLocked(u.draft.ID) && c.widget != v.back && !canDismiss
		c.widget.setEnabled(!u.busy && !disabled && !locked)
	}
	for _, w := range v.nav {
		w.setEnabled(!u.busy)
	}
	for _, w := range v.inputs {
		w.setEnabled(!u.busy || u.savingSettings)
		if u.editor == "node" && u.nodeLocked(u.draft.ID) {
			w.setEnabled(false)
		}
	}
	v.refreshMobileNodeRows()
	if v.power != nil {
		v.power.setEnabled(!u.busy && (u.status.Connected || u.state.Config.Selected != ""))
		power := "开启连接"
		if u.status.Connected {
			power = "断开连接"
		}

		v.power.setText(power)
		if u.status.Connected {
			v.power.setClasses("button switch switch-on")
		} else {
			v.power.setClasses("button switch")
		}
	}
	if v.download != nil {
		v.download.setText("↓ " + formatBytes(u.status.DownloadRate) + "/s")
		v.upload.setText("↑ " + formatBytes(u.status.UploadRate) + "/s")
		v.totalDown.setText("↓ " + formatBytes(u.status.Download))
		v.totalUp.setText("↑ " + formatBytes(u.status.Upload))
		v.connections.setText(strconv.Itoa(u.status.Connections))
		seconds := 0
		if u.status.Connected && u.status.StartedAt > 0 {
			seconds = max(0, int(time.Since(time.UnixMilli(u.status.StartedAt))/time.Second))
		}
		v.uptime.setText(fmt.Sprintf("%d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60))

	}

	if v.flowList != nil && u.flowChanged {
		v.refreshFlows()
	}
	if v.logContainer != nil {
		v.refreshNetworkLogs()
	}
}

func (v *nativeView) searchBox(key, label string, submit func(), clearButton ...*widget) *widget {
	u := v.ui
	draft := u.field(key + ".draft")
	input := v.create("entry", props{value: draft.Text(), classes: "search-input", expand: true})
	input.pointer.Label(v.translate(label))
	input.tooltip = label
	input.event = func(event, value string) {
		if event == "change" {
			draft.SetText(value)
			return
		}
		u.field(key).SetText(strings.TrimSpace(draft.Text()))
		submit()
	}
	input.pointer.OnSubmit(func() { input.dispatch("submit", "") })
	v.inputs[key] = input
	icon := v.box("", true, 0, false, v.icon("search"))
	icon.pointer.Height(26).Padding(0, 0, 6, 0)
	field := v.box("search-field", true, 0, false)
	var trailing *ui.Element
	if len(clearButton) != 0 {
		clearButton[0].parent = field
		trailing = ui.Box(clearButton[0].pointer).Width(28).Height(32).Padding(0, 0, 6, 0)
	}
	field.pointer = ui.InputGroup(input.pointer, icon.pointer, trailing)
	field.content = field.pointer
	field.style()
	input.parent, icon.parent = field, field
	field.event = func(_, _ string) { input.focus() }
	v.controls = append(v.controls, control{field, false, false})
	return field
}

func (v *nativeView) home() {
	u := v.ui
	v.connection = v.label("连接", "connection-title toolbar-label")
	v.power = v.button("开启连接", "switch", false, u.state.Config.Selected == "", u.connect)
	connection := v.box("", true, 6, false, v.connection, v.power)
	route := v.selectWidget(u.state.Config.Settings.Mode, modes, true, func(mode string) { blurFocus(); u.settings(mode) })
	v.routing = route
	// English labels need a second row on narrow phones.
	stack := v.compactRouting && u.state.Config.Settings.Language == "en"
	settings := v.box("", !stack, 14, true, connection)
	if v.mobile {
		settings.pointer.Gap(8)
		route.setClasses("fit")
	} else {
		route.setClasses("compact")
	}
	v.pack(settings, v.box("", true, 6, false, v.label("代理", "field-label toolbar-label"), route))
	if !v.mobile {
		addToggle := func(title, hint string, get func(*profile.Settings) *bool) {
			button := v.settingToggle(title, func() bool { return *get(&u.state.Config.Settings) }, func(on bool) {
				u.changeSettings(func(s *profile.Settings) { *get(s) = on })
			})
			button.setTooltip(hint)
			v.pack(settings, v.box("", true, 6, false, v.label(title, "field-label toolbar-label"), button))
		}
		if u.state.SystemProxySupported {
			addToggle("系统代理", "连接时自动设置系统代理，断开时恢复原设置", func(s *profile.Settings) *bool { return &s.SystemProxy })
		}
		addToggle("TUN", "接管系统网络流量，按所选的规则或全局模式转发", func(s *profile.Settings) *bool { return &s.TUN })
	}
	addButton := v.button("创建", "link icon-only icon-add", true, false, func() { u.editNode(profile.Node{Type: "subscribe"}) })
	more := v.moreButton(func() []menuEntry {
		entries := []menuEntry{
			{"测速", func() { u.openExternal(u.state.Config.Settings.SpeedTarget()) }},
		}
		if len(u.state.Config.Nodes) != 0 || len(u.state.Config.Subscriptions) != 0 {
			entries = append(entries, menuEntry{"导出节点", func() { u.exportData("nodes", "") }})
		}
		return append(entries, menuEntry{"导入", u.importNodes})
	})
	v.buildBrowser(settings, addButton, more)
}

func (v *nativeView) homeNodeRow(e mobileNodeEntry, first bool) (row, delay *widget) {
	u := v.ui
	n, local, last := *e.node, e.local, e.last
	delay = v.label("", "help inline-text")
	name, _ := profile.SplitNodeFlag(n.Name)
	offline := v.button("节点连通性测试失败", "link icon-only icon-unreachable danger", false, false, func() {
		if _, reason := u.nodeMeasurement(n.ID); reason != "" {
			u.popup = &popup{kind: "message", title: "节点连通性测试失败", link: reason, messageClass: "error"}
			u.notify()
		}
	})
	if v.mobile {
		offline.pointer.MinWidth(44).MinHeight(44)
	}
	status := v.box("node-measurement", true, 5, false)
	var dot *ui.Element
	var color ui.Color
	if !v.mobile {
		dot = ui.Canvas(8, 8, func(p *ui.Painter) { p.Circle(4, 4, 3.5, color) }).Hidden(true)
		status.pointer.Append(dot)
	}
	v.pack(status, delay, offline)
	status.update = func() {
		text, reason := u.nodeMeasurement(n.ID)
		failed := reason != ""
		offline.setVisible(failed)
		if failed && offline.tooltip != reason {
			offline.setTooltip(reason)
		}
		delay.setVisible(!failed)
		if failed {
			text = ""
		}
		if dot != nil && delay.text != text {
			ms := u.nodeDelay(n.ID)
			color = ui.RGB(16, 174, 120)
			if ms < 0 {
				color = proxysailTheme(v.theme).Danger
			} else if ms > 100 {
				color = ui.RGB(240, 156, 22)
			}
			_, pending := u.testPending[n.ID]
			dot.Hidden(text == "" || pending).Refresh()
		}
		delay.setText(text)
	}
	row = v.box("node-row home-node-row", true, 8, false)
	check := v.icon("check")
	v.packNodeColumns(row, e, name, status, check)
	favorite := "收藏"
	action := "favorite"
	star := "icon-star"
	if n.Favorite {
		favorite, action, star = "取消收藏", "unfavorite", "icon-starred"
	}
	v.pack(row, v.button(favorite, "link icon-only "+star, true, false, func() {
		u.submit(func() error { return u.backend.ChangeNodes([]string{n.ID}, action) }, nil)
	}))
	share := func() { u.share("node", n.ID, n.Name) }
	remove := func() { u.confirm = &deletion{kind: "node", id: n.ID, name: n.Name}; u.notify() }
	v.pack(row, v.moreButton(func() []menuEntry {
		items := []menuEntry{
			{"延迟测试", func() { u.testNodes([]*profile.Node{&n}) }},
			{"修改", func() { u.editNode(n) }},
			{"分享", share},
		}
		if local {
			items = append(items, menuEntry{"复制", func() { u.submit(func() error { return u.backend.CopyNode(n.ID) }, nil) }})
		}
		return append(items, menuEntry{"删除", remove})
	}))
	row.update = func() {
		selected := u.currentNodeID()
		check.setVisible(selected == n.ID)
		class := "node-row home-node-row"
		if first {
			class += " home-node-first"
		}
		if last {
			class += " home-node-last"
		}
		if selected == n.ID {
			class += " node-selected"
		}
		row.setClasses(class)
	}
	row.update()
	status.update()
	row.text = n.Name
	row.event = func(event, value string) {
		if !u.locked() {
			u.submit(func() error { return u.backend.SelectNode(n.ID) }, nil)
		}
	}
	v.controls = append(v.controls, control{row, false, false})
	return row, delay
}

func (u *UI) nodeDelay(id string) int64 {
	if u.status.Connected && u.status.ActiveNode == id && u.connectedProbeID == id && u.connectedDelay != 0 {
		return u.connectedDelay
	}
	return u.delays[id]
}

func (u *UI) nodeMeasurement(id string) (text, reason string) {
	if running, ok := u.testPending[id]; ok {
		if running {
			return "测试中", ""
		}
		return "排队中", ""
	}
	ms := u.nodeDelay(id)
	if ms == 0 {
		return "", ""
	}
	if ms < 0 {
		reason = u.testErrors[id]
		if u.status.Connected && u.status.ActiveNode == id && u.connectedProbeID == id && u.connectedDelay < 0 {
			reason = u.connectedProbeError
		}
		if reason != "" {
			return "测试失败", reason
		}
		return "超时", ""
	}
	return fmt.Sprintf("%d ms", ms), ""
}

func (v *nativeView) rules() {
	u := v.ui
	v.pack(v.body, v.box("", true, 10, false, v.label(fmt.Sprintf("分流规则  %d", len(u.state.Config.Rules)), "section-title"), v.spacer(), v.button("添加", "primary tight-icon", true, false, func() { u.editCustomRule(profile.Rule{Type: "domain_suffix", Action: "direct"}) })))
	list := v.box("panel group list-frame", false, 0, false)
	start, end, pager := v.listRange("custom-rules", len(u.state.Config.Rules))
	for i := start; i < end; i++ {
		r := u.state.Config.Rules[i]
		i, r := i, r
		typeLabel := r.Type
		for _, kind := range ruleTypes {
			if kind.value == r.Type {
				typeLabel = kind.label
			}
		}
		if r.Disabled {
			typeLabel += " · " + v.translate("已停用")
		}
		save := func(rules []profile.Rule) { u.submit(func() error { return u.backend.SaveRules(rules) }, nil) }
		move := func(delta int) {
			rules := slices.Clone(u.state.Config.Rules)
			rules[i], rules[i+delta] = rules[i+delta], rules[i]
			save(rules)
		}
		toggle, toggleStyle := "停用", "link icon-only icon-check rule-state"
		if r.Disabled {
			toggle, toggleStyle = "启用", "link icon-only icon-close danger rule-state"
		}
		remove := func() {
			u.confirm = &deletion{kind: "custom-rule", name: r.Value, run: func() { rules := slices.Clone(u.state.Config.Rules); save(append(rules[:i], rules[i+1:]...)) }}
			u.notify()
		}
		row := v.box("node-row", true, 8, false, v.label(strconv.Itoa(i+1), "help inline-text"), v.box("", false, 5, true, v.dataLabel(r.Value, "node-name node-title wrap"), v.label(typeLabel, "help")), v.dataLabel(u.policyLabel(r.Action), "strategy"),
			v.button(toggle, toggleStyle, true, false, func() { rules := slices.Clone(u.state.Config.Rules); rules[i].Disabled = !r.Disabled; save(rules) }),
			v.button("编辑", "link icon-only icon-edit", true, false, func() { u.editCustomRule(r) }))
		if v.mobile {
			v.pack(row, v.ruleMenu(i == 0, i == len(u.state.Config.Rules)-1, move, remove))
		} else {
			v.pack(row, v.button("上移", "link icon-only icon-up", true, i == 0, func() { move(-1) }), v.button("下移", "link icon-only icon-down", true, i == len(u.state.Config.Rules)-1, func() { move(1) }),
				v.button("删除", "link icon-only icon-delete", true, false, remove))
		}
		if i > 0 {
			v.pack(list, v.create("separator", props{}))
		}
		v.pack(list, row)
	}
	if len(u.state.Config.Rules) == 0 {
		v.pack(list, v.box("empty", false, 0, false, v.label("暂无规则", "help")))
	}
	v.fitListViewport(list)
	if pager != nil {
		v.pack(v.body, pager)
	}
}
func (u *UI) editCustomRule(r profile.Rule) {
	u.rule = r
	u.field("ruleValue").SetText(r.Value)
	u.field("custom.noResolve").SetText(strconv.FormatBool(r.NoResolve))
	title := "添加规则"
	if r.ID != "" {
		title = "编辑规则"
	}
	u.popup = &popup{kind: "custom-rule-editor", title: title}
	u.notify()
}

func (v *nativeView) customRuleEditor(box *widget) {
	u := v.ui
	value := v.input("ruleValue", ruleHint(u.rule.Type), false, false, false)
	kind := v.selectWidget(u.rule.Type, ruleTypes, false, func(s string) { u.rule.Type = s; value.setPlaceholder(ruleHint(s)) })
	policy := v.selectWidget(u.rule.Action, u.policyOptions(), false, func(s string) { u.rule.Action = s })
	v.inputs["policy"] = policy
	for _, input := range []*widget{kind, value, policy} {
		input.setExpand(true)
	}
	v.pack(box, v.formRow("匹配类型", kind), v.formRow("匹配内容", value), v.formRow("策略", policy),
		v.formRow("不解析域名", v.switchInput("custom.noResolve", "不解析域名")),
		v.box("", true, 10, false, v.spacer(), v.button("确定", "primary icon-check", false, false, u.saveCustomRule)))
}

func (u *UI) saveCustomRule() {
	r := u.rule
	r.Value = u.field("ruleValue").Text()
	r.NoResolve = u.field("custom.noResolve").Text() == "true"
	rules := slices.Clone(u.state.Config.Rules)
	if r.ID == "" {
		rules = append(rules, r)
	} else {
		i := slices.IndexFunc(rules, func(old profile.Rule) bool { return old.ID == r.ID })
		if i < 0 {
			u.err = "规则不存在"
			u.notify()
			return
		}
		rules[i] = r
	}
	u.submit(func() error { return u.backend.SaveRules(rules) }, func() { u.popup = nil })
}
func (v *nativeView) editor() *widget {
	u := v.ui
	full := u.editor == "node" || u.editor == "config-file" || u.editor == "config-import" || u.editor == "import" || u.editor == "dns-settings"
	class := "panel editor"
	if u.editor == "dns-settings" {
		class = "editor"
	}
	if u.editor == "node" && !v.mobile {
		class += " node-editor"
	}
	frame := v.box(class, false, 12, full)
	box := frame
	if u.editor == "dns-settings" {
		v.pack(frame, v.dnsToolbar())
	}
	// Keep a single scrolling viewport on phones, even above a tall keyboard.
	if !v.mobile && (u.editor == "node" || u.editor == "dns-settings") {
		v.editorScroll = v.create("scroll", props{classes: "editor-scroll", expand: true})
		box = v.box("editor-content", false, 12, false)
		v.pack(v.editorScroll, box)
		v.pack(frame, v.editorScroll)
	}
	switch u.editor {
	case "node":
		password := "密码或密钥"
		if u.draft.Kind() == "ss" {
			password = "密码或 SS2022 密钥"
		}
		if u.draft.ID != "" {
			password = "密码（留空保留原密码）"
		}
		protocols := serverTypes()
		if u.draft.ID != "" && u.draft.Type != "subscribe" {
			protocols = protocols[1:]
		}
		if u.draft.ID != "" && u.draft.Type == "subscribe" {
			protocols = protocols[:1]
		}
		protocolWidget := v.selectWidget(u.draft.Type, protocols, false, u.chooseProtocol)
		if u.draft.Type == "" {
			protocolWidget.setOptions(protocols, "ss")
		}
		v.inputs["protocol"] = protocolWidget
		v.pack(box, v.nodeRow("协议类型", protocolWidget))
		if u.draft.Type == "subscribe" {
			v.subscriptionFields(box)
			break
		}
		if u.draft.Kind() == "ss" || u.draft.Kind() == "ssr" {
			v.shadowsocksFields(box)
			break
		}
		if profile.DetailedProtocol(u.draft.Kind()) {
			v.detailedNodeFields(box)
			break
		}
		v.pack(box, v.remarkField(""))
		if u.draft.Kind() != "tailscale" {
			v.pack(box, v.field("server", "服务器（域名或 IP）", "", false), v.field("nodePort", "端口", "", false))
		}
		noPassword := map[string]bool{"vmess": true, "vless": true, "wireguard": true, "masque": true, "sudoku": true, "tailscale": true}
		if !noPassword[u.draft.Kind()] {
			v.pack(box, v.field("password", password, "", true))
		}
		p, _ := profile.ProtocolByID(u.draft.Kind())
		for _, spec := range p.Fields {
			v.pack(box, v.nodeField(spec))
		}
		if p.Core == "external" {
			v.pack(box, v.label("可保存此类型的配置；此版本尚未集成其连接内核。", "alert error"))
		}
		if u.draft.Kind() == "lua" {
			v.pack(box, v.button("载入 HTTP CONNECT 示例", "link icon-code", false, false, func() { u.field("opt.script").SetText(profile.LuaHTTPExample); u.render() }))
		}

	case "import":
		v.nodeImportFields(box)
	case "subscription":
		v.pack(box, v.field("subName", "订阅名称", "", false))
		v.pack(box, v.field("subURL", "HTTPS 订阅地址", "https://…", false))
		v.pack(box, v.label("支持多协议纯文本、Clash/JSON 和 Base64 自动解码。下载最长等待 20 秒。", "help"))
	case "config-file", "config-view":
		readOnly := u.editor == "config-view"
		v.pack(box, v.configNameField("default.conf", readOnly))
		v.pack(box, v.configContentField(readOnly))
	case "dns-settings":
		v.dnsFields(box)
	case "config-import":
		v.configImportFields(box)
	case "restore-backup":
		v.pack(box, v.formRow("备份文件路径或 JSON 内容（恢复会替换现有数据）", v.input("content", "", true, false, false)))
	}
	if u.editor == "config-file" || u.editor == "config-view" || u.editor == "config-import" || u.editor == "import" || u.editor == "dns-settings" {
		return frame
	}
	if u.editor != "node" {
		v.pack(box, v.box("", true, 8, false, v.button("取消", "", false, false, u.back)))
	}
	return frame
}

func (v *nativeView) subscriptionFields(box *widget) {
	u := v.ui
	v.pack(box, v.field("subURL", "URL *", "https://…", false))
	v.pack(box, v.formSwitch("subProxy", "通过当前代理下载订阅"))
	for _, spec := range []struct{ id, title string }{{"subUDP", "UDP 转发"}, {"subInsecure", "允许不安全"}, {"subFastOpen", "TCP 快速打开"}} {
		control := v.switchInput(spec.id, spec.title)
		control.setTooltip("关闭时沿用各节点设置，开启时为此订阅的所有节点启用该选项。")
		v.pack(box, v.nodeRow(spec.title, control))
	}
	v.pack(box, v.field("subMax", "最大值", "可选，1–100000", false), v.subscriptionAgent("subUA", "subURL"))
	v.inputs["subMax"].setTooltip("如指定最大数量，但服务器返回多于这个数值会被随机丢弃多余的")
	password := "密码"
	if u.draft.ID != "" {
		password = "密码（留空保留原密码）"
	}
	v.pack(box, v.field("subPassword", password, "可选", true), v.field("subFilter", "过滤", "关键字或正则表达式", false))
	v.inputs["subPassword"].setTooltip("用于解密订阅内容，不会发送给订阅服务器")
	v.inputs["subFilter"].setTooltip("按节点备注匹配，忽略大小写")
	v.pack(box, v.nodeRow("保留分流规则", v.switchInput("subKeepRules", "保留分流规则")), v.remarkField("留空使用订阅域名"))
}

// nodeDescription names the protocol on the second line of a node row.
func nodeDescription(n profile.Node) string {
	for i := range profile.Protocols {
		if p := &profile.Protocols[i]; p.ID == n.Kind() && p.Label != "" {
			return p.Label
		}
	}
	return n.Kind()
}

package native

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/profile"
)

var nodeOrders = []option{{"", "默认排序"}, {"delay", "延迟优先"}, {"name", "名称排序"}, {"region", "国家/地区"}}

type homeWidgets struct {
	side, header, summary, total, current, currentName, state, delay *widget
	search, region, protocol, order, filter, reset, clear            *widget
	sources                                                          []nodeSource
	source                                                           nodeSource
	sub                                                              profile.Subscription
	currentID, currentGroup                                          string
	regions, protocols                                               []option
}

func (v *nativeView) buildBrowser(settings, add, more *widget) {
	u := v.ui
	h := &homeWidgets{}
	v.homeList = h
	toolbar := v.box("home-toolbar", true, 4, false, settings)
	h.state = v.label("", "help inline-text")
	h.currentName = v.dataLabel("", "")
	h.currentName.pointer.Grow(1).Width(1).Clip().FontSize(14)
	h.delay = v.label("", "help inline-text")
	h.current = v.box("node-current", true, 8, false, h.state, h.currentName, h.delay, v.icon("locate"))
	h.current.event = func(_, _ string) {
		if !u.busy {
			v.chooseSource(h.currentGroup, true)
		}
	}
	h.current.setTooltip("定位当前节点")
	h.current.update = v.refreshCurrentNode
	v.controls = append(v.controls, control{widget: h.current})
	if !v.mobile {
		if v.compact {
			h.current.pointer.Width(180)
		} else if u.state.Config.Settings.Language == "en" {
			h.current.pointer.Width(222)
		} else {
			h.current.pointer.Width(266)
		}
		v.pack(toolbar, h.current)
	}
	v.pack(toolbar, add, more)
	top := v.box("scroll-gutter", false, homeGap, false, toolbar)
	if v.mobile {
		h.current.pointer.FillWidth()
		v.pack(top, h.current)
	}
	// Split the existing gap around the divider, keeping the rail flush with it.
	const inset = homeGap / 2
	divider := v.box("", false, 0, false, v.create("separator", props{}))
	divider.pointer.Padding(homeGap-inset-1, scrollbarGutter, 0, 0)
	v.pack(v.body, top, divider)
	body := v.box("", false, 10, true)
	body.pointer.Padding(inset, 0, 0, 0)
	if !v.mobile && !v.compact {
		h.side = v.create("scroll", props{})
		h.side.pointer.Width(200).FillHeight()
		h.side.content.Padding(inset, 10, 0, 0).Gap(3)
		columns := v.box("", true, 18, true, h.side, v.create("separator", props{}), body)
		columns.pointer.AlignItems(ui.Stretch)
		v.pack(v.body, columns)
	} else {
		v.pack(v.body, body)
	}
	h.header = v.box("group-row home-source", true, 7, false)
	h.clear = v.button("清空搜索", "link icon-only compact-icon icon-close", false, false, func() {
		v.clearNodeSearch()
		u.changeNodeFilter(u.browser.filter)
	})
	h.clear.update = func() {
		h.clear.setVisible(u.field("search.draft").Text() != "" || u.field("search").Text() != "")
	}
	search := v.searchBox("search", "搜索节点", func() { u.changeNodeFilter(u.browser.filter) }, h.clear)
	search.setExpand(true)
	v.inputs["search"].setPlaceholder("搜索节点")
	if !v.mobile && !v.narrowHome {
		v.inputs["search"].setPlaceholder("搜索节点名称、地址或协议")
	}
	h.search = v.box("home-search", true, 9, false, search)
	if h.side != nil {
		pick := func(width float32, field *string) *widget {
			w := v.selectWidget("", nil, false, func(s string) { *field = s; u.changeNodeFilter(u.browser.filter) })
			w.pointer.Width(width)
			return w
		}
		h.region = pick(126, &u.browser.filter.region)
		h.protocol = pick(136, &u.browser.filter.protocol)
		h.order = pick(110, &u.browser.filter.order)
		v.pack(h.search, h.region, h.protocol, h.order)
	} else {
		h.filter = v.button("筛选", "icon-sliders", false, false, v.showNodeFilters)
		v.pack(h.search, h.filter)
	}
	h.summary = v.dataLabel("", "help wrap")
	fixed := v.box("scroll-gutter", false, 10, false, h.header, h.summary, h.search)
	if !v.mobile {
		name := v.label("节点名称", "help")
		name.setExpand(true)
		protocol := v.label("协议", "help")
		protocol.pointer.Width(protocolWidth)
		delay := v.button("延迟", "home-action icon-sort", false, false, func() {
			f := u.browser.filter
			if f.order == "delay" {
				f.order = ""
			} else {
				f.order = "delay"
			}
			u.changeNodeFilter(f)
		})
		delay.pointer.Width(90).Padding(0).Gap(4).Justify(ui.End)
		actions := v.box("", false, 0, false)
		actions.pointer.Width(76)
		v.pack(fixed, v.box("table-heading", true, 8, false, name, protocol, delay, actions))
	}
	v.nodeContainer = v.box("", false, 0, false)
	v.nodeScroll = v.create("scroll", props{classes: "scroll-gutter", expand: true})
	v.pack(v.nodeScroll, v.nodeContainer)
	v.nodeViewport = v.box("", false, 0, true, v.nodeScroll)
	v.pack(body, fixed, v.nodeViewport)
	v.renderNodes()
}

func (v *nativeView) refreshCurrentNode() {
	u, h := v.ui, v.homeList
	id := u.currentNodeID()
	if id != h.currentID {
		h.currentID = id
		h.currentGroup = ""
		for i := range u.state.Config.Nodes {
			n := &u.state.Config.Nodes[i]
			if n.ID == id && id != "" {
				h.currentGroup = localNodes + u.state.Config.NodeGroup(*n)
				name, _ := profile.SplitNodeFlag(n.Name)
				h.currentName.setText(name)
				h.current.setTooltip(v.translate("定位当前节点") + " · " + name)
				break
			}
		}
	}
	h.current.setVisible(h.currentGroup != "")
	if u.status.Connected && u.status.ActiveNode == id {
		h.state.setText("已连接")
		h.state.setClasses("help success inline-text")
	} else {
		h.state.setText("已选")
		h.state.setClasses("help inline-text")
	}
	delay, _ := u.nodeMeasurement(id)
	h.delay.setText(delay)
	h.delay.setVisible(delay != "")
}

func (v *nativeView) clearNodeSearch() {
	u := v.ui
	u.field("search").SetText("")
	u.field("search.draft").SetText("")
	v.inputs["search"].setValue("")
}

func (v *nativeView) resetNodes() {
	v.clearNodeSearch()
	v.ui.changeNodeFilter(nodeFilter{})
}

func (v *nativeView) renderNodes() {
	u, h := v.ui, v.homeList
	c, b := &u.state.Config, &u.browser
	cat := catalog(c)
	source := cat.source(b.source)
	if source.key == "" || source.key == localNodes && source.count == 0 {
		source = cat.source(localNodes + c.SelectedNodeGroup())
		if source.count == 0 {
			source = cat.source(allNodes)
			if len(c.Subscriptions) > 0 {
				source = cat.source(localNodes + c.Subscriptions[0].ID)
			}
		}
		if b.source != "" && source.key != b.source {
			b.filter = nodeFilter{}
			v.clearNodeSearch()
			b.jump = ""
			u.scrollTarget = &scrollPosition{}
		}
		b.source = source.key
	}
	if len(c.Nodes)+len(c.Subscriptions) == 0 {
		b.source = ""
	}
	for key := range b.saved {
		if cat.source(key).key == "" {
			delete(b.saved, key)
		}
	}
	nodes := cat.inSource(c, source.key)
	h.regions, h.protocols = cat.options(nodes)
	f := &b.filter
	if !slices.ContainsFunc(h.regions, func(o option) bool { return o.value == f.region }) {
		f.region = ""
	}
	if !slices.ContainsFunc(h.protocols, func(o option) bool { return o.value == f.protocol }) {
		f.protocol = ""
	}
	query := u.field("search").Text()
	nodes = cat.filter(nodes, *f, query)
	u.orderNodes(nodes)
	var sub profile.Subscription
	if source.subscription() {
		sub = c.Subscriptions[source.subIndex]
	}
	changed := h.source.key != source.key
	if changed || !slices.Equal(h.sources, cat.sources) {
		h.sources = cat.sources
		if h.side != nil {
			h.side.content.Children(v.sourceButtons("", false)...)
		}
	}
	if changed || h.sub != sub {
		h.sub = sub
		v.buildSourceHeader(source, sub)
	}
	h.source = source
	h.currentID, h.currentGroup = "", ""
	count := nodeCountText(len(nodes))
	if !v.compactRouting {
		count = fmt.Sprintf(v.translate("%s 个节点"), count)
	}
	h.total.update = func() {
		if u.testing && u.testSource == h.source.key && u.testTotal > 1 {
			h.total.setText(fmt.Sprintf("%d/%d", u.testTotal-len(u.testPending), u.testTotal))
			return
		}
		h.total.setText(count)
	}
	h.total.update()
	if h.side != nil {
		h.reset.setVisible(query != "" || *f != (nodeFilter{}))
		h.region.setOptions(h.regions, f.region)
		h.protocol.setOptions(h.protocols, f.protocol)
		h.order.setOptions(nodeOrders, f.order)
	} else {
		caption := "筛选"
		n := 0
		for _, s := range []string{f.order, f.protocol, f.region} {
			if s != "" {
				n++
			}
		}
		if n > 0 {
			caption = v.translate("筛选") + " " + strconv.Itoa(n)
		}
		h.filter.setText(caption)
	}
	entries := make([]mobileNodeEntry, len(nodes))
	for i, n := range nodes {
		group := cat.sources[cat.group(n)]
		entries[i] = mobileNodeEntry{node: n, local: group.key == localNodes, last: i == len(nodes)-1}
		if !strings.HasPrefix(source.key, localNodes) {
			entries[i].source = v.sourceTitle(group)
		}
	}
	if u.scrollTarget != nil {
		pos := *u.scrollTarget
		u.scrollTarget = nil
		defer func() { v.restoreNodeAnchor(entries, b.jump, pos); b.jump = "" }()
	} else if len(v.nodeEntries) != 0 {
		pos := v.scrollPosition()
		if pos != (scrollPosition{}) && pos.row >= 0 && pos.row < len(v.nodeEntries) {
			defer v.restoreNodeAnchor(entries, v.nodeEntries[pos.row].node.ID, pos)
		}
	}
	virtual := len(nodes) > 128
	if virtual != (v.mobileNodes != nil) {
		v.clear(v.nodeContainer)
		v.mobileNodes, v.mobileRows, v.nodeEntries = nil, nil, nil
		clear(v.delayLabels)
		if !virtual {
			v.nodeViewport.pointer.Children(v.nodeScroll.pointer)
		}
	}
	if virtual {
		v.buildMobileNodes(entries)
		return
	}
	if len(entries) > 0 && slices.EqualFunc(v.nodeEntries, entries, mobileNodeEntry.same) {
		for i := range entries {
			entries[i].row = v.nodeEntries[i].row
		}
		v.nodeEntries = entries
		return
	}
	v.clear(v.nodeContainer)
	clear(v.delayLabels)
	v.nodeEntries = entries
	if len(entries) == 0 {
		v.pack(v.nodeContainer, v.box("panel", true, 10, false, v.label("暂无匹配节点", "help"), v.spacer(), v.button("全部节点", "link icon-layers", false, false, func() { v.chooseSource(allNodes, false); v.resetNodes() })))
		return
	}
	panel := v.box("panel group", false, 0, false)
	v.pack(v.nodeContainer, panel)
	for i := range entries {
		e := &entries[i]
		e.row, v.delayLabels[e.node.ID] = v.homeNodeRow(*e, i == 0)
		if i > 0 {
			v.pack(panel, v.create("separator", props{}))
		}
		v.pack(panel, e.row)
	}
}

func (v *nativeView) restoreNodeAnchor(entries []mobileNodeEntry, id string, pos scrollPosition) {
	if id != "" {
		for i, e := range entries {
			if e.node.ID == id {
				pos.row = i
				break
			}
		}
	}
	v.restoreScroll(pos)
}

const protocolWidth = 122

func (v *nativeView) packNodeColumns(row *widget, e mobileNodeEntry, name string, status, check *widget) {
	n := e.node
	title := v.dataLabel(name, "node-name node-title wrap")
	line := v.box("", false, 2, true, title)
	if flag := v.countryEmoji(n.Flag); flag != nil {
		v.pack(row, flag)
	}
	sub := e.source
	if v.mobile {
		if sub != "" {
			sub = " · " + sub
		}
		sub = nodeDescription(*n) + sub
	}
	if sub != "" {
		v.pack(line, v.dataLabel(sub, "help wrap"))
	}
	v.pack(row, line, check)
	if !v.mobile {
		p := v.dataLabel(nodeDescription(*n), "help")
		p.pointer.Width(protocolWidth)
		v.pack(row, p)
	}
	v.pack(row, status)
}

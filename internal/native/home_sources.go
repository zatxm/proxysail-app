package native

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func (v *nativeView) sourceTitle(s nodeSource) string {
	if s.subscription() {
		return s.title
	}
	return v.translate(s.title)
}

func nodeCountText(n int) string {
	s := strconv.Itoa(n)
	// Profiles hold at most 100,000 nodes.
	if i := len(s) - 3; i > 0 {
		return s[:i] + "," + s[i:]
	}
	return s
}

// The narrow source rail has to leave room for the six-digit node count.
func shortSource(text string, units int) string {
	for i, r := range text {
		units--
		if r >= 0x2e80 {
			units--
		}
		if units < 0 {
			return text[:i] + "…"
		}
	}
	return text
}

func (v *nativeView) buildSourceHeader(s nodeSource, sub profile.Subscription) {
	u, h := v.ui, v.homeList
	bar := h.header
	v.clear(bar)
	name := v.sourceTitle(s)
	bar.text = name
	bar.pointer.Label(name)
	h.total = v.dataLabel("", "help inline-text")
	if h.side == nil {
		limit := 18
		if v.mobile {
			if s.subscription() {
				limit = 8
			}
			bar.pointer.Gap(3)
		}
		toggle := v.button(shortSource(name, limit), "home-action source-title icon-fold-down", false, false, v.showSources)
		toggle.raw = true
		toggle.setTooltip(name)
		toggle.pointer.Children(toggle.buttonCaption, toggle.activityIcon).Gap(4)
		if v.mobile && s.subscription() {
			toggle.buttonCaption.MaxWidth(94)
		}
		v.pack(bar, v.box("", true, 5, true, toggle, h.total))
	} else {
		title := v.dataLabel(shortSource(name, 16), "node-name")
		title.setTooltip(name)
		title.pointer.Bold().FontSize(title.font(18)).Clip().MaxWidth(214)
		h.reset = v.button("重置", "link icon-reset", false, false, v.resetNodes)
		v.pack(bar, title, h.total, h.reset, v.spacer())
	}
	group := strings.HasPrefix(s.key, localNodes)
	if group {
		auto := v.button("自动选择", "link icon-only icon-auto", false, false, func() { u.toggleAutoSelect(sub.ID) })
		base := auto.classes
		auto.update = func() {
			on := u.state.Config.Settings.AutoSelectEnabled(sub.ID)
			if auto.tooltip != "" && hasClass(auto.classes, "active") == on {
				return
			}
			if on {
				auto.setText("关闭自动选择")
				auto.setClasses(base + " active")
				auto.setTooltip("自动选择已开启，点击关闭")
			} else {
				auto.setText("自动选择")
				auto.setClasses(base)
				auto.setTooltip("自动选择已关闭，点击开启")
			}
		}
		auto.update()
		v.pack(bar, auto)
	}
	if sub.ID != "" {
		v.pack(bar, v.button("更新订阅", "link icon-only icon-refresh", true, false, func() {
			u.submitSubscription(sub.ID, false, func(r *profile.ImportReport) (int, error) { return u.backend.RefreshSubscription(sub.ID, r) })
		}))
	}
	more := v.moreButton(func() []menuEntry {
		var items []menuEntry
		if len(v.nodeEntries) != 0 {
			items = append(items,
				menuEntry{"延迟测试", u.testVisibleNodes},
				menuEntry{"批量操作", func() { u.popup = &popup{kind: "node-batch", title: "批量操作"}; u.notify() }},
			)
		}
		if !group {
			return items
		}
		if sub.ID == "" {
			return append(items, menuEntry{"删除节点", func() { u.confirm = &deletion{kind: "localnodes"}; u.notify() }})
		}
		return append(items, menuEntry{"修改", func() { u.editSubscription(sub) }}, menuEntry{"分享", func() { u.share("subscription", sub.ID, sub.Name) }}, menuEntry{"删除", func() { u.confirm = &deletion{kind: "subscription", id: sub.ID, name: sub.Name}; u.notify() }})
	})
	more.update = func() { more.setVisible(group || len(v.nodeEntries) != 0) }
	v.pack(bar, more)
	info := subscriptionSummary(sub, time.Now())
	h.summary.setText(info)
	h.summary.setVisible(info != "")
}

func (v *nativeView) sourceButtons(query string, modal bool) []*ui.Element {
	h, u := v.homeList, v.ui
	t := proxysailTheme(v.theme)
	var buttons []*ui.Element
	glyph := func(name string, color ui.Color) *ui.Element {
		w := &widget{view: v, icon: name, iconColor: color}
		return w.lineIcon(18)
	}
	section := false
	for _, s := range h.sources {
		if s.key == localNodes && s.count == 0 {
			continue
		}
		text := v.sourceTitle(s)
		if query != "" && !strings.Contains(strings.ToLower(text), query) {
			continue
		}
		if s.subscription() && !section {
			section = true
			header := ui.Row(ui.Text(v.translate("订阅")).Muted().FontSize(13).Grow(1)).Padding(6, 8, 2, 10).AlignItems(ui.Center)
			if !modal {
				header.Append(ui.Box(glyph("search", t.Muted)).Padding(6).Label(v.translate("搜索订阅")).Tooltip(v.translate("搜索订阅")).OnClick(v.showSources))
			}
			buttons = append(buttons, ui.Separator(), header)
		}
		selected := s.key == u.browser.source
		color := t.Muted
		caption := ui.Text(text)
		if s.subscription() && !modal {
			caption.SetText(shortSource(text, 9))
		}
		if modal {
			caption = ui.WrappedText(text)
		}
		caption.Grow(1).Width(1).Clip()
		if selected {
			color = t.Text
			caption.Bold()
		}
		count := setInlineText(ui.Text(""), nodeCountText(s.count)).Muted().FontSize(12)
		row := ui.Row(glyph(s.icon, color), caption, count).Gap(9).MinHeight(44).Padding(6, 10).Radius(8).AlignItems(ui.Center).FillWidth().Label(text).Clip()
		if selected {
			row.Background(t.Raised)
		}
		if !v.mobile {
			row.Tooltip(text)
		}
		row.OnClick(func() {
			if u.busy {
				return
			}
			if modal {
				v.doc.CloseDialog()
			}
			if v.homeList == h && s.key != u.browser.source {
				v.chooseSource(s.key, false)
				if v.tester != nil {
					v.flush()
				}
			}
		})
		buttons = append(buttons, row)
	}
	if len(buttons) == 0 {
		buttons = append(buttons, ui.Text(v.translate("暂无记录")).Muted().Padding(12))
	}
	return buttons
}

func (v *nativeView) showSources() {
	if v.ui.busy {
		return
	}
	input := ui.TextInput("").Placeholder(v.translate("搜索订阅"))
	list := ui.Column(v.sourceButtons("", true)...).Gap(3).Padding(0, 8, 0, 0)
	scroll := ui.ScrollView(list).Grow(1)
	input.OnSubmit(func() {
		list.Children(v.sourceButtons(strings.ToLower(strings.TrimSpace(input.Text())), true)...)
		blurFocus()
	})
	content := ui.Column(input, scroll).Gap(12).Grow(1)
	title := v.translate("切换来源")
	if v.mobile {
		v.doc.ShowDrawer(ui.Drawer(title, content).Height(640).Padding(28, 16, 12, 16))
	} else {
		v.doc.ShowSheet(ui.Sheet(title, content).Width(420))
	}
}

func (v *nativeView) showNodeFilters() {
	u, h := v.ui, v.homeList
	f := u.browser.filter
	apply := ui.PrimaryButton("", nil).Grow(1)
	cat := catalog(&u.state.Config)
	nodes := cat.inSource(&u.state.Config, u.browser.source)
	update := func() {
		n := len(cat.filter(nodes, f, u.field("search").Text()))
		apply.SetText(fmt.Sprintf(v.translate("查看 %s 个节点"), nodeCountText(n)))
	}
	update()
	set := func(next nodeFilter) {
		v.doc.CloseDialog()
		if !u.busy && v.homeList == h {
			u.changeNodeFilter(next)
			if v.tester != nil {
				v.flush()
			}
		}
	}
	apply.OnClick(func() { set(f) })
	reset := ui.Button(v.translate("重置"), func() { set(nodeFilter{}) })
	body := ui.Column().Gap(10).Padding(0, 6, 4, 0)
	section := func(label string, opts []option, value *string, cols int) {
		body.Append(ui.Text(v.translate(label)).Muted().FontSize(13))
		if len(opts) > 10 {
			labels := make([]string, len(opts))
			idx := 0
			for i, o := range opts {
				labels[i] = v.translate(o.label)
				if o.value == *value {
					idx = i
				}
			}
			body.Append(ui.Select(labels, idx).OnSelect(func(i int) { *value = opts[i].value; update() }))
			return
		}
		group := ui.Grid(cols).Gap(7)
		var buttons []*ui.Element
		for _, o := range opts {
			text := v.translate(o.label)
			button := ui.SidebarItem(text, func() {
				*value = o.value
				for i, b := range buttons {
					b.SetActive(opts[i].value == *value)
				}
				update()
			}).SetActive(o.value == *value).Height(39).FontSize(13)
			buttons = append(buttons, button)
			group.Append(button)
		}
		body.Append(group)
	}
	section("国家/地区", h.regions, &f.region, 2)
	section("协议", h.protocols, &f.protocol, 2)
	section("排序", nodeOrders, &f.order, 2)
	scroll := ui.ScrollView(body).Grow(1)
	v.doc.ShowDrawer(ui.Drawer(v.translate("筛选和排序"), scroll, reset, apply).Height(600).Padding(28, 16, 18, 16))
}

package native

import (
	"cmp"
	"slices"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func (u *UI) orderNodes(nodes []*profile.Node) {
	if u.browser.filter.order == "" && (u.browser.source == recentNodes || !slices.ContainsFunc(nodes, func(n *profile.Node) bool { return n.Favorite })) {
		return
	}
	slices.SortStableFunc(nodes, func(a, b *profile.Node) int {
		if u.browser.filter.order == "" && a.Favorite != b.Favorite {
			if a.Favorite {
				return -1
			}
			return 1
		}
		switch u.browser.filter.order {
		case "name":
			return cmp.Compare(a.Name, b.Name)
		case "region":
			return cmp.Compare(a.Flag, b.Flag)
		case "delay":
			x, y := u.nodeDelay(a.ID), u.nodeDelay(b.ID)
			if x <= 0 {
				x = 1 << 62
			}
			if y <= 0 {
				y = 1 << 62
			}
			return cmp.Compare(x, y)
		}
		return 0
	})
}
func (v *nativeView) batchNodes(box *widget) {
	u := v.ui
	nodes := u.matchingNodes(u.browser.source)
	u.orderNodes(nodes)
	chosen := map[string]bool{}
	list := ui.VirtualList(ui.VirtualListOptions{Count: len(nodes), Name: func(i int) string { return nodes[i].Name }}, func(i int) *ui.Element {
		n := nodes[i]
		name, _ := profile.SplitNodeFlag(n.Name)
		if n.Favorite {
			name = "★ " + name
		}
		return ui.Checkbox(name, chosen[n.ID]).Padding(0, 8).OnToggle(func(on bool) { chosen[n.ID] = on })
	}).Height(186)
	holder := v.box("option-group", false, 0, true)
	holder.pointer.Append(list)
	apply := func(action string) func() {
		return func() {
			var ids []string
			for id, on := range chosen {
				if on {
					ids = append(ids, id)
				}
			}
			if len(ids) == 0 {
				u.err = "请先选择节点"
				u.notify()
				return
			}
			run := func() { u.submit(func() error { return u.backend.ChangeNodes(ids, action) }, func() { u.popup = nil }) }
			if action == "delete" {
				u.openConfirmation(&deletion{kind: "node", prompt: "确定删除勾选的节点？", run: run})
				u.notify()
			} else {
				run()
			}
		}
	}
	v.pack(box, v.label("批量操作只针对勾选的节点。", "help wrap"), holder,
		v.box("", true, 6, false,
			v.button("收藏", "secondary no-icon", false, false, apply("favorite")),
			v.button("取消收藏", "secondary no-icon", false, false, apply("unfavorite")),
			v.spacer(), v.button("复制到本地", "link icon-only icon-copy", false, false, apply("copy")),
			v.button("删除", "link icon-only icon-delete", false, false, apply("delete"))))
}

package native

import (
	"reflect"
	"slices"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/profile"
)

type mobileNodeEntry struct {
	node        *profile.Node
	source      string
	last, local bool
	row         *widget
}

func (e mobileNodeEntry) same(other mobileNodeEntry) bool {
	return e.source == other.source && e.local == other.local && e.last == other.last && (e.node == other.node || reflect.DeepEqual(e.node, other.node))
}

type visibleNodeRow struct {
	row      *widget
	widgets  []*widget
	controls []control
}

// Keep the complete list searchable and scrollable while instantiating a
// handful of rows. A proxy subscription can contain thousands of nodes.
func (v *nativeView) buildMobileNodes(entries []mobileNodeEntry) {
	old := v.nodeEntries
	v.nodeEntries = entries
	if v.mobileNodes != nil {
		first := 0
		for first < min(len(old), len(entries)) && old[first].same(entries[first]) {
			first++
		}
		if first == len(old) && first == len(entries) {
			return
		}
		for i := range v.mobileRows {
			if i >= first {
				delete(v.mobileRows, i)
			}
		}
		v.mobileNodes.SetCount(len(entries), false).RefreshFrom(first)
		return
	}
	v.mobileRows = make(map[int]visibleNodeRow)
	v.mobileVisible = [2]int{-1, -1}
	height := float32(55)
	if v.mobile || entries[0].source != "" {
		height = listRowHeight + 1
	}
	v.mobileNodes = ui.VirtualList(ui.VirtualListOptions{
		Count: len(entries), EstimatedHeight: height,
		Name: func(i int) string {
			entry := v.nodeEntries[i]
			name, _ := profile.SplitNodeFlag(entry.node.Name)
			return name
		},
	}, func(i int) *ui.Element {
		entry := v.nodeEntries[i]
		var built visibleNodeRow
		controls := v.controls
		v.controls, v.buildingNode = nil, &built.widgets
		row, _ := v.homeNodeRow(entry, i == 0)
		row.pointer.OnClick(row.activate)
		built.row, built.controls = row, v.controls
		v.controls, v.buildingNode = controls, nil
		v.mobileRows[i] = built
		v.refreshMobileNodeRow(built)
		return nodeGroupSlice(row.pointer, i == 0, entry.last)
	})
	v.nodeViewport.pointer.Children(v.mobileNodes.Height(0).MinHeight(0).Grow(1))
}

// Virtual rows paint adjacent slices of one card. The top inset doubles as the divider.
func nodeGroupSlice(row *ui.Element, first, last bool) *ui.Element {
	var bottom float32
	if last {
		bottom = 1
	}
	frame := ui.Canvas(1, 1, func(p *ui.Painter) {
		r, t := p.Bounds(), p.Theme()
		p.Rect(r, t.Background)
		r.W -= scrollbarGutter
		// Extend the rounded ends past the clip where two rows meet.
		if !first {
			r.Y -= panelRadius
			r.H += panelRadius
		}
		if !last {
			r.H += panelRadius
		}
		p.RoundRect(r, panelRadius, t.Border)
		p.RoundRect(ui.Rect{X: r.X + 1, Y: r.Y + 1, W: r.W - 2, H: r.H - 2}, panelRadius-1, t.Surface)
		if !first {
			p.Rect(ui.Rect{W: r.W, H: 1}, t.Border)
		}
	}).Fill()
	return ui.Stack(frame, ui.Column(row).Padding(1, scrollbarGutter+1, bottom, 1).Fill())
}

func (v *nativeView) pruneMobileNodeRows() {
	if v.mobileNodes == nil {
		return
	}
	first, last := v.mobileNodes.Visible()
	visible := [2]int{first, last}
	if visible == v.mobileVisible {
		return
	}
	v.mobileVisible = visible
	for i := range v.mobileRows {
		if i < first-2 || i > last+2 {
			delete(v.mobileRows, i)
		}
	}
	if first >= 0 && v.window != nil {
		requestIdle()
	}
}

func (v *nativeView) containsWidget(w *widget) bool {
	if v.widgets[w.id] == w {
		return true
	}
	for _, row := range v.mobileRows {
		if slices.Contains(row.widgets, w) {
			return true
		}
	}
	return false
}

func (v *nativeView) refreshMobileNodeRow(row visibleNodeRow) {
	u := v.ui
	for _, w := range row.widgets {
		w.setLoading(u.busy && w.id == u.busyControl || u.testing && w.id == u.testControl)
		if w.update != nil && (!u.busy || w.classes == "node-measurement") {
			w.update()
		}
	}
	for _, c := range row.controls {
		c.widget.setEnabled(!u.busy && !c.disabled)
	}
}

func (v *nativeView) refreshMobileNodeRows() {
	if v.mobileNodes == nil {
		return
	}
	v.pruneMobileNodeRows()
	for _, row := range v.mobileRows {
		v.refreshMobileNodeRow(row)
	}
}

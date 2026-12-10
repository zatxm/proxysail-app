package native

import (
	"slices"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
)

type pagerHost struct {
	*ui.Tester
	nodes []fego.AccessNode
}

func (h *pagerHost) SetAccessibility(nodes []fego.AccessNode) { h.nodes = slices.Clone(nodes) }

// Click the actual Fego navigation button, including when the list ends off-screen.
func pageClicker(t *testing.T, v *nativeView) func(string) {
	t.Helper()
	tester := &ui.Tester{Document: v.doc, Width: 1160, Height: 800, Scale: 1}
	host := &pagerHost{Tester: tester}
	v.tester = tester
	v.doc.Mount(host)
	tester.Send(fego.Event{Kind: fego.Resize})
	return func(label string) {
		t.Helper()
		v.scroll.scrollPosition(1 << 20)
		tester.Step()
		for _, item := range host.nodes {
			if item.Label == label && !item.Disabled {
				p := item.Bounds.Min.Add(item.Bounds.Size().Div(2))
				tester.Click(float32(p.X), float32(p.Y))
				return
			}
		}
		t.Fatalf("no enabled page control %q", label)
	}
}

func TestPhonePaginationKeepsTwoRightAlignedRows(t *testing.T) {
	u := testUI(t)
	u.state.Config.Settings.Language = "en"
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	v.mobile = true
	selected := -1
	bar := v.pageBar(120, 2000, 79999, func(page int) { selected = page })
	tester := &ui.Tester{Document: ui.View(bar.pointer.FillWidth()), Width: 292, Height: 100, Scale: 1}
	host := &pagerHost{Tester: tester}
	tester.Document.Mount(host)
	defer tester.Close()
	tester.Send(fego.Event{Kind: fego.Resize})
	tester.Step()
	find := func(label string) fego.AccessNode {
		t.Helper()
		for _, node := range host.nodes {
			if node.Label == label {
				return node
			}
		}
		t.Fatalf("missing %q", label)
		return fego.AccessNode{}
	}
	first, last := find("First page"), find("Last page")
	field, total := find("Page number"), find("/ 2000 · 79999 records")
	if first.Bounds.Min.X < 0 || last.Bounds.Max.X != tester.Width || total.Bounds.Max.X != tester.Width ||
		field.Bounds.Min.Y <= last.Bounds.Min.Y || field.Bounds.Max.X > total.Bounds.Min.X {
		t.Fatalf("pagination must fit in two right-aligned rows: %v %v %v %v", first.Bounds, last.Bounds, field.Bounds, total.Bounds)
	}
	next := find("Next page").Bounds
	p := next.Min.Add(next.Size().Div(2))
	tester.Click(float32(p.X), float32(p.Y))
	if selected != 121 {
		t.Fatalf("Next page selected %d", selected)
	}
	p = field.Bounds.Min.Add(field.Bounds.Size().Div(2))
	tester.Click(float32(p.X), float32(p.Y))
	tester.Key("a", false, true)
	tester.Type("2001")
	tester.Key("Enter", false, false)
	if selected != 121 {
		t.Fatal("invalid page changed the selection")
	}
	tester.Key("a", false, true)
	tester.Type("1900")
	tester.Key("Enter", false, false)
	if selected != 1899 {
		t.Fatalf("jump selected %d", selected)
	}
}

func (w *widget) click() { w.dispatch("click", "") }
func (w *widget) edit(s string) {
	if w.readonly {
		return
	}
	if w.kind != "select" {
		w.setValue(s)
	}
	w.dispatch("change", s)
}
func (w *widget) hasFocus() bool { return w.view.tester != nil && w.view.tester.Editing }

// menuLabels lists a dropdown's current entries.
func (w *widget) menuLabels() []string {
	var labels []string
	for _, e := range w.menu() {
		labels = append(labels, e.label)
	}
	return labels
}

// choose runs a dropdown entry as a click on it would.
func (w *widget) choose(t *testing.T, label string) {
	t.Helper()
	if w.menu == nil {
		t.Fatalf("%q has no dropdown", w.text)
	}
	for _, e := range w.menu() {
		if e.label == label {
			w.runMenu(e.action)
			return
		}
	}
	t.Fatalf("dropdown lacks %q: %v", label, w.menuLabels())
}

// moreIn finds the “更多” dropdown inside the row or box labelled text.
func moreIn(v *nativeView, text string) *widget {
	for _, w := range v.widgets {
		if w.menu == nil {
			continue
		}
		for _, c := range v.widgets {
			if c.parent == w.parent && c != w && c.text == text {
				return w
			}
		}
		for p := w.parent; p != nil; p = p.parent {
			if p.text == text {
				return w
			}
		}
	}
	return nil
}

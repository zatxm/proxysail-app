package native

import (
	"fmt"
	"strconv"

	"github.com/zatxm/fego/v26/ui"
)

// Desktop lists index pages from zero; Fego numbers them from one. Pagers sit
// at the right edge of their list.
func (v *nativeView) pageBar(page, pages, total int, change func(int)) *widget {
	bar := v.box("page-bar", false, 0, false)
	bar.content.FillWidth()
	if v.mobile {
		v.phonePagination(bar, page+1, pages, total, change)
	} else {
		bar.content.Append(ui.PaginationWithTotal(page+1, pages, total, func(next int) { change(next - 1) }).Justify(ui.End))
	}
	v.controls = append(v.controls, control{widget: bar})
	return bar
}

func (v *nativeView) phonePagination(bar *widget, page, pages, total int, change func(int)) {
	goTo := func(next int) {
		if next >= 1 && next <= pages && next != page {
			change(next - 1)
		}
	}
	nav := ui.Row().FillWidth().Justify(ui.End).Gap(4)
	arrow := func(symbol, label string, to int, disabled bool) *ui.Element {
		return ui.Button(symbol, func() { goTo(to) }).Size(32, 34).Label(v.translate(label)).Disabled(disabled)
	}
	nav.Append(arrow("«", "第一页", 1, page == 1), arrow("‹", "上一页", page-1, page == 1))
	first := min(max(1, page-1), max(1, pages-2))
	for n := first; n <= min(pages, first+2); n++ {
		caption := strconv.Itoa(n)
		var button *ui.Element
		label := "第%d页"
		if n == page {
			button = ui.PrimaryButton(caption, nil)
			label = "当前第%d页"
		} else {
			button = ui.Button(caption, func() { goTo(n) })
		}
		button.Size(max(32, float32(len(caption))*8+10), 34).Label(fmt.Sprintf(v.translate(label), n))
		nav.Append(button)
	}
	nav.Append(arrow("›", "下一页", page+1, page == pages), arrow("»", "最后一页", pages, page == pages))

	current := strconv.Itoa(page)
	jump := ui.TextInput(current).Size(max(44, float32(len(strconv.Itoa(pages)))*8+16), 34).Label(v.translate("页码"))
	jump.OnSubmit(func() {
		next, err := strconv.Atoi(jump.Text())
		if err != nil || next < 1 || next > pages || next == page {
			jump.SetText(current)
			return
		}
		goTo(next)
	})
	counts := phonePageTotal(fmt.Sprintf(v.translate("/ %d · %d条"), pages, total))
	bar.content.Gap(6).Append(nav, ui.Row(jump, counts).FillWidth().Justify(ui.End).AlignItems(ui.Center).Gap(8))
}

func phonePageTotal(text string) *ui.Element { return setInlineText(ui.Text(""), text).Muted() }

func (v *nativeView) listRange(key string, total int) (int, int, *widget) {
	u := v.ui
	n, _ := strconv.Atoi(u.field("page." + key).Text())
	start, end, n := pageBounds(total, n)
	u.field("page." + key).SetText(strconv.Itoa(n))
	var pager *widget
	if total > pageSize {
		pager = v.pageBar(n, (total+pageSize-1)/pageSize, total, func(next int) {
			u.field("page." + key).SetText(strconv.Itoa(next))
			u.scrollTarget = &scrollPosition{}
			u.render()
		})
	}
	return start, end, pager
}

func (v *nativeView) listViewport(list *widget) {
	v.editorScroll = v.create("scroll", props{classes: "editor-scroll", expand: true})
	v.pack(v.editorScroll, list)
	v.pack(v.body, v.box("panel group list-frame scroll-frame", false, 0, true, v.editorScroll))
}

// Put the card inside the viewport so that short lists keep their natural height.
func (v *nativeView) fitListViewport(card *widget) {
	v.editorScroll = v.create("scroll", props{classes: "scroll-gutter", expand: true})
	v.pack(v.editorScroll, card)
	v.pack(v.body, v.editorScroll)
}

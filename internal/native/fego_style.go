package native

import (
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zatxm/fego/v26/ui"
)

const panelRadius = 12
const scrollCornerInset = 8
const scrollbarGutter = 10

func setInlineText(e *ui.Element, text string) *ui.Element {
	// Fego's logical-width measurement can be narrower than the hinted glyphs.
	return e.Padding(0, float32(utf8.RuneCountInString(text)+2), 0, 0).SetText(text)
}

// Phone screens use a smaller type scale; desktop sizes stay unchanged.
const mobileBaseFont = 13

func (w *widget) font(size float32) float32 {
	if !w.view.mobile {
		return size
	}
	switch {
	case size >= 24:
		return size - 4
	case size >= 18:
		return size - 3
	case size >= 15:
		return size - 1.5
	case size >= 13:
		return size - 1
	}
	return size - 0.5
}

// hasClass reports whether the space-separated classes contain name. It runs
// for every style check, so it avoids building temporary strings.
func hasClass(classes, name string) bool {
	if name == "" {
		return false
	}
	for {
		i := strings.Index(classes, name)
		if i < 0 {
			return false
		}
		end := i + len(name)
		if (i == 0 || classes[i-1] == ' ') && (end == len(classes) || classes[end] == ' ') {
			return true
		}
		classes = classes[i+1:]
	}
}

func usesLineButton(classes string) bool {
	return hasClass(classes, "nav-item") || hasClass(classes, "row-button") ||
		hasClass(classes, "icon-only") || hasClass(classes, "home-action") || hasClass(classes, "header-back")
}

// lineButton reports buttons drawn as a line icon plus caption. Switches keep
// their control; buttons without an icon stay plain text buttons.
func lineButton(classes string) bool {
	return !hasClass(classes, "switch") && (usesLineButton(classes) || buttonIcon(classes) != "")
}

func buttonIcon(classes string) string {
	for class := range strings.FieldsSeq(classes) {
		if icon, ok := strings.CutPrefix(class, "icon-"); ok && icon != "only" && icon != "" {
			return icon
		}
	}
	return ""
}

func (w *widget) style() {
	is := func(c string) bool { return hasClass(w.classes, c) }
	e := w.pointer
	t := proxysailTheme(w.view.theme)
	w.iconColor = t.Accent

	switch {
	case is("shell"):
		e.AlignItems(ui.Stretch).Background(t.Background)
	case is("stats-grid"):
		e.AlignItems(ui.Stretch)
	case is("sidebar"):
		e.Width(64).Padding(20, 10).Background(t.Sidebar).Radius(0)
	case is("bottom-navigation"):
		e.Height(58).Padding(7, 12).Justify(ui.SpaceBetween).Background(t.Sidebar).Radius(0)
	case is("main"):
		// Home places the list scrollbar inside the existing right margin.
		var gutter float32
		if is("home") {
			gutter = scrollbarGutter
		}
		if w.view.mobile {
			e.Padding(12, 14-gutter, 18, 14)
		} else {
			e.Padding(20, 32-gutter, 28, 30)
		}
	case is("header"):
		e.Padding(14, 32, 10, 30).MinHeight(62)
		if w.view.mobile {
			e.Padding(8, 14).Gap(4)
		}
	case is("nav-item"):
		w.iconColor = t.Text
		if is("active") {
			w.iconColor = t.Accent
		}
	case is("panel") || is("option-group") || is("dialog-surface"):
		padding, radius := float32(18), float32(panelRadius)
		if is("group") {
			padding = 1
		} else if is("option-group") {
			padding, radius = 14, 8
		}
		e.Background(t.Surface).Border(t.Border).Radius(radius).Padding(padding)
		if is("scroll-frame") {
			e.Padding(scrollCornerInset, 1)
		}
		if is("node-editor") {
			e.Padding(18, 6, 18, 18)
		}
	case is("scroll-gutter"):
		e.Padding(0, scrollbarGutter, 0, 0)
	case is("editor-content"):
		e.Padding(0, 14, 0, 0)
	case is("home-source"):
		e.MinHeight(38).FillWidth().Clip()
	case is("node-current"):
		e.Padding(6, 8).Radius(8).Clip()
		if w.view.mobile {
			e.Background(t.Surface)
		}
	case is("table-heading"):
		e.Padding(0, 16).Background(t.Sidebar).Radius(8).Clip()
	case is("group-row"):
		e.MinHeight(62).Padding(9, 16).Clip()
	case is("home-node-row"):
		if w.view.mobile {
			w.content.Padding(8, 8, 8, 12).Gap(5)
		} else {
			w.content.MinHeight(54).Padding(8, 16)
		}
		e.Refresh()
	case is("routing-file-row"):
		e.Refresh()
	case is("node-row"):
		e.MinHeight(listRowHeight).Padding(11, 16).Radius(0).Clip()
	case is("node-measurement"):
		// Phones give the empty delay column's space to the node name.
		if !w.view.mobile {
			e.Width(90).Justify(ui.End)
		}
	case w.kind == "icon" && w.icon == "unreachable":
		w.iconColor = t.Danger
	case is("search-field"):
		e.Height(43).AlignItems(ui.Center).Padding(6, 9, 0, 10).Radius(8)
	case is("share-link"):
		e.Height(38).Padding(0, 10).Radius(8).Background(t.Raised).Clip()
	case is("share-link-preview"):
		e.FontSize(w.font(13)).Clip()
	case is("alert-row"):
		e.Background(t.Raised).Radius(9).Padding(4, 12)
	case is("empty"):
		e.Padding(22, 18)
	}

	switch {
	case is("toolbar-title"):
		e.FontSize(w.font(21)).Bold()
	case is("connection-title"):
		e.FontSize(w.font(18)).Bold().TextColor(t.Text)
	case is("section-title"):
		e.FontSize(w.font(13)).TextColor(t.Muted)
	case is("log-error"):
		e.FontSize(w.font(12)).TextColor(t.Danger)
	case is("log-level"):
		color := t.Muted
		if is("level-error") || is("level-fatal") || is("level-panic") || is("level-dpanic") {
			color = t.Danger
		} else if is("level-warn") {
			color = t.Text
		} else if is("level-info") {
			color = t.Accent
		}
		e.FontSize(w.font(12)).Bold().TextColor(color)
	case is("log-message"):
		e.FontSize(w.font(13))
	case is("help") || is("subtitle") || is("field-label"):
		e.FontSize(w.font(12)).TextColor(t.Muted)
	case is("node-name"):
		e.FontSize(w.font(15))
	case is("stat-value"):
		e.FontSize(w.font(25)).Bold()
	case is("stat-traffic"):
		e.FontSize(w.font(16))
	case is("dialog-title"):
		e.FontSize(w.font(19)).Bold()
	}
	if w.kind == "label" {
		switch {
		case is("error"):
			e.TextColor(t.Danger)
		case is("success"):
			if darkColor(t.Background) {
				e.TextColor(ui.RGB(74, 222, 128))
			} else {
				e.TextColor(ui.RGB(21, 128, 61))
			}
		case is("feedback"):
			e.TextColor(t.Text)
		}
	}
	if is("compact") {
		e.Width(110)
	}
	if is("fit") && len(w.options) != 0 {
		e.Width(w.selectFitWidth())
	}
	if is("protocol-choice") {
		e.Width(228)
	}
	if is("switch") {
		e.Width(43).SetChecked(is("switch-on"))
	}
	if w.kind != "button" || is("nav-item") || is("switch") || is("backup-icon") || is("backup-back") || is("backup-dialog-action") {
		return
	}
	switch {
	case is("icon-only"):
		size := float32(34)
		if is("compact-icon") {
			size = 28
		} else if is("header-action") && w.view.mobile {
			size = 40
		} else if is("dialog-dismiss") && w.view.mobile {
			size = 44
		}
		e.Size(size, size).Justify(ui.Center).Background(ui.Color{})
		if is("header-action") {
			e.Width(32)
		}
		switch {
		case is("icon-auto") && is("active"):
			w.iconColor = ui.RGB(180, 93, 0)
			if darkColor(t.Background) {
				w.iconColor = ui.RGB(251, 191, 36)
			}
		case is("icon-star") || is("icon-auto"):
			w.iconColor = t.Muted
		case is("danger") || is("icon-delete"):
			w.iconColor = t.Danger
		}
		if !w.enabled && !w.loading && !is("rule-state") {
			w.iconColor = t.Muted
		}
	case lineButton(w.classes) && !usesLineButton(w.classes):
		// Former text buttons keep their filled or outlined look with a line icon.
		bg, border, fg := t.Surface, t.Border, t.Text
		switch {
		case is("primary"):
			bg, border, fg = t.Accent, t.Accent, t.AccentText
		case is("danger"):
			bg, border, fg = t.Danger, t.Danger, t.AccentText
		case is("link"):
			bg, border, fg = ui.Color{}, ui.Color{}, t.Accent
		case is("active"):
			bg, border, fg = t.Raised, t.Accent, t.Accent
		case is("secondary"):
			bg = t.Raised
		}
		if !w.enabled && !w.loading {
			fg = t.Muted
		}
		e.Height(38).Padding(0, 13).Radius(8).Background(bg).Border(border)
		if is("link") {
			e.Padding(0, 6)
		}
		if is("flush-left") {
			e.Padding(0)
		}
		w.iconColor = fg
		w.buttonCaption.FontSize(w.font(14)).Bold().TextColor(fg)
	case usesLineButton(w.classes):
		e.Height(38).Padding(0, 7).Radius(8)
		if is("row-button") {
			e.Height(50).Padding(0, 16)
			if is("wrap") {
				// Long titles take as many lines as they need.
				e.Height(0).MinHeight(44).Padding(6, 3)
			}
			w.iconColor = t.Muted
		}
		fg := t.Accent
		if is("primary") {
			e.Background(t.Accent).Padding(0, 10)
			fg = t.AccentText
			w.iconColor = fg
		}
		if is("row-button") {
			fg = t.Text
		}
		if !w.enabled && !w.loading {
			fg, w.iconColor = t.Muted, t.Muted
		}
		w.buttonCaption.FontSize(w.font(14)).TextColor(fg)
		if is("source-title") {
			e.Padding(0)
			w.buttonCaption.Bold().FontSize(w.font(17))
		}
		if w.buttonValue != nil {
			w.buttonValue.FontSize(w.font(13)).TextColor(t.Muted)
		}
	case is("backup-tab"):
		bg, border, fg := t.Surface, t.Border, t.Text
		if is("active") {
			bg, border, fg = t.Raised, t.Accent, t.Accent
		}
		e.Radius(8).Background(bg).Border(border).TextColor(fg)
	default:
		e.Radius(8)
		if is("primary") {
			e.Background(t.Accent).TextColor(t.AccentText)
		}
		if is("danger") {
			e.Background(t.Danger).TextColor(t.AccentText)
		}
		if is("secondary") {
			e.Background(t.Raised)
		}
		if is("active") {
			e.Background(t.Raised).Border(t.Accent).TextColor(t.Accent)
		}
	}
}

const listRowHeight = 64

// selectFitWidth fits a select to its longest option plus the chevron.
func (w *widget) selectFitWidth() float32 {
	font := proxysailTheme(w.view.theme).FontSize
	if w.view.mobile {
		font = mobileBaseFont
	}
	var widest float32
	for _, o := range w.options {
		var width float32
		for _, r := range w.view.translate(o.label) {
			if r >= 0x2e80 {
				width += font
			} else {
				width += font * .62
			}
		}
		widest = max(widest, width)
	}
	return widest + 50
}

func (w *widget) selectedRowColor() ui.Color {
	return proxysailTheme(w.view.theme).Raised
}

func (w *widget) paintRowSelection(p *ui.Painter) {
	if !hasClass(w.classes, "node-selected") {
		return
	}
	bounds := p.Bounds()
	first := hasClass(w.classes, "routing-file-first") || hasClass(w.classes, "home-node-first")
	last := hasClass(w.classes, "routing-file-last") || hasClass(w.classes, "home-node-last")
	fill := w.selectedRowColor()
	if !first && !last {
		p.Rect(bounds, fill)
		return
	}
	// Match the inside of the frame. Corners beyond the canvas clip stay square.
	const radius = panelRadius - 1
	if !first {
		bounds.Y -= radius
		bounds.H += radius
	}
	if !last {
		bounds.H += radius
	}
	p.RoundRect(bounds, radius, fill)
}

func (w *widget) paintNavigation(p *ui.Painter) {
	b, theme := p.Bounds(), p.Theme()
	p.Rect(b, theme.Sidebar)
	if hasClass(w.classes, "active") {
		p.RoundRect(b, 10, theme.Raised)
	} else if w.content.ContainsFocus() {
		p.Line(15, 39, 29, 39, 2, theme.Accent)
	}
	if w.icon == "home" {
		p.Image(homeLogo, ui.Rect{X: 8, Y: 8, W: 28, H: 28})
	} else {
		w.paintLineIcon(p, w.icon)
	}
}

func (w *widget) lineIcon(size float32) *ui.Element {
	return ui.Canvas(size, size, func(p *ui.Painter) {
		icon := w.icon
		if w.loading {
			icon = "activity"
		}
		w.paintLineIcon(p, icon)
	})
}

func (w *widget) paintLineIcon(p *ui.Painter, icon string) {
	b := p.Bounds()
	x, y := b.W/2, b.H/2
	c := w.iconColor
	line := func(x1, y1, x2, y2 float32) { p.Line(x+x1, y+y1, x+x2, y+y2, 1.25, c) }
	path := func(points ...[2]float32) {
		for i := 1; i < len(points); i++ {
			a, b := points[i-1], points[i]
			line(a[0], a[1], b[0], b[1])
		}
	}
	pair := func(x, y float32) [2]float32 { return [2]float32{x, y} }
	arc := func(cx, cy, r, start, end float32) {
		ax, ay := cx+r*float32(math.Cos(float64(start))), cy+r*float32(math.Sin(float64(start)))
		for i := 1; i <= 20; i++ {
			a := start + (end-start)*float32(i)/20
			bx, by := cx+r*float32(math.Cos(float64(a))), cy+r*float32(math.Sin(float64(a)))
			line(ax, ay, bx, by)
			ax, ay = bx, by
		}
	}
	ring := func(cx, cy, r float32) { arc(cx, cy, r, 0, 2*math.Pi) }
	switch icon {
	case "star", "starred":
		var star ui.Path
		for i := range 10 {
			a := float64(i)*math.Pi/5 - math.Pi/2
			r := float32(8)
			if i%2 == 1 {
				r = 4.2
			}
			px, py := x+r*float32(math.Cos(a)), y+r*float32(math.Sin(a))
			if i == 0 {
				star.MoveTo(px, py)
			} else {
				star.LineTo(px, py)
			}
		}
		star.Close()
		if icon == "starred" {
			c = ui.RGB(228, 155, 32)
			p.FillPath(&star, c)
		}
		p.StrokePath(&star, 1.25, c)
	case "sort":
		path(pair(-7, -3), pair(-4, -6), pair(-1, -3))
		line(-4, -6, -4, 6)
		path(pair(7, 3), pair(4, 6), pair(1, 3))
		line(4, 6, 4, -6)
	case "locate":
		ring(0, 0, 6)
		ring(0, 0, 2)
		for _, d := range []float32{-1, 1} {
			line(0, 5*d, 0, 8*d)
			line(5*d, 0, 8*d, 0)
		}
	case "activity":
		start := float32(time.Now().UnixMilli()%780) * (2 * math.Pi / 780)
		arc(0, 0, 6, start, start+1.5*math.Pi)
	case "data":
		line(-8, 7, 8, 7)
		path(pair(-6, 7), pair(-6, 0), pair(-3, 0), pair(-3, 7))
		path(pair(-1.5, 7), pair(-1.5, -7), pair(1.5, -7), pair(1.5, 7))
		path(pair(3, 7), pair(3, -3), pair(6, -3), pair(6, 7))
	case "test":
		path(pair(-8, 0), pair(-4, 0), pair(-2, -6), pair(1, 7), pair(4, -2), pair(6, 0), pair(8, 0))
	case "sliders":
		for _, track := range []struct{ y, knob float32 }{{-5, -3}, {0, 2}, {5, -1}} {
			line(-7, track.y, track.knob-2, track.y)
			ring(track.knob, track.y, 2)
			line(track.knob+2, track.y, 7, track.y)
		}
	case "globe":
		ring(0, 0, 7.5)
		line(-7.5, 0, 7.5, 0)
		var meridian ui.Path
		meridian.MoveTo(x, y-7.5)
		meridian.CubicTo(x-5, y-5, x-5, y+5, x, y+7.5)
		meridian.CubicTo(x+5, y+5, x+5, y-5, x, y-7.5)
		p.StrokePath(&meridian, 1.25, c)
	case "more":
		for _, dx := range []float32{-6, 0, 6} {
			p.Circle(x+dx, y, 1.5, c)
		}
	case "leak":
		var drop ui.Path
		drop.MoveTo(x, y-8)
		drop.CubicTo(x+2, y-4, x+6, y-1, x+6, y+2.5)
		drop.CubicTo(x+6, y+6, x+3.3, y+8, x, y+8)
		drop.CubicTo(x-3.3, y+8, x-6, y+6, x-6, y+2.5)
		drop.CubicTo(x-6, y-1, x-2, y-4, x, y-8)
		drop.Close()
		p.StrokePath(&drop, 1.25, c)
		arc(0, 2.5, 3.2, 0.3, 1.3)
	case "window", "browser":
		path(pair(-8, -6), pair(8, -6), pair(8, 6), pair(-8, 6), pair(-8, -6))
		line(-8, -3, 8, -3)
		p.Circle(x-6, y-4.5, 0.7, c)
		p.Circle(x-4, y-4.5, 0.7, c)
		if icon == "browser" {
			ring(0, 1.5, 2.6)
			line(1.9, 3.4, 4, 5.4)
		}
	case "login":
		path(pair(1, -7), pair(7, -7), pair(7, 7), pair(1, 7))
		line(-8, 0, 2, 0)
		path(pair(-2, -4), pair(2, 0), pair(-2, 4))
	case "tray":
		path(pair(-7, 2), pair(-7, 6), pair(7, 6), pair(7, 2))
		line(0, -7, 0, 2)
		path(pair(-4, -2), pair(0, 2), pair(4, -2))
	case "power":
		arc(0, 0.5, 6.5, -math.Pi/3, 4*math.Pi/3)
		line(0, -8, 0, 0)
	case "rss":
		p.Circle(x-5.5, y+5.5, 1.5, c)
		arc(-7, 7, 8, -math.Pi/2, 0)
		arc(-7, 7, 14, -math.Pi/2, 0)
	case "sun", "settings":
		if icon == "sun" {
			ring(0, 0, 3.6)
		} else {
			ring(0, 0, 5)
			ring(0, 0, 2)
		}
		for i := 0; i < 8; i++ {
			a := float64(i) * math.Pi / 4
			s, c := math.Sincos(a)
			line(6*float32(c), 6*float32(s), 8*float32(c), 8*float32(s))
		}
	case "auto":
		// A lightning bolt: switch to the fastest server automatically.
		var bolt ui.Path
		bolt.MoveTo(x+1.5, y-8)
		bolt.LineTo(x-5, y+1)
		bolt.LineTo(x-0.5, y+1)
		bolt.LineTo(x-1.5, y+8)
		bolt.LineTo(x+5, y-1)
		bolt.LineTo(x+0.5, y-1)
		bolt.Close()
		if hasClass(w.classes, "active") {
			p.FillPath(&bolt, c)
		}
		p.StrokePath(&bolt, 1.25, c)
	case "speed":
		arc(0, 2, 7, math.Pi, 2*math.Pi)
		path(pair(-7, 2), pair(-7, 5), pair(7, 5), pair(7, 2))
		line(0, 2, 4, -2)
	case "search":
		ring(-2, -2, 5)
		line(2, 2, 7, 7)
	case "info":
		ring(0, 0, 7)
		line(0, -1, 0, 4)
		p.Circle(x, y-4, 0.8, c)
	case "unreachable":
		ring(0, 0, 7)
		line(-2.5, -2.5, 2.5, 2.5)
		line(-2.5, 2.5, 2.5, -2.5)
	case "delete":
		line(-7, -4, 7, -4)
		path(pair(-5, -4), pair(-4, 7), pair(4, 7), pair(5, -4))
		path(pair(-3, -4), pair(-3, -7), pair(3, -7), pair(3, -4))
		line(-1.5, -1, -1.5, 4)
		line(1.5, -1, 1.5, 4)
	case "add":
		line(0, -6, 0, 6)
		line(-6, 0, 6, 0)
	case "check":
		path(pair(-6, 0), pair(-2, 4), pair(7, -5))
	case "reset":
		arc(0, 0, 6.3, -math.Pi+.28, math.Pi-.6)
		path(pair(-6.4, -6), pair(-6.4, -1.5), pair(-2, -1.5))
	case "refresh":
		arc(0, 0, 6.3, -math.Pi+.18, -.35)
		arc(0, 0, 6.3, .18, math.Pi-.35)
		path(pair(6, -6.5), pair(6, -2.2), pair(1.7, -2.2))
		path(pair(-6, 6.5), pair(-6, 2.2), pair(-1.7, 2.2))
	case "share":
		line(-4, -1.5, 3.5, -5.5)
		line(-4, 1.5, 3.5, 5.5)
		ring(-6, 0, 2.2)
		ring(6, -6, 2.2)
		ring(6, 6, 2.2)
	case "code":
		path(pair(-4, -4), pair(-8, 0), pair(-4, 4))
		path(pair(4, -4), pair(8, 0), pair(4, 4))
		line(2, -7, -2, 7)
	case "file-search":
		path(pair(-2, 7), pair(-7, 7), pair(-7, -7), pair(2, -7), pair(6, -3), pair(6, -1))
		path(pair(2, -7), pair(2, -3), pair(6, -3))
		ring(1.5, 2, 3.5)
		line(4, 4.5, 7, 7.5)
	case "up", "down":
		dir := float32(1)
		if icon == "up" {
			dir = -1
		}
		line(0, -6*dir, 0, 6*dir)
		path(pair(-4.5, 1.5*dir), pair(0, 6*dir), pair(4.5, 1.5*dir))
	case "back":
		path(pair(-1, -5), pair(-6, 0), pair(-1, 5))
		line(-6, 0, 6, 0)
	case "fold-down":
		path(pair(-4, -2), pair(0, 2), pair(4, -2))
	case "chevron":
		path(pair(-2, -4), pair(2, 0), pair(-2, 4))
	case "close":
		line(-5, -5, 5, 5)
		line(-5, 5, 5, -5)
	case "clock":
		ring(0, 0, 7)
		path(pair(0, -4), pair(0, 0), pair(3, 2))
	case "edit":
		path(pair(-6, 2), pair(3, -7), pair(7, -3), pair(-2, 6), pair(-7, 7), pair(-6, 2))
		line(1, -5, 5, -1)
	case "copy":
		path(pair(-3, -3), pair(7, -3), pair(7, 7), pair(-3, 7), pair(-3, -3))
		path(pair(4, -5), pair(4, -7), pair(-7, -7), pair(-7, 4), pair(-5, 4))
	case "folder":
		path(pair(-7, -6), pair(-1, -6), pair(1, -3), pair(8, -3), pair(6, 7), pair(-7, 7), pair(-7, -6))
	case "scan":
		for _, i := range []float32{-1, 1} {
			for _, j := range []float32{-1, 1} {
				path(pair(4*i, 8*j), pair(8*i, 8*j), pair(8*i, 4*j))
			}
		}
		line(-6, 0, 6, 0)
	case "monitor":
		path(pair(-8, -6), pair(8, -6), pair(8, 4), pair(-8, 4), pair(-8, -6))
		line(0, 4, 0, 7)
		line(-4, 7, 4, 7)
	case "network-sharing":
		path(pair(-4, -8), pair(4, -8), pair(4, -3), pair(-4, -3), pair(-4, -8))
		line(0, -3, 0, 0)
		path(pair(-5, 3), pair(-5, 0), pair(5, 0), pair(5, 3))
		for _, cx := range []float32{-5, 5} {
			path(pair(cx-3, 3), pair(cx+3, 3), pair(cx+3, 8), pair(cx-3, 8), pair(cx-3, 3))
		}
	case "language":
		path(pair(-8, -7), pair(4, -7), pair(4, 2), pair(-3, 2), pair(-7, 5), pair(-7, 2), pair(-8, 2), pair(-8, -7))
		path(pair(-6, 0), pair(-2, -5), pair(2, 0))
		line(-4, -1.5, 0, -1.5)
		path(pair(6, -3), pair(8, -3), pair(8, 7), pair(5, 7), pair(3, 5), pair(1, 5))
	case "shield":
		path(pair(0, -8), pair(7, -5), pair(6, 2), pair(4, 5), pair(0, 8), pair(-4, 5), pair(-6, 2), pair(-7, -5), pair(0, -8))
		path(pair(-3, 0), pair(-1, 2), pair(3, -2))
	case "pie":
		arc(0, 0, 7, 0, 1.5*math.Pi)
		path(pair(0, -7), pair(0, 0), pair(7, 0))
	case "route":
		ring(0, 0, 7)
		path(pair(-3, 3), pair(-1, -1), pair(4, -4), pair(1, 1), pair(-3, 3))
	case "server":
		path(pair(-7, -7), pair(7, -7), pair(7, -1), pair(-7, -1), pair(-7, -7))
		path(pair(-7, 1), pair(7, 1), pair(7, 7), pair(-7, 7), pair(-7, 1))
		p.Circle(x-4, y-4, 0.9, c)
		p.Circle(x-4, y+4, 0.9, c)
	case "layers":
		path(pair(0, -7), pair(8, -3), pair(0, 1), pair(-8, -3), pair(0, -7))
		path(pair(-8, 1), pair(0, 5), pair(8, 1))
	case "ethernet":
		path(pair(-8, -6), pair(8, -6), pair(8, 3), pair(4, 3), pair(4, 7), pair(-4, 7), pair(-4, 3), pair(-8, 3), pair(-8, -6))
		for _, pin := range []float32{-4, 0, 4} {
			line(pin, -6, pin, -2)
		}
	case "tcp":
		line(-7, -3, 7, -3)
		path(pair(4, -6), pair(7, -3), pair(4, 0))
		line(-7, 3, 7, 3)
		path(pair(-4, 0), pair(-7, 3), pair(-4, 6))
	case "udp":
		for _, dx := range []float32{-7, -2, 3} {
			line(dx, -3, dx+3, -3)
			line(dx+1, 3, dx+4, 3)
		}
		path(pair(4, -6), pair(7, -3), pair(4, 0))
		path(pair(-4, 0), pair(-7, 3), pair(-4, 6))
	case "moon":
		var moon ui.Path
		moon.MoveTo(x+2, y-7)
		moon.CubicTo(x-2, y-8, x-7, y-5, x-7, y)
		moon.CubicTo(x-7, y+7, x+2, y+10, x+7, y+3)
		moon.CubicTo(x+1, y+4, x-3, y-3, x+2, y-7)
		moon.Close()
		p.StrokePath(&moon, 1.25, c)
	case "logs":
		path(pair(-6, -7), pair(6, -7), pair(6, 7), pair(-6, 7), pair(-6, -7))
		line(-3, -3, 3, -3)
		line(-3, 0, 3, 0)
		line(-3, 3, 1, 3)
	}
}

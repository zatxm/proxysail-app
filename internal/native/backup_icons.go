package native

import (
	"math"
	"sync"

	"github.com/zatxm/fego/v26/ui"
)

// The backup glyphs use the artwork and stroke rendering from SshSail's icons.go.
var backupIconPaths = sync.Pool{New: func() any { return new(ui.Path) }}

func backupGlyph(name string) *ui.Element {
	const size, scale = 20, 1
	return ui.Canvas(size, size, func(p *ui.Painter) {
		theme := p.Theme()
		tone := func(c ui.Color) ui.Color {
			if p.Disabled() {
				c.A = 80
			}
			return c
		}
		ink := tone(theme.Muted)
		// Strokes share one path so joins and arcs are rasterized as a whole.
		stroke := backupIconPaths.Get().(*ui.Path)
		stroke.Reset()
		strokeWidth := float32(1.6)
		defer func() {
			p.StrokePath(stroke, strokeWidth*scale, ink)
			backupIconPaths.Put(stroke)
		}()
		line := func(x, y, X, Y float32) {
			stroke.MoveTo(x*scale, y*scale)
			stroke.LineTo(X*scale, Y*scale)
		}
		to := func(x, y float32) { stroke.LineTo(x*scale, y*scale) }
		circle := func(x, y, r float32, c ui.Color) { p.Circle(x*scale, y*scale, r*scale, c) }
		path := func(pts ...float32) {
			n := len(pts)
			closed := n >= 6 && pts[0] == pts[n-2] && pts[1] == pts[n-1]
			if closed {
				n -= 2
			}
			stroke.MoveTo(pts[0]*scale, pts[1]*scale)
			for i := 2; i+1 < n; i += 2 {
				stroke.LineTo(pts[i]*scale, pts[i+1]*scale)
			}
			if closed {
				stroke.Close()
			}
		}
		// arcTo continues the current contour with a line to the arc start;
		// arc starts a new one. Angles are degrees clockwise from +X, as on screen.
		arcPath := func(cx, cy, r, from, until float32, join bool) {
			a := float64(from) * math.Pi / 180
			end := float64(until) * math.Pi / 180
			at := func(t float64) (float32, float32) {
				return (cx + r*float32(math.Cos(t))) * scale, (cy + r*float32(math.Sin(t))) * scale
			}
			x, y := at(a)
			if join {
				stroke.LineTo(x, y)
			} else {
				stroke.MoveTo(x, y)
			}
			steps := int(math.Ceil(math.Abs(end-a) / (math.Pi / 2)))
			step := (end - a) / float64(max(steps, 1))
			k := float32(4.0/3*math.Tan(step/4)) * r * scale
			for range steps {
				b := a + step
				x0, y0 := at(a)
				x1, y1 := at(b)
				sa, ca := math.Sincos(a)
				sb, cb := math.Sincos(b)
				stroke.CubicTo(x0-k*float32(sa), y0+k*float32(ca), x1+k*float32(sb), y1-k*float32(cb), x1, y1)
				a = b
			}
		}
		arc := func(cx, cy, r, from, to float32) { arcPath(cx, cy, r, from, to, false) }
		switch name {
		case "cloud-download", "cloud-upload":
			path(5, 13, 3.5, 12.6, 2.2, 11.4, 1.8, 9.5, 2.4, 7.6, 4, 6.4, 5.8, 6.1,
				6.8, 4.1, 8.5, 2.8, 10.8, 2.5, 13, 3.2, 14.8, 5.1, 15.2, 6.8,
				17, 7.2, 18.3, 8.5, 18.6, 10.1, 18.1, 11.7, 16.8, 12.9)
			switch name {
			case "cloud-upload":
				line(10, 8.5, 10, 17)
				path(6.6, 11.9, 10, 8.5, 13.4, 11.9)
			default:
				line(10, 8.5, 10, 17)
				path(6.6, 13.6, 10, 17, 13.4, 13.6)
			}
		case "sync":
			path(3, 7, 15.5, 7, 12, 3.5)
			path(17, 13, 4.5, 13, 8, 16.5)
		case "restore-backup":
			path(2.5, 3.5, 2.5, 8.5, 7.3, 8.5)
			arc(10.2, 10.1, 7.5, 195, 495)
			path(10.2, 6.2, 10.2, 10.1, 13.3, 12)
		case "eye-off":
			path(3, 3, 17, 17)
			path(7.6, 4.8, 10, 4.3, 13.7, 5.3, 16.5, 7.5, 18.5, 10, 16.4, 12.6)
			path(13.3, 15, 10, 15.7, 6.3, 14.7, 3.5, 12.5, 1.5, 10, 4.6, 6.6)
			path(7.4, 9.4, 7.6, 11.2, 8.8, 12.4, 10.6, 12.6)
		case "export":
			path(3, 9, 3, 17, 17, 17, 17, 9)
			line(10, 12, 10, 2)
			path(6, 6, 10, 2, 14, 6)
		case "open":
			path(10, 3, 17, 3, 17, 10)
			line(17, 3, 9, 11)
			path(7, 5, 3, 5, 3, 17, 15, 17, 15, 13)
		case "file-add":
			path(3, 2, 10, 2, 14, 6, 14, 9)
			path(10, 2, 10, 6, 14, 6)
			path(3, 2, 3, 17, 9, 17)
			line(14, 10, 14, 18)
			line(10, 14, 18, 14)
		case "save":
			path(3, 3, 14, 3, 17, 6, 17, 17, 3, 17, 3, 3)
			path(6, 3, 6, 8, 13, 8, 13, 3)
			path(6, 17, 6, 12, 14, 12, 14, 17)
		case "refresh":
			arc(10, 10, 7, 25, 315)
			to(17, 8)
			path(17, 3.5, 17, 8, 12.5, 8)
		case "port":
			path(2.5, 4, 17.5, 4, 17.5, 13, 14, 13, 14, 16.5, 6, 16.5, 6, 13, 2.5, 13, 2.5, 4)
			for _, x := range []float32{6, 10, 14} {
				line(x, 5, x, 8)
			}
		case "info":
			arc(10, 10, 8, 0, 360)
			circle(10, 6.5, 1, ink)
			line(10, 9, 10, 14)
		case "file-link":
			path(8, 12, 6, 14, 4, 14, 2, 12, 2, 10, 6, 6, 8, 6)
			path(12, 8, 14, 6, 16, 6, 18, 8, 18, 10, 14, 14, 12, 14)
			line(7, 13, 13, 7)
		case "folder-open":
			path(2, 16, 2, 4, 8, 4, 10, 6, 16, 6, 16, 9)
			path(2, 16, 5, 9, 18.5, 9, 15.5, 16, 2, 16)
		case "folder":
			path(2, 16, 2, 5, 8, 5, 10, 7, 18, 7, 18, 16, 2, 16)
		case "close":
			strokeWidth = 1.12
			line(7.2, 7.2, 12.8, 12.8)
			line(12.8, 7.2, 7.2, 12.8)
		case "eye":
			stroke.MoveTo(1.5*scale, 10*scale)
			stroke.CubicTo(4*scale, 5.6*scale, 7*scale, 4*scale, 10*scale, 4*scale)
			stroke.CubicTo(13*scale, 4*scale, 16*scale, 5.6*scale, 18.5*scale, 10*scale)
			stroke.CubicTo(16*scale, 14.4*scale, 13*scale, 16*scale, 10*scale, 16*scale)
			stroke.CubicTo(7*scale, 16*scale, 4*scale, 14.4*scale, 1.5*scale, 10*scale)
			stroke.Close()
			circle(10, 10, 2.6, ink)
		case "more":
			for _, x := range []float32{4, 10, 16} {
				circle(x, 10, 1.5, ink)
			}
		case "back":
			path(10, 4, 4, 10, 10, 16)
			line(4, 10, 17, 10)
		case "plus":
			line(4, 10, 16, 10)
			line(10, 4, 10, 16)
		case "edit":
			path(4, 13, 13, 4, 16, 7, 7, 16, 3, 17, 4, 13)
			line(11, 6, 14, 9)

		}
	})
}

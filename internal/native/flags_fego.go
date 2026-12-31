package native

import (
	_ "embed"
	"image"
	"image/png"
	"strings"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/profile"
	"golang.org/x/image/draw"
)

// Each regional pair points directly to its original color glyph in the font.
//
//go:generate python3 ../../scripts/generate-flags.py
//go:embed flag-emoji.ttf
var flagFont string

type flagRenderer struct {
	pixels int
	glyphs map[string]image.Image
}

func (r *flagRenderer) glyph(emoji string, pixels int) image.Image {
	if r.pixels != pixels {
		r.pixels = pixels
		r.glyphs = make(map[string]image.Image)
	}
	if glyph, ok := r.glyphs[emoji]; ok {
		return glyph
	}
	span, ok := flagOffsets[emoji]
	if !ok {
		return nil
	}
	src, err := png.Decode(strings.NewReader(flagFont[span[0]:span[1]]))
	if err != nil {
		return nil
	}
	// Rasterize once at display resolution. Reuse the glyph across all visible rows.
	bounds := src.Bounds()
	height := (pixels*bounds.Dy() + bounds.Dx()/2) / bounds.Dx()
	dst := image.NewRGBA(image.Rect(0, 0, pixels, height))
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, bounds, draw.Src, nil)
	r.glyphs[emoji] = dst
	return dst
}

// Keep names distinguishable in text-only controls without requiring an emoji font.
func plainNodeName(name string) string {
	label, code := profile.SplitNodeFlag(name)
	if code == "" || label == strings.ToUpper(code) {
		return label
	}
	return "[" + strings.ToUpper(code) + "] " + label
}

func (v *nativeView) countryEmoji(emoji string) *widget {
	code := profile.NodeFlagCountry(emoji)
	if code == "" {
		return nil
	}
	w := v.box("country-flag", false, 0, false)
	w.pointer.Children(v.flagCanvas(profile.CountryFlag(code), 22))
	w.setTooltip(strings.ToUpper(code))
	return w
}

func (v *nativeView) flagCanvas(emoji string, size float32) *ui.Element {
	return ui.Canvas(size, size, func(p *ui.Painter) {
		pixels := min(96, max(1, int(size*v.displayScale()+0.5)))
		if glyph := v.flags.glyph(emoji, pixels); glyph != nil {
			rect := p.Bounds()
			rect.H = rect.W * float32(glyph.Bounds().Dy()) / float32(pixels)
			rect.Y = (size - rect.H) / 2
			p.Image(glyph, rect)
		}
	}).Label(emoji)
}

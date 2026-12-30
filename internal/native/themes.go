package native

import (
	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/appearance"
)

var themeOptions, themeColors = buildThemes()

func buildThemes() ([]option, map[string]ui.Theme) {
	options := make([]option, 0, len(appearance.Presets))
	colors := make(map[string]ui.Theme, len(appearance.Presets))
	rgb := func(c uint32) ui.Color { return ui.RGB(uint8(c>>16), uint8(c>>8), uint8(c)) }
	for _, p := range appearance.Presets {
		options = append(options, option{p.ID, p.Label})
		var t ui.Theme
		switch p.ID {
		case "light":
			t = ui.Light
			t.Muted = rgb(0x595959)
		case "dark":
			t = ui.Dark
			t.Muted = rgb(0xb8b8b8)
		default:
			t = ui.Theme{
				Background: rgb(p.Background), Surface: rgb(p.Surface), Sidebar: rgb(p.Sidebar), Raised: rgb(p.Raised),
				Text: rgb(p.Text), Muted: rgb(p.Muted), Border: rgb(p.Border), InputBorder: rgb(p.InputBorder),
				Accent: rgb(p.Accent), AccentText: rgb(p.AccentText), Ring: rgb(p.Ring),
			}
		}
		base := ui.Light
		t.DialogBackdrop = ui.RGBA(t.Text.R, t.Text.G, t.Text.B, 76)
		if darkColor(t.Background) {
			base = ui.Dark
			t.DialogBackdrop = ui.RGBA(0, 0, 0, 96)
		}
		t.Chart, t.Danger, t.FontSize = base.Chart, base.Danger, 15
		colors[p.ID] = t
	}
	return options, colors
}

func proxysailTheme(id string) ui.Theme {
	if t, ok := themeColors[id]; ok {
		return t
	}
	return themeColors["light"]
}

func darkColor(c ui.Color) bool {
	return int(c.R)*299+int(c.G)*587+int(c.B)*114 < 140000
}

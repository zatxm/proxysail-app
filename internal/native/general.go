package native

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func (v *nativeView) generalPage() {
	u := v.ui
	language := v.selectWidget(u.state.Config.Settings.Language, []option{{"zh", "中文"}, {"en", "English"}}, false, func(value string) { u.changeSettings(func(s *profile.Settings) { s.Language = value }) })
	language.update = func() {
		language.setOptions([]option{{"zh", "中文"}, {"en", "English"}}, u.state.Config.Settings.Language)
	}
	themeIcon := v.icon("sun")
	theme := v.selectWidget(v.theme, themeOptions, false, func(value string) { u.changeSettings(func(s *profile.Settings) { s.Appearance = value }) })
	theme.update = func() {
		theme.setOptions(themeOptions, v.theme)
		icon := "sun"
		if darkColor(proxysailTheme(v.theme).Background) {
			icon = "moon"
		}
		if themeIcon.icon != icon {
			themeIcon.icon = icon
			themeIcon.pointer.Refresh()
		}
	}
	language.pointer.Width(136)
	theme.pointer.Width(136)
	languageRow := v.box("group-row", true, 10, true, v.icon("language"), v.label("语言", "node-name"), v.spacer(), language)
	themeRow := v.box("group-row", true, 10, true, themeIcon, v.label("主题", "node-name"), v.spacer(), theme)
	if v.mobile {
		v.group("", languageRow, themeRow)
	} else {
		languageRow.setClasses("")
		themeRow.setClasses("")
		v.group("", v.box("group-row", true, 28, false, languageRow, themeRow))
	}

	if !v.mobile {
		startup := v.generalSelect(u.state.Config.Settings.WindowMode(),
			[]option{{"maximized", "最大化"}, {"last", "上次关闭"}, {"default", "默认"}},
			func(value string) { u.saveGeneral(func(s *profile.Settings) { s.StartupWindow = value }, nil) })
		resolution := v.generalSelect(windowPresetValue(u.state.Config.Settings.WindowPreset),
			windowPresetOptions(u.state.Config.Settings),
			func(value string) {
				for _, preset := range u.state.Config.Settings.WindowPresets() {
					if windowPresetValue(preset) == value {
						u.saveGeneral(func(s *profile.Settings) { s.WindowPreset = preset }, nil)
						break
					}
				}
			})
		rows := []*widget{
			v.generalRow("window", "启动后窗口", startup),
			v.generalRow("monitor", "分辨率", resolution,
				v.button("管理分辨率", "link icon-only icon-settings", false, false, u.editWindowPresets)),
		}
		if runtime.GOOS == "linux" {
			display := v.generalSelect(u.state.Config.Settings.Display,
				[]option{{"", "自动"}, {"wayland", "Wayland"}, {"x11", "X11"}},
				func(value string) {
					u.saveGeneral(func(s *profile.Settings) { s.Display = value }, func() {
						u.notice, u.noticeClass = "窗口系统将在重启后生效。", ""
					})
				})
			rows = append(rows, v.generalRow("layers", "窗口系统", display))
		}
		login := startsOnLogin()
		rows = append(rows, v.generalRow("login", "登录时启动", v.settingToggle("登录时启动", func() bool { return login }, func(on bool) {
			u.savingSettings = true
			u.submit(func() error { return setStartsOnLogin(on) }, func() { login = on })
		})))
		rows = append(rows, v.generalRow("tray", "启动后隐藏到托盘", v.settingToggle("启动后隐藏到托盘", func() bool { return u.state.Config.Settings.StartHidden }, func(on bool) { u.saveGeneral(func(s *profile.Settings) { s.StartHidden = on }, nil) })))
		v.group("窗口", rows...)
	}

	intervals := []option{{"0", "关闭"}, {"1", "1 h"}, {"3", "3 h"}, {"6", "6 h"}, {"12", "12 h"}, {"24", "24 h"}, {"72", "72 h"}, {"168", "168 h"}}
	v.group("连接",
		v.generalRow("power", "启动时连接", v.settingToggle("启动时连接", func() bool { return u.state.Config.Settings.AutoConnect }, func(on bool) { u.saveGeneral(func(s *profile.Settings) { s.AutoConnect = on }, nil) })),
		v.generalRow("refresh", "断开后自动重连", v.settingToggle("断开后自动重连", func() bool { return u.state.Config.Settings.Reconnect }, func(on bool) { u.saveGeneral(func(s *profile.Settings) { s.Reconnect = on }, nil) })))
	v.group("订阅",
		v.generalRow("rss", "启动时更新订阅", v.settingToggle("启动时更新订阅", func() bool { return u.state.Config.Settings.UpdateOnStart }, func(on bool) { u.saveGeneral(func(s *profile.Settings) { s.UpdateOnStart = on }, nil) })),
		v.generalRow("clock", "自动更新间隔", v.generalSelect(strconv.Itoa(u.state.Config.Settings.SubscriptionHours), intervals, func(value string) {
			u.saveGeneral(func(s *profile.Settings) { s.SubscriptionHours, _ = strconv.Atoi(value) }, nil)
		})))
	v.appUpdateSection()
}

func (v *nativeView) generalSelect(value string, choices []option, onSelect func(string)) *widget {
	control := v.selectWidget(value, choices, false, onSelect)
	control.setClasses("compact")
	control.pointer.Width(150)
	control.update = func() { control.setOptions(choices, value) }
	return control
}

func (v *nativeView) generalRow(icon, title string, controls ...*widget) *widget {
	row := []*widget{v.icon(icon), v.label(title, "node-name"), v.spacer()}
	return v.box("group-row", true, 10, false, append(row, controls...)...)
}

func (v *nativeView) settingToggle(title string, checked func() bool, changed func(bool)) *widget {
	b := v.button(title, "switch", false, false, func() { changed(!checked()) })
	b.update = func() {
		class := "button switch"
		if checked() {
			class += " switch-on"
		}
		b.setClasses(class)
	}
	b.update()
	return b
}

func (u *UI) saveGeneral(change func(*profile.Settings), after func()) {
	if u.busy {
		return
	}
	settings := u.state.Config.Settings
	change(&settings)
	u.savingSettings = true
	u.submit(func() error { return u.backend.SaveSettings(settings) }, func() {
		u.state.Config.Settings = settings
		if after != nil {
			after()
		}
		u.render()
	})
}

func windowPresetValue(size profile.WindowSize) string {
	if size == (profile.WindowSize{}) {
		return ""
	}
	return size.String()
}

func windowPresetOptions(s profile.Settings) []option {
	options := []option{{"", "跟随系统"}}
	for _, size := range s.WindowPresets()[1:] {
		options = append(options, option{size.String(), size.String()})
	}
	return options
}

func (u *UI) editWindowPresets() {
	var lines []string
	for _, size := range u.state.Config.Settings.WindowPresets()[1:] {
		lines = append(lines, size.String())
	}
	u.field("window-presets").SetText(strings.Join(lines, "\n"))
	u.popup = &popup{kind: "window-presets", title: "分辨率"}
	u.notify()
}

func (v *nativeView) windowPresetFields(box *widget) {
	u := v.ui
	input := v.input("window-presets", "1280 × 720", true, false, false)
	input.pointer.Height(190)
	save := func() {
		sizes := make([]profile.WindowSize, 0)
		fields := func(r rune) bool { return unicode.IsSpace(r) || r == '×' || r == 'x' || r == 'X' }
		for _, text := range strings.Split(u.field("window-presets").Text(), "\n") {
			if strings.TrimSpace(text) == "" {
				continue
			}
			parts := strings.FieldsFunc(text, fields)
			if len(parts) != 2 {
				u.err = "请输入有效的宽度和高度"
				u.notify()
				return
			}
			w, _ := strconv.Atoi(parts[0])
			h, _ := strconv.Atoi(parts[1])
			size := profile.WindowSize{Width: w, Height: h}
			if !size.Valid() || slices.Contains(sizes, size) {
				u.err = fmt.Sprintf("分辨率预设无效或重复：%s", size)
				u.notify()
				return
			}
			sizes = append(sizes, size)
		}
		u.saveGeneral(func(s *profile.Settings) {
			s.WindowSizes = sizes
			if !slices.Contains(sizes, s.WindowPreset) {
				s.WindowPreset = profile.WindowSize{}
			}
		}, u.closePopup)
	}
	v.pack(box, v.label("每行一个尺寸，按列表顺序显示。", "help"), input,
		v.box("", true, 10, false, v.spacer(), v.button("取消", "secondary", false, false, u.closePopup),
			v.button("确定", "primary", false, false, save)))
}

package native

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func (v *nativeView) generalPage() {
	u := v.ui
	language := v.selectWidget(u.state.Config.Settings.Language, []option{{"zh", "中文"}, {"en", "English"}}, false, func(value string) { u.changeSettings(func(s *profile.Settings) { s.Language = value }) })
	language.update = func() {
		language.setOptions([]option{{"zh", "中文"}, {"en", "English"}}, u.state.Config.Settings.Language)
	}
	themeOptions := []option{{"light", "浅色"}, {"dark", "深色"}}
	themeIcon := v.icon("sun")
	theme := v.selectWidget(u.state.Config.Settings.Appearance, themeOptions, false, func(value string) { u.changeSettings(func(s *profile.Settings) { s.Appearance = value }) })
	theme.update = func() {
		current := u.state.Config.Settings.Appearance
		if current == "" {
			current = "light"
		}
		theme.setOptions(themeOptions, current)
		icon := "sun"
		if current == "dark" {
			icon = "moon"
		}
		if themeIcon.icon != icon {
			themeIcon.icon = icon
			themeIcon.pointer.Refresh()
		}
	}
	language.setClasses("compact")
	theme.setClasses("compact")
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
			v.generalRow("window", "分辨率", resolution,
				v.button("管理分辨率", "link icon-only icon-settings", false, false, u.editWindowPresets)),
		}
		if runtime.GOOS == "linux" {
			display := v.generalSelect(u.state.Config.Settings.Display,
				[]option{{"", "自动"}, {"wayland", "Wayland"}, {"x11", "X11"}},
				func(value string) {
					u.saveGeneral(func(s *profile.Settings) { s.Display = value }, func() {
						u.notice = "窗口系统将在重启后生效。"
					})
				})
			rows = append(rows, v.generalRow("window", "窗口系统", display))
		}
		v.group("窗口", rows...)
	}

	timing := fmt.Sprintf("开启时和每次启动时检查，运行期间每%d小时检查一次。", appUpdateCheckHours)
	if !v.mobile {
		timing = fmt.Sprintf("开启时和每次启动时检查，运行期间每%d小时检查一次。确认更新后自动下载、安装并重启。", appUpdateCheckHours)
	}
	auto := v.settingToggle("自动更新", func() bool { return u.state.Config.Settings.AutoCheckUpdates }, func(on bool) {
		u.saveGeneral(func(s *profile.Settings) { s.AutoCheckUpdates = on }, func() {
			if on {
				u.nextAppCheck = time.Time{}
				u.checkAppUpdate(true)
			} else {
				u.pendingRelease = nil
			}
		})
	})
	auto.setTooltip(timing)
	hint := v.label(timing, "help wrap")
	hint.setVisible(u.state.Config.Settings.AutoCheckUpdates)
	autoInfo := v.box("", false, 4, true, v.label("自动更新", "node-name"), hint)
	rows := []*widget{v.box("group-row", true, 10, false, v.icon("refresh"), autoInfo, auto)}
	if !v.mobile {
		proxy := v.settingToggle("代理", func() bool { return u.state.Config.Settings.UpdateViaProxy }, func(on bool) {
			u.saveGeneral(func(s *profile.Settings) { s.UpdateViaProxy = on }, nil)
		})
		rows = append(rows, v.generalRow("layers", "代理", proxy))
	}
	v.updateCheck = v.button("检查更新", "secondary no-icon", false, false, func() { u.checkAppUpdate(false) })
	status := v.button("更新状态", "link icon-only icon-info", false, false, func() {
		u.popup = &popup{kind: "message", title: "更新状态", link: u.appUpdateStatus}
		u.notify()
	})
	status.update = func() { status.setVisible(u.appUpdateStatus != "" && !u.checkingUpdate && !u.updatingApp) }
	status.update()
	number := v.dataLabel(appmeta.Version, "node-name inline-text")
	number.pointer.Bold()
	version := v.box("", false, 3, true, v.label("当前版本", "help"), number)
	rows = append(rows, v.box("group-row", true, 10, false, v.icon("info"), version, status, v.updateCheck))
	v.settingsSection("应用更新", v.settingsCard(rows...))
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

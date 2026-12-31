package native

import (
	"fmt"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
	"slices"
	"strconv"
	"strings"
	"time"
)

func (u *UI) openConnectivity() { u.openDetail("test-settings") }
func (u *UI) editConnectivity(speed bool) {
	s := u.state.Config.Settings
	prefix, target, title, defaults := "test", s.TestTarget(), "延迟测试", profile.TestURLs
	if speed {
		prefix, target, title, defaults = "speed", s.SpeedTarget(), "测速", profile.SpeedURLs
	}
	choice := target
	if !slices.Contains(defaults, target) {
		choice = "custom"
	}
	u.field(prefix + ".choice").SetText(choice)
	u.field(prefix + ".custom").SetText(target)
	u.field("testTimeout").SetText(strconv.Itoa(s.TestSeconds()))
	u.field("testConcurrency").SetText(strconv.Itoa(s.TestWorkers()))
	u.popup = &popup{kind: prefix + "-settings", title: title}
	u.notify()
}
func (u *UI) connectivityTarget(prefix string) string {
	value := u.field(prefix + ".choice").Text()
	if value == "custom" {
		return strings.TrimSpace(u.field(prefix + ".custom").Text())
	}
	return value
}
func (u *UI) saveConnectivity(speed bool) {
	prefix := "test"
	if speed {
		prefix = "speed"
	}
	target := u.connectivityTarget(prefix)
	if target == "" {
		u.err = "请填写URL"
		u.notify()
		return
	}
	s := u.state.Config.Settings
	if speed {
		s.SpeedURL = target
		s.SpeedURLs = nil
	} else {
		timeout, e := strconv.Atoi(u.field("testTimeout").Text())
		workers, e2 := strconv.Atoi(u.field("testConcurrency").Text())
		if e != nil || timeout < 1 || timeout > 300 {
			u.err = "超时时长需在1–300秒之间"
			u.notify()
			return
		}
		if e2 != nil || workers < 1 || workers > 20 {
			u.err = "并发数量需在1–20之间"
			u.notify()
			return
		}
		s.TestURL = target
		s.TestTimeout = timeout
		s.TestConcurrency = workers
		s.TestMethod = ""
		s.TestURLs = nil
	}
	if err := s.Validate(); err != nil {
		u.err = err.Error()
		u.notify()
		return
	}
	u.savingSettings = true
	u.submit(func() error { return u.backend.SaveSettings(s) }, func() { u.state.Config.Settings = s; u.popup = nil })
}
func (v *nativeView) connectivityPage() {
	u := v.ui
	section := func(speed bool) {
		title, icon := "延迟测试", "test"
		applied := func() string { return u.state.Config.Settings.TestTarget() }
		var test func()
		if speed {
			title, icon = "测速", "speed"
			applied = func() string { return u.state.Config.Settings.SpeedTarget() }
			test = func() { u.openExternal(applied()) }
		}
		value := v.dataLabel(applied(), "node-name applied-url wrap")
		value.setExpand(true)
		value.update = func() { value.setText(applied()) }
		row := v.box("", true, 8, false, v.label("URL", "field-label"), value)
		if speed {
			v.pack(row, v.button(title, "link icon-only icon-"+icon, false, false, test))
		}
		v.pack(row, v.button("修改", "link icon-only icon-edit", false, false, func() { u.editConnectivity(speed) }))
		panel := v.box("panel proxy-panel", false, 14, false,
			v.box("", true, 10, false, v.icon(icon), v.label(title, "connectivity-title")),
			row)
		if !speed {
			stat := func(label string, value func() int) *widget {
				number := v.dataLabel(strconv.Itoa(value()), "node-name inline-text")
				number.update = func() { number.setText(strconv.Itoa(value())) }
				return v.box("", true, 12, false, v.label(label, "field-label tight-label"), number)
			}
			v.pack(panel, v.box("", true, 32, false,
				stat("超时时长（秒）", func() int { return u.state.Config.Settings.TestSeconds() }),
				stat("并发数量", func() int { return u.state.Config.Settings.TestWorkers() })))
		}
		v.pack(v.body, panel)
	}
	section(true)
	section(false)
	if u.field("clockServer").Text() == "" {
		u.field("clockServer").SetText("time.cloudflare.com")
	}
	check := func() {
		server := strings.TrimSpace(u.field("clockServer").Text())
		var offset time.Duration
		u.savingSettings = true
		u.submit(func() error { var err error; offset, err = desktop.TimeOffset(server); return err }, func() {
			u.popup = &popup{kind: "message", title: "时间偏差", link: fmt.Sprintf("%s   %+.1f ms", server, float64(offset)/float64(time.Millisecond))}
		})
	}
	v.pack(v.body, v.box("panel", false, 12, false, v.field("clockServer", "时间服务器", "", false),
		v.box("", true, 8, false, v.label("主动查询 NTP，仅检查时间偏差，不修改系统时间。", "help wrap"), v.spacer(), v.button("检测时间", "link icon-only icon-test", false, false, check))))
}
func (v *nativeView) connectivityEditor(box *widget, speed bool) {
	u := v.ui
	prefix, defaults := "test", profile.TestURLs
	if speed {
		prefix, defaults = "speed", profile.SpeedURLs
	}
	v.pack(box, v.urlFields(prefix, defaults))
	if !speed {
		var defaults profile.Settings
		timeout := v.input("testTimeout", strconv.Itoa(defaults.TestSeconds()), false, false, false)
		concurrency := v.input("testConcurrency", strconv.Itoa(defaults.TestWorkers()), false, false, false)
		v.pack(box, v.formRow("超时时长（秒）", timeout), v.formRow("并发数量", concurrency))
	}
	v.dialogActions(box, func() { u.saveConnectivity(speed) })
}

func (v *nativeView) urlFields(prefix string, defaults []string) *widget {
	u := v.ui
	opts := make([]option, 0, len(defaults)+1)
	for _, target := range defaults {
		opts = append(opts, option{target, target})
	}
	opts = append(opts, option{"custom", "自定义"})
	input := v.input(prefix+".custom", "https://example.com", false, false, false)
	input.setExpand(true)
	customTitle := "自定义URL"
	if prefix == "group.test" {
		input.pointer.Label(v.translate("测速URL"))
		customTitle = ""
	}
	custom := v.formRow(customTitle, input)
	custom.setVisible(u.field(prefix+".choice").Text() == "custom")
	choice := v.selectWidget(u.field(prefix+".choice").Text(), opts, false, func(value string) {
		u.field(prefix + ".choice").SetText(value)
		custom.setVisible(value == "custom")
		fitNativeDialog()
	})
	choice.setExpand(true)
	v.inputs[prefix+".choice"] = choice
	title := "URL"
	if prefix == "group.test" {
		title = "测速URL"
	}
	return v.box("", false, 12, false, v.formRow(title, choice), custom)
}

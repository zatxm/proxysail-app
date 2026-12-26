package native

import (
	"strconv"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func fingerprintLabel(name string) string {
	fp, ok := profile.CoreFingerprint(name)
	if !ok || strings.EqualFold(name, fp) || strings.EqualFold(name, "default") || strings.EqualFold(name, "none") {
		return name
	}
	if fp == "" {
		fp = "Go TLS"
	}
	return name + " (" + fp + ")"
}

func (u *UI) openTCP() { u.openDetail("tcp-settings") }
func (u *UI) editTCP() {
	s := u.state.Config.Settings.TCP
	u.field("tcp.fingerprint").SetText(s.DefaultFingerprint())
	u.field("tcp.maxRead").SetText(strconv.Itoa(s.ReadLimit()))
	for k, n := range map[string]int{"keep": s.KeepAlive, "interval": s.KeepAliveInterval, "connections": s.Connections, "streams": s.Streams} {
		u.field("tcp." + k).SetText(strconv.Itoa(n))
	}
	u.field("tcp.fast").SetText(strconv.FormatBool(s.FastOpen))
	u.field("tcp.mux").SetText(strconv.FormatBool(s.Mux))
	u.popup = &popup{kind: "tcp-settings", title: "TCP"}
	u.notify()
}
func (u *UI) saveTCP() {
	s := u.state.Config.Settings
	n, _ := strconv.Atoi(u.field("tcp.maxRead").Text())
	s.TCP = profile.TCPSettings{Fingerprint: u.field("tcp.fingerprint").Text(), MaxRead: &n}
	s.TCP.FastOpen = u.field("tcp.fast").Text() == "true"
	s.TCP.Mux = u.field("tcp.mux").Text() == "true"
	for key, ptr := range map[string]*int{"keep": &s.TCP.KeepAlive, "interval": &s.TCP.KeepAliveInterval, "connections": &s.TCP.Connections, "streams": &s.TCP.Streams} {
		text := strings.TrimSpace(u.field("tcp." + key).Text())
		if text == "" {
			continue
		}
		value, err := strconv.Atoi(text)
		if err != nil {
			u.err = "请输入有效数字"
			u.notify()
			return
		}
		*ptr = value
	}
	if err := s.Validate(); err != nil {
		u.err = err.Error()
		u.notify()
		return
	}
	u.savingSettings = true
	u.submit(func() error { return u.backend.SaveSettings(s) }, func() { u.state.Config.Settings = s; u.popup = nil })
}
func (v *nativeView) tcpPage() {
	u := v.ui
	v.settingsSummary("tcp", "TCP", u.editTCP, v.alignedSettingValue("TLS", func() string { return "Go/uTLS" }), v.alignedSettingValue("指纹", func() string { return u.state.Config.Settings.TCP.DefaultFingerprint() }), v.alignedSettingValue("最大读取长度", func() string {
		n := u.state.Config.Settings.TCP.ReadLimit()
		if n == 0 {
			return v.translate("0（不限制长度）")
		}
		return strconv.Itoa(n)
	}))
}
func (v *nativeView) tcpEditor(box *widget) {
	u := v.ui
	opts := make([]option, 0, len(profile.TCPFingerprints))
	for _, fp := range profile.TCPFingerprints {
		opts = append(opts, option{fp, fingerprintLabel(fp)})
	}
	choice := func(title, key string, options []option) *widget {
		w := v.selectWidget(u.field(key).Text(), options, false, func(value string) { u.field(key).SetText(value) })
		v.inputs[key] = w
		return v.formRow(title, w)
	}
	v.pack(box, v.alignedSettingValue("TLS", func() string { return "Go/uTLS" }), choice("指纹", "tcp.fingerprint", opts), v.label("节点未指定指纹时使用此设置；节点自己的指纹设置优先。", "help wrap"), choice("最大读取长度", "tcp.maxRead", []option{{"0", "0（不限制长度）"}, {"4096", "4096"}, {"8192", "8192"}, {"16384", "16384"}}))
	v.pack(box, v.formSwitch("tcp.fast", "TCP 快速打开"), v.field("tcp.keep", "保活空闲时间（秒）", "0", false), v.field("tcp.interval", "保活间隔（秒）", "0", false), v.formSwitch("tcp.mux", "默认多路复用"), v.field("tcp.connections", "最大连接数", "4", false), v.field("tcp.streams", "每连接最小流数", "4", false), v.label("0 沿用默认值。仅在服务端支持时启用多路复用，节点开关优先。", "help wrap"))
	v.dialogActions(box, u.saveTCP)
}

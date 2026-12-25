package native

import (
	"strconv"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func (u *UI) editTLS() {
	s := u.state.Config.Settings.TLS
	u.field("tls.enabled").SetText(strconv.FormatBool(s.Enabled))
	u.field("tls.record").SetText(strconv.FormatBool(s.RecordFragment))
	u.field("tls.length").SetText(s.Length)
	u.field("tls.interval").SetText(s.Interval)
	u.field("tls.packets").SetText(s.Packets)
	u.field("tls.fallback").SetText(s.FallbackDelay)
	u.popup = &popup{kind: "tls-settings", title: "TLS 设置"}
	u.notify()
}

func (v *nativeView) tlsEditor(box *widget) {
	u := v.ui
	options := v.box("", false, 12, false,
		v.field("tls.length", "分片大小（字节）", "10-30", false),
		v.field("tls.interval", "分片延迟（毫秒）", "2-8", false),
		v.field("tls.packets", "分片数据包（TCP）", "tlshello / 1-3", false),
		v.field("tls.fallback", "回退延迟（TCP）", "500ms", false),
		v.formSwitch("tls.record", "TLS 记录分片"),
		v.label("大小和延迟可填单值或范围，留空使用协议默认值。Hysteria2 和 TUIC 仅对 ClientHello 分片。", "help wrap"))
	options.update = func() { options.setVisible(u.field("tls.enabled").Text() == "true") }
	v.pack(box, v.formSwitch("tls.enabled", "启用分片"), options)
	v.dialogActions(box, func() {
		get := func(key string) string { return strings.TrimSpace(u.field("tls." + key).Text()) }
		s := profile.TLSSettings{Enabled: get("enabled") == "true", RecordFragment: get("record") == "true",
			Length: get("length"), Interval: get("interval"), Packets: get("packets"), FallbackDelay: get("fallback")}
		if err := s.Validate(); err != nil {
			u.err = err.Error()
			u.notify()
			return
		}
		u.changeSettingsThen(func(settings *profile.Settings) { settings.TLS = s }, func() { u.popup = nil })
	})
}

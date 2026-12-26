package native

import (
	"runtime"
	"strconv"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func (u *UI) editNetwork() {
	s := u.state.Config.Settings
	t := s.Tunnel
	for key, value := range map[string]bool{"auto": !t.Manual, "strict": !t.Relaxed, "dns": !t.SystemDNS, "allow": t.AllowOnly, "sniff": s.Sniff, "lan": s.BypassLAN} {
		u.field("network." + key).SetText(strconv.FormatBool(value))
	}
	for key, value := range map[string]string{"mtu": strconv.Itoa(t.MTU), "exclude": t.Exclude, "apps": t.Apps, "interface": s.Interface, "exceptions": s.SniffExclude} {
		if key == "mtu" && value == "0" {
			value = ""
		}
		u.field("network." + key).SetText(value)
	}
	u.popup = &popup{kind: "network-settings", title: "网络与 TUN"}
	u.notify()
}
func (v *nativeView) networkEditor(box *widget) {
	u := v.ui
	get := func(key string) string { return strings.TrimSpace(u.field("network." + key).Text()) }
	on := func(key string) bool { return get(key) == "true" }
	v.pack(box, v.formSwitch("network.lan", "绕过局域网"), v.formSwitch("network.sniff", "识别 HTTP、TLS、QUIC 域名"),
		v.field("network.exceptions", "不识别的域名后缀", "example.com", false))
	if !v.mobile {
		v.pack(box, v.field("network.interface", "出站网卡", "", false))
	}
	if runtime.GOOS == "linux" && !v.mobile {
		v.pack(box, v.formSwitch("network.auto", "自动路由"), v.formSwitch("network.strict", "严格路由"))
	}
	if runtime.GOOS == "linux" || v.mobile {
		v.pack(box, v.formSwitch("network.dns", "接管 DNS 查询"), v.field("network.mtu", "MTU", "1500", false), v.field("network.exclude", "排除网段（空格分隔）", "192.168.0.0/16", false))
	}
	if runtime.GOOS == "android" {
		v.pack(box, v.formSwitch("network.allow", "仅代理列表中的应用"), v.formRow("应用包名", v.input("network.apps", "org.mozilla.firefox", true, false, false)),
			v.label("每行一个包名。关闭时列表中的应用不使用 VPN。", "help wrap"))
	}
	v.dialogActions(box, func() {
		s := u.state.Config.Settings
		t := &s.Tunnel
		if get("mtu") == "" {
			t.MTU = 0
		} else {
			n, err := strconv.Atoi(get("mtu"))
			if err != nil || n == 0 {
				u.err = "MTU 必须为 1280–1500"
				u.notify()
				return
			}
			t.MTU = n
		}
		t.Manual, t.Relaxed, t.SystemDNS, t.AllowOnly = !on("auto"), !on("strict"), !on("dns"), on("allow")
		t.Exclude, t.Apps = get("exclude"), get("apps")
		s.Sniff, s.SniffExclude, s.BypassLAN, s.Interface = on("sniff"), get("exceptions"), on("lan"), get("interface")
		u.changeSettingsThen(func(target *profile.Settings) { *target = s }, func() { u.popup = nil })
	})
}

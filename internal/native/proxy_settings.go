package native

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func (u *UI) openProxy() { u.openDetail("proxy-settings") }
func (u *UI) editProxy(section string) {
	s := u.state.Config.Settings
	p := s.Proxy
	if u.view != nil && u.view.mobile && !p.MobileListener {
		p.AllowLAN = false
	}
	for key, value := range map[string]string{"port": strconv.Itoa(s.Port), "username": p.Username, "password": p.Password, "upstreamURL": upstreamProxyURL(p.Upstream)} {
		u.field("proxy." + key).SetText(value)
	}
	for key, value := range map[string]bool{"listen": p.MobileListener, "lan": p.AllowLAN, "auth": p.Authentication, "upstream": p.Upstream.Enabled} {
		u.field("proxy." + key).SetText(strconv.FormatBool(value))
	}
	u.popup = &popup{kind: "proxy-" + section, title: map[string]string{"port": "本地监听", "sharing": "网络共享", "upstream": "前置代理"}[section]}
	u.notify()
}

func (u *UI) saveProxySection(section string) {
	text := func(key string) string { return u.field("proxy." + key).Text() }
	number := func(key string) int { n, _ := strconv.Atoi(strings.TrimSpace(text(key))); return n }
	s := u.state.Config.Settings
	if section == "port" {
		s.Port = number("port")
		if u.view != nil && u.view.mobile {
			listen := text("listen") == "true"
			if !listen || !s.Proxy.MobileListener {
				s.Proxy.AllowLAN = false
			}
			s.Proxy.MobileListener = listen
		}
	}
	if section == "sharing" {
		s.Proxy.AllowLAN = text("lan") == "true"
		if u.view != nil && u.view.mobile && s.Proxy.AllowLAN {
			s.Proxy.MobileListener = true
		}
		s.Proxy.Authentication = s.Proxy.AllowLAN && text("auth") == "true"
		s.Proxy.Username = strings.TrimSpace(text("username"))
		s.Proxy.Password = text("password")
	}
	if section == "upstream" {
		if text("upstream") == "true" {
			proxy, err := parseUpstreamProxyURL(text("upstreamURL"))
			if err != nil {
				u.err = err.Error()
				u.notify()
				return
			}
			s.Proxy.Upstream = proxy
		} else {
			s.Proxy.Upstream.Enabled = false
		}
	}

	if err := s.Validate(); err != nil {
		u.err = err.Error()
		u.notify()
		return
	}
	u.savingSettings = true
	u.submit(func() error { return u.backend.SaveSettings(s) }, func() { u.state.Config.Settings = s; u.popup = nil })
}

func (v *nativeView) copySetting(title string, value func() string, visible func() bool) *widget {
	entry := v.create("entry", props{value: value(), readOnly: true, expand: true, classes: "wrap"})
	row := v.box("", true, 12, false)
	if title != "" {
		v.pack(row, v.label(title, "field-label tight-label"))
	}
	v.pack(row, entry, v.button("复制", "link icon-only icon-copy", false, false, func() { copyClipboard(value()) }))
	row.update = func() {
		row.setVisible(visible())
		if entry.nativeText() != value() {
			entry.setValue(value())
		}
	}
	row.update()
	return row
}

func upstreamProxyURL(p profile.UpstreamProxy) string {
	if p.Server == "" {
		return ""
	}
	scheme := p.Type
	if scheme == "" {
		scheme = "socks5"
	}
	address := url.URL{Scheme: scheme, Host: net.JoinHostPort(p.Server, strconv.Itoa(p.Port))}
	if p.Username != "" {
		address.User = url.User(p.Username)
		if p.Password != "" {
			address.User = url.UserPassword(p.Username, p.Password)
		}
	}
	return address.String()
}

func parseUpstreamProxyURL(text string) (profile.UpstreamProxy, error) {
	address, err := url.Parse(strings.TrimSpace(text))
	if err != nil || address.Host == "" || address.Scheme == "" ||
		(address.EscapedPath() != "" && address.EscapedPath() != "/") ||
		address.ForceQuery || address.RawQuery != "" || address.Fragment != "" {
		return profile.UpstreamProxy{}, errors.New("请填写有效的前置代理地址")
	}
	port, _ := strconv.Atoi(address.Port())
	proxy := profile.UpstreamProxy{Enabled: true, Type: address.Scheme, Server: address.Hostname(), Port: port}
	if address.User != nil {
		proxy.Username = address.User.Username()
		proxy.Password, _ = address.User.Password()
	}
	return proxy, nil
}

func (v *nativeView) proxyPage() {
	u := v.ui
	s := func() profile.Settings { return u.state.Config.Settings }
	v.settingsSummary("layers", "本地监听", func() { u.editProxy("port") }, v.settingValue("端口", func() string {
		if v.mobile && !s().Proxy.MobileListener {
			return v.translate("关闭")
		}
		return strconv.Itoa(s().Port)
	}), v.label("HTTP与SOCKS5共用此端口。", "help wrap"))
	sharing := func() bool { return s().Proxy.AllowLAN && (!v.mobile || s().Proxy.MobileListener) }
	auth := v.settingValue("访问认证", func() string { return v.translate(onOff(s().Proxy.Authentication)) })
	auth.update = func() { auth.setVisible(sharing()) }
	credentials := func() bool { return sharing() && s().Proxy.Authentication }
	v.settingsSummary("network-sharing", "网络共享", func() { u.editProxy("sharing") }, v.settingValue("允许局域网设备连接", func() string { return v.translate(onOff(sharing())) }), auth, v.copySetting("用户", func() string { return s().Proxy.Username }, credentials), v.copySetting("密码", func() string { return s().Proxy.Password }, credentials))
	enabled := func() bool { return s().Proxy.Upstream.Enabled }
	v.settingsSummary("route", "前置代理", func() { u.editProxy("upstream") },
		v.settingValue("启用前置代理", func() string { return v.translate(onOff(enabled())) }),
		v.copySetting("", func() string { return upstreamProxyURL(s().Proxy.Upstream) }, enabled))
}
func (v *nativeView) proxyFields(box *widget, section string) {
	u := v.ui
	field := func(key, title, placeholder string) *widget {
		input := v.input("proxy."+key, placeholder, false, false, false)
		input.setExpand(true)
		return v.formRow(title, input)
	}
	switchRow := func(title, key string, conditional *widget, trailing ...*widget) *widget {
		b := v.switchInput("proxy."+key, title)
		if conditional != nil {
			conditional.setVisible(u.field("proxy."+key).Text() == "true")
			original := b.event
			b.event = func(event, value string) {
				original(event, value)
				conditional.setVisible(u.field("proxy."+key).Text() == "true")
				fitNativeDialog()
			}
		}
		if v.mobile && len(trailing) != 0 {
			// Phones put the explanation under the switch, where it can wrap.
			return v.box("", false, 6, false, append([]*widget{v.formRow(title, b)}, trailing...)...)
		}
		return v.formRow(title, b, trailing...)
	}
	switch section {
	case "port":
		port := field("port", "端口", "1024–65535")
		if v.mobile {
			v.pack(box, switchRow("本地监听", "listen", port))
		}
		v.pack(box, port, v.label("HTTP与SOCKS5共用此端口。", "help wrap"))
	case "sharing":
		hint := v.label("仅本机可连接", "help wrap")
		hint.update = func() {
			text := "仅本机可连接"
			if u.field("proxy.lan").Text() == "true" {
				text = "使用本机局域网IP和代理端口连接"
			}
			hint.setText(text)
		}
		auth := v.box("", false, 12, false,
			field("username", "用户", "必填"),
			field("password", "密码", "必填"))
		authGroup := v.box("", false, 14, false, switchRow("访问认证", "auth", auth), auth)
		v.pack(box, switchRow("允许局域网设备连接", "lan", authGroup, hint), authGroup)
	case "upstream":
		address := field("upstreamURL", "URL", "socks5://127.0.0.1:1081")
		v.pack(box, switchRow("启用前置代理", "upstream", address), address)
	}
	v.dialogActions(box, func() { u.saveProxySection(section) })
}

package desktop

import (
	"errors"
	"net"
	"net/url"
	"strconv"
)

func (a *App) connectedProxyURL(enabled bool) (*url.URL, error) {
	if !enabled || a.mobile {
		return nil, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.connectionCancel == nil || a.switching || !a.engine.Connected() {
		return nil, errors.New("请先连接ProxySail，再使用代理。")
	}
	settings := a.config.Settings
	address := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(settings.Port))}
	if p := settings.Proxy; p.Authentication {
		address.User = url.UserPassword(p.Username, p.Password)
	}
	return address, nil
}

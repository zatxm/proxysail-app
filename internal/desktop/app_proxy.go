package desktop

import (
	"errors"
	"net/url"
)

func (a *App) connectedProxyURL(enabled bool) (*url.URL, error) {
	if !enabled {
		return nil, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.connectionCancel != nil && !a.switching {
		if address := a.engine.ProxyURL(); address != nil {
			return address, nil
		}
	}
	return nil, errors.New("请先连接ProxySail，再使用代理。")
}

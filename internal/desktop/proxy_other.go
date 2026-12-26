//go:build (!linux && !windows && !darwin) || ios

package desktop

import "errors"

func ProxySupported() bool { return false }
func (SystemProxy) Enable(int) error {
	return errors.New("当前桌面不支持自动设置系统代理")
}
func (SystemProxy) Restore() error { return nil }

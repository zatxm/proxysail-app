//go:build (!linux && !darwin && !windows) || android || ios

package desktop

import "errors"

func applyAppInstaller(_, _, _ string) (bool, error) {
	return false, errors.New("请在发行页面下载并安装更新")
}

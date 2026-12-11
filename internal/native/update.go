package native

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/desktop"
)

var ErrAppRestart = errors.New("restart after installing update")

const appUpdateCheckHours = 6
const appUpdateInterval = appUpdateCheckHours * time.Hour

func (u *UI) runAppUpdates() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-u.done:
			return
		case <-ticker.C:
			u.post(update{background: true, apply: func() { u.checkAppUpdate(true) }})
		}
	}
}

func (u *UI) checkAppUpdate(automatic bool) {
	if u.checkingUpdate || u.updatingApp ||
		automatic && (!u.state.Config.Settings.AutoCheckUpdates || time.Now().Before(u.nextAppCheck)) {
		return
	}
	if automatic && u.state.Config.Settings.UpdateViaProxy && !u.view.mobile && !u.status.Connected &&
		u.appUpdateStatus == desktop.ErrUpdateProxyDisconnected.Error() {
		return
	}
	u.checkingUpdate = true
	u.nextAppCheck = time.Now().Add(appUpdateInterval)
	u.appUpdateStatus = ""
	u.pendingRelease = nil
	u.notify()
	go func() {
		release, err := u.backend.LatestAppRelease(context.Background())
		u.post(update{background: true, apply: func() {
			u.finishAppUpdateCheck(automatic, release, appmeta.CommitTime(), err)
		}})
	}()
}

func (u *UI) finishAppUpdateCheck(automatic bool, release desktop.AppRelease, installed time.Time, err error) {
	u.checkingUpdate = false
	switch {
	case errors.Is(err, desktop.ErrUpdateProxyDisconnected):
		u.appUpdateStatus = err.Error()
		u.nextAppCheck = time.Time{}
	case err != nil:
		u.appUpdateStatus = fmt.Sprintf("检查更新失败：%s", err)
	case release.Tag == "":
		u.appUpdateStatus = "GitHub 暂无正式版本。"
	case !installed.IsZero() && !release.VersionTime.After(installed):
		u.appUpdateStatus = "当前没有可用的更新。"
	case release.Asset.Name == "":
		u.appUpdateStatus = "适用于此设备的安装包暂不可下载，请稍后重试。"
	}
	if err != nil {
		return
	}
	if automatic {
		if u.appUpdateStatus == "" && u.state.Config.Settings.AutoCheckUpdates && !installed.IsZero() {
			u.pendingRelease = &release
		}
		return
	}
	u.showAppRelease(u.popup, release, installed)
}

func (u *UI) showPendingAppUpdate() {
	if !u.state.Config.Settings.AutoCheckUpdates {
		u.pendingRelease = nil
	}
	if u.pendingRelease == nil || u.popup != nil || u.confirm != nil || u.busy || u.updatingApp || u.editor != "" || u.fileDialogOpen {
		return
	}
	release := *u.pendingRelease
	u.pendingRelease = nil
	u.showAppRelease(nil, release, appmeta.CommitTime())
}

func (u *UI) showAppRelease(previous *popup, release desktop.AppRelease, installed time.Time) {
	if release.Tag == "" {
		u.notice = "GitHub 暂无正式版本。"
		return
	}
	if !installed.IsZero() && !release.VersionTime.After(installed) {
		u.notice = "当前没有可用的更新。"
		return
	}
	title := "发现新版本"
	if installed.IsZero() {
		title = "GitHub 最新正式版本"
	}
	u.popup = &popup{kind: "app-update", title: title, link: release.Page, releaseTag: release.Tag, previous: previous, release: release}
}

func (u *UI) installAppRelease(release desktop.AppRelease) {
	if release.Asset.Name == "" || u.view.window == nil || appmeta.CommitTime().IsZero() {
		u.openExternal(release.Page)
		return
	}
	if u.updatingApp || u.busy {
		return
	}
	u.updatingApp, u.updatePercent = true, 0
	u.appUpdateStatus = ""
	u.popup = &popup{kind: "update-progress", title: "应用更新"}
	u.notify()
	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-u.done:
				cancel()
			case <-ctx.Done():
			}
		}()
		handedOff, err := u.backend.InstallAppUpdate(ctx, release, func(percent int) {
			u.post(update{background: true, apply: func() { u.updatePercent = percent }})
		})
		u.post(update{background: true, apply: func() {
			u.updatingApp = false
			u.popup = nil
			if err != nil {
				u.appUpdateStatus = fmt.Sprintf("更新失败：%s", err)
				u.err = u.appUpdateStatus
				return
			}
			u.restartApp = !handedOff
			u.view.captureWindowState()
			fegoApp.Quit()
		}})
	}()
}

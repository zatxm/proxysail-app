package native

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/childproc"
	"github.com/zatxm/proxysail-app/internal/desktop"
)

const RestartAfterUpdateArg = "--restart-after-update"

const appUpdateCheckHours = 6
const appUpdateInterval = appUpdateCheckHours * time.Hour

var androidInstaller func(path, version string) error

func SetAndroidInstaller(install func(path, version string) error) { androidInstaller = install }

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
	if u.checkingUpdate || u.updatingApp || u.updateInstalled || u.pendingUpdate != nil ||
		automatic && (!u.state.Config.Settings.AutoCheckUpdates || time.Now().Before(u.nextAppCheck)) {
		return
	}
	if automatic && u.state.Config.Settings.UpdateViaProxy && !u.status.Connected &&
		u.appUpdateStatus == desktop.ErrUpdateProxyDisconnected.Error() {
		return
	}
	u.checkingUpdate = true
	u.clearFailedUpdate()
	u.nextAppCheck = time.Now().Add(appUpdateInterval)
	u.appUpdateStatus = ""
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
	u.appUpdateStatus = ""
	if err != nil {
		if errors.Is(err, desktop.ErrUpdateProxyDisconnected) {
			u.appUpdateStatus = err.Error()
			u.nextAppCheck = time.Time{}
		} else {
			u.appUpdateStatus = fmt.Sprintf("检查更新失败：%s", err)
		}
		return
	}
	if release.Tag == "" || !installed.IsZero() && !release.VersionTime.After(installed) {
		if !automatic {
			u.pendingUpdate = &popup{kind: "update-check", title: "检查更新", link: "当前没有可用的更新。"}
		}
		return
	}
	if release.Asset.Name == "" && !u.view.mobile && !installed.IsZero() {
		u.appUpdateStatus = "适用于此设备的安装包暂不可下载，请稍后重试。"
		return
	}
	if !automatic || u.state.Config.Settings.AutoCheckUpdates && !installed.IsZero() && (u.view.mobile || release.Asset.Name != "") {
		u.pendingUpdate = &popup{kind: "app-update", title: "更新ProxySail", release: release}
		u.automaticUpdatePrompt = automatic
	}
}

func (u *UI) showPendingAppUpdate() {
	if u.automaticUpdatePrompt && !u.state.Config.Settings.AutoCheckUpdates {
		u.pendingUpdate = nil
		u.automaticUpdatePrompt = false
	}
	if u.pendingUpdate == nil || u.popup != nil || u.confirm != nil || u.busy || u.updatingApp || u.editor != "" || u.fileDialogOpen || u.view.doc.OverlayOpen() {
		return
	}
	u.popup, u.pendingUpdate = u.pendingUpdate, nil
	u.automaticUpdatePrompt = false
}

func (u *UI) canInstallAppRelease(release desktop.AppRelease) bool {
	return !u.view.mobile && release.Asset.Name != "" && !appmeta.CommitTime().IsZero()
}

func (u *UI) updatePhaseText() string {
	if u.updatePercent >= 100 {
		return installingUpdate
	}
	return downloadingUpdate
}

func (u *UI) openUpdateFolder(directory string) {
	if directory == "" {
		return
	}
	u.submit(func() error { return childproc.OpenDirectory(directory) }, nil)
}

func (u *UI) installAppRelease(release desktop.AppRelease) {
	if u.updatingApp || u.updateInstalled || u.busy {
		return
	}
	if u.view.mobile && strings.HasSuffix(release.Asset.Name, ".ipa") {
		u.closePopup()
		u.saveFile(func(dir string) (string, error) {
			return u.backend.DownloadAppUpdate(context.Background(), release, dir, nil)
		})
		return
	}
	var installAPK func(path, version string) error
	if u.view.mobile && strings.HasSuffix(release.Asset.Name, ".apk") {
		installAPK = androidInstaller
	}
	if installAPK == nil && !u.canInstallAppRelease(release) {
		u.closePopup()
		u.openExternal(release.Page)
		return
	}
	if installAPK == nil && u.view.window == nil {
		return
	}
	u.updatingApp, u.updatePercent, u.updateProgressHidden = true, 0, false
	u.appUpdateStatus = ""
	u.closePopup()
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
		handedOff, failedDirectory, err := u.backend.InstallAppUpdate(ctx, release, func(percent int) {
			u.post(update{background: true, apply: func() { u.updatePercent = percent }})
		}, installAPK)
		u.post(update{background: true, apply: func() {
			u.updatingApp = false
			u.clearFailedUpdate()
			u.failedUpdateDir = failedDirectory
			if err != nil {
				u.appUpdateStatus = fmt.Sprintf("更新失败：%s", err)
				u.view.showUpdateNotice("更新失败，请在通用设置中查看。")
				return
			}
			if installAPK != nil {
				return
			}
			if handedOff {
				u.view.captureWindowState()
				fegoApp.Quit()
				return
			}
			u.updateInstalled = true
			u.restartAfterUpdate()
		}})
	}()
}

func (u *UI) restartAfterUpdate() {
	executable, err := os.Executable()
	if err == nil {
		cmd := exec.Command(executable, RestartAfterUpdateArg)
		cmd.Stderr = os.Stderr
		if err = cmd.Start(); err == nil {
			_ = cmd.Process.Release()
			u.view.captureWindowState()
			fegoApp.Quit()
			return
		}
	}
	u.appUpdateStatus = fmt.Sprintf("更新已安装，重启应用失败：%s", err)
	u.view.showUpdateNotice(u.appUpdateStatus)
	u.notify()
}

func (u *UI) clearFailedUpdate() {
	if u.failedUpdateDir != "" {
		_ = os.RemoveAll(u.failedUpdateDir)
		u.failedUpdateDir = ""
	}
}

package native

import (
	"fmt"
	"testing"
	"time"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/proxysail-app/internal/desktop"
)

func TestGeneralUpdateSettings(t *testing.T) {
	t.Run("desktop", func(t *testing.T) { checkUpdateSettings(t, false) })
	t.Run("mobile", func(t *testing.T) { checkUpdateSettings(t, true) })
}

func checkUpdateSettings(t *testing.T, mobile bool) {
	u := testUI(t)
	u.navigate("settings")
	u.openDetail("general")
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	if mobile {
		v.mobile, v.compact = true, true
	}
	v.render()
	if mobile {
		v.tester.Width, v.tester.Height = 360, 720
		v.tester.Send(fego.Event{Kind: fego.Resize})
	}
	v.tester.Step()
	button := func(text string) *widget {
		t.Helper()
		for _, c := range v.controls {
			if c.widget.text == text {
				return c.widget
			}
		}
		t.Fatalf("missing button %q", text)
		return nil
	}
	timing := fmt.Sprintf("开启时和每次启动时检查，运行期间每%d小时检查一次。确认更新后自动下载、安装并重启。", appUpdateCheckHours)
	if mobile {
		timing = fmt.Sprintf("开启时和每次启动时检查，运行期间每%d小时检查一次。", appUpdateCheckHours)
	}
	hintVisible := func() bool {
		for _, w := range v.widgets {
			if w.text == timing {
				return w.visible
			}
		}
		t.Fatal("missing update timing")
		return false
	}
	check := button("检查更新")
	if hintVisible() || !hasClass(check.classes, "icon-only") || check.pointer.Bounds().W != 34 {
		t.Fatal("expected a compact check icon and timing hidden while automatic updates are off")
	}
	button("代理").click()
	waitJob(t, u)
	v.flush()
	if !u.backend.GetState().Config.Settings.UpdateViaProxy || u.popup != nil {
		t.Fatal("proxy toggle did not save directly")
	}
	button("自动更新").click()
	waitJob(t, u)
	deadline := time.Now().Add(3 * time.Second)
	for u.checkingUpdate && time.Now().Before(deadline) {
		u.drain()
		time.Sleep(time.Millisecond)
	}
	v.flush()
	errorInline := false
	for _, w := range v.widgets {
		if w.kind == "label" && w.text == desktop.ErrUpdateProxyDisconnected.Error() && w.parent != nil && w.parent.visible {
			errorInline = true
		}
	}
	if !hintVisible() || !errorInline || u.popup != nil || button("检查更新") != check {
		t.Fatal("enabling automatic updates should show timing and report errors inline without rebuilding")
	}
	u.checkAppUpdate(true)
	if u.checkingUpdate {
		t.Fatal("automatic checks should wait for reconnection")
	}
	if mobile {
		installed := time.Now()
		u.finishAppUpdateCheck(true, desktop.AppRelease{Tag: "v1.2.3", VersionTime: installed.Add(time.Second), Page: "https://github.com/zatxm/proxysail-app/releases"}, installed, nil)
		if u.pendingUpdate == nil || u.pendingUpdate.kind != "app-update" {
			t.Fatal("mobile release notification requires no desktop installer")
		}
		u.pendingUpdate = nil
	}
	button("自动更新").click()
	waitJob(t, u)
	v.flush()
	if hintVisible() {
		t.Fatal("timing still visible after disabling automatic updates")
	}
}

func TestAndroidUpdateRejectsUnverifiedAPKBeforeInstall(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.mobile = true
	v.render()
	previous := androidInstaller
	t.Cleanup(func() { SetAndroidInstaller(previous) })
	SetAndroidInstaller(func(path, version string) error {
		t.Error("unverified APK reached the installer")
		return nil
	})
	u.installAppRelease(desktop.AppRelease{
		Tag:   "v26.1230.120002",
		Asset: desktop.UpdateAsset{Name: "ProxySail-26.1230.120002-Android-arm64.apk"},
	})
	if !u.updatingApp || u.fileDialogOpen || u.busy {
		t.Fatal("Android update must use the installer flow without a save dialog")
	}
	deadline := time.Now().Add(3 * time.Second)
	for u.updatingApp && time.Now().Before(deadline) {
		u.drain()
		time.Sleep(time.Millisecond)
	}
	if u.updatingApp || u.appUpdateStatus == "" || u.failedUpdateDir != "" || u.updateInstalled {
		t.Fatalf("invalid update should stop and report failure: %q", u.appUpdateStatus)
	}
}

func TestAppUpdateProgressCanBeDismissed(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
	u.updatingApp, u.updatePercent = true, 64
	v.flush()
	v.tester.Step()
	progress := v.updateProgress
	bounds := progress.layer.Bounds()
	if v.doc.OverlayOpen() || bounds.W == 0 || bounds.X+bounds.W != float32(v.tester.Width) ||
		bounds.Y+bounds.H != float32(v.tester.Height) || progress.title.Text() != downloadingUpdate || progress.percent.Text() != "64%" {
		t.Fatalf("expected a nonmodal download progress card in the bottom right: %+v", bounds)
	}
	u.updatePercent = 100
	v.flush()
	v.tester.Step()
	if progress.title.Text() != installingUpdate || progress.percent.Text() != "100%" {
		t.Fatal("missing installation phase")
	}
	close := progress.close.Bounds()
	v.tester.Click(close.X+close.W/2, close.Y+close.H/2)
	if !u.updateProgressHidden || !u.updatingApp {
		t.Fatal("dismissing the progress card must keep the update running")
	}
	u.updatingApp = false
	v.showUpdateNotice("更新失败，请在通用设置中查看。")
	v.flush()
	v.tester.Step()
	if v.doc.OverlayOpen() || v.updateNotice.layer.Bounds().W == 0 {
		t.Fatal("installation failures should show a nonmodal notification")
	}
}

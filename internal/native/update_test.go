package native

import (
	"fmt"
	"testing"
	"time"

	"github.com/zatxm/proxysail-app/internal/desktop"
)

func TestGeneralUpdateSettings(t *testing.T) {
	u := testUI(t)
	u.navigate("settings")
	u.openDetail("general")
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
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
	hintVisible := func() bool {
		for _, w := range v.widgets {
			if w.text == timing {
				return w.visible
			}
		}
		t.Fatal("missing update timing")
		return false
	}
	if hintVisible() || button("更新状态").visible {
		t.Fatal("timing and status visible before enabling or checking")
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
	if !hintVisible() || !button("更新状态").visible || u.appUpdateStatus != desktop.ErrUpdateProxyDisconnected.Error() {
		t.Fatal("enabling automatic updates should show timing and attempt a check")
	}
	button("更新状态").click()
	if u.popup == nil || u.popup.title != "更新状态" || u.popup.link != desktop.ErrUpdateProxyDisconnected.Error() {
		t.Fatal("missing check result")
	}
	u.closePopup()
	v.flush()
	button("自动更新").click()
	waitJob(t, u)
	v.flush()
	if hintVisible() {
		t.Fatal("timing still visible after disabling automatic updates")
	}
}

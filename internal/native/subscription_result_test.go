package native

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestSubscriptionResultFeedback(t *testing.T) {
	u := testUI(t)
	u.submitSubscription("test", false, func(*profile.ImportReport) (int, error) { return 12, nil })
	waitJob(t, u)
	if u.popup == nil || u.popup.messageClass != "success" || !strings.Contains(u.popup.link, "订阅更新成功，收到 12 个节点") {
		t.Fatal("no explicit update result")
	}
	u.popup = nil
	u.submitSubscription("test", false, func(*profile.ImportReport) (int, error) { return 0, errors.New("fixture error") })
	waitJob(t, u)
	if !strings.Contains(u.err, "订阅更新失败") || !strings.Contains(u.err, "fixture error") || u.popup != nil {
		t.Fatal("failure did not include cause", u.err)
	}
	u.submitSubscription("", true, func(*profile.ImportReport) (int, error) { return 1, nil })
	waitJob(t, u)
	if u.err != "" || u.popup == nil || u.popup.messageClass != "success" || !strings.Contains(u.popup.link, "订阅添加成功") {
		t.Fatal("result lost after navigating back")
	}
}

func TestSubscriptionMaintenance(t *testing.T) {
	u := testUI(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := calls.Add(1)
		fmt.Fprintf(w, "ss://YWVzLTI1Ni1nY206cGFzcw@127.0.0.1:8388#node%d", c)
	}))
	defer server.Close()
	if _, err := u.backend.SaveSubscription("feed", server.URL); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	u.state.Config.Settings.UpdateOnStart = true
	u.startAutomation()
	now := time.Now()
	run := func(at time.Time, count int32) {
		t.Helper()
		u.maintain(at, u.status)
		deadline := time.Now().Add(3 * time.Second)
		for u.subscriptionRunning && time.Now().Before(deadline) {
			u.drain()
			time.Sleep(time.Millisecond)
		}
		if u.subscriptionRunning || calls.Load() != count || u.state.Config.Nodes[0].Name != fmt.Sprintf("node%d", count) {
			t.Fatalf("after %v, requests %d, expected %d, notice %s", at.Sub(now), calls.Load(), count, u.notice)
		}
	}
	run(now, 2)
	u.state.Config.Settings.SubscriptionHours = 1
	run(now.Add(time.Minute), 2)
	run(now.Add(61*time.Minute), 3)
	u.state.Config.Settings.UpdateOnStart = true
	u.subscriptionRetry = map[string]time.Time{"deleted": now}
	run(now.Add(62*time.Minute), 3)
	if len(u.subscriptionRetry) != 0 {
		t.Fatal("deleted subscription retained")
	}
}

func TestLoginStartupInTemporaryProfile(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("requires a file-based login setting")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	if startsOnLogin() {
		t.Fatal("unexpected login entry")
	}
	if err := setStartsOnLogin(true); err != nil || !startsOnLogin() {
		t.Fatalf("enable: %v", err)
	}
	if err := setStartsOnLogin(false); err != nil || startsOnLogin() {
		t.Fatalf("disable: %v", err)
	}
}

func TestPartialNodeImportFeedback(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run(fmt.Sprint(mobile), func(t *testing.T) {
			u := testUI(t)
			v, err := newView(u)
			if err != nil {
				t.Fatal(err)
			}
			defer v.dispose()
			v.mobile = mobile
			u.importNodes()
			u.field("content").SetText("trojan://p@127.0.0.1:443#test\n# comment\nvless://secret@127.0.0.1:443?unknown=PRIVATE")
			u.saveEditor()
			waitJob(t, u)
			v.flush()
			if u.err != "" || len(u.state.Config.Nodes) != 1 || u.popup == nil || !strings.Contains(u.popup.link, "成功导入 1 个节点") || !strings.Contains(u.popup.importIssues, "第 3 行") || strings.Contains(u.popup.importIssues, "PRIVATE") || strings.Contains(u.popup.importIssues, "secret") {
				t.Fatalf("missing result: %v, %+v", u.err, u.popup)
			}
			u.closePopup()
			u.importNodes()
			u.field("content").SetText("bad://secret@127.0.0.1:80\ninvalid://p@127.0.0.1:81")
			u.saveEditor()
			waitJob(t, u)
			if u.err == "" || !strings.Contains(u.err, "第 2 行") || len(u.backend.GetState().Config.Nodes) != 1 {
				t.Fatalf("all-invalid import changed state or lacked a reason: %s", u.err)
			}
		})
	}
}

package native

import (
	"errors"
	"strings"
	"testing"
)

func TestSubscriptionResultFeedback(t *testing.T) {
	u := testUI(t)
	u.submitSubscription("test", false, func() (int, error) { return 12, nil })
	waitJob(t, u)
	if u.popup == nil || !strings.Contains(u.popup.link, "订阅更新成功，收到 12 个节点") {
		t.Fatal("no explicit update result")
	}
	u.popup = nil
	u.submitSubscription("test", false, func() (int, error) { return 0, errors.New("fixture error") })
	waitJob(t, u)
	if !strings.Contains(u.err, "订阅更新失败") || !strings.Contains(u.err, "fixture error") || u.popup != nil {
		t.Fatal("failure did not include cause", u.err)
	}
	u.submitSubscription("", true, func() (int, error) { return 1, nil })
	waitJob(t, u)
	if u.err != "" || u.popup == nil || !strings.Contains(u.popup.link, "订阅添加成功") {
		t.Fatal("result lost after navigating back")
	}
}

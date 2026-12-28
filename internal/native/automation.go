package native

import (
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func subscriptionSummary(s profile.Subscription, now time.Time) string {
	var details []string
	warn := false
	if s.TotalBytes > 0 {
		details = append(details, formatBytes(s.UsedBytes)+" / "+formatBytes(s.TotalBytes))
		warn = s.TotalBytes-s.UsedBytes <= s.TotalBytes/10
	}
	if s.Expires > 0 {
		expires := time.Unix(s.Expires, 0)
		details = append(details, expires.Format("2006-01-02"))
		warn = warn || expires.Before(now.Add(72*time.Hour))
	}
	text := strings.Join(details, " · ")
	if warn {
		return "! " + text
	}
	return text
}

func (u *UI) startAutomation() {
	c := u.state.Config
	u.startupUpdates = c.Settings.UpdateOnStart
	u.wantConnection = u.status.Connected
	if c.Settings.AutoConnect && !u.status.Connected && c.Selected != "" {
		u.connect()
		u.wantConnection = c.Settings.Reconnect
	}
}

func (u *UI) maintain(now time.Time, status desktop.Status) {
	if u.busy || status.Switching {
		return
	}
	c := u.state.Config
	if status.Connected {
		u.retryDelay = 0
		u.retryAt = time.Time{}
	} else if u.wantConnection && c.Settings.Reconnect && c.Selected != "" && !now.Before(u.retryAt) {
		u.retryDelay = min(time.Minute, max(5*time.Second, 2*u.retryDelay))
		u.retryAt = now.Add(u.retryDelay)
		u.submit(u.backend.Connect, nil)
		return
	}
	if u.subscriptionRunning || now.Sub(u.lastCheck) < time.Minute {
		return
	}
	interval := time.Duration(c.Settings.SubscriptionHours) * time.Hour
	if !u.startupUpdates && interval == 0 {
		if !c.Settings.UpdateOnStart {
			clear(u.subscriptionRetry)
		}
		if len(u.subscriptionRetry) == 0 {
			return
		}
	}
	u.lastCheck = now
	retries := u.subscriptionRetry
	u.subscriptionRetry = make(map[string]time.Time, len(retries))
	var due []string
	for _, s := range c.Subscriptions {
		last, _ := time.Parse(time.RFC3339Nano, s.UpdatedAt)
		retry := retries[s.ID]
		if !retry.IsZero() && last.After(retry.Add(-5*time.Minute)) {
			continue
		}
		if now.Before(retry) {
			u.subscriptionRetry[s.ID] = retry
			continue
		}
		if !retry.IsZero() || u.startupUpdates || interval > 0 && now.Sub(last) >= interval {
			due = append(due, s.ID)
		}
	}
	u.startupUpdates = false
	if len(due) == 0 {
		return
	}
	u.subscriptionRunning = true
	go func() {
		failed := map[string]time.Time{}
		for _, id := range due {
			select {
			case <-u.done:
				return
			default:
			}
			if _, err := u.backend.RefreshSubscription(id); err != nil {
				failed[id] = time.Now().Add(5 * time.Minute)
			}
		}
		version := u.version.Load()
		var state desktop.State
		if len(failed) < len(due) {
			state = u.backend.GetState()
		}
		u.post(update{background: true, apply: func() {
			u.subscriptionRunning = false
			if len(failed) > 0 {
				maps.Copy(u.subscriptionRetry, failed)
				u.notice, u.noticeClass = fmt.Sprintf("%d 个订阅更新失败，原节点已保留", len(failed)), "error"
			}
			if len(failed) < len(due) {
				if u.version.Load() != version {
					return
				}
				u.state = state
				u.delays = state.NodeDelays
				u.connectedProbeID = ""
				u.nodesDirty = true
				u.notify()
			}
		}})
	}()
}

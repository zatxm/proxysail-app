package desktop

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"syscall"

	"github.com/zatxm/proxysail-app/internal/profile"
)

var errSubscriptionRedirect = errors.New("订阅重定向无效（最多 5 次，HTTPS 不能降级）")

func isSubscriptionLink(u *url.URL) bool {
	switch u.Scheme {
	case "karing", "clash", "stash":
		return u.Host == "install-config"
	case "sing-box":
		return u.Host == "import-remote-profile"
	}
	return false
}

func normalizeSubscriptionLink(sub profile.Subscription) profile.Subscription {
	sub.URL = strings.TrimSpace(sub.URL)
	if u, err := url.Parse(sub.URL); err == nil && isSubscriptionLink(u) {
		q := u.Query()
		sub.URL = strings.TrimSpace(q.Get("url"))
		if sub.Password == "" {
			sub.Password = q.Get("decrypt-password")
		}
		if sub.Name == "" {
			sub.Name = q.Get("name")
			if sub.Name == "" {
				sub.Name = u.Fragment
			}
			if sub.Name == "" {
				if address, err := url.Parse(sub.URL); err == nil {
					sub.Name = address.Hostname()
				}
			}
		}
	}
	sub.URL = githubRaw(sub.URL)
	return sub
}

func subscriptionUsage(sub *profile.Subscription, value string) {
	sub.UsedBytes, sub.TotalBytes, sub.Expires = 0, 0, 0
	var upload, download int64
	for part := range strings.SplitSeq(value, ";") {
		key, val, _ := strings.Cut(part, "=")
		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			upload = n
		case "download":
			download = n
		case "total":
			sub.TotalBytes = n
		case "expire":
			if n <= 253402300799 {
				sub.Expires = n
			}
		}
	}
	if upload <= math.MaxInt64-download {
		sub.UsedBytes = upload + download
	}
}

func (a *App) subscriptionNodes(sub *profile.Subscription, report *profile.ImportReport) ([]profile.Node, string, error) {
	content, err := a.fetchSubscription(sub)
	if err != nil {
		return nil, "", err
	}
	content, err = a.expandClashProviders(content, *sub, report)
	if err != nil {
		return nil, "", err
	}
	return report.ParseSubscription(content, *sub, "[Rule]\n")
}

func subscriptionDownloadError(err error) error {
	// net/http errors include the full subscription URL, which can contain credentials.
	switch {
	case errors.Is(err, errSubscriptionRedirect):
		return errSubscriptionRedirect
	case errors.Is(err, syscall.ECONNREFUSED):
		var op *net.OpError
		var request *url.Error
		if errors.As(err, &op) && errors.As(err, &request) && op.Op == "dial" {
			if addr, ok := op.Addr.(*net.TCPAddr); ok && addr.IP.IsLoopback() {
				if u, e := url.Parse(request.URL); e == nil && net.ParseIP(u.Hostname()) == nil && !strings.EqualFold(u.Hostname(), "localhost") {
					return errors.New("订阅域名解析到了本机，连接被拒绝。请检查 DNS 设置或更换网络。")
				}
			}
		}
		return errors.New("订阅服务器拒绝连接，请检查订阅地址和端口")
	case errors.Is(err, syscall.ECONNRESET):
		return errors.New("订阅服务器重置了连接，请稍后重试")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("下载订阅超时，请检查网络后重试")
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("订阅服务器提前断开了连接，请重试")
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return errors.New("无法解析订阅服务器域名，请检查 DNS 设置")
	}
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		return errors.New("订阅服务器的 TLS 证书验证失败")
	}
	return errors.New("下载订阅失败，请检查网络和订阅地址")
}

func syncSubscriptionRules(c *profile.Config, sub profile.Subscription, content string, nodes []profile.Node) error {
	if content != "" {
		var err error
		content, err = c.ImportPolicyGroups(content, "overlay:"+sub.ID, nodes)
		if err != nil {
			return err
		}
	}
	overlays := make([]profile.RuleOverlay, 0, len(c.RuleOverlays)+1)
	found := false
	for _, old := range c.RuleOverlays {
		if old.ID != sub.ID {
			overlays = append(overlays, old)
			continue
		}
		found = true
		if content != "" {
			old.Name = sub.Name
			old.Content = content
			old.NodeIDs = nil
			for _, n := range nodes {
				old.NodeIDs = append(old.NodeIDs, n.ID)
			}
			overlays = append(overlays, old)
		}
	}
	if content != "" && !found {
		if len(overlays) >= 1000 {
			return errors.New("附加规则数量超过限制")
		}
		overlay := profile.RuleOverlay{ID: sub.ID, Name: sub.Name, Content: content}
		for _, n := range nodes {
			overlay.NodeIDs = append(overlay.NodeIDs, n.ID)
		}
		for _, s := range c.Subscriptions {
			if s.ID == sub.ID {
				overlay.SubscriptionID = sub.ID
				break
			}
		}
		// New subscriptions are appended to the profile after their rules are prepared.
		if sub.URL != "" {
			overlay.SubscriptionID = sub.ID
		}
		overlays = append(overlays, overlay)
	}
	c.RuleOverlays = overlays
	return nil
}

func removeOverlayNodes(c *profile.Config, deleted map[string]bool) {
	overlays := make([]profile.RuleOverlay, 0, len(c.RuleOverlays))
	for _, o := range c.RuleOverlays {
		ids := make([]string, 0, len(o.NodeIDs))
		for _, id := range o.NodeIDs {
			if !deleted[id] {
				ids = append(ids, id)
			}
		}
		o.NodeIDs = ids
		if len(ids) > 0 || o.SubscriptionID != "" {
			overlays = append(overlays, o)
		}
	}
	c.RuleOverlays = overlays
}

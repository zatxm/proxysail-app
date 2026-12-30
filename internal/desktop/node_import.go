package desktop

import (
	"errors"
	"fmt"
	"github.com/goccy/go-json"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zatxm/proxysail-app/internal/profile"
	"go.uber.org/zap"
)

type importGroup struct {
	sub   profile.Subscription
	nodes []profile.Node
	rules string
}

func githubRaw(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() != "github.com" {
		return raw
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) >= 5 && parts[2] == "blob" {
		u.Host = "raw.githubusercontent.com"
		u.Path = "/" + strings.Join(append(parts[:2], parts[3:]...), "/")
		return u.String()
	}
	return raw
}

// HTTP proxies and subscription downloads share the same URL schemes. A
// named endpoint or a root URL with node options can be a credentialless
// proxy. Never fetch it to decide which kind of link it is.
func isHTTPNodeLink(u *url.URL) bool {
	if u.User != nil {
		return true
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	q := u.Query()
	if q.Has("token") || q.Has("flag") || q.Has("format") {
		return false
	}
	for key := range q {
		switch strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "-", ""), "_", "")) {
		case "sni", "servername", "peer", "allowinsecure", "insecure", "skipcertverify",
			"fp", "fingerprint", "clientfingerprint", "alpn", "pinsha256", "pcs", "pinnedpeercertsha256", "tlssha256", "tlspubkeysha256",
			"tfo", "tcpfastopen", "fastopen", "udp", "username", "password":
			return true
		}
	}
	return u.Port() != "" && u.Fragment != "" && u.RawQuery == ""
}

func decodeImportText(content string) string {
	// Single encoded subscriptions can themselves contain a list of URLs.
	if !strings.ContainsAny(content, "\n{}[]") && !strings.Contains(content, "://") {
		if decoded, err := profile.DecodeBase64(strings.Join(strings.Fields(content), "")); err == nil && len(decoded) <= profile.MaxImport {
			return strings.TrimSpace(string(decoded))
		}
	}
	return content
}

func importReport(reports []*profile.ImportReport) *profile.ImportReport {
	if len(reports) > 0 && reports[0] != nil {
		*reports[0] = profile.ImportReport{}
		return reports[0]
	}
	return new(profile.ImportReport)
}

func (a *App) Import(content string, reports ...*profile.ImportReport) (int, error) {
	report := importReport(reports)
	content = strings.TrimSpace(content)
	if !strings.ContainsAny(content, "\r\n") && (filepath.IsAbs(content) || strings.HasPrefix(content, "~/")) {
		var err error
		content, err = a.readImport(content, profile.MaxConfig)
		if err == nil {
			content, err = nodeFileContent(content)
		}
		if err != nil {
			return 0, err
		}
	}
	if len(content) <= profile.MaxConfig && strings.HasPrefix(content, "{") {
		var kind struct {
			Format string `json:"format"`
		}
		if json.Unmarshal([]byte(content), &kind) == nil && strings.HasPrefix(kind.Format, "proxysail-nodes/") {
			return a.importNodeBundle(content, report)
		}
	}
	if len(content) > profile.MaxSubscription {
		return 0, errors.New("订阅内容不能超过 32 MiB")
	}
	content = decodeImportText(content)
	var groups []importGroup
	var local []string
	addGroup := func(prefix string, g importGroup, issues profile.ImportReport, err error) {
		if err != nil && issues.Skipped == 0 {
			report.Skip(fmt.Errorf("%s%w", prefix, err))
			return
		}
		report.Merge(prefix, issues)
		if err == nil {
			groups = append(groups, g)
		}
	}
	addLocal := func(text string, prefix string) error {
		var issues profile.ImportReport
		content, err := a.expandClashProviders(text, profile.Subscription{}, &issues)
		if err != nil {
			return err
		}
		nodes, rules, err := issues.ParseImportWithRules(content, "[Rule]\n")
		if err != nil && issues.Skipped == 0 && len(groups) == 0 && prefix == "" {
			return err
		}
		addGroup(prefix, importGroup{nodes: nodes, rules: rules}, issues, err)
		return nil
	}
	structured := profile.IsProxyText(content) || strings.HasPrefix(content, "{") || strings.HasPrefix(content, "[") || strings.Contains(content, "proxies:") || strings.Contains(content, "outbounds:") || strings.Contains(content, "proxy-providers:")
	if structured || len(content) > profile.MaxImport {
		local = append(local, content)
	} else {
		type inputLine struct {
			text  string
			depth int
		}
		var queue []inputLine
		for _, line := range strings.Split(content, "\n") {
			queue = append(queue, inputLine{line, 0})
		}
		for i := 0; i < len(queue); i++ {
			line := strings.TrimSpace(queue[i].text)
			if line == "" || strings.HasPrefix(line, "#") {
				local = append(local, "#")
				continue
			}
			if !strings.Contains(line, "://") && queue[i].depth < 4 {
				if decoded, err := profile.DecodeBase64(line); err == nil && len(decoded) <= profile.MaxImport && utf8.Valid(decoded) {
					value := strings.TrimSpace(string(decoded))
					local = append(local, "#")
					if profile.IsProxyText(value) || strings.HasPrefix(value, "{") || strings.HasPrefix(value, "[") || strings.Contains(value, "proxies:") || strings.Contains(value, "outbounds:") || strings.Contains(value, "proxy-providers:") {
						if err := addLocal(value, fmt.Sprintf("第 %d 行：", i+1)); err != nil {
							report.Skip(fmt.Errorf("第 %d 行：%w", i+1, err))
						}
					} else {
						for _, piece := range strings.Split(value, "\n") {
							queue = append(queue, inputLine{piece, queue[i].depth + 1})
						}
					}
					continue
				}
			}
			parsed, err := url.Parse(line)
			name, password := "", ""
			explicitSubscription := err == nil && isSubscriptionLink(parsed)
			if explicitSubscription {
				name, password = parsed.Query().Get("name"), parsed.Query().Get("decrypt-password")
				if name == "" {
					name = parsed.Fragment
				}
				line = parsed.Query().Get("url")
				if strings.Contains(line, "|") && !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
					local = append(local, strings.Split(line, "|")...)
					continue
				}
				parsed, err = url.Parse(line)
				if err != nil || line == "" {
					report.Skip(fmt.Errorf("第 %d 行：订阅链接缺少有效地址", i+1))
					local = append(local, "#")
					continue
				}
			}
			if err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" && (explicitSubscription || !isHTTPNodeLink(parsed)) {
				var issues profile.ImportReport
				group, err := a.subscriptionImportGroup(profile.Subscription{URL: line, Name: name, Password: password, KeepRules: true}, &issues)
				addGroup("订阅 "+parsed.Hostname()+"：", group, issues, err)
				local = append(local, "#")
			} else {
				local = append(local, line)
			}
		}
	}
	if text := strings.Join(local, "\n"); strings.Trim(text, "# \n") != "" {
		if err := addLocal(text, ""); err != nil {
			return 0, err
		}
	}
	if len(groups) == 0 {
		return 0, report.NoNodes()
	}
	return a.commitImport(groups)
}

func (a *App) ImportSubscription(address string, keepRules bool) (int, error) {
	return a.ImportSubscriptionOptions(profile.Subscription{URL: address, KeepRules: keepRules})
}

func (a *App) ImportSubscriptionOptions(sub profile.Subscription, reports ...*profile.ImportReport) (int, error) {
	sub.ID = ""
	group, err := a.subscriptionImportGroup(sub, importReport(reports))
	if err != nil {
		return 0, err
	}
	return a.commitImport([]importGroup{group})
}

func subscriptionForImport(sub profile.Subscription) profile.Subscription {
	sub = normalizeSubscriptionLink(sub)
	if parsed, err := url.Parse(sub.URL); err == nil && sub.Name == "" {
		sub.Name = parsed.Hostname()
		if sub.Name == "raw.githubusercontent.com" {
			sub.Name = path.Base(parsed.Path)
		}
	}
	return sub
}

func (a *App) subscriptionImportGroup(sub profile.Subscription, report *profile.ImportReport) (importGroup, error) {
	if sub.ID == "" {
		sub = subscriptionForImport(sub)
		sub.ID = profile.ID()
	}
	if err := sub.Validate(); err != nil {
		return importGroup{}, err
	}
	nodes, rules, err := a.subscriptionNodes(&sub, report)
	if err != nil {
		return importGroup{}, err
	}
	sub.UpdatedAt = time.Now().Format(time.RFC3339Nano)
	for i := range nodes {
		nodes[i].Source = sub.ID
	}
	return importGroup{sub, nodes, rules}, nil
}

func (a *App) commitImport(groups []importGroup) (int, error) {
	nodeGroups := make([][]profile.Node, len(groups))
	for i := range groups {
		nodeGroups[i] = groups[i].nodes
	}
	a.fillNodeFlags(nodeGroups...)
	a.connectionMu.Lock()
	defer a.connectionMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.config
	c.Nodes = append([]profile.Node{}, c.Nodes...)
	c.Subscriptions = append([]profile.Subscription{}, c.Subscriptions...)
	count := 0
	for _, g := range groups {
		if g.sub.ID != "" {
			if len(c.Subscriptions) >= 30 {
				return 0, errors.New("最多保存 30 个订阅")
			}
			c.Subscriptions = append(c.Subscriptions, g.sub)
		}
		if g.rules != "" {
			ruleSub := g.sub
			if ruleSub.ID == "" {
				ruleSub.ID = profile.ID()
				ruleSub.Name = "导入节点"
			}
			if err := syncSubscriptionRules(&c, ruleSub, g.rules, g.nodes); err != nil {
				return 0, err
			}
		}
		c.Nodes = append(c.Nodes, g.nodes...)
		count += len(g.nodes)
	}
	if len(c.Nodes) > profile.MaxNodes {
		return 0, errors.New("最多保存 100000 个节点")
	}
	if c.Selected == "" {
		c.Selected = groups[0].nodes[0].ID
	}
	if err := a.commit(c); err != nil {
		return 0, err
	}
	a.log.Info("nodes imported", zap.Int("count", count))
	return count, nil
}

package desktop

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/profile"
)

const nodeFormat = "proxysail-nodes/v2"

type nodeBundle struct {
	Format        string                `json:"format"`
	Nodes         []profile.Node        `json:"nodes"`
	Subscriptions []string              `json:"subscriptions"`
	PolicyGroups  []profile.PolicyGroup `json:"policyGroups,omitempty"`
	RuleOverlays  []profile.RuleOverlay `json:"ruleOverlays,omitempty"`
	Selected      string                `json:"selected,omitempty"`
}

// Importing a second time updates the same IDs. Unrelated local nodes stay in place.
func mergeIDs[T any](original, incoming []T, id func(T) string) []T {
	out := slices.Clone(original)
	index := make(map[string]int, len(out))
	for i, x := range out {
		index[id(x)] = i
	}
	for _, x := range incoming {
		if i, ok := index[id(x)]; ok {
			out[i] = x
		} else {
			index[id(x)] = len(out)
			out = append(out, x)
		}
	}
	return out
}
func (a *App) importNodeBundle(data string, reports ...*profile.ImportReport) (int, error) {
	report := importReport(reports)
	var b nodeBundle
	input := struct {
		*nodeBundle
		Nodes         []json.RawMessage `json:"nodes"`
		Subscriptions []json.RawMessage `json:"subscriptions"`
	}{nodeBundle: &b}
	if err := json.Unmarshal([]byte(data), &input); err != nil {
		return 0, err
	}
	if b.Format != nodeFormat {
		return 0, errors.New("节点文件版本不受支持")
	}
	if len(input.Nodes) > profile.MaxNodes || len(input.Subscriptions) > 30 {
		return 0, errors.New("配置条目超过限制")
	}
	seen := map[string]bool{}
	for i, raw := range input.Nodes {
		var n profile.Node
		if json.Unmarshal(raw, &n) != nil || n.ID == "" || n.Source != "" || seen[n.ID] {
			report.Skip(fmt.Errorf("节点 %d：节点格式无效或标识重复", i+1))
			continue
		}
		if err := n.Validate(); err != nil {
			report.Skip(fmt.Errorf("节点 %d：%w", i+1, err))
			continue
		}
		seen[n.ID] = true
		b.Nodes = append(b.Nodes, n)
	}
	if len(b.Nodes) == 0 && len(input.Subscriptions) == 0 {
		return 0, report.NoNodes()
	}
	if report.Skipped > 0 {
		if !seen[b.Selected] {
			b.Selected = ""
		}
		for _, g := range b.PolicyGroups {
			for _, member := range g.Members {
				if id, ok := strings.CutPrefix(member, "node:"); ok && !seen[id] {
					report.RulesSkipped = true
				}
			}
		}
		for _, o := range b.RuleOverlays {
			if slices.ContainsFunc(o.NodeIDs, func(id string) bool { return !seen[id] }) {
				report.RulesSkipped = true
			}
		}
		if report.RulesSkipped {
			b.PolicyGroups, b.RuleOverlays = nil, nil
		}
	}
	sample := profile.Default()
	sample.Nodes, sample.RuleOverlays, sample.Selected = b.Nodes, b.RuleOverlays, b.Selected
	sample.PolicyGroups = b.PolicyGroups
	if err := sample.ValidateSnapshot(); err != nil {
		return 0, err
	}
	for _, o := range b.RuleOverlays {
		if o.SubscriptionID != "" {
			return 0, errors.New("规则订阅不存在")
		}
		for _, id := range o.NodeIDs {
			if !seen[id] {
				return 0, errors.New("规则节点不存在")
			}
		}
	}
	before := a.snapshotConfig()
	seenURLs := make(map[string]bool)
	subscriptions := slices.Clone(before.Subscriptions)
	type download struct {
		importGroup
		issues profile.ImportReport
	}
	var feeds []download
	count := len(b.Nodes)
	for i, raw := range input.Subscriptions {
		var address string
		if json.Unmarshal(raw, &address) != nil {
			report.Skip(fmt.Errorf("订阅 %d：订阅地址必须是有效的 HTTP 或 HTTPS URL", i+1))
			continue
		}
		sub := subscriptionForImport(profile.Subscription{URL: address, KeepRules: true})
		if seenURLs[sub.URL] {
			continue
		}
		seenURLs[sub.URL] = true
		at := slices.IndexFunc(subscriptions, func(s profile.Subscription) bool { return s.URL == sub.URL })
		if at >= 0 {
			sub = subscriptions[at]
		}
		var issues profile.ImportReport
		group, err := a.subscriptionImportGroup(sub, &issues)
		if err != nil && issues.Skipped == 0 {
			issues.Skip(err)
		}
		report.Merge(fmt.Sprintf("订阅 %d：", i+1), issues)
		if err != nil {
			continue
		}
		count += len(group.nodes)
		if count > profile.MaxNodes {
			return 0, errors.New("最多保存 100000 个节点")
		}
		if at < 0 {
			subscriptions = append(subscriptions, group.sub)
		} else {
			subscriptions[at] = group.sub
		}
		feeds = append(feeds, download{group, issues})
	}
	if count == 0 {
		return 0, report.NoNodes()
	}
	nodeGroups := [][]profile.Node{b.Nodes}
	for _, feed := range feeds {
		nodeGroups = append(nodeGroups, feed.nodes)
	}
	a.fillNodeFlags(nodeGroups...)
	a.connectionMu.Lock()
	defer a.connectionMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.config
	c.Nodes = mergeIDs(c.Nodes, b.Nodes, func(n profile.Node) string { return n.ID })
	if c.Selected == "" {
		c.Selected = b.Selected
		if c.Selected == "" && len(c.Nodes) > 0 {
			c.Selected = c.Nodes[0].ID
		}
	}
	if len(feeds) > 0 {
		if !slices.Equal(before.Subscriptions, c.Subscriptions) {
			return 0, errors.New("订阅已被其他操作更新，请刷新后重试")
		}
		c.Subscriptions = subscriptions
		for _, feed := range feeds {
			if _, _, err := replaceSubscriptionNodes(&c, feed.sub, feed.nodes, feed.rules, a.activeNode, feed.issues); err != nil {
				return 0, err
			}
		}
	}
	c.PolicyGroups = profile.MergePolicyGroups(c.PolicyGroups, b.PolicyGroups)
	c.RuleOverlays = mergeIDs(c.RuleOverlays, b.RuleOverlays, func(o profile.RuleOverlay) string { return o.ID })
	if err := c.ValidateSnapshot(); err != nil {
		return 0, err
	}
	if err := a.commit(c); err != nil {
		return 0, err
	}
	return count, nil
}

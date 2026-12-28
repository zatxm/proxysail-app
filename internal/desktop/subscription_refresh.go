package desktop

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/routing"
	"go.uber.org/zap"
)

// Download outside the connection lock. Only the version we started from may
// be replaced, even when two requests finish in the same second.
func (a *App) refresh(sub profile.Subscription, expected *profile.Subscription, report *profile.ImportReport) (count int, err error) {
	stage := "fetch"
	defer func() {
		if err != nil {
			a.log.Warn("subscription update failed", zap.String("stage", stage))
		}
	}()
	nodes, rules, err := a.subscriptionNodes(&sub, report)
	if err != nil {
		return 0, err
	}
	if len(nodes) == 0 {
		return 0, errors.New("订阅中没有可用节点")
	}
	a.fillNodeFlags(nodes)
	a.connectionMu.Lock()
	defer a.connectionMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()

	stage = "revision"
	c := a.config
	c.Subscriptions = slices.Clone(c.Subscriptions)
	sub.UpdatedAt = time.Now().Format(time.RFC3339Nano)
	if expected == nil {
		if len(c.Subscriptions) >= 30 {
			return 0, errors.New("最多保存 30 个订阅")
		}
		c.Subscriptions = append(c.Subscriptions, sub)
	} else {
		i := slices.IndexFunc(c.Subscriptions, func(s profile.Subscription) bool { return s.ID == sub.ID })
		if i < 0 {
			return 0, errors.New("订阅已被删除，未应用本次更新")
		}
		if c.Subscriptions[i] != *expected {
			return 0, errors.New("订阅已被其他操作更新，请刷新后重试")
		}
		c.Subscriptions[i] = sub
	}

	stage = "rules"
	active := ""
	if a.connectionCancel != nil {
		active = a.activeNode
	}
	retained, invalidated, err := replaceSubscriptionNodes(&c, sub, nodes, rules, active, *report)
	if err != nil {
		return 0, err
	}
	stage = "commit"
	if err := a.commitConfig(c, false, nil); err != nil {
		return 0, fmt.Errorf("应用订阅配置失败：%w", err)
	}
	for _, id := range invalidated {
		delete(a.nodeDelays, id)
	}
	a.log.Info("subscription updated", zap.Int("count", len(nodes)), zap.Int("retained", retained))
	return len(nodes), nil
}

// Match exact entries first, consuming each ID once. Then match unambiguous
// names (credential/endpoint rotation) or unchanged endpoints (rename).
func reconcileSubscription(old, next []profile.Node, preferred map[string]bool) ([]bool, []string) {
	used, matched := make([]bool, len(old)), make([]bool, len(next))
	var invalidated []string
	match := func(key func(profile.Node) string, exact bool) {
		byKey := make(map[string][]int, len(old))
		for i, n := range old {
			if used[i] {
				continue
			}
			k := key(n)
			ids := append(byKey[k], i)
			if exact && preferred[n.ID] && !preferred[old[ids[0]].ID] {
				ids[0], ids[len(ids)-1] = i, ids[0]
			}
			byKey[k] = ids
		}
		if len(byKey) == 0 {
			return
		}
		keys := make([]string, len(next))
		counts := map[string]int{}
		for i, n := range next {
			if !matched[i] {
				keys[i] = key(n)
				if !exact {
					counts[keys[i]]++
				}
			}
		}
		for i, k := range keys {
			ids := byKey[k]
			if matched[i] || len(ids) == 0 || (!exact && (len(ids) != 1 || counts[k] != 1)) {
				continue
			}
			j := ids[0]
			byKey[k] = ids[1:]
			used[j], matched[i] = true, true
			if exact {
				next[i] = old[j]
			} else {
				next[i].ID = old[j].ID
				next[i].Favorite = old[j].Favorite
				// Keep the user's override across a credential or address rotation.
				if mode := old[j].TextOption("fragment-mode"); mode != "" && next[i].Option("fragment-mode") == nil &&
					old[j].Kind() == next[i].Kind() && old[j].UsesQUIC() == next[i].UsesQUIC() {
					next[i] = next[i].Clone()
					next[i].SetOption("fragment-mode", mode)
					if mode == "custom" {
						previous := old[j].Clone()
						for _, key := range []string{"fragment", "record-fragment", "fragment-opts", "fragment-fallback-delay", "mixed-sni-case", "enable-padding", "padding-size"} {
							delete(next[i].Options, key)
							if value := previous.Option(key); value != nil {
								next[i].SetOption(key, value)
							}
						}
					}
					if sameNodeConnection(next[i], old[j]) {
						next[i] = old[j]
						continue
					}
				}
				if next[i].Server == old[j].Server && old[j].Flag != "" {
					next[i].Flag = old[j].Flag
				}
				invalidated = append(invalidated, old[j].ID)
			}
		}
	}
	match(profile.URI, true)
	match(func(n profile.Node) string { return n.Kind() + "\x00" + n.Name }, false)
	match(func(n profile.Node) string { n.Name = ""; return profile.URI(n) }, false)
	return used, invalidated
}

func replaceSubscriptionNodes(c *profile.Config, sub profile.Subscription, nodes []profile.Node, rules, active string, report profile.ImportReport) (int, []string, error) {
	var old []profile.Node
	others := make([]profile.Node, 0, len(c.Nodes))
	at := -1
	for _, n := range c.Nodes {
		if n.Source != sub.ID {
			others = append(others, n)
			continue
		}
		if at < 0 {
			at = len(others)
		}
		old = append(old, n)
	}
	if at < 0 {
		at = len(others)
	}
	for i := range nodes {
		nodes[i].Source = sub.ID
	}
	protected := map[string]bool{active: true}
	if d := c.Settings.DNS; d != nil && d.ProxyRoute == "node" {
		protected[d.ProxyNode] = true
	}
	used, invalidated := reconcileSubscription(old, nodes, protected)
	// Resolve provider policies against the fresh feed only, before retaining
	// removed nodes still referenced by this session or a user rule.
	if !report.RulesSkipped {
		if err := syncSubscriptionRules(c, sub, rules, nodes); err != nil {
			return 0, nil, err
		}
	}
	var retained []profile.Node
	if slices.Contains(used, false) {
		keep := func(ref string) {
			if id, ok := strings.CutPrefix(ref, "node:"); ok {
				protected[id] = true
			}
		}
		if err := inspectUserPolicies(*c, keep); err != nil {
			return 0, nil, err
		}
		for i, n := range old {
			if used[i] {
				continue
			}
			// A partial feed cannot tell us which missing entries were actually removed.
			if report.Skipped > 0 || protected[n.ID] {
				retained = append(retained, n)
			} else {
				invalidated = append(invalidated, n.ID)
			}
		}
	}
	if len(others)+len(nodes)+len(retained) > profile.MaxNodes {
		return 0, nil, errors.New("更新后节点数超过 100000，已保留原配置")
	}
	c.Nodes = make([]profile.Node, 0, len(others)+len(nodes)+len(retained))
	c.Nodes = append(c.Nodes, others[:at]...)
	c.Nodes = append(c.Nodes, nodes...)
	c.Nodes = append(c.Nodes, retained...)
	c.Nodes = append(c.Nodes, others[at:]...)
	if !slices.ContainsFunc(c.Nodes, func(n profile.Node) bool { return n.ID == c.Selected }) {
		c.Selected = nodes[0].ID
	}
	return len(retained), invalidated, nil
}

func inspectUserPolicies(c profile.Config, keep func(string)) error {
	for _, g := range c.PolicyGroups {
		for _, ref := range g.Members {
			keep(ref)
		}
	}
	for _, r := range c.Rules {
		keep(r.Action)
	}
	for _, f := range c.Files {
		if strings.Contains(f.Content, "node:") || strings.Contains(f.Content, "group:") {
			p, err := routing.Parse(f.Content)
			if err != nil {
				return err
			}
			routing.InspectPolicies(f.Content, p, keep)
		}
	}
	return nil
}

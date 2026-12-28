package desktop

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func subscriptionSettings(s profile.Subscription) profile.Subscription {
	s.UpdatedAt = ""
	s.UsedBytes, s.TotalBytes, s.Expires = 0, 0, 0
	return s
}

// Never filter in place: the running connection still uses the original slices.
func withoutSubscriptionCache(c profile.Config) profile.Config {
	if len(c.Subscriptions) == 0 && !slices.ContainsFunc(c.Nodes, func(n profile.Node) bool { return n.Source != "" }) {
		return c
	}
	c.Subscriptions = slices.Clone(c.Subscriptions)
	for i, sub := range c.Subscriptions {
		c.Subscriptions[i] = subscriptionSettings(sub)
	}
	nodes := c.Nodes
	c.Nodes = []profile.Node{}
	for _, n := range nodes {
		if c.NodeGroup(n) == "" {
			n.Source = ""
			c.Nodes = append(c.Nodes, n)
		}
	}
	c.RuleOverlays = slices.DeleteFunc(slices.Clone(c.RuleOverlays), func(o profile.RuleOverlay) bool {
		return o.SubscriptionID != "" || c.HasNodeGroup(o.ID)
	})
	c.PolicyGroups = localPolicyGroups(c)
	return c
}

func localPolicyGroups(c profile.Config) []profile.PolicyGroup {
	return slices.DeleteFunc(slices.Clone(c.PolicyGroups), func(g profile.PolicyGroup) bool {
		id, ok := strings.CutPrefix(g.Source, "overlay:")
		return ok && c.HasNodeGroup(id)
	})
}

// Keep references used by the user's own settings, never a provider's connection details.
type subscriptionRef struct {
	ID, Source string
	Node       string `json:"node,omitempty"`
	Group      string `json:"group,omitempty"`
	Favorite   bool   `json:"favorite,omitempty"`
}

// The same feed may reuse a display name. Distinguish occurrences without
// serializing endpoints or credentials that the provider can rotate.
type subscriptionNames map[[16]byte]int

func (names subscriptionNames) next(n profile.Node) [16]byte {
	sum := sha256.Sum256([]byte(n.Source + "\x00" + n.Kind() + "\x00" + n.Name))
	key := [16]byte(sum[:16])
	names[key]++
	if names[key] > 1 {
		sum = sha256.Sum256([]byte(fmt.Sprintf("%x:%d", key, names[key])))
	}
	return [16]byte(sum[:16])
}

type backupSnapshot struct {
	profile.Config
	Refs []subscriptionRef `json:"subscriptionRefs,omitempty"`
}

func makeBackupSnapshot(c profile.Config) (backupSnapshot, error) {
	b := backupSnapshot{Config: withoutSubscriptionCache(c)}
	if len(c.Subscriptions) == 0 {
		return b, nil
	}
	refs := map[string]bool{"node:" + c.Selected: true}
	if d := c.Settings.DNS; d != nil && d.ProxyRoute == "node" {
		refs["node:"+d.ProxyNode] = true
	}
	if err := inspectUserPolicies(b.Config, func(ref string) { refs[ref] = true }); err != nil {
		return b, err
	}
	names := subscriptionNames{}
	for _, n := range c.Nodes {
		if c.NodeGroup(n) == "" {
			continue
		}
		key := names.next(n)
		if n.Favorite || refs["node:"+n.ID] {
			b.Refs = append(b.Refs, subscriptionRef{ID: n.ID, Source: n.Source, Node: fmt.Sprintf("%x", key), Favorite: n.Favorite})
		}
	}
	for _, g := range c.PolicyGroups {
		id, ok := strings.CutPrefix(g.Source, "overlay:")
		if ok && c.HasNodeGroup(id) && refs[g.Ref()] {
			b.Refs = append(b.Refs, subscriptionRef{ID: g.ID, Source: id, Group: g.SourceName})
		}
	}
	slices.SortFunc(b.Refs, func(x, y subscriptionRef) int { return strings.Compare(x.ID, y.ID) })
	return b, nil
}

// Resolve feeds before taking the connection lock. A routine sync reuses each
// unchanged local feed, including its live traffic counters and generated rules.
func (a *App) restoreSubscriptions(b backupSnapshot, current profile.Config) (profile.Config, error) {
	c := b.Config
	if c.Version != 1 {
		return c, errors.New("配置版本不受支持")
	}
	if len(c.Subscriptions) > 30 || len(c.Nodes) > profile.MaxNodes {
		return c, errors.New("配置条目超过限制")
	}
	seen := map[string]bool{}
	for _, s := range c.Subscriptions {
		if s.ID == "" || seen[s.ID] || s.Validate() != nil {
			return c, errors.New("配置中的订阅无效")
		}
		seen[s.ID] = true
	}
	for _, n := range c.Nodes {
		if seen[n.Source] {
			return c, errors.New("备份中包含重复的订阅数据")
		}
	}
	needed := map[string]map[string]subscriptionRef{}
	for _, ref := range b.Refs {
		if !seen[ref.Source] || ref.ID == "" || (ref.Node == "") == (ref.Group == "") {
			return c, errors.New("备份内容无效")
		}
		if _, exists := needed[ref.Source][ref.ID]; exists {
			return c, errors.New("备份内容无效")
		}
		if needed[ref.Source] == nil {
			needed[ref.Source] = make(map[string]subscriptionRef)
		}
		needed[ref.Source][ref.ID] = ref
	}
	for i, sub := range c.Subscriptions {
		if reuseSubscription(&c, i, current, needed[sub.ID]) {
			continue
		}
		var issues profile.ImportReport
		feed, err := a.subscriptionImportGroup(sub, &issues)
		if err != nil {
			return c, fmt.Errorf("恢复订阅 %d 失败：%w", i+1, err)
		}
		nodes := feed.nodes
		if len(nodes)+len(c.Nodes) > profile.MaxNodes {
			return c, errors.New("最多保存 100000 个节点")
		}
		a.fillNodeFlags(nodes)
		c.Subscriptions[i] = feed.sub
		refs := map[string]subscriptionRef{}
		var groups []profile.PolicyGroup
		for _, ref := range needed[sub.ID] {
			if ref.Group != "" {
				g := profile.PolicyGroup{ID: ref.ID, Source: "overlay:" + sub.ID, SourceName: ref.Group}
				g.Name = ref.Group
				groups = append(groups, g)
			} else {
				refs[ref.Node] = ref
			}
		}
		if len(groups) > 0 {
			c.PolicyGroups = profile.MergePolicyGroups(c.PolicyGroups, groups)
		}
		names := subscriptionNames{}
		for j := range nodes {
			n := &nodes[j]
			if len(refs) == 0 {
				break
			}
			key := fmt.Sprintf("%x", names.next(*n))
			if ref, ok := refs[key]; ok {
				n.ID, n.Favorite = ref.ID, ref.Favorite
				delete(refs, key)
			}
		}
		for _, ref := range refs {
			if ref.ID == c.Selected {
				c.Selected = ""
			}
		}
		if err := syncSubscriptionRules(&c, sub, feed.rules, nodes); err != nil {
			return c, err
		}
		c.Nodes = append(c.Nodes, nodes...)
	}
	return c, c.ValidateSnapshot()
}

func reuseSubscription(c *profile.Config, index int, current profile.Config, refs map[string]subscriptionRef) bool {
	sub := c.Subscriptions[index]
	at := slices.IndexFunc(current.Subscriptions, func(old profile.Subscription) bool {
		return subscriptionSettings(old) == sub
	})
	if at < 0 {
		return false
	}
	start, groups, matched := len(c.Nodes), len(c.PolicyGroups), 0
	for _, n := range current.Nodes {
		if n.Source == sub.ID {
			ref, ok := refs[n.ID]
			if ok {
				matched++
			}
			n.Favorite = ref.Favorite
			c.Nodes = append(c.Nodes, n)
		}
	}
	for _, g := range current.PolicyGroups {
		if g.Source == "overlay:"+sub.ID {
			if _, ok := refs[g.ID]; ok {
				matched++
			}
			c.PolicyGroups = append(c.PolicyGroups, g)
		}
	}
	if len(c.Nodes) == start || matched != len(refs) {
		c.Nodes, c.PolicyGroups = c.Nodes[:start], c.PolicyGroups[:groups]
		return false
	}
	c.Subscriptions[index] = current.Subscriptions[at]
	for _, o := range current.RuleOverlays {
		if o.SubscriptionID == sub.ID || o.ID == sub.ID {
			c.RuleOverlays = append(c.RuleOverlays, o)
		}
	}
	return true
}

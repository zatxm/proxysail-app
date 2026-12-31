package native

import (
	"slices"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/ruledata"
)

const (
	allNodes      = "all"
	favoriteNodes = "favorites"
	recentNodes   = "recent"
	localNodes    = "group:"
)

type nodeSource struct {
	key, title, icon string
	count            int
	subIndex         int
}

func (s nodeSource) subscription() bool {
	return s.key != localNodes && strings.HasPrefix(s.key, localNodes)
}

type nodeFilter struct{ region, protocol, order string }

type nodeBookmark struct {
	filter               nodeFilter
	query, draft, anchor string
	pos                  scrollPosition
}

type nodeBrowser struct {
	source string
	filter nodeFilter
	saved  map[string]nodeBookmark
	jump   string
}

func (u *UI) currentNodeID() string {
	if u.status.Connected && u.status.ActiveNode != "" {
		return u.status.ActiveNode
	}
	return u.state.Config.Selected
}

func (v *nativeView) chooseSource(key string, locate bool) {
	u := v.ui
	b := &u.browser
	if b.saved == nil {
		b.saved = make(map[string]nodeBookmark)
	}
	pos := v.scrollPosition()
	from := nodeBookmark{filter: b.filter, query: u.field("search").Text(), draft: u.field("search.draft").Text(), pos: pos}
	if pos.row >= 0 && pos.row < len(v.nodeEntries) {
		from.anchor = v.nodeEntries[pos.row].node.ID
	}
	b.saved[b.source] = from
	next := b.saved[key]
	if locate {
		next = nodeBookmark{filter: nodeFilter{order: next.filter.order}, anchor: u.currentNodeID()}
	}
	b.source, b.filter, b.jump = key, next.filter, next.anchor
	u.field("search").SetText(next.query)
	u.field("search.draft").SetText(next.draft)
	v.inputs["search"].setValue(next.draft)
	if locate {
		next.pos.offset = -max(0, (v.nodeViewport.pointer.Bounds().H-listRowHeight)/2)
	}
	u.scrollTarget = &next.pos
	u.nodesDirty = true
	u.notify()
}

func (u *UI) changeNodeFilter(f nodeFilter) {
	u.browser.jump = ""
	u.browser.filter = f
	u.scrollTarget = &scrollPosition{}
	u.nodesDirty = true
	u.notify()
}

// Keep pointers into the immutable UI snapshot. Copying whole nodes here
// would retain a second subscription for every search.
type nodeCatalog struct {
	sources []nodeSource
	groups  map[string]int
	regions map[string]string
	recent  []*profile.Node
}

func catalog(c *profile.Config) nodeCatalog {
	cat := nodeCatalog{
		sources: []nodeSource{
			{key: allNodes, title: "全部节点", icon: "layers", count: len(c.Nodes)},
			{key: favoriteNodes, title: "我的收藏", icon: "star"},
			{key: recentNodes, title: "最近使用", icon: "clock"},
			{key: localNodes, title: "本地节点", icon: "folder"},
		},
		groups: make(map[string]int, len(c.Subscriptions)), regions: ruledata.Regions(c.Settings.Language),
		recent: make([]*profile.Node, len(c.RecentNodes)),
	}
	for i, sub := range c.Subscriptions {
		cat.groups[sub.ID] = len(cat.sources)
		cat.sources = append(cat.sources, nodeSource{key: localNodes + sub.ID, title: plainNodeName(sub.Name), icon: "rss", subIndex: i})
	}
	rank := make(map[string]int, len(c.RecentNodes))
	for i, id := range c.RecentNodes {
		rank[id] = i
	}
	for i := range c.Nodes {
		n := &c.Nodes[i]
		cat.sources[cat.group(n)].count++
		if n.Favorite {
			cat.sources[1].count++
		}
		if j, ok := rank[n.ID]; ok {
			cat.recent[j] = n
		}
	}
	cat.recent = slices.DeleteFunc(cat.recent, func(n *profile.Node) bool { return n == nil })
	cat.sources[2].count = len(cat.recent)
	return cat
}

func (cat *nodeCatalog) group(n *profile.Node) int {
	if index, ok := cat.groups[n.Source]; ok {
		return index
	}
	return 3 // Local nodes include orphaned subscriptions.
}

func (cat *nodeCatalog) source(key string) nodeSource {
	for _, s := range cat.sources {
		if s.key == key {
			return s
		}
	}
	return nodeSource{}
}

func (cat *nodeCatalog) inSource(c *profile.Config, key string) []*profile.Node {
	if key == recentNodes {
		return slices.Clone(cat.recent)
	}
	nodes := make([]*profile.Node, 0, cat.source(key).count)
	for i := range c.Nodes {
		n := &c.Nodes[i]
		if key == allNodes || key == favoriteNodes && n.Favorite || cat.sources[cat.group(n)].key == key {
			nodes = append(nodes, n)
		}
	}
	return nodes
}

func nodeRegion(n *profile.Node) string {
	if code := profile.NodeFlagCountry(n.Flag); code != "" {
		return code
	}
	return "?"
}

func (cat *nodeCatalog) options(nodes []*profile.Node) (regions, protocols []option) {
	countries, types := map[string]string{}, map[string]string{}
	for _, n := range nodes {
		code := nodeRegion(n)
		if _, ok := countries[code]; !ok {
			name := cat.regions[code]
			if code == "?" {
				name = "未知地区"
			} else if name == "" {
				name = strings.ToUpper(code)
			}
			countries[code] = name
		}
		if _, ok := types[n.Kind()]; !ok {
			types[n.Kind()] = nodeDescription(*n)
		}
	}
	options := func(all string, values map[string]string) []option {
		opts := []option{{"", all}}
		for id, label := range values {
			opts = append(opts, option{id, label})
		}
		slices.SortFunc(opts[1:], func(a, b option) int { return strings.Compare(a.value, b.value) })
		return opts
	}
	return options("全部地区", countries), options("全部协议", types)
}

func (cat *nodeCatalog) filter(nodes []*profile.Node, f nodeFilter, query string) []*profile.Node {
	tokens := strings.Fields(strings.ToLower(query))
	if len(tokens) == 0 && f.region == "" && f.protocol == "" {
		return nodes
	}
	out := make([]*profile.Node, 0)
	for _, n := range nodes {
		if f.protocol != "" && n.Kind() != f.protocol || f.region != "" && nodeRegion(n) != f.region {
			continue
		}
		if len(tokens) > 0 {
			code := nodeRegion(n)
			text := strings.ToLower(strings.Join([]string{n.Name, n.Server, n.Method, n.Kind(), nodeDescription(*n), code, cat.regions[code], cat.sources[cat.group(n)].title}, " "))
			if !slices.ContainsFunc(tokens, func(token string) bool { return !strings.Contains(text, token) }) {
				out = append(out, n)
			}
			continue
		}
		out = append(out, n)
	}
	return out
}

func (u *UI) matchingNodes(key string) []*profile.Node {
	c := &u.state.Config
	cat := catalog(c)
	if key == "" {
		key = allNodes
	}
	return cat.filter(cat.inSource(c, key), u.browser.filter, u.field("search").Text())
}

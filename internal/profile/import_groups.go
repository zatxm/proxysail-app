package profile

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/routing"
)

// Keep the dial path with the node even when subscription rules or members are filtered.
type NodeDialer struct {
	Nodes     []Node `json:"nodes"`
	URL       string `json:"url,omitempty"`
	Interval  int    `json:"interval,omitempty"`
	Tolerance int    `json:"tolerance,omitempty"`
}

func (d *NodeDialer) validate() error {
	if len(d.Nodes) < 1 || len(d.Nodes) > routing.MaxGroupMembers || d.URL == "" && len(d.Nodes) != 1 {
		return errors.New("前置节点数量无效")
	}
	if d.URL != "" && (!routing.ValidTestURL(d.URL) || d.Interval < 1 || d.Interval > 86400 || d.Tolerance < 0 || d.Tolerance > 65535) {
		return errors.New("前置测速组参数无效")
	}
	for _, node := range d.Nodes {
		if node.Dialer != nil {
			return errors.New("不支持嵌套的前置代理")
		}
		if err := node.Validate(); err != nil {
			return fmt.Errorf("前置节点：%w", err)
		}
	}
	return nil
}

func oversizedClashGroup(groups []any) bool {
	for _, item := range groups {
		group, _ := item.(map[string]any)
		if len(mapList(group, "proxies")) > routing.MaxGroupMembers {
			return true
		}
	}
	return false
}

type dialerRef struct {
	row  int
	name string
}

func (r *ImportReport) resolveDialers(nodes []Node, pending map[int]dialerRef, groups []any) []Node {
	if len(pending) == 0 {
		return nodes
	}
	byName := make(map[string]*Node, len(nodes))
	for i := range nodes {
		name := nodes[i].Name
		_, chained := pending[i]
		if _, seen := byName[name]; seen || chained {
			byName[name] = nil
		} else {
			byName[name] = &nodes[i]
		}
	}
	byGroup := make(map[string]map[string]any)
	for _, raw := range groups {
		g, _ := raw.(map[string]any)
		name := mapString(g, "name")
		if _, seen := byGroup[name]; seen {
			g = nil
		}
		byGroup[name] = g
	}
	// Limit serialized expansion when many nodes reference the same large group.
	sizes := make(map[string]int)
	remaining := MaxSubscription
	for i := range nodes {
		ref, ok := pending[i]
		if !ok {
			continue
		}
		d, err := clashDialer(ref.name, byName, byGroup)
		if err == nil {
			size := len(d.URL)
			for _, hop := range d.Nodes {
				if sizes[hop.Name] == 0 {
					raw, e := json.Marshal(hop)
					if e != nil {
						err = e
						break
					}
					sizes[hop.Name] = len(raw)
				}
				size += sizes[hop.Name]
			}
			if size > remaining {
				err = errors.New("前置代理配置总大小超限")
			}
			if err == nil {
				remaining -= size
				nodes[i].Dialer = d
				continue
			}
		}
		r.exclude(nodes[i].Name)
		r.Skip(fmt.Errorf("节点 %d：%w", ref.row, err))
		nodes[i] = Node{}
	}
	return slices.DeleteFunc(nodes, func(n Node) bool { return n.ID == "" })
}

func clashDialer(name string, nodes map[string]*Node, groups map[string]map[string]any) (*NodeDialer, error) {
	d := &NodeDialer{}
	members := []any{name}
	if g, ok := groups[name]; ok {
		if _, exists := nodes[name]; exists || mapString(g, "type") != "url-test" {
			return nil, errors.New("dialer-proxy 需要唯一的节点或测速组")
		}
		if err := unsupportedKeys(g, "name", "type", "proxies", "url", "interval", "tolerance", "icon", "hidden", "lazy"); err != nil {
			return nil, err
		}
		members = mapList(g, "proxies")
		d.URL = firstProxyValue(mapString(g, "url"), "https://www.gstatic.com/generate_204")
		d.Interval, _ = strconv.Atoi(firstProxyValue(mapString(g, "interval"), "600"))
		var err error
		d.Tolerance, err = strconv.Atoi(firstProxyValue(mapString(g, "tolerance"), "0"))
		if err != nil {
			return nil, errors.New("前置测速组参数无效")
		}
	}
	if len(members) > routing.MaxGroupMembers {
		return nil, errors.New("前置节点数量超限")
	}
	for _, raw := range members {
		member, _ := raw.(string)
		if nodes[member] == nil {
			return nil, errors.New("dialer-proxy 引用的节点不存在、重名或有嵌套依赖")
		}
		hop := *nodes[member]
		hop.ID, hop.Flag = "", ""
		d.Nodes = append(d.Nodes, hop)
	}
	return d, d.validate()
}

// Give imported group names a namespace so names such as PROXY remain unambiguous.
func clashGroups(doc map[string]any, lines *[]string) (map[string]string, error) {
	names := map[string]string{}
	groups := mapList(doc, "proxy-groups")
	for _, item := range groups {
		g, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("订阅策略组格式无效")
		}
		name := mapString(g, "name")
		if name == "" || names[name] != "" {
			return nil, errors.New("订阅策略组名称无效或重复")
		}
		names[name] = "group:" + name
	}
	for _, item := range groups {
		g := item.(map[string]any)
		name := mapString(g, "name")
		typ := mapString(g, "type")
		if typ != "select" && typ != "url-test" && typ != "fallback" {
			return nil, fmt.Errorf("暂不支持策略组类型 %s", typ)
		}
		if err := unsupportedKeys(g, "name", "type", "proxies", "url", "interval", "tolerance", "default", "icon", "hidden", "lazy"); err != nil {
			return nil, err
		}
		members := mapList(g, "proxies")
		if len(members) == 0 {
			return nil, fmt.Errorf("策略组 %s 没有节点", name)
		}
		values := []string{names[name] + " = " + typ}
		for _, v := range members {
			member := fmt.Sprint(v)
			if mapped := names[member]; mapped != "" {
				member = mapped
			}
			values = append(values, member)
		}
		if typ == "select" && mapString(g, "default") != "" {
			selected := mapString(g, "default")
			if mapped := names[selected]; mapped != "" {
				selected = mapped
			}
			values = append(values, "policy-select-name="+selected)
		}
		if typ == "url-test" || typ == "fallback" {
			if v := mapString(g, "url"); v != "" {
				values = append(values, "url="+v)
			}
			for _, key := range []string{"interval", "tolerance"} {
				if v := mapString(g, key); v != "" {
					if _, err := strconv.Atoi(v); err != nil {
						return nil, fmt.Errorf("分组 %s 参数 %s 无效", name, key)
					}
					values = append(values, key+"="+v)
				}
			}
		}
		*lines = append(*lines, "@GROUP "+strings.Join(values, ","))
	}
	return names, nil
}

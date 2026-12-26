package desktop

import (
	"errors"
	"reflect"
	"slices"

	"github.com/zatxm/proxysail-app/internal/profile"
)

// Callers hold connectionMu before mu, including connection startup and auto selection.
func (a *App) checkActiveNode(c profile.Config) error {
	if a.connectionCancel == nil || a.switching || a.activeNode == "" {
		return nil
	}
	if d := a.config.Settings.DNS; d != nil && d.ProxyRoute == "node" && c.Settings.DNS != nil && c.Settings.DNS.ProxyRoute == "node" && c.Settings.DNS.ProxyNode == d.ProxyNode {
		var old, next profile.Node
		for _, n := range a.config.Nodes {
			if n.ID == d.ProxyNode {
				old = n
				break
			}
		}
		for _, n := range c.Nodes {
			if n.ID == d.ProxyNode {
				next = n
				break
			}
		}
		if !sameNodeConnection(old, next) {
			return errors.New("正在使用的DNS出站节点不能修改或删除")
		}
	}
	var before, after profile.Node
	for _, n := range a.config.Nodes {
		if n.ID == a.activeNode {
			before = n
			break
		}
	}
	for _, n := range c.Nodes {
		if n.ID == a.activeNode {
			after = n
			break
		}
	}
	if !sameNodeConnection(before, after) {
		return errors.New("正在连接的节点不能修改或删除")
	}
	return nil
}

func sameNodeConnection(a, b profile.Node) bool {
	a.Flag, b.Flag = "", ""
	a.Favorite, b.Favorite = false, false
	return reflect.DeepEqual(a, b)
}

// A feed may change order or replace unrelated nodes on every refresh.
// Restart only if a node actually used by the current routing table changed.
func policyNodesChanged(previous, next profile.Config) bool {
	if next.Settings.Mode != "rule" || slices.EqualFunc(previous.Nodes, next.Nodes, func(a, b profile.Node) bool { return a.Flag == b.Flag && sameNodeConnection(a, b) }) {
		return false
	}
	p, err := profile.EffectiveRouting(previous)
	if err != nil {
		return true
	}
	for _, group := range previous.PolicyGroups {
		if group.MatchName != "" || group.Region != "" {
			current, err := profile.EffectiveRouting(next)
			if err != nil || !reflect.DeepEqual(p.Groups, current.Groups) {
				return true
			}
			break
		}
	}
	targets := map[string]bool{}
	add := func(ref string) {
		switch ref {
		case "", "proxy", "direct", "reject":
			return
		}
		targets[ref] = true
	}
	add(p.Final)
	for _, r := range p.Rules {
		add(r.Action)
	}
	for _, r := range previous.Rules {
		if !r.Disabled {
			add(r.Action)
		}
	}
	for _, g := range p.Groups {
		for _, ref := range g.Members {
			add(ref)
		}
	}
	if len(targets) == 0 {
		return false
	}
	referenced := func(nodes []profile.Node) map[string]profile.Node {
		found := map[string]profile.Node{}
		for _, n := range nodes {
			if targets["node:"+n.ID] || targets[n.Name] {
				n.Flag = ""
				n.Favorite = false
				found[n.ID] = n
			}
		}
		return found
	}
	return !reflect.DeepEqual(referenced(previous.Nodes), referenced(next.Nodes))
}

func (a *App) applyConnectedConfig(c profile.Config, force bool, restoreData func() error) (func() error, error) {
	noop := func() error {
		if restoreData != nil {
			return restoreData()
		}
		return nil
	}
	if a.connectionCancel == nil || a.switching || !a.engine.Connected() {
		return noop, nil
	}
	previous := a.config
	nodeTargetsChanged := a.checkActiveNode(c) != nil || policyNodesChanged(previous, c)
	oldSettings, nextSettings := previous.Settings, c.Settings
	restart := force && nextSettings.Mode == "rule" || nodeTargetsChanged || c.Selected != previous.Selected ||
		nextSettings.Tunnel != oldSettings.Tunnel || nextSettings.TUN != oldSettings.TUN ||
		nextSettings.Sniff != oldSettings.Sniff || nextSettings.SniffExclude != oldSettings.SniffExclude ||
		nextSettings.BypassLAN != oldSettings.BypassLAN || nextSettings.Interface != oldSettings.Interface ||
		nextSettings.Port != oldSettings.Port || nextSettings.Mode != oldSettings.Mode ||
		nextSettings.Proxy != oldSettings.Proxy || nextSettings.TLS != oldSettings.TLS ||
		!reflect.DeepEqual(nextSettings.UDP, oldSettings.UDP) || !reflect.DeepEqual(nextSettings.TCP, oldSettings.TCP) ||
		!reflect.DeepEqual(nextSettings.DNS, oldSettings.DNS)
	if !restart && c.Settings.Mode == "rule" && (c.ActiveFile != previous.ActiveFile || !reflect.DeepEqual(c.Files, previous.Files) || !reflect.DeepEqual(c.Rules, previous.Rules) || !reflect.DeepEqual(c.RuleOverlays, previous.RuleOverlays) || !reflect.DeepEqual(c.PolicyGroups, previous.PolicyGroups) || c.Settings.RuleRegion != previous.Settings.RuleRegion) {
		old, err := profile.EffectiveRouting(previous)
		if err != nil {
			return noop, err
		}
		next, err := profile.EffectiveRouting(c)
		if err != nil {
			return noop, err
		}
		restart = !reflect.DeepEqual(old, next)
	}
	proxyChanged := c.Settings.SystemProxy != previous.Settings.SystemProxy || c.Settings.SystemProxy && c.Settings.Port != previous.Settings.Port
	if !restart && !proxyChanged {
		return noop, nil
	}
	apply := func(config profile.Config) error {
		if restart {
			route, err := profile.EffectiveRouting(config)
			if err != nil {
				return err
			}
			config.Routing = &route
			a.engine.Stop()
			if err = a.engine.StartContext(a.connectionCtx, config); err != nil {
				return err
			}
		}
		if proxyChanged {
			if err := a.proxy.Restore(); err != nil {
				return err
			}
			if config.Settings.SystemProxy {
				return a.proxy.Enable(config.Settings.Port)
			}
		}
		return nil
	}
	rollback := func() error {
		if restoreData != nil {
			if err := restoreData(); err != nil {
				a.engine.Stop()
				a.connectionCancel()
				a.connectionCancel, a.connectionCtx = nil, nil
				a.activeNode = ""
				a.connectionError = "设置应用失败，原连接恢复失败，请重新连接"
				return errors.Join(err, a.proxy.Restore())
			}
		}
		if err := apply(previous); err != nil {
			a.engine.Stop()
			a.connectionCancel()
			a.connectionCancel, a.connectionCtx = nil, nil
			a.activeNode = ""
			a.connectionError = "设置应用失败，原连接恢复失败，请重新连接"
			return errors.Join(err, a.proxy.Restore())
		}
		return nil
	}
	if err := apply(c); err != nil {
		return noop, errors.Join(err, rollback())
	}
	return rollback, nil
}

package dnsconfig

import (
	"fmt"
	"maps"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func resolverRules(s profile.DNSSettings, servers, rules []any, final string) ([]any, []any) {
	blocked := strings.Fields(s.BlockedCIDRs)
	if s.TTL == 0 && s.ClientSubnet == "" && len(blocked) == 0 && s.DirectBackup == "" && s.ProxyBackup == "" {
		return servers, rules
	}
	pools := map[string][]string{}
	for _, server := range servers {
		base := server.(map[string]any)
		tag := base["tag"].(string)
		backups := s.ProxyBackup
		if tag == "dns-direct" {
			backups = s.DirectBackup
		} else if tag != "dns-proxy" && !strings.HasPrefix(tag, "dns-policy-") {
			continue
		}
		via, _ := base["detour"].(string)
		if via == "" {
			via = "direct"
		}
		pools[tag] = []string{tag}
		for i, value := range strings.Fields(backups) {
			name := fmt.Sprintf("%s-alt-%d", tag, i+1)
			servers = append(servers, Server(name, value, via))
			pools[tag] = append(pools[tag], name)
		}
	}
	var out []any
	if pools[final] != nil {
		rules = append(rules, map[string]any{"action": "route", "server": final})
	}
	for i := 0; i < len(rules); i++ {
		r := rules[i].(map[string]any)
		tag, _ := r["server"].(string)
		pool := pools[tag]
		if len(pool) == 0 {
			out = append(out, r)
			continue
		}
		if s.TTL != 0 {
			r["rewrite_ttl"] = s.TTL
		}
		if s.ClientSubnet != "" {
			r["client_subnet"] = s.ClientSubnet
		}
		if len(pool) == 1 && len(blocked) == 0 {
			out = append(out, r)
			continue
		}
		// Combine adjacent predicates without changing first-match priority.
		end := i + 1
		for end < len(rules) && rules[end].(map[string]any)["server"] == tag {
			end++
		}
		if end > i+1 {
			var conditions []any
			for _, item := range rules[i:end] {
				cond := maps.Clone(item.(map[string]any))
				for _, key := range []string{"action", "server", "rewrite_ttl", "client_subnet"} {
					delete(cond, key)
				}
				if len(cond) == 0 {
					conditions = nil
					break
				}
				conditions = append(conditions, cond)
			}
			r = map[string]any{}
			if len(conditions) > 0 {
				r["type"] = "logical"
				r["mode"] = "or"
				r["rules"] = conditions
			}
			if s.TTL != 0 {
				r["rewrite_ttl"] = s.TTL
			}
			if s.ClientSubnet != "" {
				r["client_subnet"] = s.ClientSubnet
			}
			i = end - 1
		}
		for _, server := range pool {
			eval := maps.Clone(r)
			eval["action"], eval["server"] = "evaluate", server
			valid := map[string]any{"match_response": true, "response_rcode": "NOERROR"}
			if len(blocked) > 0 {
				valid = map[string]any{"type": "logical", "mode": "and", "rules": []any{valid, map[string]any{"match_response": true, "ip_cidr": blocked, "invert": true}}}
			}
			valid = map[string]any{"type": "logical", "mode": "or", "rules": []any{valid, map[string]any{"match_response": true, "response_rcode": "NXDOMAIN"}}, "action": "respond"}
			if s.Parallel && len(pool) > 1 {
				eval["speculative"] = true
				valid["race"] = true
			}
			out = append(out, eval, valid)
		}
		// Exhausted a pool. Do not leak a proxy query to a later direct rule.
		fail := maps.Clone(r)
		delete(fail, "server")
		delete(fail, "client_subnet")
		delete(fail, "rewrite_ttl")
		fail["action"], fail["rcode"] = "predefined", "SERVFAIL"
		out = append(out, fail)
	}
	return servers, out
}

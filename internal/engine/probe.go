package engine

import (
	"context"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/dnsconfig"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func probeConfig(n profile.Node, s profile.Settings) ([]byte, error) {
	n.TLS = &s.TLS
	if err := n.Validate(); err != nil {
		return nil, err
	}
	outbounds := appendNode(nil, n, "proxy", n.DialProxy)
	outbounds = appendUpstream(append(outbounds, map[string]any{"type": "direct", "tag": "direct"}), n.DialProxy)
	dns := profile.EffectiveDNS(profile.Config{Settings: s}, false)
	config := map[string]any{
		"route": map[string]any{"final": "proxy", "default_domain_resolver": "bootstrap"},
		"dns": map[string]any{
			"servers":  []any{dnsconfig.BootstrapServer(dns.Bootstrap, "")},
			"final":    "bootstrap",
			"strategy": dns.Strategy,
			"timeout":  (time.Duration(dns.Timeout) * time.Second).String(),
		},
		"log": map[string]any{"disabled": true},
	}
	if address := n.RemoteDNS(); address != "" {
		settings := config["dns"].(map[string]any)
		settings["servers"] = append(settings["servers"].([]any), dnsconfig.Server("dns-proxy", address, "proxy"))
		settings["final"] = "dns-proxy"
	}
	setOutbounds(config, outbounds)
	return json.Marshal(config)
}

func (e *Engine) ProbeHTTP(ctx context.Context, node profile.Node, s profile.Settings) (int64, error) {
	raw, err := probeConfig(node, s)
	if err != nil {
		return 0, err
	}
	request := coreipc.Request{Op: "probe", Target: s.TestTarget(), Config: raw}
	e.mu.Lock()
	current := e.runtime
	e.mu.Unlock()
	if current != nil {
		response, err := current.Call(ctx, request)
		return response.Latency, err
	}
	program, err := coreipc.Executable(e.path)
	if err != nil {
		return 0, err
	}
	response, err := coreipc.RunCommand(ctx, program, request)
	return response.Latency, err
}

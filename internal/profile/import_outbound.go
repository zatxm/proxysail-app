package profile

import (
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/goccy/go-json"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

func mapString(m map[string]any, key string) string {
	if v := m[key]; v != nil {
		return fmt.Sprint(v)
	}
	return ""
}
func mapObject(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}
func mapList(m map[string]any, key string) []any { v, _ := m[key].([]any); return v }
func put(n *Node, key string, v any) {
	if v != nil && fmt.Sprint(v) != "" {
		n.SetOption(key, v)
	}
}

func unsupportedKeys(m map[string]any, allowed ...string) error {
	valid := map[string]bool{}
	for _, key := range allowed {
		valid[key] = true
	}
	for key, value := range m {
		if !valid[key] && value != nil {
			return fmt.Errorf("暂不支持配置项 %s", key)
		}
	}
	return nil
}

func validateImportedHeaders(headers map[string]any) error {
	for key, raw := range headers {
		if !validImportedHeaderName(key) {
			return fmt.Errorf("HTTP 请求头名称无效：%s", key)
		}
		values, err := importedHeaderValues(raw)
		if err != nil {
			return fmt.Errorf("HTTP 请求头 %s：%w", key, err)
		}
		for _, value := range values {
			if strings.ContainsAny(value, "\r\n\x00") {
				return fmt.Errorf("HTTP 请求头 %s 含无效字符", key)
			}
		}
	}
	return nil
}

func validImportedHeaderName(key string) bool {
	if key == "" || http.CanonicalHeaderKey(key) == "" {
		return false
	}
	for _, r := range key {
		if !(r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return true
}

func importedHeaderValues(raw any) ([]string, error) {
	switch value := raw.(type) {
	case string:
		return []string{value}, nil
	case []string:
		return value, nil
	case []any:
		values := make([]string, len(value))
		for i, item := range value {
			text, ok := item.(string)
			if !ok {
				return nil, errors.New("值必须是文本")
			}
			values[i] = text
		}
		return values, nil
	default:
		return nil, errors.New("值必须是文本或文本列表")
	}
}

func importedHost(headers map[string]any, key string) (any, error) {
	var raw any
	found := false
	for name, value := range headers {
		if http.CanonicalHeaderKey(name) == http.CanonicalHeaderKey(key) {
			raw, found = value, true
			break
		}
	}
	if !found {
		return nil, nil
	}
	values, err := importedHeaderValues(raw)
	if err != nil || len(values) == 0 {
		return nil, fmt.Errorf("%s 必须包含主机名", key)
	}
	for _, value := range values {
		if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("%s 主机名无效", key)
		}
	}
	if len(values) == 1 {
		return values[0], nil
	}
	return values, nil
}

func importedHTTPHeaders(headers map[string]any) (map[string][]string, error) {
	if err := validateImportedHeaders(headers); err != nil {
		return nil, err
	}
	result := make(map[string][]string, len(headers))
	for key, raw := range headers {
		values, _ := importedHeaderValues(raw)
		canonical := http.CanonicalHeaderKey(key)
		result[canonical] = append(result[canonical], values...)
	}
	return result, nil
}

// NormalizeHTTPHeaders validates and canonicalizes HTTP headers in imported profiles.
func NormalizeHTTPHeaders(headers map[string]any) (map[string][]string, error) {
	return importedHTTPHeaders(headers)
}

func (report *ImportReport) parseOutboundConfig(doc map[string]any, outbounds []any, limit int, rules *[]string) ([]Node, error) {
	var nodes []Node
	aliases := map[string]string{}
	var groupDocs []any
	pending := map[int]dialerRef{}
	if rules != nil || slices.ContainsFunc(outbounds, func(item any) bool { o, _ := item.(map[string]any); return o["detour"] != nil }) {
		for _, item := range outbounds {
			o, ok := item.(map[string]any)
			if !ok {
				continue
			}
			kind, tag := mapString(o, "type"), mapString(o, "tag")
			if kind == "" {
				kind = mapString(o, "protocol")
			}
			switch kind {
			case "direct", "freedom":
				aliases[tag] = "DIRECT"
			case "block", "blackhole":
				aliases[tag] = "REJECT"
			case "selector", "urltest":
				if err := unsupportedKeys(o, "type", "tag", "outbounds", "default", "url", "interval", "tolerance"); err != nil {
					return nil, err
				}
				typ := "select"
				if kind == "urltest" {
					typ = "url-test"
				}
				group := map[string]any{"name": tag, "type": typ, "proxies": mapList(o, "outbounds"), "url": o["url"], "tolerance": o["tolerance"], "default": o["default"]}
				if interval := mapString(o, "interval"); interval != "" {
					d, e := time.ParseDuration(interval)
					if e != nil || d < time.Second || d%time.Second != 0 {
						return nil, fmt.Errorf("分组 %s 更新间隔无效", tag)
					}
					group["interval"] = int(d / time.Second)
				}
				groupDocs = append(groupDocs, group)
			}
		}
	}
	if rules != nil && oversizedClashGroup(groupDocs) {
		report.RulesSkipped = true
		rules = nil
	}
	if rules != nil {
		for _, item := range groupDocs {
			g := item.(map[string]any)
			members := mapList(g, "proxies")
			for i, v := range members {
				if alias := aliases[fmt.Sprint(v)]; alias != "" {
					members[i] = alias
				}
			}
		}
		groupNames, err := clashGroups(map[string]any{"proxy-groups": groupDocs}, rules)
		if err != nil {
			return nil, err
		}
		for name, mapped := range groupNames {
			aliases[name] = mapped
		}
	}
	for i, item := range outbounds {
		o, ok := item.(map[string]any)
		if !ok {
			report.Skip(fmt.Errorf("出站 %d 格式无效", i+1))
			continue
		}
		kind := mapString(o, "type")
		if kind == "" {
			kind = mapString(o, "protocol")
		}
		switch kind {
		case "direct", "block", "dns", "selector", "urltest", "freedom", "blackhole":
			continue
		}
		name := mapString(o, "tag")
		if mapString(o, "type") == "" && mapString(o, "protocol") != "" {
			converted, err := report.parseV2Outbound(o, name, i+1)
			if len(converted) == 0 {
				report.exclude(name)
			}
			if err != nil {
				report.Skip(fmt.Errorf("出站 %d：%w", i+1, err))
				continue
			}
			nodes = append(nodes, converted...)
		} else {
			via, _ := o["detour"].(string)
			if via != "" {
				delete(o, "detour")
			}
			node, err := parseSingOutbound(o, name)
			if err != nil {
				report.exclude(name)
				report.Skip(fmt.Errorf("出站 %d：%w", i+1, err))
				continue
			}
			if via != "" {
				pending[len(nodes)] = dialerRef{i + 1, via}
			}
			nodes = append(nodes, node)
		}
		if len(nodes)+report.Skipped > limit {
			return nil, fmt.Errorf("一次最多导入 %d 个节点", limit)
		}
	}
	nodes = report.resolveDialers(nodes, pending, groupDocs)
	if len(nodes) == 0 {
		if report.Skipped > 0 {
			return nil, report.NoNodes()
		}
		return nil, errors.New("配置中没有可导入的代理出站")
	}
	if rules != nil {
		if r := mapObject(doc, "route"); r != nil {
			if err := parseNativeRoute(r, false, rules, aliases); err != nil {
				return nil, err
			}
		}
		if r := mapObject(doc, "routing"); r != nil {
			if err := parseNativeRoute(r, true, rules, aliases); err != nil {
				return nil, err
			}
		}
	}
	return nodes, nil
}

func (report *ImportReport) parseSIP008(servers []any, limit int) ([]Node, error) {
	if len(servers) == 0 || len(servers) > limit {
		return nil, fmt.Errorf("订阅节点数量必须为 1–%d", limit)
	}
	nodes := make([]Node, 0, len(servers))
	for i, item := range servers {
		server, ok := item.(map[string]any)
		if !ok {
			report.Skip(fmt.Errorf("Shadowsocks 节点 %d 格式无效", i+1))
			continue
		}
		out := map[string]any{"type": "shadowsocks"}
		for _, key := range []string{"server", "server_port", "method", "password", "plugin", "plugin_opts"} {
			out[key] = server[key]
		}
		for _, key := range []string{"udp_over_tcp", "udp_over_tcp_version", "packet_encoding", "tcp_fast_open"} {
			if v, ok := server[key]; ok {
				out[key] = v
			}
		}
		node, err := parseSingOutbound(out, mapString(server, "remarks"))
		if err != nil {
			report.Skip(fmt.Errorf("Shadowsocks 节点 %d：%w", i+1, err))
			continue
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return nil, report.NoNodes()
	}
	return nodes, nil
}

func parseSingOutbound(o map[string]any, name string) (Node, error) {
	kind := strings.ToLower(mapString(o, "type"))
	if kind == "hy2" {
		kind = "hysteria2"
	}
	allowed := []string{"type", "tag", "server", "server_port", "tcp_fast_open", "password", "method", "uuid", "security", "alter_id", "flow", "username", "congestion_control", "up_mbps", "down_mbps", "plugin", "tls", "transport", "obfs"}
	switch kind {
	case "socks":
		allowed = append(allowed, "version")
		switch mapString(o, "version") {
		case "", "5":
			kind = "socks5"
		case "4", "4a":
			kind = "socks" + mapString(o, "version")
		default:
			return Node{}, errors.New("SOCKS 版本须为 4、4a 或 5")
		}
	case "http":
		allowed = append(allowed, "http_version")
		switch mapString(o, "http_version") {
		case "", "0", "1":
		case "2":
			kind = "http2"
		default:
			return Node{}, errors.New("不支持的 HTTP 代理版本")
		}
	case "naive":
		allowed = append(allowed, "quic", "extra_headers")
	case "brook":
		allowed = append(allowed, "udp_over_tcp", "udp_over_stream", "without_brook_protocol", "client_hkdf_info", "server_hkdf_info")
	}
	if kind == "snell" {
		allowed = append(allowed, "version", "mode", "multiplex", "idle-timeout")
	}
	switch kind {
	case "vless":
		allowed = append(allowed, "encryption")
		if network := mapString(mapObject(o, "transport"), "type"); network == "xdrive" {
			allowed = append(allowed, "multiplex")
		}
	case "anytls":
		allowed = append(allowed, "disable_session_reuse", "idle-timeout")
	case "tuic":
		allowed = append(allowed, "version", "token", "udp_relay_mode")
	case "trusttunnel":
		allowed = append(allowed, "client_random_auth_key", "http_version", "quic")
	}
	if kind == "shadowsocks" || kind == "ss" {
		kind = "ss"
		allowed = append(allowed, "plugin_opts")
	}
	// The outbound network list limits payloads, independently of the
	// transport (e.g. WebSocket). Preserve TCP-only via the node UDP switch.
	var tcp, udp bool
	if raw := o["network"]; raw != nil && supportsPayloadNetwork(kind) {
		allowed = append(allowed, "network")
		list, ok := raw.([]any)
		if !ok {
			list = []any{raw}
		}
		for _, value := range list {
			switch value {
			case "tcp":
				tcp = true
			case "udp":
				udp = true
			default:
				return Node{}, errors.New("节点网络须为 TCP 或 UDP")
			}
		}
	}
	if supportsUOT(kind) {
		allowed = append(allowed, "udp_over_tcp", "udp_over_tcp_version")
	}
	if SupportsPacketAddr(kind) {
		allowed = append(allowed, "packet_encoding")
	}
	if kind == "hysteria2" {
		allowed = append(allowed, "server_ports", "hop_interval", "hop_interval_max")
	}
	if err := normalizeHysteriaMap(o, kind); err != nil {
		return Node{}, err
	}
	if kind == "hysteria" {
		allowed = append(allowed, "protocol")
	}
	if err := normalizeIdleMap(o, kind); err != nil {
		return Node{}, err
	}
	if _, ok := ProtocolByID(kind); !ok {
		return Node{}, fmt.Errorf("不支持的出站类型 %s", kind)
	}
	server := mapString(o, "server")
	port, _ := strconv.Atoi(mapString(o, "server_port"))
	if name == "" {
		name = server
	}
	n := Node{ID: ID(), Type: kind, Name: name, Server: server, Port: port, Password: mapString(o, "password")}
	if err := importLinkOptions(&n, func(key string) string {
		v := mapString(o, key)
		delete(o, key)
		return v
	}); err != nil {
		return Node{}, err
	}
	if err := unsupportedKeys(o, allowed...); err != nil {
		return Node{}, err
	}
	if kind == "hysteria" {
		put(&n, "protocol", o["protocol"])
		put(&n, "obfs", o["obfs"])
	}
	if tcp || udp {
		n.UDPOnly = udp && !tcp
		n.SetOption("udp", udp)
	}
	put(&n, "packet-encoding", o["packet_encoding"])
	put(&n, "tfo", o["tcp_fast_open"])
	if kind == "brook" {
		for _, k := range []string{"udp_over_tcp", "udp_over_stream", "without_brook_protocol", "client_hkdf_info", "server_hkdf_info"} {
			put(&n, strings.ReplaceAll(k, "_", "-"), o[k])
		}
	} else if err := normalizeUOTOptions(o, "2"); err != nil {
		return Node{}, err
	}
	put(&n, "uot-version", o["uot-version"])
	if kind == "naive" {
		if raw, ok := o["quic"]; ok {
			enabled, err := importedBool(fmt.Sprint(raw))
			if err != nil {
				return Node{}, err
			}
			if enabled {
				n.SetOption("transport", "quic")
			}
		}
		if raw := o["extra_headers"]; raw != nil {
			values, ok := raw.(map[string]any)
			if !ok {
				return Node{}, errors.New("Naive 附加标头格式无效")
			}
			headers, err := importedHTTPHeaders(values)
			if err != nil {
				return Node{}, err
			}
			var lines []string
			for key, values := range headers {
				if len(values) != 1 {
					return Node{}, errors.New("Naive 每个标头只能设置一个值")
				}
				lines = append(lines, key+": "+values[0])
			}
			sort.Strings(lines)
			n.SetOption("extra-headers", strings.Join(lines, "\n"))
		}
	}
	put(&n, "idle-timeout", o["idle-timeout"])
	switch kind {
	case "tuic":
		put(&n, "version", o["version"])
		put(&n, "token", o["token"])
		put(&n, "udp-relay-mode", o["udp_relay_mode"])
	case "vless":
		put(&n, "encryption", o["encryption"])
		if mux := mapObject(o, "multiplex"); mux != nil {
			if err := unsupportedKeys(mux, "enabled", "protocol"); err != nil {
				return Node{}, err
			}
			if protocol := mapString(mux, "protocol"); protocol != "" && protocol != "mux.cool" {
				return Node{}, errors.New("XDRIVE 节点只支持 VLESS Mux.Cool")
			}
			put(&n, "mux", mux["enabled"])
		}
	case "anytls":
		put(&n, "disable-session-reuse", o["disable_session_reuse"])
	case "trusttunnel":
		put(&n, "client-random-auth-key", o["client_random_auth_key"])
		put(&n, "quic", o["quic"])
		switch mapString(o, "http_version") {
		case "", "0":
		case "2":
			n.SetOption("quic", false)
		case "3":
			n.SetOption("quic", true)
		default:
			return Node{}, errors.New("TrustTunnel HTTP 版本须为 2 或 3")
		}
	}
	if kind == "hysteria2" {
		put(&n, "ports", o["server_ports"])
		put(&n, "hop-interval", o["hop_interval"])
		put(&n, "hop-interval-max", o["hop_interval_max"])
	}
	if kind == "ss" {
		n.Method = mapString(o, "method")
		n.PluginOpts = mapString(o, "plugin_opts")
	}
	if kind == "snell" {
		put(&n, "version", o["version"])
		put(&n, "mode", o["mode"])
		if mux := mapObject(o, "multiplex"); mux != nil {
			if err := unsupportedKeys(mux, "enabled"); err != nil {
				return Node{}, err
			}
			put(&n, "mux", mux["enabled"])
		}
	}
	for source, dest := range map[string]string{"uuid": "uuid", "security": "cipher", "alter_id": "alterId", "flow": "flow", "username": "username", "congestion_control": "congestion-controller", "up_mbps": "up", "down_mbps": "down", "plugin": "plugin"} {
		if source == "plugin" {
			n.Plugin = mapString(o, source)
		} else {
			put(&n, dest, o[source])
		}
	}
	if kind == "vless" || kind == "vmess" {
		n.SetOption("tls", false)
	}
	if tls := mapObject(o, "tls"); tls != nil {
		if err := unsupportedKeys(tls, "enabled", "server_name", "insecure", "alpn", "utls", "reality", "ech", "certificate_sha256", "certificate_public_key_sha256", "fragment", "record_fragment", "fragment_fallback_delay", "fragment_length", "fragment_interval", "fragment_packets", "mixed_sni_case", "enable_padding", "padding_size", "mixed-sni-case", "enable-padding", "padding-size"); err != nil {
			return Node{}, err
		}
		if tls["certificate"] != nil || tls["certificate_path"] != nil || tls["client_certificate"] != nil || tls["client_certificate_path"] != nil {
			return Node{}, errors.New("暂不支持导入自定义 TLS 证书")
		}
		for k, field := range map[string]string{"certificate_sha256": "tls-sha256", "certificate_public_key_sha256": "tls-pubkey-sha256"} {
			v := tls[k]
			if pins, ok := v.([]any); ok {
				if len(pins) != 1 {
					return Node{}, fmt.Errorf("%s 需要一个 SHA256 值", k)
				}
				v = pins[0]
			}
			if v != nil {
				pin, ok := v.(string)
				if _, err := DecodeSHA256(pin); !ok || err != nil {
					return Node{}, fmt.Errorf("%s 格式无效", k)
				}
				n.SetOption(field, pin)
			}
		}
		if err := importTLSFragments(&n, func(key string) string { return mapString(tls, key) }); err != nil {
			return Node{}, err
		}
		put(&n, "tls", tls["enabled"])
		put(&n, "sni", tls["server_name"])
		put(&n, "skip-cert-verify", tls["insecure"])
		put(&n, "alpn", tls["alpn"])
		if ech := mapObject(tls, "ech"); ech != nil {
			if err := unsupportedKeys(ech, "enabled", "config"); err != nil {
				return Node{}, err
			}
			if mapString(ech, "enabled") == "true" {
				config := mapList(ech, "config")
				if len(config) != 1 {
					return Node{}, errors.New("请提供一份内联 ECH 配置")
				}
				put(&n, "ech", config[0])
			}
		}
		if utls := mapObject(tls, "utls"); utls != nil {
			if err := unsupportedKeys(utls, "enabled", "fingerprint"); err != nil {
				return Node{}, err
			}
			if mapString(utls, "enabled") == "false" {
				n.SetOption("client-fingerprint", "none")
			} else {
				put(&n, "client-fingerprint", utls["fingerprint"])
			}
		}
		if reality := mapObject(tls, "reality"); reality != nil {
			if err := importRealityMap(&n, reality); err != nil {
				return Node{}, err
			}
			if err := unsupportedKeys(reality, "enabled", "public_key", "short_id"); err != nil {
				return Node{}, err
			}
			if mapString(reality, "enabled") != "false" {
				if mapString(reality, "public_key") == "" {
					return Node{}, errors.New("Reality 缺少公钥")
				}
				n.SetOption("tls", true)
				put(&n, "reality-opts.public-key", reality["public_key"])
				put(&n, "reality-opts.short-id", reality["short_id"])
			}
		}
	}
	if n.TextOption("tls") == "true" {
		if n.Kind() == "socks5" {
			n.Type = "socks5s"
		}
		if n.Kind() == "http" {
			n.Type = "https"
		}
	}
	if tr := mapObject(o, "transport"); mapString(tr, "type") == "xdrive" {
		if err := unsupportedKeys(tr, "type", "xdrive"); err != nil {
			return Node{}, err
		}
		if err := importXDrive(&n, mapObject(tr, "xdrive"), false); err != nil {
			return Node{}, err
		}
	} else if tr != nil {
		network := mapString(tr, "type")
		transportFields := []string{"type", "path", "service_name", "headers", "host", "method"}
		if network == "ws" || network == "websocket" {
			transportFields = append(transportFields, "max_early_data", "early_data_header_name")
			put(&n, "ws-opts.max-early-data", tr["max_early_data"])
			put(&n, "ws-opts.early-data-header-name", tr["early_data_header_name"])
		}
		if err := unsupportedKeys(tr, transportFields...); err != nil {
			return Node{}, err
		}
		if !(kind == "brook" && network == "quic") && network != "ws" && network != "websocket" && network != "http" && network != "httpupgrade" && network != "grpc" {
			return Node{}, fmt.Errorf("不支持的传输方式 %s", network)
		}
		if network == "websocket" {
			network = "ws"
		}
		put(&n, "network", network)
		put(&n, "transport-path", tr["path"])
		put(&n, "transport-method", tr["method"])
		put(&n, "service-name", tr["service_name"])
		if headers := mapObject(tr, "headers"); headers != nil {
			if err := validateImportedHeaders(headers); err != nil {
				return Node{}, err
			}
			if network == "grpc" && len(headers) > 0 {
				return Node{}, errors.New("gRPC 传输不支持自定义 HTTP 请求头")
			}
			n.SetOption(network+"-opts.headers", headers)
			host, err := importedHost(headers, "Host")
			if err != nil {
				return Node{}, err
			}
			put(&n, "transport-host", host)
		}
		if hosts := tr["host"]; hosts != nil {
			put(&n, "transport-host", hosts)
		}
	}
	if kind == "brook" {
		if n.TextOption("network") == "ws" && n.TextOption("tls") == "true" {
			n.SetOption("network", "wss")
		}
		put(&n, "path", n.Option("transport-path"))
		put(&n, "host", n.Option("transport-host"))
	}
	if obfs := mapObject(o, "obfs"); obfs != nil {
		if err := unsupportedKeys(obfs, "type", "password", "min_packet_size", "max_packet_size"); err != nil {
			return Node{}, err
		}
		if n.Kind() == "hysteria2" {
			put(&n, "obfs", obfs["type"])
			put(&n, "obfs-password", obfs["password"])
			put(&n, "obfs-min-packet-size", obfs["min_packet_size"])
			put(&n, "obfs-max-packet-size", obfs["max_packet_size"])
		} else {
			return Node{}, fmt.Errorf("不支持的 %s 混淆配置", n.Kind())
		}
	}
	err := finishImportedNode(&n)
	return n, err
}

func (report *ImportReport) parseV2Outbound(o map[string]any, name string, index int) ([]Node, error) {
	if err := unsupportedKeys(o, "protocol", "tag", "settings", "streamSettings", "mux"); err != nil {
		return nil, err
	}
	isXDrive := mapString(o, "protocol") == "vless" && mapString(mapObject(o, "streamSettings"), "network") == "xdrive"
	if mux := mapObject(o, "mux"); mux != nil && mapString(mux, "enabled") != "false" && !isXDrive {
		return nil, errors.New("暂不支持导入启用旧式 V2Ray Mux 的出站")
	}
	kind := strings.ToLower(mapString(o, "protocol"))
	switch kind {
	case "shadowsocks":
		kind = "ss"
	case "socks":
		kind = "socks5"
	}
	if _, ok := ProtocolByID(kind); !ok {
		return nil, fmt.Errorf("不支持的 V2Ray 出站类型 %s", kind)
	}
	settings := mapObject(o, "settings")
	if (kind == "vless" || kind == "vmess") && mapString(settings, "id") != "" && settings["vnext"] == nil && settings["servers"] == nil {
		if err := unsupportedKeys(settings, "address", "port", "id", "encryption", "flow", "level", "security", "alterId", "email"); err != nil {
			return nil, err
		}
		settings = map[string]any{"vnext": []any{map[string]any{
			"address": settings["address"], "port": settings["port"],
			"users": []any{map[string]any{"id": settings["id"], "security": settings["security"], "alterId": settings["alterId"], "encryption": settings["encryption"], "flow": settings["flow"], "level": settings["level"]}},
		}}}
	}
	if err := unsupportedKeys(settings, "vnext", "servers"); err != nil {
		return nil, err
	}
	servers := mapList(settings, "vnext")
	if len(servers) == 0 {
		servers = mapList(settings, "servers")
	}
	if len(servers) == 0 {
		return nil, errors.New("V2Ray 出站没有服务器")
	}
	var nodes []Node
	for si, v := range servers {
		server, ok := v.(map[string]any)
		if !ok {
			report.Skip(fmt.Errorf("出站 %d：V2Ray 服务器 %d 格式无效", index, si+1))
			continue
		}
		if err := unsupportedKeys(server, "address", "port", "users", "password", "method", "email", "level"); err != nil {
			report.Skip(fmt.Errorf("出站 %d：V2Ray 服务器 %d：%w", index, si+1, err))
			continue
		}
		users := mapList(server, "users")
		if len(users) == 0 {
			users = []any{map[string]any{}}
		}
		for ui, entry := range users {
			n, err := parseV2User(o, server, entry, kind, name, isXDrive)
			if err != nil {
				report.Skip(fmt.Errorf("出站 %d，服务器 %d，用户 %d：%w", index, si+1, ui+1, err))
				continue
			}
			nodes = append(nodes, n)
		}
	}
	return nodes, nil
}

func parseV2User(o, server map[string]any, entry any, kind, name string, isXDrive bool) (Node, error) {
	user, ok := entry.(map[string]any)
	if !ok {
		return Node{}, errors.New("V2Ray 用户格式无效")
	}
	if err := unsupportedKeys(user, "id", "alterId", "security", "flow", "user", "pass", "encryption", "email", "level"); err != nil {
		return Node{}, err
	}
	addr := mapString(server, "address")
	port, _ := strconv.Atoi(mapString(server, "port"))
	nodeName := name
	if nodeName == "" {
		nodeName = addr
	}
	n := Node{ID: ID(), Type: kind, Name: nodeName, Server: addr, Port: port, Password: mapString(server, "password")}
	n.Method = mapString(server, "method")
	if n.Password == "" {
		n.Password = mapString(user, "pass")
	}
	for source, dest := range map[string]string{"id": "uuid", "alterId": "alterId", "security": "cipher", "flow": "flow", "user": "username", "encryption": "encryption"} {
		put(&n, dest, user[source])
	}
	stream := mapObject(o, "streamSettings")
	rawNetwork := mapString(stream, "network")
	network := rawNetwork
	if network == "raw" {
		network = "tcp"
	}
	if err := unsupportedKeys(stream, "network", "security", "tlsSettings", "realitySettings", network+"Settings", rawNetwork+"Settings"); err != nil {
		return Node{}, err
	}
	if security := mapString(stream, "security"); security != "" && security != "none" && security != "tls" && security != "reality" {
		return Node{}, fmt.Errorf("不支持的传输安全类型 %s", security)
	}
	put(&n, "network", network)
	if kind == "vless" || kind == "vmess" {
		n.SetOption("tls", false)
	}
	if security := mapString(stream, "security"); security == "tls" || security == "reality" {
		n.SetOption("tls", true)
	}
	for _, key := range []string{"tlsSettings", "realitySettings"} {
		if tls := mapObject(stream, key); tls != nil {
			tls = maps.Clone(tls)
			if key == "realitySettings" && tls["password"] != nil {
				if tls["publicKey"] != nil && mapString(tls, "password") != mapString(tls, "publicKey") {
					return Node{}, errors.New("Reality 公钥设置不一致")
				}
				tls["publicKey"] = tls["password"]
				delete(tls, "password")
			}
			if err := importRealityMap(&n, tls); err != nil {
				return Node{}, err
			}
			if err := unsupportedKeys(tls, "serverName", "allowInsecure", "alpn", "fingerprint", "publicKey", "shortId"); err != nil {
				return Node{}, err
			}
			put(&n, "sni", tls["serverName"])
			put(&n, "skip-cert-verify", tls["allowInsecure"])
			put(&n, "alpn", tls["alpn"])
			put(&n, "client-fingerprint", tls["fingerprint"])
			put(&n, "reality-opts.public-key", tls["publicKey"])
			put(&n, "reality-opts.short-id", tls["shortId"])
		}
	}
	if mapString(stream, "security") == "reality" && n.TextOption("reality-opts.public-key") == "" {
		return Node{}, errors.New("Reality 缺少公钥")
	}
	transport := mapObject(stream, rawNetwork+"Settings")
	if transport == nil {
		transport = mapObject(stream, network+"Settings")
	}
	if isXDrive {
		if security := mapString(stream, "security"); security != "" && security != "none" {
			return Node{}, errors.New("XDRIVE 存储连接的 TLS 由存储地址配置")
		}
		if err := importXDrive(&n, transport, true); err != nil {
			return Node{}, err
		}
		if mux := mapObject(o, "mux"); mux != nil {
			put(&n, "mux", mux["enabled"])
		}
	} else if transport != nil {
		if network == "xhttp" {
			if err := importXHTTP(&n, transport); err != nil {
				return Node{}, err
			}
		} else {
			fields := []string{"path", "host", "serviceName", "headers", "method"}
			if network == "ws" {
				fields = append(fields, "maxEarlyData", "earlyDataHeaderName")
				put(&n, "ws-opts.max-early-data", transport["maxEarlyData"])
				put(&n, "ws-opts.early-data-header-name", transport["earlyDataHeaderName"])
			}
			if network == "tcp" {
				fields = append(fields, "header")
				if header := mapObject(transport, "header"); header != nil && mapString(header, "type") != "none" {
					return Node{}, errors.New("暂不支持导入带 TCP 伪装头的 V2Ray 出站")
				}
			}
			if err := unsupportedKeys(transport, fields...); err != nil {
				return Node{}, err
			}
		}
		if transport["method"] != nil && network != "http" && network != "h2" {
			return Node{}, fmt.Errorf("%sSettings.method 仅适用于 HTTP/H2 传输", network)
		}
		if network == "grpc" {
			for _, unsupported := range []string{"path", "host", "headers", "method"} {
				if transport[unsupported] != nil {
					return Node{}, fmt.Errorf("grpcSettings.%s 目前不支持", unsupported)
				}
			}
		}
		put(&n, "transport-path", transport["path"])
		put(&n, "transport-host", transport["host"])
		put(&n, "transport-method", transport["method"])
		put(&n, "service-name", transport["serviceName"])
		if headers := mapObject(transport, "headers"); headers != nil {
			if err := validateImportedHeaders(headers); err != nil {
				return Node{}, err
			}
			if network == "grpc" && len(headers) > 0 {
				return Node{}, errors.New("gRPC 传输不支持自定义 HTTP 请求头")
			}
			n.SetOption(network+"-opts.headers", headers)
			host, err := importedHost(headers, "Host")
			if err != nil {
				return Node{}, err
			}
			put(&n, "transport-host", host)
		}
	}
	if n.Kind() == "ss" && network != "" && network != "tcp" {
		if network != "xhttp" {
			return Node{}, fmt.Errorf("Shadowsocks 暂不支持导入传输方式 %s", network)
		}
		n.SetOption("obfs", "xhttp")
		n.SetOption("obfs-host", n.TextOption("transport-host"))
		n.SetOption("obfs-path", n.TextOption("transport-path"))
		n.SetOption("xhttp-mode", n.TextOption("xhttp-opts.mode"))
		n.SetOption("obfs-tls", n.TextOption("tls") == "true")
	}
	if err := finishImportedNode(&n); err != nil {
		return Node{}, err
	}
	return n, nil
}

func firstConditionKey(r map[string]any) string {
	for key := range r {
		if key != "outbound" && key != "outboundTag" && key != "type" && key != "action" {
			return key
		}
	}
	return ""
}

func convertV2Conditions(r map[string]any) (map[string]any, error) {
	var all []any
	for key, value := range r {
		if key == "type" || key == "outboundTag" {
			continue
		}
		values, ok := value.([]any)
		if !ok {
			values = []any{value}
		}
		condition := map[string]any{}
		for _, v := range values {
			text := fmt.Sprint(v)
			field := ""
			switch key {
			case "domain":
				field = "domain_keyword"
				for _, pair := range []struct{ prefix, field string }{{"full:", "domain"}, {"domain:", "domain_suffix"}, {"regexp:", "domain_regex"}} {
					if strings.HasPrefix(text, pair.prefix) {
						field, text = pair.field, strings.TrimPrefix(text, pair.prefix)
						break
					}
				}
				if strings.HasPrefix(text, "geosite:") || field == "domain_keyword" && strings.Contains(text, ":") {
					return nil, fmt.Errorf("不支持的域名集 %s", text)
				}
			case "ip":
				field = "ip_cidr"
				if ip, err := netip.ParseAddr(text); err == nil {
					text = netip.PrefixFrom(ip, ip.BitLen()).String()
				}
				if _, err := netip.ParsePrefix(text); err != nil {
					return nil, fmt.Errorf("不支持的 IP 条件 %s", text)
				}
			case "network":
				field = "network"
				for _, part := range strings.Split(text, ",") {
					condition[field] = appendValue(condition[field], strings.TrimSpace(part))
				}
				continue
			case "port":
				for _, part := range strings.Split(text, ",") {
					part = strings.TrimSpace(part)
					if strings.Contains(part, "-") {
						condition["port_range"] = appendValue(condition["port_range"], strings.Replace(part, "-", ":", 1))
						continue
					}
					n, err := strconv.Atoi(part)
					if err != nil || n < 1 || n > 65535 {
						return nil, fmt.Errorf("端口无效 %s", part)
					}
					condition["port"] = appendValue(condition["port"], n)
				}
				continue
			default:
				return nil, fmt.Errorf("不支持的条件 %s", key)
			}
			condition[field] = appendValue(condition[field], text)
		}
		all = append(all, condition)
	}
	if len(all) == 0 {
		return nil, errors.New("路由规则没有条件")
	}
	if len(all) == 1 {
		return all[0].(map[string]any), nil
	}
	return map[string]any{"type": "logical", "mode": "and", "rules": all}, nil
}

func appendValue(values any, value any) []any {
	list, _ := values.([]any)
	return append(list, value)
}

func parseNativeRoute(route map[string]any, v2 bool, out *[]string, aliases map[string]string) error {
	fields := map[string]string{"domain": "DOMAIN", "domain_suffix": "DOMAIN-SUFFIX", "domain_keyword": "DOMAIN-KEYWORD", "domain_regex": "DOMAIN-REGEX", "ip_cidr": "IP-CIDR", "port": "DST-PORT", "network": "NETWORK", "process_name": "PROCESS-NAME", "process_path": "PROCESS-PATH", "process_path_regex": "PROCESS-PATH-REGEX", "package_name": "PACKAGE-NAME", "network_type": "NETWORK-TYPE", "wifi_ssid": "WIFI-SSID"}
	for i, item := range mapList(route, "rules") {
		r, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("路由规则 %d 格式无效", i+1)
		}
		if !v2 && mapString(r, "action") != "" && mapString(r, "action") != "route" && mapString(r, "action") != "reject" {
			return fmt.Errorf("路由规则 %d 不支持的操作 %s", i+1, mapString(r, "action"))
		}
		target := mapString(r, "outbound")
		if !v2 && mapString(r, "action") == "reject" {
			target = "REJECT"
		}
		if v2 {
			target = mapString(r, "outboundTag")
		}
		if target == "" {
			return fmt.Errorf("路由规则 %d 不支持的操作", i+1)
		}
		if mapped := aliases[target]; mapped != "" {
			target = mapped
		}
		action := target
		switch strings.ToLower(target) {
		case "direct", "freedom":
			action = "DIRECT"
		case "block", "reject", "blackhole":
			action = "REJECT"
		default:
			action = target
		}
		conditions := 0
		for key := range r {
			if key != "outbound" && key != "outboundTag" && key != "type" && key != "action" {
				conditions++
			}
		}
		if !v2 && conditions == 1 && firstConditionKey(r) == "rule_set" {
			refs, ok := r["rule_set"].([]any)
			if !ok {
				refs = []any{r["rule_set"]}
			}
			for _, ref := range refs {
				var found map[string]any
				for _, item := range mapList(route, "rule_set") {
					set, _ := item.(map[string]any)
					if mapString(set, "tag") == fmt.Sprint(ref) {
						found = set
						break
					}
				}
				if found == nil {
					return fmt.Errorf("路由规则 %d 的规则集 %s 不存在", i+1, ref)
				}
				if mapString(found, "download_detour") != "" {
					return fmt.Errorf("规则集 %s 的下载代理暂不支持", ref)
				}
				switch mapString(found, "type") {
				case "inline":
					condition := map[string]any{"type": "logical", "mode": "or", "rules": mapList(found, "rules")}
					data, err := json.Marshal(condition)
					if err != nil {
						return err
					}
					*out = append(*out, "NATIVE,"+base64.RawURLEncoding.EncodeToString(data)+","+action)
				case "local", "remote":
					address := mapString(found, "path")
					if mapString(found, "type") == "remote" {
						address = mapString(found, "url")
					}
					kind := "RULE-SET"
					if mapString(found, "format") == "binary" {
						kind = "SRS-SET"
					}
					*out = append(*out, kind+","+address+","+action)
				default:
					return fmt.Errorf("不支持的规则集类型 %s", mapString(found, "type"))
				}
			}
			continue
		}
		_, simple := fields[firstConditionKey(r)]
		if v2 && firstConditionKey(r) == "ip" {
			simple = true
		}
		complexV2 := v2 && (firstConditionKey(r) == "port" && strings.ContainsAny(fmt.Sprint(r["port"]), ",-") || firstConditionKey(r) == "network" && strings.Contains(fmt.Sprint(r["network"]), ","))
		if conditions != 1 || !simple || complexV2 || (!v2 && mapString(r, "type") == "logical") {
			var condition map[string]any
			var err error
			if v2 {
				condition, err = convertV2Conditions(r)
			} else {
				condition = make(map[string]any, len(r))
				for key, value := range r {
					if key != "outbound" && key != "action" {
						condition[key] = value
					}
				}
			}
			if err != nil {
				return fmt.Errorf("路由规则 %d：%w", i+1, err)
			}
			data, err := json.Marshal(condition)
			if err != nil {
				return err
			}
			*out = append(*out, "NATIVE,"+base64.RawURLEncoding.EncodeToString(data)+","+action)
			continue
		}
		for key, value := range r {
			if key == "outbound" || key == "outboundTag" || key == "type" || key == "action" {
				continue
			}
			kind, ok := fields[key]
			if v2 && key == "ip" {
				kind, ok = "IP-CIDR", true
			}
			if !ok {
				return fmt.Errorf("路由规则 %d 不支持 %s", i+1, key)
			}
			values, ok := value.([]any)
			if !ok {
				values = []any{value}
			}
			for _, v := range values {
				text := fmt.Sprint(v)
				k := kind
				if v2 && key == "domain" {
					switch {
					case strings.HasPrefix(text, "full:"):
						text = strings.TrimPrefix(text, "full:")
					case strings.HasPrefix(text, "domain:"):
						k = "DOMAIN-SUFFIX"
						text = strings.TrimPrefix(text, "domain:")
					case strings.HasPrefix(text, "regexp:"):
						k = "DOMAIN-REGEX"
						text = strings.TrimPrefix(text, "regexp:")
					case strings.HasPrefix(text, "geosite:"):
						k = "GEOSITE"
						text = strings.TrimPrefix(text, "geosite:")
					case strings.Contains(text, ":"):
						return fmt.Errorf("路由规则 %d 不支持域名集 %s", i+1, text)
					default:
						k = "DOMAIN-KEYWORD"
					}
				}
				if v2 && key == "ip" && strings.HasPrefix(text, "geoip:") {
					k = "GEOIP"
					text = strings.TrimPrefix(text, "geoip:")
				}
				if k == "IP-CIDR" {
					if ip, err := netip.ParseAddr(text); err == nil {
						text = netip.PrefixFrom(ip, ip.BitLen()).String()
					}
				}
				if k == "IP-CIDR" && strings.Contains(text, ":") {
					k = "IP-CIDR6"
				}
				*out = append(*out, k+","+text+","+action)
			}
		}
	}
	if final := mapString(route, "final"); final != "" {
		if mapped := aliases[final]; mapped != "" {
			final = mapped
		}
		*out = append(*out, "FINAL,"+final)
	}
	return nil
}

func importXHTTP(n *Node, transport map[string]any) error {
	names := map[string]string{"noGRPCHeader": "NoGRPCHeader", "xPaddingObfsMode": "XPaddingObfsMode", "xPaddingBytes": "XPaddingBytes", "xPaddingKey": "XPaddingKey", "xPaddingHeader": "XPaddingHeader", "xPaddingPlacement": "XPaddingPlacement", "xPaddingMethod": "XPaddingMethod", "uplinkHTTPMethod": "UplinkHTTPMethod", "sessionPlacement": "SessionPlacement", "sessionIDPlacement": "SessionPlacement", "sessionKey": "SessionKey", "sessionIDKey": "SessionKey", "seqPlacement": "SeqPlacement", "seqKey": "SeqKey", "uplinkDataPlacement": "UplinkDataPlacement", "uplinkDataKey": "UplinkDataKey", "uplinkChunkSize": "UplinkChunkSize", "scMaxEachPostBytes": "ScMaxEachPostBytes"}
	allowed := []string{"path", "host", "mode", "headers", "extra", "xmux", "downloadSettings"}
	for k := range names {
		allowed = append(allowed, k)
	}
	read := func(m map[string]any) error {
		for key, value := range m {
			if target := names[key]; target != "" {
				put(n, "xhttp."+target, value)
				continue
			}
			switch key {
			case "headers":
				headers, ok := value.(map[string]any)
				if !ok {
					return errors.New("XHTTP headers 必须是对象")
				}
				var existing map[string]any
				if text := n.TextOption("xhttp-extra"); text != "" {
					_ = json.Unmarshal([]byte(text), &existing)
				}
				if existing == nil {
					existing = map[string]any{}
				}
				existing["headers"] = headers
				data, err := json.Marshal(existing)
				if err != nil {
					return err
				}
				n.SetOption("xhttp-extra", string(data))
			case "path", "host", "mode", "extra", "xmux", "downloadSettings":
			default:
				return fmt.Errorf("不支持的 XHTTP 参数 %s", key)
			}
		}
		return nil
	}
	if err := unsupportedKeys(transport, allowed...); err != nil {
		return err
	}
	if err := read(transport); err != nil {
		return err
	}
	extra := mapObject(transport, "extra")
	if err := read(extra); err != nil {
		return err
	}
	download := mapObject(transport, "downloadSettings")
	if inner := mapObject(extra, "downloadSettings"); inner != nil {
		download = inner
	}
	if download != nil {
		if err := unsupportedKeys(download, "address", "port", "network", "security", "tlsSettings", "xhttpSettings"); err != nil {
			return err
		}
		if network := mapString(download, "network"); network != "" && network != "xhttp" {
			return fmt.Errorf("不支持的 XHTTP 下载网络 %s", network)
		}
		security := mapString(download, "security")
		if security == "" {
			security = "none"
		}
		if (security == "tls") != (n.TextOption("tls") == "true") {
			return fmt.Errorf("XHTTP 下载安全类型必须与上传一致")
		}
		if security != "" && security != "tls" && security != "none" {
			return fmt.Errorf("不支持的 XHTTP 下载安全类型 %s", security)
		}
		put(n, "xhttp.DownloadTargetHost", download["address"])
		put(n, "xhttp.DownloadTargetPort", download["port"])
		if tls := mapObject(download, "tlsSettings"); tls != nil {
			if err := unsupportedKeys(tls, "serverName"); err != nil {
				return err
			}
			put(n, "xhttp.DownloadServerName", tls["serverName"])
		}
		if settings := mapObject(download, "xhttpSettings"); settings != nil {
			if err := unsupportedKeys(settings, "path", "host"); err != nil {
				return err
			}
			if p := mapString(settings, "path"); p != "" && p != mapString(transport, "path") {
				return errors.New("XHTTP 上传和下载路径必须一致")
			}
			put(n, "xhttp.DownloadHTTPHost", settings["host"])
		}
	}
	put(n, "xhttp-opts.mode", transport["mode"])
	xmux := mapObject(transport, "xmux")
	if m := mapObject(extra, "xmux"); m != nil {
		xmux = m
	}
	for k, v := range xmux {
		target := map[string]string{"maxConcurrency": "MaxConcurrency", "maxConnections": "MaxConnections", "cMaxReuseTimes": "CMaxReuseTimes", "hMaxReusableSecs": "HMaxReusableSecs", "hKeepAlivePeriod": "HKeepAlivePeriod"}[k]
		if target == "" {
			return fmt.Errorf("不支持的 XHTTP xmux 参数 %s", k)
		}
		put(n, "xhttp."+target, v)
	}
	return nil
}

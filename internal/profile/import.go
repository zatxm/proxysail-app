package profile

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/goccy/go-json"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

func ParseURI(raw string) (Node, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > MaxImport {
		return Node{}, errors.New("节点链接过长")
	}
	if i := strings.Index(raw, "://"); i > 0 {
		raw = strings.ToLower(raw[:i]) + raw[i:]
	}
	if strings.HasPrefix(raw, "proxysail://") {
		data, err := DecodeBase64(strings.TrimPrefix(raw, "proxysail://"))
		if err != nil {
			return Node{}, err
		}
		var n Node
		if json.Unmarshal(data, &n) != nil {
			return Node{}, errors.New("岚舟分享链接无效")
		}
		n.ID = ID()
		n.Source = ""
		return n, n.Validate()
	}
	if strings.HasPrefix(strings.ToLower(raw), "ss://") {
		return parseSS(raw)
	}
	if strings.HasPrefix(raw, "ssr://") {
		return parseSSR(raw)
	}
	if strings.HasPrefix(raw, "vmess://") && !strings.Contains(strings.Split(strings.TrimPrefix(raw, "vmess://"), "#")[0], "@") {
		return parseVMess(raw)
	}
	var hopping string
	if strings.HasPrefix(raw, "hy2://") || strings.HasPrefix(raw, "hysteria2://") {
		raw, hopping = splitHoppingAuthority(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Node{}, errors.New("节点链接格式无效")
	}
	if u.Scheme == "brook" && u.User == nil && u.Query().Get(u.Host) != "" {
		q := u.Query()
		kind := u.Host
		if kind != "server" && kind != "wsserver" && kind != "wssserver" && kind != "quicserver" {
			return Node{}, errors.New("Brook 链接传输方式无效")
		}
		server := q.Get(kind)
		network := "none"
		host, path := "", ""
		if kind != "server" {
			network = strings.TrimSuffix(kind, "server")
			parsed, e := url.Parse(server)
			if e != nil {
				return Node{}, e
			}
			if parsed.Scheme != network || parsed.User != nil {
				return Node{}, errors.New("Brook 服务器地址无效")
			}
			server = parsed.Host
			path = parsed.Path
			if override := q.Get("address"); override != "" {
				host = parsed.Hostname()
				server = override
			}
		}
		address, p, e := net.SplitHostPort(server)
		if e != nil {
			return Node{}, e
		}
		port, e := strconv.Atoi(p)
		if e != nil {
			return Node{}, e
		}
		n := Node{ID: ID(), Type: "brook", Name: q.Get("name"), Server: address, Port: port, Password: q.Get("password")}
		n.SetOption("network", network)
		if path != "" {
			n.SetOption("path", path)
		}
		if host != "" {
			if network != "quic" {
				n.SetOption("host", host)
			}
			if network == "wss" || network == "quic" {
				n.SetOption("sni", host)
			}
		}
		if err := importTLSFragments(&n, q.Get); err != nil {
			return Node{}, err
		}
		for key, dest := range brookSwitches {
			if q.Has(key) {
				b, err := importedBool(q.Get(key))
				if err != nil {
					return Node{}, err
				}
				n.SetOption(dest, b)
			}
		}
		put(&n, "client-hkdf-info", q.Get("clientHKDFInfo"))
		put(&n, "server-hkdf-info", q.Get("serverHKDFInfo"))
		put(&n, "sni", q.Get("sni"))
		if n.Name == "" {
			n.Name = address
		}
		applyDefaults(&n)
		return n, n.Validate()
	}
	if u.Scheme == "mierus" {
		q := u.Query()
		if u.User == nil {
			return Node{}, errors.New("Mieru 链接缺少用户信息")
		}
		first, _, _ := strings.Cut(q.Get("port"), "-")
		port, e := strconv.Atoi(first)
		if e != nil {
			return Node{}, e
		}
		password, _ := u.User.Password()
		n := Node{ID: ID(), Type: "mieru", Name: q.Get("profile"), Server: u.Hostname(), Port: port, Password: password}
		n.SetOption("username", u.User.Username())
		n.SetOption("transport", strings.ToLower(q.Get("protocol")))
		if strings.Contains(q.Get("port"), "-") {
			n.SetOption("port-range", q.Get("port"))
		}
		for _, k := range []string{"multiplexing", "mtu", "handshake-mode", "traffic-pattern"} {
			if v := q.Get(k); v != "" {
				n.SetOption(k, v)
			}
		}
		if n.Name == "" {
			n.Name = n.Server
		}
		applyDefaults(&n)
		return n, n.Validate()
	}
	kind := strings.ToLower(u.Scheme)
	aliases := map[string]string{"hy2": "hysteria2", "socks": "socks5", "socks5-tls": "socks5s", "socks5+tls": "socks5s", "http+tls": "https", "wg": "wireguard", "ss2022": "ss", "gost-relay": "relay", "naive+https": "naive", "naive+quic": "naive"}
	if alias := aliases[kind]; alias != "" {
		kind = alias
	}
	if kind == "ss" {
		return parseSS("ss://" + strings.TrimPrefix(raw, u.Scheme+"://"))
	}
	if _, ok := ProtocolByID(kind); !ok && kind != "amneziawg" {
		return Node{}, fmt.Errorf("不支持的节点协议：%s", kind)
	}
	port := 443
	if kind == "socks5" || kind == "socks4" || kind == "socks4a" {
		port = 1080
	}
	if kind == "http" {
		port = 8080
	}
	if kind == "ssh" {
		port = 22
	}
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil {
			return Node{}, errors.New("节点端口无效")
		}
	}
	n := Node{ID: ID(), Type: kind, Name: u.Fragment, Server: u.Hostname(), Port: port, Options: map[string]any{}}
	if n.Name == "" {
		n.Name = net.JoinHostPort(n.Server, strconv.Itoa(n.Port))
	}
	if u.User != nil {
		user := u.User.Username()
		password, has := u.User.Password()
		if !has && (kind == "socks5" || kind == "socks5s" || kind == "http" || kind == "https") {
			if b, err := DecodeBase64(user); err == nil && strings.Contains(string(b), ":") {
				user, password, has = strings.Cut(string(b), ":")
			}
		}
		switch kind {
		case "vmess", "vless", "juicity":
			n.SetOption("uuid", user)
			n.Password = password
		case "tuic":
			if has {
				n.SetOption("uuid", user)
				n.Password = password
			} else {
				n.SetOption("token", user)
			}
		case "wireguard", "amneziawg":
			n.SetOption("private-key", user)
		case "trojan", "hysteria", "hysteria2", "anytls", "snell", "shadowtls", "brook":
			n.Password = user
			if has {
				n.Password = user + ":" + password
			}
		default:
			n.SetOption("username", user)
			n.Password = password
		}
	}
	q, err := parseNodeQuery(u.RawQuery)
	if err != nil {
		return Node{}, err
	}
	if err := importLinkOptions(&n, func(key string) string {
		value := q.Get(key)
		q.Del(key)
		return value
	}); err != nil {
		return Node{}, err
	}
	if u.Scheme == "naive+quic" {
		q.Set("transport", "quic")
	}
	if hopping != "" {
		if q.Has("ports") || q.Has("mport") {
			return Node{}, errors.New("Hysteria2 跳跃端口重复设置")
		}
		q.Set("ports", hopping)
	}
	if kind == "shadowtls" && !q.Has("ss-method") && !q.Has("ss-password") {
		preferURIQuery(q, "host", "sni", "peer", "serverName", "server_name", "servername")
	} else {
		preferURIQuery(q, "sni", "peer", "serverName", "server_name", "servername")
	}
	preferURIQuery(q, "skip-cert-verify", "allowInsecure", "insecure", "allow-insecure", "allow_insecure", "skip_cert_verify", "skipCertVerify")
	preferURIQuery(q, "client-fingerprint", "fp", "fingerprint", "clientFingerprint", "client_fingerprint")
	preferURIQuery(q, "packet-encoding", "packet_encoding", "packetEncoding")
	preferURIQuery(q, "client-random-auth-key", "client_random_auth_key")
	preferURIQuery(q, "disable-session-reuse", "disable_session_reuse", "disableSessionReuse")
	if kind == "anytls" || kind == "snell" {
		idle, err := importIdleOptions(kind, func(key string) string {
			value := q.Get(key)
			q.Del(key)
			return value
		})
		if err != nil {
			return Node{}, err
		}
		put(&n, "idle-timeout", idle)
	}
	preferURIQuery(q, "tfo", "tcp_fast_open", "tcp-fast-open", "fast-open")
	if kind == "vless" || kind == "vmess" || kind == "trojan" {
		preferURIQuery(q, "pbk", "publicKey", "reality_public_key", "reality-public-key")
		preferURIQuery(q, "sid", "shortId", "short_id", "short-id")
	}
	preferURIQuery(q, "type", "network", "net")
	preferURIQuery(q, "serviceName", "service-name", "service_name")
	preferURIQuery(q, "congestion-controller", "congestion_control", "congestion-control")
	preferURIQuery(q, "udp-relay-mode", "udp_relay_mode")
	preferURIQuery(q, "obfs-password", "obfs_password")
	preferURIQuery(q, "hop-interval", "hop_interval")
	preferURIQuery(q, "hop-interval-max", "hop_interval_max")
	preferURIQuery(q, "ports", "server_ports", "server-ports")
	if kind == "snell" && n.Password == "" {
		n.Password = q.Get("psk")
	}
	if kind == "hysteria" || kind == "hysteria2" {
		preferURIQuery(q, "up", "upmbps", "up_mbps", "up-mbps")
		preferURIQuery(q, "down", "downmbps", "down_mbps", "down-mbps")
		n.Password, err = importHysteriaAuth(kind, n.Password, false, func(key string) string {
			v := q.Get(key)
			q.Del(key)
			return v
		})
		if err != nil {
			return Node{}, err
		}
	}
	mapping := map[string]string{"sni": "sni", "peer": "sni", "allowInsecure": "skip-cert-verify", "insecure": "skip-cert-verify", "allow-insecure": "skip-cert-verify", "fp": "client-fingerprint", "fingerprint": "client-fingerprint", "pbk": "reality-opts.public-key", "sid": "reality-opts.short-id", "type": "network", "host": "transport-host", "path": "transport-path", "serviceName": "service-name", "flow": "flow", "alpn": "alpn", "publickey": "public-key", "public-key": "public-key", "private-key": "private-key", "presharedkey": "pre-shared-key", "pre-shared-key": "pre-shared-key", "address": "ip", "ip": "ip", "ipv6": "ipv6", "reserved": "reserved", "mtu": "mtu", "obfs": "obfs", "obfs-password": "obfs-password", "obfsParam": "obfs", "up": "up", "down": "down", "allow_insecure": "skip-cert-verify", "pinned_certchain_sha256": "pinned-certchain-sha256", "protocol": "protocol", "protocol-param": "protocol-param", "obfs-param": "obfs-param", "version": "version", "ports": "ports", "username": "username", "congestion_control": "congestion-controller", "congestion-controller": "congestion-controller", "udp_relay_mode": "udp-relay-mode", "udp-relay-mode": "udp-relay-mode", "ss-method": "ss-method", "ss-password": "ss-password", "psk": "psk", "transport": "transport", "multiplexing": "multiplexing", "key": "key", "aead-method": "aead-method", "table-type": "table-type", "http-mask": "http-mask", "uri": "uri", "cookie": "cookie", "authgroup": "authgroup"}
	if kind == "shadowtls" && !q.Has("ss-method") && !q.Has("ss-password") {
		for _, key := range []string{"host", "sni", "peer"} {
			mapping[key] = "host"
		}
	}
	var unknown []string
	for key, values := range q {
		value := values[0]
		if key == "vcn" && value == "" {
			continue
		}
		if key == "pcs" || key == "tls-sha256" || key == "pinSHA256" || key == "pinnedPeerCertSha256" {
			if value == "" {
				continue
			}
			if pin := n.TextOption("tls-sha256"); pin != "" && pin != value {
				return Node{}, errors.New("TLS 证书指纹设置不一致")
			}
			n.SetOption("tls-sha256", value)
			continue
		}
		if key == "headerType" && (kind == "vless" || kind == "vmess") {
			switch q.Get("type") {
			case "mkcp", "kcp":
				n.SetOption("kcp.header", value)
			case "quic":
				n.SetOption("quic.header", value)
			default:
				if value != "" && value != "none" {
					return Node{}, errors.New("不支持的节点传输头")
				}
			}
			continue
		}
		if key == "quicSecurity" && (kind == "vless" || kind == "vmess") {
			if q.Get("type") == "quic" {
				n.SetOption("quic.security", value)
			} else if value != "" && value != "none" {
				return Node{}, errors.New("QUIC 加密设置需要 QUIC 传输")
			}
			continue
		}
		if kind == "hysteria2" && key == "mport" {
			if !q.Has("ports") {
				n.SetOption("ports", strings.Trim(value, ", "))
			}
			continue
		}
		if key == "security" {
			if value == "" && q.Has("tls") {
				continue
			}
			switch strings.ToLower(value) {
			case "tls", "reality":
				n.SetOption("tls", value)
			case "none", "":
				n.SetOption("tls", false)
			default:
				return Node{}, errors.New("不支持的节点安全协议")
			}
			continue
		}
		if key == "tls" {
			if q.Get("security") != "" {
				continue
			}
			n.SetOption("tls", value)
			continue
		}
		if key == "password" {
			n.Password = value
			continue
		}
		if kind == "snell" && key == "psk" {
			continue
		}
		if dest := mapping[key]; dest == "skip-cert-verify" || key == "skip-cert-verify" {
			n.SetOption("skip-cert-verify", value)
		} else if dest != "" {
			n.SetOption(dest, value)
		} else if key == "udp" || key == "tfo" || knownField(kind, key) {
			n.SetOption(key, value)
		} else {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) != 0 {
		slices.Sort(unknown)
		return Node{}, fmt.Errorf("未识别的节点参数：%s", strings.Join(unknown, "、"))
	}
	if n.Type == "hysteria" && q.Get("obfsParam") != "" {
		n.SetOption("obfs", q.Get("obfsParam"))
	}
	err = finishImportedNode(&n)
	return n, err
}

func parseNodeQuery(raw string) (url.Values, error) {
	q, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errors.New("节点链接参数编码无效")
	}
	for key, values := range q {
		if len(values) < 2 {
			continue
		}
		if key == "alpn" {
			q.Set(key, strings.Join(values, ","))
			continue
		}
		for _, v := range values[1:] {
			if v != values[0] {
				return nil, fmt.Errorf("节点参数重复且值不一致：%s", key)
			}
		}
		q.Set(key, values[0])
	}
	uot := make(map[string]any)
	for _, key := range uotKeys {
		if q.Has(key) {
			uot[key] = q.Get(key)
			q.Del(key)
		}
	}
	if err := normalizeUOTOptions(uot, "2"); err != nil {
		return nil, err
	}
	if v, ok := uot["uot-version"].(string); ok {
		q.Set("uot-version", v)
	}
	return q, nil
}

// Keep the first explicit value so conflicting aliases never depend on map order.
func preferURIQuery(q url.Values, keys ...string) {
	var chosen string
	for _, key := range keys {
		if chosen == "" {
			chosen = q.Get(key)
		}
		q.Del(key)
	}
	if chosen != "" {
		q.Set(keys[0], chosen)
	}
}

func applyDefaults(n *Node) {
	n.normalizeProtocol()
	if p, ok := ProtocolByID(n.Kind()); ok {
		for _, field := range p.Fields {
			if field.Default != "" && field.Key != "fragment-mode" && n.Option(field.Key) == nil {
				n.SetOption(field.Key, field.Default)
			}
		}
	}
}
func parseVMess(raw string) (Node, error) {
	body := strings.TrimPrefix(raw, "vmess://")
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	data, err := DecodeBase64(body)
	if err != nil {
		return Node{}, err
	}
	var values map[string]any
	if json.Unmarshal(data, &values) != nil {
		return Node{}, errors.New("VMess 链接内容不是有效 JSON")
	}
	get := func(k string) string {
		if v := values[k]; v != nil {
			return fmt.Sprint(v)
		}
		return ""
	}
	port, _ := strconv.Atoi(get("port"))
	n := Node{ID: ID(), Type: "vmess", Name: get("ps"), Server: get("add"), Port: port, Options: map[string]any{}}
	if n.Name == "" {
		n.Name = n.Server
	}
	if err := importLinkOptions(&n, get); err != nil {
		return Node{}, err
	}
	put(&n, "client-fingerprint", cmp.Or(get("fp"), get("client-fingerprint"), get("clientFingerprint"), get("client_fingerprint"), get("fingerprint")))
	for key, dest := range map[string]string{"id": "uuid", "aid": "alterId", "scy": "cipher", "net": "network", "host": "transport-host", "path": "transport-path", "sni": "sni", "alpn": "alpn"} {
		if value := get(key); value != "" {
			n.SetOption(dest, value)
		}
	}
	if encoding := cmp.Or(get("packetEncoding"), get("packet-encoding"), get("packet_encoding")); encoding != "" {
		n.SetOption("packet-encoding", encoding)
	}
	if get("net") == "grpc" {
		n.SetOption("service-name", get("path"))
	}
	n.SetOption("tls", firstProxyValue(get("tls"), "false"))
	put(&n, "tls-sha256", values["pcs"])
	put(&n, "skip-cert-verify", firstProxyValue(get("allowInsecure"), get("insecure")))
	put(&n, "sni", firstProxyValue(get("sni"), get("serverName")))
	put(&n, "tfo", values["tfo"])
	put(&n, "udp", values["udp"])
	put(&n, "alpn", values["alpn"])
	put(&n, "reality-opts.public-key", values["pbk"])
	put(&n, "reality-opts.short-id", values["sid"])
	err = finishImportedNode(&n)
	return n, err
}
func parseSSR(raw string) (Node, error) {
	body, err := DecodeBase64(strings.TrimPrefix(raw, "ssr://"))
	if err != nil {
		return Node{}, err
	}
	authority, query, _ := strings.Cut(string(body), "/?")
	parts := strings.Split(authority, ":")
	if len(parts) < 6 {
		return Node{}, errors.New("SSR 链接缺少字段")
	}
	// The final five components are fixed; preceding colons belong to an IPv6 host.
	split := len(parts) - 5
	server := strings.Trim(strings.Join(parts[:split], ":"), "[]")
	fixed := parts[split:]
	port, _ := strconv.Atoi(fixed[0])
	password, err := DecodeBase64(fixed[4])
	if err != nil {
		return Node{}, err
	}
	n := Node{ID: ID(), Type: "ssr", Server: server, Port: port, Password: string(password), Options: map[string]any{"protocol": fixed[1], "cipher": fixed[2], "obfs": fixed[3]}}
	q, err := url.ParseQuery(query)
	if err != nil {
		return Node{}, errors.New("SSR 参数编码无效")
	}
	for key, dest := range map[string]string{"obfsparam": "obfs-param", "protoparam": "protocol-param", "remarks": "name"} {
		if v := q.Get(key); v != "" {
			decoded, e := DecodeBase64(v)
			if e != nil {
				return Node{}, e
			}
			if dest == "name" {
				n.Name = string(decoded)
			} else {
				n.SetOption(dest, string(decoded))
			}
		}
	}
	if n.Name == "" {
		n.Name = net.JoinHostPort(server, strconv.Itoa(port))
	}
	return n, n.Validate()
}
func ParseImport(content string) ([]Node, error) {
	return new(ImportReport).parseImport(content, MaxNodes, nil)
}

// ParseImportWithRules keeps supported routing rules alongside imported local nodes.
func ParseImportWithRules(content, base string) ([]Node, string, error) {
	return new(ImportReport).ParseImportWithRules(content, base)
}

func (report *ImportReport) ParseImportWithRules(content, base string) ([]Node, string, error) {
	var rules []string
	nodes, err := report.parseImport(content, MaxNodes, &rules)
	if err != nil || len(rules) == 0 {
		return nodes, "", err
	}
	merged, err := report.mergeRules(base, rules, nodes)
	return nodes, merged, err
}
func (report *ImportReport) parseImport(content string, limit int, rules *[]string) ([]Node, error) {
	if len(content) > MaxSubscription {
		return nil, errors.New("订阅内容不能超过 32 MiB")
	}
	for depth := 0; depth <= 4; depth++ {
		content = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(content), "\ufeff"))
		if content == "" {
			return nil, errors.New("订阅内容为空")
		}
		if IsProxyText(content) {
			return report.parseProxyText(content, limit, rules)
		}
		if strings.HasPrefix(content, "{") || strings.HasPrefix(content, "- ") || strings.HasPrefix(content, "---") || strings.HasPrefix(content, "[") || strings.Contains(content, "proxies:") || strings.Contains(content, "outbounds:") {
			return report.parseStructured(content, limit, rules)
		}
		if strings.Contains(content, "://") {
			break
		}
		if depth == 4 {
			return nil, errors.New("Base64 订阅嵌套层数过多")
		}
		decoded, err := DecodeBase64(strings.Join(strings.Fields(content), ""))
		if err != nil {
			return nil, errors.New("内容不是节点链接、Clash/JSON 配置或有效 Base64")
		}
		content = strings.TrimSpace(string(decoded))
		if len(content) > MaxSubscription {
			return nil, errors.New("Base64 解码内容过大")
		}
	}
	var nodes []Node
	for lineNo, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if proxyTextComment(line) || strings.HasPrefix(line, "STATUS=") || strings.HasPrefix(line, "REMARKS=") {
			continue
		}
		if len(nodes)+report.Skipped >= limit {
			return nil, fmt.Errorf("一次最多导入 %d 个节点", limit)
		}
		n, err := ParseURI(line)
		if err != nil {
			report.Skip(fmt.Errorf("第 %d 行：%w", lineNo+1, err))
			continue
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, report.NoNodes()
	}
	return nodes, nil
}
func (report *ImportReport) parseStructured(content string, limit int, rules *[]string) ([]Node, error) {
	var doc any
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return nil, errors.New("订阅 JSON/YAML 格式无效")
	}
	var items []any
	switch value := doc.(type) {
	case []any:
		for _, item := range value {
			if node, ok := item.(map[string]any); ok && (node["settings"] != nil && node["protocol"] != nil || node["server_port"] != nil || node["server_ports"] != nil) {
				return report.parseOutboundConfig(nil, value, limit, rules)
			}
		}
		items = value
	case map[string]any:
		if outbounds, ok := value["outbounds"].([]any); ok {
			return report.parseOutboundConfig(value, outbounds, limit, rules)
		}
		if outbound, ok := value["outbound"].(map[string]any); ok {
			return report.parseOutboundConfig(value, []any{outbound}, limit, rules)
		}
		if value["settings"] != nil && value["protocol"] != nil || (value["type"] != nil && (value["server_port"] != nil || value["server_ports"] != nil)) {
			return report.parseOutboundConfig(nil, []any{value}, limit, rules)
		}
		if servers, ok := value["servers"].([]any); ok && mapString(value, "version") == "1" {
			return report.parseSIP008(servers, limit)
		}
		if rules != nil && oversizedClashGroup(mapList(value, "proxy-groups")) {
			report.RulesSkipped = true
			rules = nil
		}
		if rules != nil {
			groupNames, err := clashGroups(value, rules)
			if err != nil {
				return nil, err
			}
			if list, ok := value["rules"].([]any); ok {
				for _, item := range list {
					line, ok := item.(string)
					if !ok {
						return nil, errors.New("订阅分流规则必须是文本列表")
					}
					parts := strings.Split(line, ",")
					var inline []any
					inlineBehavior := ""
					providerInterval := ""
					providerHeaders := ""
					if len(parts) >= 3 && strings.EqualFold(strings.TrimSpace(parts[0]), "RULE-SET") {
						providers, _ := value["rule-providers"].(map[string]any)
						providerValue, exists := providers[strings.TrimSpace(parts[1])]
						if !exists {
							return nil, fmt.Errorf("规则引用了未定义的规则提供器 %s", strings.TrimSpace(parts[1]))
						}
						provider, ok := providerValue.(map[string]any)
						if !ok {
							return nil, fmt.Errorf("规则提供器 %s 格式无效", strings.TrimSpace(parts[1]))
						}
						if err := validateClashRuleProvider(provider); err != nil {
							return nil, fmt.Errorf("规则提供器 %s：%w", strings.TrimSpace(parts[1]), err)
						}
						behavior := mapString(provider, "behavior")
						format := mapString(provider, "format")
						switch behavior {
						case "", "classical":
						case "domain":
							parts[0] = "DOMAIN-SET"
						case "ipcidr":
							parts[0] = "IP-SET"
						}
						if format == "mrs" {
							if behavior == "domain" {
								parts[0] = "MRS-DOMAIN"
							} else if behavior == "ipcidr" {
								parts[0] = "MRS-IP"
							}
						}
						switch mapString(provider, "type") {
						case "inline":
							inline, _ = provider["payload"].([]any)
							inlineBehavior = behavior
						case "http":
							parts[1] = mapString(provider, "url")
							providerInterval = mapString(provider, "interval")
							if rawHeaders := mapObject(provider, "header"); len(rawHeaders) > 0 {
								headers, err := importedHTTPHeaders(rawHeaders)
								if err != nil {
									return nil, fmt.Errorf("规则提供器 %s 请求头：%w", strings.TrimSpace(parts[1]), err)
								}
								encoded, err := json.Marshal(headers)
								if err != nil {
									return nil, err
								}
								providerHeaders = "headers=" + base64.RawURLEncoding.EncodeToString(encoded)
							}
						case "file":
							parts[1] = mapString(provider, "path")
						}
					}
					policy := 2
					if len(parts) > 0 && (strings.EqualFold(strings.TrimSpace(parts[0]), "MATCH") || strings.EqualFold(strings.TrimSpace(parts[0]), "FINAL")) {
						policy = 1
					}
					if policy < len(parts) {
						if name, ok := groupNames[strings.TrimSpace(parts[policy])]; ok {
							parts[policy] = name
						}
					}
					if inline != nil {
						for _, raw := range inline {
							entry := strings.TrimSpace(fmt.Sprint(raw))
							kind, match, flags := "", entry, ""
							switch inlineBehavior {
							case "domain":
								kind = "DOMAIN"
								if strings.HasPrefix(entry, "+.") || strings.HasPrefix(entry, "*.") {
									kind, match = "DOMAIN-SUFFIX", entry[2:]
								} else if strings.HasPrefix(entry, ".") {
									kind, match = "DOMAIN-REGEX", `^.+\.`+regexp.QuoteMeta(entry[1:])+`$`
								}
							case "ipcidr":
								kind = "IP-CIDR"
								if ip, e := netip.ParseAddr(entry); e == nil {
									match = netip.PrefixFrom(ip, ip.BitLen()).String()
								}
								if strings.Contains(match, ":") {
									kind = "IP-CIDR6"
								}
							default:
								kind, match, _ = strings.Cut(entry, ",")
								if strings.HasSuffix(match, ",no-resolve") {
									match = strings.TrimSuffix(match, ",no-resolve")
									flags = ",no-resolve"
								}
							}
							*rules = append(*rules, kind+","+match+","+parts[policy]+flags)
						}
						continue
					}
					if providerInterval != "" {
						parts = append(parts, "interval="+providerInterval)
					}
					if providerHeaders != "" {
						parts = append(parts, providerHeaders)
					}
					*rules = append(*rules, strings.Join(parts, ","))
				}
			}
		}
		if proxies, ok := value["proxies"].([]any); ok {
			items = proxies
		} else if list, ok := value["nodes"].([]any); ok {
			if len(list) == 0 || len(list) > limit {
				return nil, fmt.Errorf("订阅节点数量必须为 1–%d", limit)
			}
			nodes := make([]Node, 0, len(list))
			for i, item := range list {
				data, err := json.Marshal(item)
				var n Node
				if err != nil || json.Unmarshal(data, &n) != nil {
					report.Skip(fmt.Errorf("节点 %d：节点 JSON 无效", i+1))
					continue
				}
				n.ID, n.Source = ID(), ""
				applyDefaults(&n)
				if err := n.Validate(); err != nil {
					report.Skip(fmt.Errorf("节点 %d：%w", i+1, err))
					continue
				}
				nodes = append(nodes, n)
			}
			if len(nodes) == 0 {
				return nil, report.NoNodes()
			}
			return nodes, nil
		} else {
			return nil, errors.New("JSON/YAML 中没有 proxies 或 nodes 列表")
		}
	}
	if len(items) == 0 || len(items) > limit {
		return nil, fmt.Errorf("订阅节点数量必须为 1–%d", limit)
	}
	var result []Node
	pending := map[int]dialerRef{}
	for i, item := range items {
		m, _ := item.(map[string]any)
		name, _ := m["dialer-proxy"].(string)
		if name != "" {
			delete(m, "dialer-proxy")
		}
		n, err := parseClashNode(item)
		if err != nil {
			if rules != nil {
				report.exclude(mapString(m, "name"))
			}
			report.Skip(fmt.Errorf("节点 %d：%w", i+1, err))
			continue
		}
		if name != "" {
			pending[len(result)] = dialerRef{i + 1, name}
		}
		result = append(result, n)
	}
	if len(pending) > 0 {
		root, _ := doc.(map[string]any)
		result = report.resolveDialers(result, pending, mapList(root, "proxy-groups"))
	}
	if len(result) == 0 {
		return nil, report.NoNodes()
	}
	return result, nil
}

func parseClashNode(item any) (Node, error) {
	if link, ok := item.(string); ok {
		return ParseURI(link)
	}
	m, ok := item.(map[string]any)
	if !ok {
		return Node{}, fmt.Errorf("格式错误")
	}
	var n Node
	kind := strings.ToLower(mapString(m, "type"))
	switch kind {
	case "shadowsocks":
		kind = "ss"
	case "gost-relay":
		kind = "relay"
	case "socks":
		kind = "socks5"
	case "hy2":
		kind = "hysteria2"
	}
	n = Node{ID: ID(), Type: kind, Options: map[string]any{}}
	if err := importLinkOptions(&n, func(key string) string {
		value := mapString(m, key)
		delete(m, key)
		return value
	}); err != nil {
		return Node{}, err
	}
	if err := normalizeClashOptions(m, kind); err != nil {
		return Node{}, err
	}
	for _, key := range slices.Sorted(maps.Keys(m)) {
		value := m[key]
		if value == nil {
			continue
		}
		switch key {
		case "name":
			n.Name = mapString(m, "name")
		case "server":
			n.Server, _ = value.(string)
		case "port":
			n.Port, _ = strconv.Atoi(fmt.Sprint(value))
		case "password", "psk":
			if _, ok := value.(string); !ok {
				switch value.(type) {
				case int, int64, uint64, float64:
				default:
					return Node{}, fmt.Errorf("密码格式无效")
				}
			}
			n.Password = firstProxyValue(mapString(m, "password"), mapString(m, "psk"))
		case "cipher":
			if kind == "ss" {
				n.Method, _ = value.(string)
			} else {
				n.Options[key] = value
			}
		case "plugin":
			n.Plugin, _ = value.(string)
		case "type":
		case "fingerprint":
			// In Clash this field pins the peer certificate; client-fingerprint selects uTLS.
			put(&n, "tls-sha256", value)
		case "sni", "servername", "server-name":
			put(&n, "sni", firstProxyValue(mapString(m, "sni"), firstProxyValue(mapString(m, "servername"), mapString(m, "server-name"))))
		case "fragment-opts":
			opts := mapObject(m, key)
			if opts == nil {
				return Node{}, fmt.Errorf("fragment-opts 格式无效")
			}
			if err := unsupportedKeys(opts, "length-min", "length-max", "interval-min", "interval-max", "packets"); err != nil {
				return Node{}, err
			}
			for k, v := range opts {
				n.SetOption("fragment-opts."+k, v)
			}
		case "mport":
			if kind != "hysteria2" {
				return Node{}, fmt.Errorf("mport 仅适用于 Hysteria2")
			}
			if m["ports"] == nil {
				n.SetOption("ports", strings.Trim(fmt.Sprint(value), ", "))
			}
		case "ws-opts", "h2-opts", "http-opts", "grpc-opts", "httpupgrade-opts", "xhttp-opts", "reality-opts", "obfs-opts", "xdrive-opts":
		default:
			if key == "tls" && (kind == "socks5" || kind == "http") {
				n.SetOption("tls", value)
				continue
			}
			option := map[string]string{"servername": "sni", "server-name": "sni", "host": "transport-host", "path": "transport-path", "serviceName": "service-name", "grpc-service-name": "service-name", "alter-id": "alterId", "smux": "mux", "client_random_auth_key": "client-random-auth-key", "disable_session_reuse": "disable-session-reuse"}[key]
			if option == "" {
				option = key
			}
			if option != "plugin-opts" && option != "udp" && option != "tfo" && !knownField(kind, option) {
				return Node{}, fmt.Errorf("包含不支持的 Clash 配置项 %s", key)
			}
			n.SetOption(option, value)
		}
	}
	if err := importClashNodeOptions(&n, m); err != nil {
		return Node{}, err
	}
	if n.Type == "socks5" && n.TextOption("tls") == "true" {
		n.Type = "socks5s"
	}
	if n.Type == "http" && n.TextOption("tls") == "true" {
		n.Type = "https"
	}
	if n.Kind() == "ss" && n.TextOption("network") != "" && n.TextOption("network") != "tcp" {
		if n.TextOption("network") != "xhttp" {
			return Node{}, fmt.Errorf("Shadowsocks 不支持传输方式 %s", n.TextOption("network"))
		}
		n.SetOption("obfs", "xhttp")
		n.SetOption("obfs-host", n.TextOption("transport-host"))
		n.SetOption("obfs-path", n.TextOption("transport-path"))
		n.SetOption("xhttp-mode", n.TextOption("xhttp-opts.mode"))
		n.SetOption("obfs-tls", n.TextOption("tls") == "true")
	}
	if n.Name == "" {
		n.Name = n.Server
	}
	if n.Type == "ss" && n.Plugin == "obfs" {
		n.Plugin = "obfs-local"
		opts, _ := n.Options["plugin-opts"].(map[string]any)
		n.PluginOpts = "obfs=" + fmt.Sprint(opts["mode"]) + ";obfs-host=" + fmt.Sprint(opts["host"])
	}
	if err := finishImportedNode(&n); err != nil {
		return Node{}, err
	}
	return n, nil
}

func importClashNodeOptions(n *Node, values map[string]any) error {
	if n.TextOption("network") == "xdrive" || values["xdrive-opts"] != nil {
		if err := importXDrive(n, mapObject(values, "xdrive-opts"), false); err != nil {
			return err
		}
	}
	if options := mapObject(values, "plugin-opts"); options != nil {
		if n.Plugin == "obfs" {
			if err := unsupportedKeys(options, "mode", "host"); err != nil {
				return fmt.Errorf("plugin-opts：%w", err)
			}
		} else {
			allowed := map[string]bool{}
			for _, field := range SSPluginFields(n.Plugin) {
				allowed[strings.TrimPrefix(field.Key, "plugin-opts.")] = true
			}
			for key, value := range options {
				if !allowed[key] && value != nil {
					return fmt.Errorf("plugin-opts：不支持配置项 %s", key)
				}
			}
		}
	}
	if options := mapObject(values, "obfs-opts"); options != nil {
		if n.Kind() != "snell" {
			return errors.New("obfs-opts 目前仅支持 Snell 节点")
		}
		if err := unsupportedKeys(options, "mode", "host", "path"); err != nil {
			return fmt.Errorf("obfs-opts：%w", err)
		}
		for key, value := range options {
			n.SetOption("obfs-opts."+key, value)
		}
	}
	for _, key := range []string{"ws-opts", "h2-opts", "http-opts", "grpc-opts", "httpupgrade-opts"} {
		options := mapObject(values, key)
		if options == nil {
			continue
		}
		expected := map[string]string{"ws-opts": "ws", "h2-opts": "h2", "http-opts": "http", "grpc-opts": "grpc", "httpupgrade-opts": "httpupgrade"}[key]
		// Exporters often emit empty defaults for transports that are not selected.
		if network := n.TextOption("network"); network != "" && network != expected &&
			(len(options) == 0 || key == "ws-opts" && len(options) == 1 && options["path"] == "/") {
			continue
		}
		n.SetOption(key, options)
		if n.TextOption("network") == "" {
			n.SetOption("network", expected)
		}
		if n.TextOption("network") != expected {
			return fmt.Errorf("%s 只能用于 network: %s", key, expected)
		}
		allowed := []string{"path", "headers", "host", "grpc-service-name", "authority", "method"}
		if expected == "ws" {
			allowed = append(allowed, "max-early-data", "early-data-header-name")
		}
		if err := unsupportedKeys(options, allowed...); err != nil {
			return fmt.Errorf("%s：%w", key, err)
		}
		if expected == "grpc" {
			for _, unsupported := range []string{"path", "host", "authority", "method"} {
				if options[unsupported] != nil {
					return fmt.Errorf("grpc-opts.%s 目前不支持", unsupported)
				}
			}
		}
		if expected != "http" && expected != "h2" && options["method"] != nil {
			return fmt.Errorf("%s.method 仅适用于 HTTP/H2 传输", key)
		}
		if path := options["path"]; path != nil {
			if paths, ok := path.([]any); ok {
				if len(paths) != 1 {
					return fmt.Errorf("%s.path 目前只支持单一路径", key)
				}
				path = paths[0]
			}
			n.SetOption("transport-path", path)
		}
		if host := options["host"]; host != nil {
			if hosts, ok := host.([]any); ok {
				if len(hosts) == 0 {
					return fmt.Errorf("%s.host 主机名列表为空", key)
				}
			}
			n.SetOption("transport-host", host)
		}
		if service := options["grpc-service-name"]; service != nil {
			n.SetOption("service-name", service)
		}
		if method := options["method"]; method != nil {
			n.SetOption("transport-method", method)
		}
		if authority := options["authority"]; authority != nil {
			n.SetOption("transport-host", authority)
		}
		if headers := mapObject(options, "headers"); headers != nil {
			if err := validateImportedHeaders(headers); err != nil {
				return fmt.Errorf("%s.headers：%w", key, err)
			}
			if expected == "grpc" && len(headers) > 0 {
				return errors.New("gRPC 传输不支持自定义 HTTP 请求头")
			}
			n.SetOption(expected+"-opts.headers", headers)
			host, err := importedHost(headers, "Host")
			if err != nil {
				return fmt.Errorf("%s.headers：%w", key, err)
			}
			if host != nil {
				n.SetOption("transport-host", host)
			}
		}
	}
	if reality := mapObject(values, "reality-opts"); reality != nil {
		if err := importRealityMap(n, reality); err != nil {
			return err
		}
		if err := unsupportedKeys(reality, "public-key", "short-id"); err != nil {
			return fmt.Errorf("reality-opts：%w", err)
		}
		if reality["public-key"] != nil {
			n.SetOption("reality-opts.public-key", reality["public-key"])
		}
		if reality["short-id"] != nil {
			n.SetOption("reality-opts.short-id", reality["short-id"])
		}
	}
	if options := mapObject(values, "xhttp-opts"); options != nil {
		if n.TextOption("network") != "xhttp" {
			return errors.New("xhttp-opts 只能用于 network: xhttp")
		}
		allowed := []string{"path", "host", "mode", "headers", "extra", "xmux", "downloadSettings", "noGRPCHeader", "xPaddingObfsMode", "xPaddingBytes", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionPlacement", "sessionKey", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "scMaxEachPostBytes"}
		if err := unsupportedKeys(options, allowed...); err != nil {
			return fmt.Errorf("xhttp-opts：%w", err)
		}
		if path := options["path"]; path != nil {
			n.SetOption("transport-path", path)
		}
		if host := options["host"]; host != nil {
			n.SetOption("transport-host", host)
		}
		if err := importXHTTP(n, options); err != nil {
			return err
		}
	}
	return nil
}
func protocolURI(n Node) string {
	n.ID = ""
	n.Source = ""
	n.Flag = ""
	data, _ := json.Marshal(n)
	return "proxysail://" + base64.RawURLEncoding.EncodeToString(data)
}

func knownField(kind, key string) bool {
	n := Node{Type: kind}
	if kind == "amneziawg" {
		n.Type = "wireguard"
	}
	for _, f := range knownNodeFields(n) {
		if f.Key == key {
			return true
		}
	}
	return false
}

func validateClashRuleProvider(provider map[string]any) error {
	typ, behavior, format := mapString(provider, "type"), mapString(provider, "behavior"), mapString(provider, "format")
	if behavior == "" {
		behavior = "classical"
	}
	if behavior != "classical" && behavior != "domain" && behavior != "ipcidr" {
		return fmt.Errorf("不支持的规则集类型 %s", behavior)
	}
	if format != "" && format != "yaml" && format != "text" && format != "mrs" {
		return fmt.Errorf("不支持的规则集格式 %s", format)
	}
	if format == "mrs" && behavior == "classical" {
		return errors.New("MRS 规则集需要 domain 或 ipcidr 类型")
	}
	switch typ {
	case "inline":
		if err := unsupportedKeys(provider, "type", "behavior", "format", "payload"); err != nil {
			return err
		}
		payload, ok := provider["payload"].([]any)
		if !ok || len(payload) == 0 {
			return errors.New("内联规则集为空")
		}
		for _, item := range payload {
			if strings.TrimSpace(fmt.Sprint(item)) == "" || item == nil {
				return errors.New("内联规则集包含空规则")
			}
		}
	case "http":
		if err := unsupportedKeys(provider, "type", "behavior", "format", "url", "path", "interval", "header"); err != nil {
			return err
		}
		u, err := url.Parse(mapString(provider, "url"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return errors.New("HTTP 规则集需要有效的 HTTP(S) URL")
		}
		if interval := mapString(provider, "interval"); interval != "" {
			seconds, err := strconv.Atoi(interval)
			if err != nil || seconds < 1 || seconds > 31536000 {
				return errors.New("规则集 interval 必须为 1–31536000 秒")
			}
		}
		if raw := provider["header"]; raw != nil {
			headers, ok := raw.(map[string]any)
			if !ok {
				return errors.New("HTTP 规则集 header 必须是请求头对象")
			}
			if _, err := importedHTTPHeaders(headers); err != nil {
				return err
			}
		}
	case "file":
		if err := unsupportedKeys(provider, "type", "behavior", "format", "path"); err != nil {
			return err
		}
		if path := mapString(provider, "path"); path == "" || !filepath.IsAbs(path) {
			return errors.New("本地规则集 path 必须是绝对路径")
		}
	default:
		return fmt.Errorf("不支持的规则集来源 %s", typ)
	}
	return nil
}

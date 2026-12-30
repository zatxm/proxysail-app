package profile

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var textProxyKinds = map[string]string{
	"shadowsocks": "ss", "ss": "ss", "shadowsocksr": "ssr", "ssr": "ssr",
	"vmess": "vmess", "vless": "vless", "trojan": "trojan",
	"http": "http", "https": "https", "socks4": "socks4", "socks4a": "socks4a", "socks5": "socks5", "socks5-tls": "socks5s",
	"hysteria2": "hysteria2", "hy2": "hysteria2", "anytls": "anytls",
	"snell": "snell", "wireguard": "wireguard", "tailscale": "tailscale",
}

// IsProxyText recognizes Quantumult X and Loon node lists before URL or YAML import.
func IsProxyText(content string) bool {
	for line := range strings.SplitSeq(strings.TrimPrefix(content, "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if proxyTextComment(line) {
			continue
		}
		switch strings.ToLower(line) {
		case "[server_local]", "[proxy]":
			return true
		}
		key, body, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		first, _, comma := strings.Cut(body, ",")
		first = strings.ToLower(strings.TrimSpace(first))
		if textProxyKinds[first] != "" && comma {
			return true
		}
		if _, _, err := net.SplitHostPort(first); err == nil && comma && textProxyKinds[strings.ToLower(strings.TrimSpace(key))] != "" {
			return true
		}
		if !strings.HasPrefix(line, "[") && (strings.HasPrefix(line, "{") || strings.HasPrefix(line, "proxies:") || strings.HasPrefix(line, "- ")) {
			return false
		}
	}
	return false
}

func proxyTextComment(line string) bool {
	return line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//")
}

func (report *ImportReport) parseProxyText(content string, limit int, rules *[]string) ([]Node, error) {
	var nodes []Node
	section := ""
	lineNo := 0
	for line := range strings.SplitSeq(content, "\n") {
		lineNo++
		line = strings.TrimSpace(line)
		if proxyTextComment(line) {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		if section == "filter_local" || section == "rule" {
			if rules != nil {
				if rule := proxyTextRule(line); rule != "" {
					*rules = append(*rules, rule)
				}
			}
			continue
		}
		if section != "" && section != "server_local" && section != "proxy" {
			continue
		}
		var node Node
		var err error
		_, body, _ := strings.Cut(line, "=")
		kind, _, _ := strings.Cut(body, ",")
		scheme, _, uri := strings.Cut(line, "://")
		if textProxyKinds[strings.ToLower(strings.TrimSpace(kind))] == "" && uri && !strings.ContainsAny(scheme, " ,=") {
			node, err = ParseURI(line)
		} else {
			node, err = parseProxyTextNode(line)
		}
		if node.ID == "" && err == nil {
			continue
		}
		if len(nodes)+report.Skipped >= limit {
			return nil, fmt.Errorf("一次最多导入 %d 个节点", limit)
		}
		if err != nil {
			report.Skip(fmt.Errorf("第 %d 行：%w", lineNo, err))
			continue
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return nil, report.NoNodes()
	}
	return nodes, nil
}

// Split commas outside quoted values and structured options such as WireGuard peers.
func proxyTextFields(text string) []string {
	var fields []string
	start, depth := 0, 0
	var quote byte
	for i := 0; i < len(text); i++ {
		c := text[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(text) {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		case ',':
			if depth == 0 {
				fields = append(fields, strings.TrimSpace(text[start:i]))
				start = i + 1
			}
		}
	}
	return append(fields, strings.TrimSpace(text[start:]))
}

func proxyTextValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') && raw[0] == raw[len(raw)-1] {
		if s, err := strconv.Unquote(raw); err == nil {
			return s
		}
		return raw[1 : len(raw)-1]
	}
	return raw
}

func proxyTextOptions(fields []string) map[string]string {
	options := make(map[string]string, len(fields))
	for _, field := range fields {
		if key, value, ok := strings.Cut(field, "="); ok {
			options[strings.ToLower(strings.TrimSpace(key))] = proxyTextValue(value)
		}
	}
	return options
}

func parseProxyTextNode(line string) (Node, error) {
	name, body, ok := strings.Cut(line, "=")
	if !ok {
		return Node{}, errors.New("节点定义缺少等号")
	}
	parts := proxyTextFields(body)
	first := strings.ToLower(proxyTextValue(parts[0]))
	if first == "direct" || first == "reject" || first == "reject-drop" {
		return Node{}, nil
	}

	n := Node{ID: ID(), Name: strings.TrimSpace(name)}
	kind := textProxyKinds[first]
	quantumult := kind == ""
	var positionals []string
	var options map[string]string
	if quantumult {
		kind = textProxyKinds[strings.ToLower(n.Name)]
		if kind == "" {
			return Node{}, errors.New("不支持的订阅节点类型")
		}
		host, port, err := net.SplitHostPort(proxyTextValue(parts[0]))
		if err != nil {
			return Node{}, errors.New("节点地址需包含服务器和端口")
		}
		n.Server, n.Port = host, parseProxyPort(port)
		options = proxyTextOptions(parts[1:])
		n.Name = options["tag"]
	} else {
		var fields []string
		if kind == "wireguard" || kind == "tailscale" {
			fields = parts[1:]
		} else {
			if len(parts) < 3 {
				return Node{}, errors.New("节点缺少服务器或端口")
			}
			n.Server, n.Port = strings.Trim(proxyTextValue(parts[1]), "[]"), parseProxyPort(proxyTextValue(parts[2]))
			fields = parts[3:]
		}
		i := 0
		for i < len(fields) && (!strings.Contains(fields[i], "=") || strings.HasPrefix(fields[i], `"`) || strings.HasPrefix(fields[i], "'")) {
			positionals = append(positionals, proxyTextValue(fields[i]))
			i++
		}
		options = proxyTextOptions(fields[i:])
	}
	pos := func(i int) string {
		if i < len(positionals) {
			return positionals[i]
		}
		return ""
	}
	for _, k := range []string{"over-tls", "tls", "tls-verification", "ws"} {
		if raw := options[k]; raw != "" {
			b, err := importedBool(raw)
			if err != nil {
				return Node{}, fmt.Errorf("%s：%w", k, err)
			}
			options[k] = strconv.FormatBool(b)
		}
	}
	if options["over-tls"] == "" {
		options["over-tls"] = options["tls"]
	}
	password := options["password"]
	method := options["method"]
	switch kind {
	case "ss", "ssr":
		n.Method = firstProxyValue(pos(0), method)
		n.Password = firstProxyValue(pos(1), password)
		if options["ssr-protocol"] != "" {
			kind = "ssr"
		}
		if kind == "ssr" {
			n.SetOption("cipher", n.Method)
		}
	case "vmess":
		n.SetOption("uuid", firstProxyValue(pos(1), password))
		cipher := firstProxyValue(pos(0), method)
		if cipher == "chacha20-ietf-poly1305" {
			cipher = "chacha20-poly1305"
		}
		if cipher != "" {
			n.SetOption("cipher", cipher)
		}
	case "vless":
		n.SetOption("uuid", firstProxyValue(pos(0), password))
	case "socks4", "socks4a", "socks5", "socks5s", "http", "https":
		if (kind == "socks4" || kind == "socks4a") && options["over-tls"] == "true" {
			return Node{}, errors.New("SOCKS4/4a 不支持 TLS")
		}
		n.SetOption("username", firstProxyValue(pos(0), options["username"]))
		n.Password = firstProxyValue(pos(1), password)
		if options["over-tls"] == "true" {
			if kind == "http" {
				kind = "https"
			} else if kind == "socks5" {
				kind = "socks5s"
			}
		}
	case "wireguard":
		if err := importTextWireGuard(&n, options); err != nil {
			return Node{}, err
		}
	case "tailscale":
		if options["exit-node"] == "auto" {
			return Node{}, errors.New("暂不支持自动选择 Tailscale 出口节点")
		}
	default:
		n.Password = firstProxyValue(pos(0), firstProxyValue(password, options["psk"]))
	}
	n.Type = kind
	if kind == "hysteria2" {
		var err error
		n.Password, err = importHysteriaAuth(kind, n.Password, false, func(key string) string { return options[strings.ToLower(key)] })
		if err != nil {
			return Node{}, err
		}
	}
	if n.Name == "" {
		n.Name = n.Server
	}
	// Collapse synonymous names before copying, so the map order cannot
	// change TLS verification, transport or UDP behavior between updates.
	for _, keys := range [][]string{
		{"fast-open", "tfo", "tcp-fast-open"}, {"udp", "udp-relay"}, {"sni", "tls-host", "server-name"},
		{"disable-session-reuse", "disable_session_reuse", "disablesessionreuse"},
		{"transport", "network"}, {"flow", "vless-flow"}, {"protocol", "ssr-protocol"},
		{"protocol-param", "ssr-protocol-param"}, {"public-key", "reality-base64-pubkey"},
		{"short-id", "reality-hex-shortid"}, {"packet-encoding", "packet_encoding"},
		{"client-fingerprint", "client_fingerprint", "clientfingerprint", "fingerprint", "fp"},
	} {
		for _, k := range keys[1:] {
			if options[keys[0]] == "" {
				options[keys[0]] = options[k]
			}
			delete(options, k)
		}
	}
	// A named TLS profile can be local to the source app.
	if name := options["tls-profile"]; name != "" && options["client-fingerprint"] == "" {
		if _, ok := CoreFingerprint(name); ok {
			options["client-fingerprint"] = name
		}
	}
	if err := importLinkOptions(&n, func(key string) string { return options[strings.ToLower(key)] }); err != nil {
		return Node{}, err
	}
	copyOptions := map[string]string{
		"fast-open": "tfo", "udp": "udp", "packet-encoding": "packet-encoding", "client-fingerprint": "client-fingerprint", "transport": "network",
		"host": "transport-host", "path": "transport-path", "sni": "sni", "grpc-service-name": "service-name",
		"skip-cert-verify": "skip-cert-verify", "tls-cert-sha256": "tls-sha256",
		"tls-pubkey-sha256": "tls-pubkey-sha256", "alpn": "alpn", "alterid": "alterId",
		"public-key": "reality-opts.public-key",
		"short-id":   "reality-opts.short-id",
		"flow":       "flow", "protocol": "protocol",
		"protocol-param": "protocol-param", "obfs-param": "obfs-param",
		"version": "version", "server-ports": "ports", "download-bandwidth": "down",
		"upload-bandwidth": "up", "disable-session-reuse": "disable-session-reuse",
		"auth-key": "auth-key", "hostname": "hostname", "control-url": "control-url", "exit-node": "exit-node",
	}
	for key, field := range copyOptions {
		if value := options[key]; value != "" && !(kind == "wireguard" && key == "public-key") {
			n.SetOption(field, value)
		}
	}

	if kind == "anytls" || kind == "snell" {
		idle, err := importIdleOptions(kind, func(key string) string {
			return options[strings.ToLower(key)]
		})
		if err != nil {
			return Node{}, err
		}
		put(&n, "idle-timeout", idle)
	}
	if kind == "hysteria2" {
		if n.TextOption("ports") != "" {
			put(&n, "hop-interval", options["hop-interval"])
		}
		gecko := options["gecko-password"]
		if encoded := options["gecko-password-base64"]; encoded != "" {
			if gecko != "" {
				return Node{}, errors.New("Gecko 混淆密码只能指定一种编码")
			}
			decoded, err := DecodeBase64(encoded)
			if err != nil || len(decoded) == 0 {
				return Node{}, errors.New("Gecko 混淆密码 Base64 无效")
			}
			gecko = string(decoded)
		}
		if gecko != "" {
			if options["salamander-password"] != "" {
				return Node{}, errors.New("Hysteria2 节点只能使用一种混淆")
			}
			n.SetOption("obfs", "gecko")
			n.SetOption("obfs-password", gecko)
		}
	}

	if options["tls-verification"] != "" {
		n.SetOption("skip-cert-verify", options["tls-verification"] == "false")
	}
	if encoded := options["tls-alpn"]; quantumult && encoded != "" {
		raw, err := hex.DecodeString(strings.ReplaceAll(encoded, ":", ""))
		if err != nil || len(raw) == 0 {
			return Node{}, errors.New("Quantumult X TLS ALPN 十六进制无效")
		}
		var names []string
		for len(raw) > 0 {
			length := int(raw[0])
			if length == 0 || length >= len(raw) {
				return Node{}, errors.New("Quantumult X TLS ALPN 格式无效")
			}
			name := string(raw[1 : 1+length])
			if strings.ContainsRune(name, ',') {
				return Node{}, errors.New("Quantumult X TLS ALPN 格式无效")
			}
			names = append(names, name)
			raw = raw[1+length:]
		}
		n.SetOption("alpn", names)
	}
	// Loon's unversioned true uses the original packet format.
	uot := make(map[string]any)
	for _, key := range uotKeys {
		if value, ok := options[key]; ok {
			uot[key] = value
		}
	}
	if err := normalizeUOTOptions(uot, "1"); err != nil {
		return Node{}, err
	}
	put(&n, "uot-version", uot["uot-version"])
	if secret := options["salamander-password"]; secret != "" {
		n.SetOption("obfs", "salamander")
		n.SetOption("obfs-password", secret)
	}
	if kind == "vmess" || kind == "vless" || kind == "trojan" || kind == "ss" {
		importTextTransport(&n, options, quantumult)
	}
	if kind == "ssr" || kind == "snell" {
		if obfs := firstProxyValue(options["obfs-name"], options["obfs"]); obfs != "" {
			if kind == "ssr" {
				n.SetOption("obfs", obfs)
				if options["obfs-param"] == "" && options["obfs-host"] != "" {
					n.SetOption("obfs-param", options["obfs-host"])
				}
			} else {
				n.SetOption("obfs-opts.mode", obfs)
				n.SetOption("obfs-opts.host", options["obfs-host"])
				n.SetOption("obfs-opts.path", options["obfs-uri"])
			}
		}
		if kind == "snell" {
			if options["version"] == "" {
				n.SetOption("version", "4")
			}
			put(&n, "mode", options["mode"])
			put(&n, "mux", options["reuse"])
		}
	}
	if secret := options["shadow-tls-password"]; secret != "" {
		n.Plugin = "shadow-tls"
		n.SetOption("plugin-opts.password", secret)
		n.SetOption("plugin-opts.host", firstProxyValue(options["shadow-tls-sni"], n.Server))
		n.SetOption("plugin-opts.version", firstProxyValue(options["shadow-tls-version"], "3"))
	}
	err := finishImportedNode(&n)
	return n, err
}

func importTextTransport(n *Node, options map[string]string, quantumult bool) {
	mode := firstProxyValue(options["obfs-name"], options["obfs"])
	host, path := options["obfs-host"], options["obfs-uri"]
	tls := options["over-tls"] == "true" || mode == "over-tls" || mode == "wss" || n.TextOption("reality-opts.public-key") != ""
	if tls || n.Kind() == "vmess" || n.Kind() == "vless" {
		n.SetOption("tls", tls)
	}
	if n.TextOption("sni") == "" && tls && host != "" {
		n.SetOption("sni", host)
	}
	if n.Kind() == "ss" {
		if mode != "" && mode != "over-tls" {
			n.SetOption("obfs", mode)
			n.SetOption("obfs-host", host)
			n.SetOption("obfs-path", path)
		}
		return
	}
	if !quantumult {
		network := n.TextOption("network")
		if n.Kind() == "trojan" && network == "http" || network == "" && options["ws"] == "true" {
			n.SetOption("network", "ws")
			if n.TextOption("transport-path") == "" {
				put(n, "transport-path", options["ws-path"])
			}
			if n.TextOption("transport-host") == "" {
				key, value, _ := strings.Cut(options["ws-headers"], ":")
				if strings.EqualFold(strings.TrimSpace(key), "Host") {
					put(n, "transport-host", strings.TrimSpace(value))
				}
			}
		}
	}
	if quantumult && (mode == "ws" || mode == "wss" || mode == "http") {
		if mode == "wss" {
			mode = "ws"
		}
		n.SetOption("network", mode)
		n.SetOption("transport-host", host)
		n.SetOption("transport-path", path)
	}
}

func importTextWireGuard(n *Node, options map[string]string) error {
	peers := strings.TrimSpace(options["peers"])
	if !strings.HasPrefix(peers, "[{") || !strings.HasSuffix(peers, "}]") ||
		len(proxyTextFields(peers[1:len(peers)-1])) != 1 {
		return errors.New("WireGuard 订阅节点需要一个对端")
	}
	peer := proxyTextOptions(proxyTextFields(peers[2 : len(peers)-2]))
	host, port, err := net.SplitHostPort(peer["endpoint"])
	if err != nil {
		return errors.New("WireGuard 对端地址无效")
	}
	for _, allowed := range strings.Split(peer["allowed-ips"], ",") {
		if allowed == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(allowed))
		if err != nil || prefix.Bits() != 0 {
			return errors.New("WireGuard 订阅节点需要默认路由对端")
		}
	}
	n.Server, n.Port = host, parseProxyPort(port)
	for key, value := range map[string]string{
		"ip": options["interface-ip"], "ipv6": options["interface-ipv6"], "private-key": options["private-key"],
		"mtu": firstProxyValue(options["mtu"], "1280"), "dns": options["dns"], "heartbeat": firstProxyValue(options["keepalive"], "45"),
		"public-key": peer["public-key"], "pre-shared-key": peer["preshared-key"], "reserved": strings.Trim(peer["reserved"], "[]"),
	} {
		if value != "" {
			n.SetOption(key, value)
		}
	}
	return nil
}

func parseProxyPort(value string) int {
	port, _ := strconv.Atoi(value)
	return port
}

func firstProxyValue(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func proxyTextRule(line string) string {
	fields := strings.SplitN(line, ",", 3)
	kind := strings.ToUpper(strings.TrimSpace(fields[0]))
	switch kind {
	case "HOST":
		fields[0] = "DOMAIN"
	case "HOST-SUFFIX":
		fields[0] = "DOMAIN-SUFFIX"
	case "HOST-KEYWORD":
		fields[0] = "DOMAIN-KEYWORD"
	case "IP6-CIDR":
		fields[0] = "IP-CIDR6"
	case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "IP-CIDR", "IP-CIDR6", "GEOIP", "USER-AGENT", "FINAL", "MATCH":
	default:
		return ""
	}
	for i := range fields {
		fields[i] = strings.TrimSpace(fields[i])
	}
	return strings.Join(fields, ",")
}

package profile

import (
	"crypto/sha1"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const realityHybrid = "reality-opts.support-x25519mlkem768"

// Core negotiates the key exchange from the TLS profile. Keep the provider's
// capability flag for sharing without changing the fingerprint or authentication.
func importRealitySupport(n *Node, take func(string) string) error {
	for _, key := range []string{"support-x25519mlkem768", "support_x25519mlkem768", "supportX25519MLKEM768", "supportX25519Mlkem768", "supportx25519mlkem768", realityHybrid} {
		if raw := take(key); raw != "" {
			value, err := importedBool(raw)
			if err != nil {
				return fmt.Errorf("%s：%w", key, err)
			}
			if old := n.Option(realityHybrid); old != nil && old != value {
				return errors.New("support-x25519mlkem768 设置不一致")
			}
			n.SetOption(realityHybrid, value)
		}
	}
	return nil
}

func importLinkOptions(n *Node, take func(string) string) error {
	// Converter metadata is not a connection option.
	for _, key := range []string{"sub_tag", "sub-tag", "x-toolall-mihomo"} {
		take(key)
	}
	n.Flag = CountryFlag(strings.ToLower(take("country")))
	if n.Kind() == "vless" || n.Kind() == "vmess" {
		put(n, "xudp", take("xudp"))
	}
	if err := importRealitySupport(n, take); err != nil {
		return err
	}
	return importTLSFragments(n, take)
}

func importRealityMap(n *Node, options map[string]any) error {
	return importRealitySupport(n, func(key string) string {
		value := mapString(options, key)
		delete(options, key)
		return value
	})
}

func finishImportedNode(n *Node) error {
	if n.Kind() == "vless" || n.Kind() == "vmess" {
		// Xray custom IDs use UUIDv5 with the nil namespace, limited to 30 bytes.
		if id, ok := n.Option("uuid").(string); ok && len(id) <= 30 && strings.TrimSpace(id) != "" && !strings.ContainsAny(id, "\r\n\x00") {
			sum := sha1.Sum(append(make([]byte, 16), id...))
			sum[6], sum[8] = sum[6]&0x0f|0x50, sum[8]&0x3f|0x80
			n.SetOption("uuid", fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16]))
		}
	}
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(n.Server, "["), "]")); err == nil && addr.Is6() {
		n.Server = addr.String()
	}
	if n.Kind() == "wireguard" {
		if err := importWireGuardAddresses(n); err != nil {
			return err
		}
	}
	if network := n.TextOption("network"); network != "" {
		n.SetOption("network", importNetwork(network))
	}
	for _, key := range []string{"tls", "skip-cert-verify", "tfo", "udp", "mux", "disable-session-reuse", "udp-over-tcp", "udp-over-stream", "without-brook-protocol", "remote-dns-resolve"} {
		if raw := n.TextOption(key); raw != "" {
			if key == "tls" {
				switch strings.ToLower(raw) {
				case "reality":
					if n.TextOption("reality-opts.public-key") == "" {
						return errors.New("Reality 缺少公钥")
					}
					raw = "true"
				case "tls":
					raw = "true"
				case "none":
					raw = "false"
				}
			}
			b, err := importedBool(raw)
			if err != nil {
				return fmt.Errorf("%s：%w", key, err)
			}
			n.SetOption(key, b)
		}
	}
	// Imported nodes with no explicit UDP switch must not inherit the
	// editor's opt-in default and silently reject datagrams.
	if n.Option("udp") == nil {
		switch n.Kind() {
		case "vmess", "vless", "tuic", "juicity":
			n.SetOption("udp", true)
		case "snell":
			if version, _ := strconv.Atoi(n.TextOption("version")); version >= 3 {
				n.SetOption("udp", true)
			}
		}
	}
	if raw := n.TextOption("xudp"); raw != "" {
		on, err := importedBool(raw)
		if err != nil {
			return fmt.Errorf("xudp：%w", err)
		}
		if encoding := n.PacketEncoding(); encoding != "" && on != (encoding == "xudp") {
			return errors.New("xudp 和 packet-encoding 设置不一致")
		}
		if on {
			n.SetOption("packet-encoding", "xudp")
		}
		delete(n.Options, "xudp")
	}
	if encoding := n.PacketEncoding(); encoding != "" {
		n.SetOption("packet-encoding", encoding)
	}
	if n.Kind() == "hysteria" || n.Kind() == "hysteria2" {
		if err := normalizeImportedHysteria(n); err != nil {
			return err
		}
	}
	if n.TextOption("network") == "ws" {
		if err := importWebSocketPath(n); err != nil {
			return err
		}
	}
	// Reality authenticates with its own key. Some feeds put a blanket
	// insecure flag on every TLS node, which makes Reality fail at startup.
	if n.TextOption("reality-opts.public-key") != "" {
		n.SetOption("tls", true)
		n.SetOption("skip-cert-verify", false)
	}
	applyDefaults(n)
	return n.Validate()
}

func normalizeImportedHysteria(n *Node) error {
	for _, key := range []string{"up", "down"} {
		speed := strings.ToLower(strings.TrimSpace(n.TextOption(key)))
		if speed == "" {
			continue
		}
		speed = strings.TrimSpace(strings.TrimSuffix(speed, "mbps"))
		if speed == "" {
			return fmt.Errorf("%s 需使用整数 Mbps", key)
		}
		if n.Kind() == "hysteria2" && speed == "0" {
			speed = "auto"
		}
		n.SetOption(key, speed)
	}
	if n.Kind() != "hysteria2" {
		return nil
	}
	if ports := n.TextOption("ports"); ports != "" && n.Port == 0 {
		// Some formats specify only the hopping ports. Node.Port is still used for display.
		first, _, _ := strings.Cut(ports, ",")
		first, _, _ = strings.Cut(strings.ReplaceAll(first, "-", ":"), ":")
		n.Port, _ = strconv.Atoi(strings.TrimSpace(first))
	}
	if raw := n.TextOption("hop-interval"); raw != "" {
		low, high, rangeValue := strings.Cut(raw, "-")
		if rangeValue {
			if low == "" || high == "" || n.Option("hop-interval-max") != nil {
				return errors.New("Hysteria2 最大跳跃间隔无效")
			}
			n.SetOption("hop-interval", low)
			n.SetOption("hop-interval-max", high)
		}
	}
	for _, key := range []string{"hop-interval", "hop-interval-max"} {
		if seconds, err := strconv.Atoi(n.TextOption(key)); err == nil {
			n.SetOption(key, strconv.Itoa(seconds)+"s")
		}
		if value := n.TextOption(key); value != "" {
			if d, err := time.ParseDuration(value); err != nil || d < time.Second || d > 24*time.Hour {
				return errors.New("Hysteria2 跳跃间隔需为 1 秒到 24 小时")
			}
		}
	}
	return nil
}

func importWireGuardAddresses(n *Node) error {
	var v4, v6 string
	for _, key := range []string{"ip", "ipv6"} {
		if n.TextOption(key) == "" {
			continue
		}
		for part := range strings.SplitSeq(n.TextOption(key), ",") {
			addr, bits, hasPrefix := strings.Cut(strings.TrimSpace(part), "/")
			ip, err := netip.ParseAddr(addr)
			if err != nil || ip.Zone() != "" {
				return errors.New("WireGuard 本地地址无效")
			}
			value := ip.String()
			if hasPrefix {
				// Some exporters append the same prefix length twice.
				first, second, twice := strings.Cut(bits, "/")
				if twice && first != second {
					return errors.New("WireGuard 地址前缀冲突")
				}
				value += "/" + first
				if _, err := netip.ParsePrefix(value); err != nil {
					return errors.New("WireGuard 地址前缀无效")
				}
			}
			dst := &v4
			if ip.Is6() {
				dst = &v6
			}
			if *dst != "" && *dst != value {
				return errors.New("WireGuard 同一地址族存在多个本地地址")
			}
			*dst = value
		}
	}
	delete(n.Options, "ip")
	delete(n.Options, "ipv6")
	put(n, "ip", v4)
	put(n, "ipv6", v6)
	return nil
}

func importWebSocketPath(n *Node) error {
	path := n.TextOption("transport-path")
	if path != "" && !strings.HasPrefix(path, "/") {
		if strings.Contains(path, "://") {
			return errors.New("WebSocket 路径不能是完整 URL")
		}
		path = "/" + path
		n.SetOption("transport-path", path)
	}
	base, rawQuery, ok := strings.Cut(path, "?")
	if !ok {
		return nil
	}
	var earlyData string
	var rest []string
	for part := range strings.SplitSeq(rawQuery, "&") {
		key, value, _ := strings.Cut(part, "=")
		if key != "ed" {
			rest = append(rest, part)
			continue
		}
		if earlyData != "" {
			return errors.New("WebSocket 路径重复设置 Early Data")
		}
		earlyData, _ = url.QueryUnescape(value)
		size, err := strconv.Atoi(earlyData)
		if err != nil || size < 0 || size > 32768 {
			return errors.New("WebSocket Early Data 必须为 0–32768 字节")
		}
	}
	if earlyData == "" {
		return nil
	}
	if len(rest) > 0 {
		base += "?" + strings.Join(rest, "&")
	}
	n.SetOption("transport-path", base)
	if n.Option("ws-opts.max-early-data") == nil {
		n.SetOption("ws-opts.max-early-data", earlyData)
		if n.Option("ws-opts.early-data-header-name") == nil {
			n.SetOption("ws-opts.early-data-header-name", "Sec-WebSocket-Protocol")
		}
	}
	return nil
}

// net/url requires a numeric port. Extract the Hysteria2 port set from the
// authority only, leaving credentials, bracketed IPv6, query and fragment intact.
func splitHoppingAuthority(raw string) (string, string) {
	start := strings.Index(raw, "://") + 3
	end := len(raw)
	if i := strings.IndexAny(raw[start:], "/?#"); i >= 0 {
		end = start + i
	}
	host := start + strings.LastIndexByte(raw[start:end], '@') + 1
	colon := strings.LastIndexByte(raw[host:end], ':')
	if colon < 0 {
		return raw, ""
	}
	at := host + colon + 1
	ports := raw[at:end]
	if !strings.ContainsAny(ports, ",-") || strings.ContainsAny(ports, "[]") {
		return raw, ""
	}
	first, _, _ := strings.Cut(ports, ",")
	first, _, _ = strings.Cut(first, "-")
	return raw[:at] + first + raw[end:], ports
}

func importedBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, errors.New("开关值无效")
	}
}

// Clash and sing-box encode HY1 auth as Base64. In share links auth is plain text.
func importHysteriaAuth(kind string, password string, encoded bool, take func(string) string) (string, error) {
	for _, key := range []string{"password", "auth-str", "auth_str", "authStr", "auth"} {
		value := take(key)
		if value == "" {
			continue
		}
		if key == "auth" && kind == "hysteria" && encoded {
			raw, err := DecodeBase64(value)
			if err != nil || !utf8.Valid(raw) {
				return "", errors.New("Hysteria auth 需为 Base64 编码的文本")
			}
			value = string(raw)
		}
		if password != "" && password != value {
			return "", errors.New("Hysteria 认证参数不一致")
		}
		password = value
	}
	return password, nil
}

func normalizeHysteriaMap(m map[string]any, kind string) error {
	if kind != "hysteria" && kind != "hysteria2" {
		return nil
	}
	for _, key := range []string{"password", "auth", "auth-str", "auth_str", "authStr"} {
		switch m[key].(type) {
		case nil, string, int, int64, uint64, float64:
		default:
			return errors.New("Hysteria 认证参数格式无效")
		}
	}
	password, err := importHysteriaAuth(kind, "", true, func(key string) string {
		v := mapString(m, key)
		delete(m, key)
		return v
	})
	if err == nil && password != "" {
		m["password"] = password
	}
	return err
}

func normalizeClashOptions(m map[string]any, kind string) error {
	if err := normalizeHysteriaMap(m, kind); err != nil {
		return err
	}
	alias := func(key string, names ...string) {
		for _, name := range names {
			if m[key] == nil && m[name] != nil {
				m[key] = m[name]
			}
			delete(m, name)
		}
	}
	alias("tfo", "tcp-fast-open", "tcp_fast_open", "fast-open")
	alias("skip-cert-verify", "skip_cert_verify", "allow-insecure", "allowInsecure")
	alias("client-fingerprint", "client_fingerprint", "clientFingerprint", "fp")
	alias("packet-encoding", "packet_encoding", "packetEncoding")
	alias("congestion-controller", "congestion-control", "congestion_control")
	alias("udp-relay-mode", "udp_relay_mode")
	alias("sni", "servername", "server-name", "server_name")
	if kind == "wireguard" {
		alias("remote-dns-resolve", "remote_dns_resolve")
	}
	if kind == "hysteria" || kind == "hysteria2" {
		alias("up", "up-mbps", "up_mbps", "upmbps")
		alias("down", "down-mbps", "down_mbps", "downmbps")
	}
	if kind == "brook" {
		alias("udp-over-tcp", "udp_over_tcp", "udpovertcp")
		alias("udp-over-stream", "udp_over_stream", "udpoverstream")
		alias("without-brook-protocol", "without_brook_protocol", "withoutBrookProtocol")
		alias("client-hkdf-info", "client_hkdf_info", "clientHKDFInfo")
		alias("server-hkdf-info", "server_hkdf_info", "serverHKDFInfo")
	} else if err := normalizeUOTOptions(m, "2"); err != nil {
		return err
	}
	if kind == "hysteria2" {
		alias("ports", "server-ports", "server_ports")
		alias("hop-interval", "hop_interval")
		alias("hop-interval-max", "hop_interval_max")
		alias("obfs-password", "obfs_password")
	}
	if kind == "anytls" {
		alias("disable-session-reuse", "disable_session_reuse", "disableSessionReuse")
	}
	if err := normalizeIdleMap(m, kind); err != nil {
		return err
	}
	if v, ok := m["tls"]; ok && v != nil {
		b, err := importedBool(mapString(m, "tls"))
		if err != nil {
			return fmt.Errorf("tls：%w", err)
		}
		m["tls"] = b
		// A generic exporter's tls switch cannot disable mandatory protocol TLS.
		if NodeTLSEnabled(Node{Type: kind}) {
			delete(m, "tls")
		}
	}
	if v := mapObject(m, "smux"); v != nil {
		b, err := importedBool(mapString(v, "enabled"))
		if err != nil {
			return fmt.Errorf("smux：%w", err)
		}
		if b {
			if err := unsupportedKeys(v, "enabled", "protocol"); err != nil {
				return fmt.Errorf("smux：%w", err)
			}
			if proto := mapString(v, "protocol"); proto != "" && proto != "smux" {
				return errors.New("不支持的多路复用协议")
			}
			m["mux"] = true
		}
		delete(m, "smux")
	}
	if m["ws-path"] != nil || m["ws-headers"] != nil {
		opts := mapObject(m, "ws-opts")
		if opts == nil {
			opts = map[string]any{}
			m["ws-opts"] = opts
		}
		for _, key := range []string{"path", "headers"} {
			if v := m["ws-"+key]; opts[key] == nil && v != nil {
				opts[key] = v
			}
			delete(m, "ws-"+key)
		}
	}
	if network := mapString(m, "network"); network != "" {
		m["network"] = importNetwork(network)
	}
	return nil
}

func importNetwork(network string) string {
	// Some converters append the share link's fragment to the transport name.
	network = strings.ToLower(strings.TrimSpace(network))
	for _, sep := range []string{"#", "%23", "%2523"} {
		if name, _, found := strings.Cut(network, sep); found && name != "" {
			network = strings.TrimSpace(name)
		}
	}
	network = strings.TrimSuffix(network, "`")
	switch network {
	case "websocket":
		return "ws"
	case "raw":
		return "tcp"
	}
	return network
}

func normalizeIdleMap(m map[string]any, kind string) error {
	if kind != "anytls" && kind != "snell" {
		return nil
	}
	idle, err := importIdleOptions(kind, func(key string) string {
		value := mapString(m, key)
		delete(m, key)
		return value
	})
	if err != nil {
		return err
	}
	if idle != "" {
		m["idle-timeout"] = idle
	}
	return nil
}

// All subscription formats use the same pool defaults, units and aliases.
// Strict parsers remove the consumed keys in take before checking leftovers.
func importIdleOptions(kind string, take func(string) string) (string, error) {
	compact := take("idle-timeout")
	values := []string{"30", "30", "1"}
	found := false
	for i, keys := range [][3]string{
		{"idle-session-check-interval", "idle_session_check_interval", "idleSessionCheckInterval"},
		{"idle-session-timeout", "idle_session_timeout", "idleSessionTimeout"},
		{"min-idle-session", "min_idle_session", "minIdleSession"},
	} {
		var raw string
		for _, key := range keys {
			v := strings.TrimSpace(take(key))
			if v == "" {
				continue
			}
			if _, err := strconv.Atoi(v); err != nil && i < 2 {
				d, err := time.ParseDuration(v)
				if err != nil || d%time.Second != 0 {
					return "", fmt.Errorf("%s 必须为整数秒", keys[0])
				}
				v = strconv.FormatInt(int64(d/time.Second), 10)
			}
			if raw != "" && raw != v {
				return "", fmt.Errorf("节点参数重复且值不一致：%s", keys[0])
			}
			raw = v
		}
		if raw == "" {
			continue
		}
		if compact != "" {
			return "", errors.New("空闲超时重复设置")
		}
		if i != 1 && kind == "snell" {
			return "", fmt.Errorf("Snell 不支持配置项 %s", keys[0])
		}
		values[i], found = raw, true
	}
	if !found {
		return compact, nil
	}
	if kind == "snell" {
		return values[1], nil
	}
	return strings.Join(values, ","), nil
}

package profile

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func finishImportedNode(n *Node) error {
	if addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(n.Server, "["), "]")); err == nil && addr.Is6() {
		n.Server = addr.String()
	}
	if network := n.TextOption("network"); network != "" {
		n.SetOption("network", importNetwork(network))
	}
	for _, key := range []string{"tls", "skip-cert-verify", "tfo", "udp", "mux", "disable-session-reuse"} {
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
	if version := n.TextOption("uot-version"); version != "" && version != "0" && (n.Kind() != "naive" || version != "2") {
		return errors.New("此节点不支持指定的 UDP Over TCP 版本")
	}
	if encoding := n.PacketEncoding(); encoding != "" {
		n.SetOption("packet-encoding", encoding)
	}
	if n.Kind() == "hysteria2" {
		if err := normalizeImportedHysteria2(n); err != nil {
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

func normalizeImportedHysteria2(n *Node) error {
	if ports := n.TextOption("ports"); ports != "" && n.Port == 0 {
		// Some formats specify only the hopping ports. Node.Port is still used for display.
		first, _, _ := strings.Cut(ports, ",")
		first, _, _ = strings.Cut(strings.ReplaceAll(first, "-", ":"), ":")
		n.Port, _ = strconv.Atoi(strings.TrimSpace(first))
	}
	for _, key := range []string{"up", "down"} {
		if speed := n.TextOption(key); speed != "" && speed != "auto" {
			speed = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(speed), "mbps"))
			if value, err := strconv.Atoi(speed); err != nil || value < 0 {
				return errors.New("Hysteria2 带宽需使用整数 Mbps 或 auto")
			} else if value == 0 {
				speed = "auto"
			}
			n.SetOption(key, speed)
		}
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

func importWebSocketPath(n *Node) error {
	path := n.TextOption("transport-path")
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

func normalizeClashOptions(m map[string]any, kind string) error {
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
	alias("client-fingerprint", "client_fingerprint", "clientFingerprint")
	alias("packet-encoding", "packet_encoding", "packetEncoding")
	alias("congestion-controller", "congestion-control", "congestion_control")
	alias("udp-relay-mode", "udp_relay_mode")
	alias("sni", "servername", "server-name", "server_name")
	alias("udp-over-tcp", "udp_over_tcp")
	if raw := m["udp-over-tcp"]; raw != nil {
		version, err := importUOT(raw)
		if err != nil {
			return err
		}
		if m["uot-version"] == nil {
			m["uot-version"] = version
		}
		delete(m, "udp-over-tcp")
	}
	if kind == "hysteria2" {
		alias("ports", "server-ports", "server_ports")
		alias("hop-interval", "hop_interval")
		alias("hop-interval-max", "hop_interval_max")
		alias("obfs-password", "obfs_password")
	}
	if kind == "anytls" || kind == "snell" {
		alias("idle-session-timeout", "idle_session_timeout")
		alias("idle-session-check-interval", "idle_session_check_interval")
		alias("min-idle-session", "min_idle_session")
		if err := importIdleOptions(m, kind); err != nil {
			return err
		}
	}
	if v, ok := m["tls"]; ok && v != nil {
		b, err := importedBool(mapString(m, "tls"))
		if err != nil {
			return fmt.Errorf("tls：%w", err)
		}
		m["tls"] = b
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
	switch strings.ToLower(network) {
	case "websocket":
		return "ws"
	case "raw":
		return "tcp"
	}
	return strings.ToLower(network)
}

func importIdleOptions(m map[string]any, kind string) error {
	keys := []string{"idle-session-check-interval", "idle-session-timeout", "min-idle-session"}
	if m[keys[0]] == nil && m[keys[1]] == nil && m[keys[2]] == nil {
		return nil
	}
	if m["idle-timeout"] != nil {
		return errors.New("空闲超时重复设置")
	}
	values := []string{"30", "30", "1"}
	for i, k := range keys {
		raw := mapString(m, k)
		delete(m, k)
		if raw == "" {
			continue
		}
		if i != 1 && kind == "snell" {
			return fmt.Errorf("Snell 不支持配置项 %s", k)
		}
		if _, err := strconv.Atoi(raw); err != nil && i < 2 {
			d, err := time.ParseDuration(raw)
			if err != nil || d%time.Second != 0 {
				return errors.New("空闲超时必须为整数秒")
			}
			raw = strconv.Itoa(int(d / time.Second))
		}
		values[i] = raw
	}
	if kind == "snell" {
		m["idle-timeout"] = values[1]
	} else {
		m["idle-timeout"] = strings.Join(values, ",")
	}
	return nil
}

func importUOT(raw any) (string, error) {
	version := "2"
	if options, ok := raw.(map[string]any); ok {
		if err := unsupportedKeys(options, "enabled", "version"); err != nil {
			return "", err
		}
		raw = options["enabled"]
		if v := mapString(options, "version"); v != "" {
			version = v
		}
	}
	b, err := importedBool(fmt.Sprint(raw))
	if err != nil || version != "1" && version != "2" {
		return "", errors.New("UDP Over TCP 配置无效")
	}
	if !b {
		return "0", nil
	}
	return version, nil
}

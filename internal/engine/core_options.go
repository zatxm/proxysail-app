package engine

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func appendNode(outbounds []any, n profile.Node, tag string, upstream *profile.UpstreamProxy) []any {
	out := coreOutbound(n)
	out["tag"] = tag
	outbounds = append(outbounds, out)
	if d := n.Dialer; d != nil {
		members := make([]string, len(d.Nodes))
		for i, member := range d.Nodes {
			member.TCP, member.TLS = n.TCP, n.TLS
			members[i] = tag + "-via-" + strconv.Itoa(i)
			outbounds = appendNode(outbounds, member, members[i], upstream)
		}
		if d.URL == "" {
			out["detour"] = members[0]
		} else {
			out["detour"] = tag + "-via"
			outbounds = append(outbounds, map[string]any{"type": "urltest", "tag": out["detour"], "outbounds": members,
				"url": d.URL, "interval": strconv.Itoa(d.Interval) + "s", "tolerance": d.Tolerance})
		}
	} else if upstream != nil && upstream.Enabled {
		out["detour"] = "upstream"
	}
	return outbounds
}

func appendUpstream(outbounds []any, p *profile.UpstreamProxy) []any {
	if p == nil || !p.Enabled {
		return outbounds
	}
	kind := p.Type
	if kind == "socks5" || kind == "" {
		kind = "socks"
	}
	return append(outbounds, map[string]any{"type": kind, "tag": "upstream", "server": p.Server, "server_port": p.Port, "username": p.Username, "password": p.Password})
}

// Core supports nonzero WireGuard reserved bytes on endpoint peers only.
func setOutbounds(config map[string]any, outbounds []any) {
	config["outbounds"] = slices.DeleteFunc(outbounds, func(raw any) bool {
		out := raw.(map[string]any)
		reserved, _ := out["reserved"].([]int)
		if out["type"] != "wireguard" || len(reserved) != 3 || reserved[0]|reserved[1]|reserved[2] == 0 {
			return false
		}
		peer := map[string]any{"address": out["server"], "port": out["server_port"], "public_key": out["peer_public_key"],
			"reserved": reserved, "allowed_ips": []string{"0.0.0.0/0", "::/0"}}
		for _, k := range []string{"pre_shared_key", "persistent_keepalive_interval"} {
			if out[k] != nil {
				peer[k] = out[k]
			}
		}
		ep := map[string]any{"type": "wireguard", "tag": out["tag"], "private_key": out["private_key"],
			"address": out["local_address"], "peers": []any{peer}, "on_demand": true}
		for _, k := range []string{"mtu", "detour", "domain_resolver"} {
			if out[k] != nil {
				ep[k] = out[k]
			}
		}
		endpoints, _ := config["endpoints"].([]any)
		config["endpoints"] = append(endpoints, ep)
		return true
	})
}

func coreOptions(n profile.Node, out map[string]any) {
	text := n.TextOption
	set := func(dst, src string) {
		if value := n.Option(src); value != nil {
			out[dst] = value
		}
	}
	integer := func(dst, src string) {
		if text(src) != "" {
			out[dst] = nodeInt(n, src, 0)
		}
	}
	seconds := func(dst, src string) {
		if text(src) != "" {
			out[dst] = text(src) + "s"
		}
	}
	for _, key := range []string{"password", "username", "uuid"} {
		if key == "password" {
			if n.Password != "" {
				out[key] = n.Password
			}
		} else {
			set(key, key)
		}
	}
	if (n.Kind() == "ss" || n.Kind() == "ssr" || n.Kind() == "lua") && n.Method != "" {
		out["method"] = n.Method
	}
	if n.Plugin != "" && n.Plugin != "none" {
		out["plugin"], out["plugin_opts"] = n.Plugin, n.PluginOpts
	}
	if encoding := n.PacketEncoding(); profile.SupportsPacketAddr(n.Kind()) && encoding != "" && encoding != "none" {
		out["packet_encoding"] = encoding
	}
	switch n.Kind() {
	case "anytls":
		if text("disable-session-reuse") == "true" {
			out["disable_session_reuse"] = true
		}
	case "shadowtls":
		out["version"] = n.EffectiveOption("version", "1")
		if out["version"] == "1" {
			delete(out, "password")
		}
	case "sudoku":
		o := map[string]any{"key": text("key"), "aead": n.EffectiveOption("aead-method", "chacha20-poly1305"), "ascii": n.EffectiveOption("table-type", "prefer_entropy"), "padding_min": nodeInt(n, "padding-min", 5), "padding_max": nodeInt(n, "padding-max", 15), "enable_pure_downlink": n.EffectiveOption("enable-pure-downlink", "true") == "true"}
		if text("custom-table") != "" {
			o["custom_table"] = text("custom-table")
		}
		if tables := n.SudokuTables(); len(tables) > 0 {
			o["custom_tables"] = tables
		}
		if text("http-mask") == "true" {
			o["httpmask"] = map[string]any{"mode": n.EffectiveOption("http-mask-mode", "auto"), "host": text("http-mask-host"), "path_root": text("path-root")}
		}
		out["sudoku"] = o
	case "naive":
		delete(out, "insecure_concurrency")

	case "ss", "ssr":
		if n.Kind() == "ssr" {
			out["type"] = "shadowsocksr"
			set("protocol", "protocol")
			set("protocol_param", "protocol-param")
			set("obfs_param", "obfs-param")
			out["obfs"] = text("obfs")
		}
		out["method"] = n.EffectiveOption("cipher", fallbackValue(n.Method, profile.DefaultSSMethod))
		out["ota"] = text("ota") == "true"
	case "socks4", "socks4a":
		out["type"] = "socks"
		out["version"] = strings.TrimPrefix(n.Kind(), "socks")
	case "socks5", "socks5s":
		out["type"] = "socks"
		out["version"] = "5"
	case "https", "http2", "http3":
		out["type"] = "http"
		if n.Kind() == "http2" && text("naive") != "true" {
			out["http_version"] = 2
		}
		if n.Kind() == "http3" {
			out["type"] = "naive"
			out["quic"] = true
		}
		if text("naive") == "true" {
			out["type"] = "naive"
		}
	case "trojan":
		out["flow"] = cleanFlow(text("flow"))
		if text("trojan-protocol") == "shadowsocks" {
			out["shadowsocks"] = map[string]any{"enabled": true, "method": text("trojan-ss.method"), "password": text("trojan-ss.password")}
		}
	case "hysteria":
		out["obfs"] = text("obfs")
		set("protocol", "protocol")
	case "hysteria2":
		if password := text("obfs-password"); password != "" && text("obfs") != "none" {
			obfs := map[string]any{"type": n.EffectiveOption("obfs", "salamander"), "password": password}
			for _, bound := range []string{"min", "max"} {
				if size := nodeInt(n, "obfs-"+bound+"-packet-size", 0); size != 0 {
					obfs[bound+"_packet_size"] = size
				}
			}
			out["obfs"] = obfs
		}
		if text("obfs") == "none" {
			delete(out, "obfs")
		}
	case "tuic":
		out["version"] = strconv.Itoa(n.TUICVersion())
		if n.TUICVersion() == 4 {
			out["token"] = n.EffectiveOption("token", n.Password)
		}
	case "snell":
		version := n.EffectiveOption("version", "1")
		out["version"] = version
		if version == "6" {
			out["mode"] = n.EffectiveOption("mode", "default")
		} else if mode := text("obfs-opts.mode"); mode != "" && mode != "none" {
			out["obfs"] = map[string]any{"type": mode, "host": text("obfs-opts.host"), "path": n.EffectiveOption("obfs-opts.path", "/")}
		}
	case "ssh":
		delete(out, "user")
		out["username"] = text("username")
		out["host_key_insecure"] = text("host-key") == ""
		seconds("tcp_keep_alive", "heartbeat")
	case "wireguard", "masque":
		set("private_key", "private-key")
		set("peer_public_key", "public-key")
		set("pre_shared_key", "pre-shared-key")
		var addresses []string
		for _, key := range []string{"ip", "ipv6"} {
			if value := text(key); value != "" {
				if !strings.Contains(value, "/") {
					if strings.Contains(value, ":") {
						value += "/128"
					} else {
						value += "/32"
					}
				}
				addresses = append(addresses, value)
			}
		}
		out["local_address"] = addresses
		integer("mtu", "mtu")
		integer("persistent_keepalive_interval", "heartbeat")
		if n.Kind() == "masque" {
			out["public_key"] = text("public-key")
			delete(out, "password")
			delete(out, "username")
			delete(out, "peer_public_key")
			out["http_version"] = 3
			if text("http2") == "true" {
				out["type"] = "http"
			}
			set("masque_uri", "uri")
		}
		if value := text("reserved"); value != "" {
			var reserved []int
			for _, part := range strings.Split(value, ",") {
				v, _ := strconv.Atoi(strings.TrimSpace(part))
				reserved = append(reserved, v)
			}
			out["reserved"] = reserved
		}
	case "mieru":
		out["network"] = strings.ToLower(n.EffectiveOption("transport", "tcp"))
		set("traffic_pattern", "traffic-pattern")
		out["user_hint"] = text("user-hint") == "true"
		set("multiplexing", "multiplexing")
	case "brook":
		if network := text("network"); network == "ws" || network == "wss" {
			tr := map[string]any{"type": "ws", "path": n.EffectiveOption("path", "/")}
			if host := text("host"); host != "" {
				tr["headers"] = map[string]any{"Host": host}
			}
			out["transport"] = tr
		} else if network == "quic" {
			out["transport"] = map[string]any{"type": "quic"}
		}
		for _, key := range []string{"without-brook-protocol", "udp-over-tcp", "udp-over-stream"} {
			if text(key) == "true" {
				out[strings.ReplaceAll(key, "-", "_")] = true
			}
		}
		set("client_hkdf_info", "client-hkdf-info")
		set("server_hkdf_info", "server-hkdf-info")
	case "lua":
		script, _ := n.LuaScript()
		out["script"] = script
		out["method"] = n.EffectiveOption("cipher", profile.DefaultSSMethod)
	case "openconnect":
		if value := text("flavor"); value != "" && value != "anyconnect" {
			out["unsupported_openconnect_flavor"] = value
		}
		set("group", "authgroup")
		set("cookie", "cookie")
	case "trusttunnel":
		if n.UsesQUIC() {
			out["http_version"] = 3
		}
		set("client_random_auth_key", "client-random-auth-key")
	case "juicity":
		set("pinned_certchain_sha256", "pinned-certchain-sha256")
		out["congestion_control"] = n.EffectiveOption("congestion-controller", "bbr")
	case "tailscale":
		delete(out, "server")
		delete(out, "server_port")
		delete(out, "password")
		delete(out, "method")
		for _, key := range []string{"auth-key", "control-url", "exit-node", "state-directory", "hostname"} {
			set(strings.ReplaceAll(key, "-", "_"), key)
		}
		out["force_derp"] = text("force-derp") == "true"
		out["accept_routes"] = text("accept-routes") == "true"
	}
	if text("congestion-controller") == "none" {
		delete(out, "congestion_control")
	} else if text("congestion-controller") != "" {
		out["congestion_control"] = text("congestion-controller")
	}
	if text("idle-timeout") != "" {
		check, timeout, minimum, _ := n.IdleTimeout()
		out["idle_session_timeout"] = strconv.Itoa(timeout) + "s"
		if n.Kind() == "anytls" {
			out["idle_session_check_interval"] = strconv.Itoa(check) + "s"
			out["min_idle_session"] = minimum
		}
	}
	if n.UOTEnabled() {
		out["udp_over_tcp"] = true
		if text("uot-version") == "1" {
			out["udp_over_tcp_version"] = 1
		}
	}
	if profile.NodeTLSEnabled(n) || n.Kind() == "masque" || n.Kind() == "brook" && text("network") == "wss" {
		tls := coreTLS(n)
		out["tls"] = tls
		if n.Kind() == "trusttunnel" && text("client-random-auth-key") != "" {
			tls["server_name"] = strings.ToLower(strings.TrimSuffix(n.EffectiveOption("sni", n.EffectiveOption("servername", n.Server)), "."))
		}
		if text("ech") != "" {
			tls["ech"] = map[string]any{"enabled": true, "config": []string{text("ech")}}
		}
		for key, option := range map[string]string{"certificate_sha256": "tls-sha256", "certificate_public_key_sha256": "tls-pubkey-sha256"} {
			if pin := text(option); pin != "" {
				// Subscription formats can encode the same SHA-256 pin differently.
				if digest, err := profile.DecodeSHA256(pin); err == nil {
					pin = base64.StdEncoding.EncodeToString(digest)
				}
				tls[key] = []string{pin}
			}
		}
		if key := text("reality-opts.public-key"); key != "" {
			tls["reality"] = map[string]any{"enabled": true, "public_key": key, "short_id": text("reality-opts.short-id")}
		}
	}
	if transport, ok := out["transport"].(map[string]any); ok {
		if hosts, ok := transport["host"].([]string); ok && len(hosts) > 0 {
			transport["host"] = hosts[0]
		}

	}
	if n.Kind() == "shadowtls" || n.Plugin == "shadow-tls" {
		if n.Plugin == "shadow-tls" {
			n = n.Clone()
			profile.NormalizeSS(&n)
			opts, _ := n.Option("plugin-opts").(map[string]any)
			n = profile.Node{Type: "shadowtls", Options: opts, TCP: n.TCP, TLS: n.TLS}
			version := n.EffectiveOption("version", "1")
			options := "version=" + version
			esc := strings.NewReplacer(`\`, `\\`, ";", `\;`)
			for _, key := range []string{"server", "port", "password"} {
				if s := n.TextOption(key); s != "" && (key != "password" || version != "1") {
					options += ";" + key + "=" + esc.Replace(s)
				}
			}
			out["plugin_opts"] = options
		}
		tls := coreTLS(n)
		if host := n.TextOption("host"); host != "" {
			tls["server_name"] = host
		}
		if cert := n.TextOption("certificate"); cert != "" {
			if strings.Contains(cert, "-----BEGIN") {
				tls["certificate"] = []string{cert}
			} else {
				tls["certificate_path"] = cert
			}
		}
		out["tls"] = tls
	}
	transportOptions(n, out)
	if tls, ok := out["tls"].(map[string]any); ok {
		n.PutTLSFragments(tls)
	}
}

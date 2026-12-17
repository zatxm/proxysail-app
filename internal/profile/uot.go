package profile

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

func supportsPayloadNetwork(kind string) bool {
	switch kind {
	case "ss", "socks5", "socks5s", "vmess", "vless", "trojan", "tuic", "hysteria2", "anytls":
		return true
	}
	return false
}

func supportsUOT(kind string) bool {
	switch kind {
	case "ss", "socks5", "socks5s", "naive", "http2", "http3":
		return true
	}
	return false
}

func (n Node) UOTEnabled() bool {
	v := n.TextOption("uot-version")
	return v == "1" || v == "2"
}

// Validate saved and edited nodes as well as imports, including SS which
// has its own cipher and plugin validation.
func (n Node) validatePacketOptions() error {
	if n.UDPOnly && (!supportsPayloadNetwork(n.Kind()) || n.TextOption("udp") == "false") {
		return errors.New("仅限 UDP 的节点需要启用 UDP 转发")
	}
	if encoding := n.PacketEncoding(); encoding != "" && encoding != "none" {
		if !SupportsPacketAddr(n.Kind()) || !slices.Contains(packetEncodings(n.Kind()), encoding) {
			return errors.New("当前节点不支持此 UDP 封装")
		}
		if n.UOTEnabled() {
			return errors.New("自定义 UDP 封装与 UDP Over TCP 只能选择一种")
		}
	}
	if v := n.TextOption("uot-version"); v != "" && v != "0" {
		if !supportsUOT(n.Kind()) || !n.UOTEnabled() {
			return errors.New("此节点不支持指定的 UDP Over TCP 版本")
		}
		if n.TextOption("mux") == "true" {
			return errors.New("多路复用与 UDP Over TCP 只能选择一种")
		}
	}
	return nil
}

var uotKeys = []string{"udp-over-tcp", "udp_over_tcp", "uot", "udp-over-tcp-version", "udp_over_tcp_version", "uot_version", "uot-version"}

// A switch and a separate version are complementary. An explicit off
// switch takes precedence over a remembered protocol version.
func normalizeUOTOptions(m map[string]any, defaultVersion string) error {
	var enabled, version string
	invalid := errors.New("UDP Over TCP 配置无效或重复设置不一致")
	set := func(dst *string, value string) bool {
		if *dst != "" && *dst != value {
			return false
		}
		*dst = value
		return true
	}
	for _, k := range uotKeys {
		raw, ok := m[k]
		if !ok {
			continue
		}
		delete(m, k)
		if strings.HasSuffix(k, "version") {
			v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(fmt.Sprint(raw))), "v")
			if (v != "1" && v != "2" && v != "0") || !set(&version, v) {
				return invalid
			}
			continue
		}
		if obj, ok := raw.(map[string]any); ok {
			if err := unsupportedKeys(obj, "enabled", "version"); err != nil {
				return err
			}
			raw = obj["enabled"]
			if raw == nil {
				raw = false
			}
			if v, ok := obj["version"]; ok {
				s := fmt.Sprint(v)
				// In a sing-box options object, zero selects the default
				// wire version. A standalone uot-version=0 means off.
				if s == "0" {
					s = defaultVersion
				}
				if (s != "1" && s != "2") || !set(&version, s) {
					return invalid
				}
			}
		}
		value := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
		switch value {
		case "sp.v1", "sp.v2", "v1", "v2", "2":
			if !set(&version, value[len(value)-1:]) {
				return invalid
			}
			value = "true"
		}
		b, err := importedBool(value)
		if err != nil || !set(&enabled, fmt.Sprint(b)) {
			return invalid
		}
	}
	switch {
	case enabled == "false":
		version = "0"
	case enabled == "true" && version == "0":
		return invalid
	case enabled == "true" && version == "":
		version = defaultVersion
	}
	if version != "" {
		m["uot-version"] = version
	}
	return nil
}

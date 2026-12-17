package profile

import "strings"

func SupportsPacketAddr(kind string) bool {
	switch kind {
	case "vmess", "vless", "trojan", "socks5", "socks5s", "ss":
		return true
	}
	return false
}

func (n Node) PacketEncoding() string {
	return strings.ToLower(strings.TrimSpace(n.TextOption("packet-encoding")))
}

func packetEncodings(kind string) []string {
	if kind == "vmess" || kind == "vless" {
		return []string{"none", "stream", "xudp"}
	}
	return []string{"none", "stream"}
}

func packetAddrField(kind string) Field {
	field := choose("packet-encoding", "UDP 封装", "none", packetEncodings(kind)...)
	field.Hint = "stream 使用流式 PacketAddr，需要服务端支持。"
	return field
}

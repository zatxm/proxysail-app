package profile

import (
	"fmt"
	"slices"
	"strings"
)

type TCPSettings struct {
	KeepAlive         int    `json:"keepAlive,omitempty"`
	KeepAliveInterval int    `json:"keepAliveInterval,omitempty"`
	FastOpen          bool   `json:"fastOpen,omitempty"`
	Mux               bool   `json:"mux,omitempty"`
	Connections       int    `json:"connections,omitempty"`
	Streams           int    `json:"streams,omitempty"`
	Fingerprint       string `json:"fingerprint,omitempty"`
	MaxRead           *int   `json:"maxRead,omitempty"`
}

var TCPFingerprints = []string{
	"Random", "randomized", "Safari", "Safari15_3", "Safari15_5", "Safari16_0", "Safari26_3", "ios",
	"Chrome", "Chrome100", "Chrome110", "Chrome120", "Chrome140", "Chrome150", "Chrome155",
	"Firefox", "Firefox109", "Firefox117", "Firefox120", "Firefox148",
	"edge", "qq", "360", "android", "chrome_psk", "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_pq", "chrome_pq_psk",
}

var TLSFingerprints = append([]string{"Default", "none"}, TCPFingerprints...)

// Keep the provider's name for sharing. Resolve aliases only for the TLS handshake.
func CoreFingerprint(value string) (string, bool) {
	name := strings.ToLower(strings.Trim(value, " \t"))
	switch name {
	case "", "none", "default", "unsafe", "golang", "go", "hellogolang":
		return "", true
	}
	name = strings.TrimPrefix(name, "hello")
	name = strings.ReplaceAll(strings.ReplaceAll(name, "-", "_"), ".", "_")
	switch name {
	case "random", "randomized", "randomizedalpn", "randomizednoalpn", "randomized_alpn", "randomized_no_alpn":
		return "random", true
	case "chrome", "chrome_auto", "chromium":
		return "chrome", true
	case "firefox", "firefox_auto":
		return "firefox", true
	case "safari", "safari_auto", "safari26_3", "safari_26_3":
		return "safari26_3", true
	case "safari15_3", "safari_15_3", "ios", "ios_auto", "ios_11_1", "ios_12_1", "ios_13", "ios_14":
		return "safari15_3", true
	case "safari15_5", "safari_15_5":
		return "safari15_5", true
	case "safari16", "safari_16", "safari16_0", "safari_16_0":
		return "safari16_0", true
	// shortcut: use compatible Core profiles until dedicated ClientHellos are available.
	case "qq", "qq_auto", "qq_11_1", "edge", "edge_auto", "edge_85", "edge_106",
		"360", "360_auto", "360_7_5", "360_11_0", "android", "android_11_okhttp", "okhttp",
		"chrome_psk", "chrome_100_psk":
		return "chrome100", true
	case "chrome_psk_shuffle", "chrome_padding_psk_shuffle", "chrome_106_shuffle", "chrome_112_psk_shuf", "chrome_114_padding_psk_shuf":
		return "chrome110", true
	case "chrome_pq", "chrome_pq_psk", "chrome_115_pq", "chrome_115_pq_psk", "chrome_120_pq":
		return "chrome140", true
	}
	for _, family := range []string{"chrome", "firefox"} {
		if !strings.HasPrefix(name, family) {
			continue
		}
		version := strings.TrimPrefix(name[len(family):], "_")
		if len(version) < 2 || len(version) > 3 || strings.Trim(version, "0123456789") != "" {
			break
		}
		canonical := family + version
		if slices.ContainsFunc(TCPFingerprints, func(s string) bool { return strings.EqualFold(s, canonical) }) {
			return canonical, true
		}
		return family, true
	}
	return value, false
}

func (s TCPSettings) ReadLimit() int {
	if s.MaxRead == nil {
		return 4096
	}
	return *s.MaxRead
}
func (s TCPSettings) DefaultFingerprint() string {
	if s.Fingerprint == "" {
		return "Chrome140"
	}
	return s.Fingerprint
}
func (s TCPSettings) Validate() error {
	if s.KeepAlive < 0 || s.KeepAlive > 3600 || s.KeepAliveInterval < 0 || s.KeepAliveInterval > 3600 {
		return fmt.Errorf("保活时间必须为 0–3600 秒")
	}
	if s.Connections < 0 || s.Connections > 128 || s.Streams < 0 || s.Streams > 128 {
		return fmt.Errorf("多路复用参数必须为 0–128")
	}
	if s.Fingerprint != "" && !slices.Contains(TCPFingerprints, s.Fingerprint) {
		return fmt.Errorf("TCP指纹无效")
	}
	if !slices.Contains([]int{0, 4096, 8192, 16384}, s.ReadLimit()) {
		return fmt.Errorf("最大读取长度无效")
	}
	return nil
}
func (n Node) TCPFingerprint() string {
	value := n.TextOption("client-fingerprint")
	if n.TCP != nil && (value == "" || strings.EqualFold(value, "default")) {
		return n.TCP.DefaultFingerprint()
	}
	return value
}

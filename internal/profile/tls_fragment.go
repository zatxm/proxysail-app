package profile

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

type TLSSettings struct {
	Enabled        bool   `json:"enabled,omitempty"`
	Length         string `json:"length,omitempty"`
	Interval       string `json:"interval,omitempty"`
	Packets        string `json:"packets,omitempty"`
	FallbackDelay  string `json:"fallbackDelay,omitempty"`
	RecordFragment bool   `json:"recordFragment,omitempty"`
}

func (s TLSSettings) Validate() error {
	if !s.Enabled {
		return nil
	}
	if s.Length != "" {
		if _, _, err := integerRange(s.Length, 8, 1024); err != nil {
			return fmt.Errorf("分片大小：%w", err)
		}
	}
	if s.Interval != "" {
		if _, _, err := integerRange(s.Interval, 0, 65535); err != nil {
			return fmt.Errorf("分片延迟：%w", err)
		}
	}
	return validateFragmentTiming(s.Packets, s.FallbackDelay)
}

func (n Node) fragmentMode() string {
	if mode := n.TextOption("fragment-mode"); mode != "" {
		return mode
	}
	if n.TextOption("fragment") == "true" || n.TextOption("record-fragment") == "true" {
		return "custom"
	}
	return "system"
}

func (n Node) supportsQUICFragments() bool {
	return n.Kind() == "hysteria2" || n.Kind() == "tuic"
}

func tlsFragmentFields(n Node) []Field {
	quic := n.UsesQUIC()
	if quic && !n.supportsQUICFragments() {
		return nil
	}
	mode := choose("fragment-mode", "分片配置", n.fragmentMode(), "system", "custom", "off")
	fields := withGroup("TLS 设置", mode)
	if mode.Default != "custom" {
		return fields
	}
	sw := boolean("fragment", "TLS 分片", "false")
	if quic {
		sw.Title = "QUIC 握手分片"
	}
	fields = append(fields, withGroup("TLS 设置", sw)...)
	if !quic {
		fields = append(fields, withGroup("TLS 设置", boolean("record-fragment", "TLS 记录分片", "false"))...)
	}
	if n.TextOption("fragment") != "true" {
		return fields
	}
	lo, hi, start, end := "40", "60", "30", "50"
	if quic {
		lo, hi, start, end = "256", "256", "0", "0"
	}
	options := []Field{
		placeholder(number("fragment-opts.length-min", "最小长度（字节）", ""), lo),
		placeholder(number("fragment-opts.length-max", "最大长度（字节）", ""), hi),
		placeholder(number("fragment-opts.interval-min", "最小间隔（毫秒）", ""), start),
		placeholder(number("fragment-opts.interval-max", "最大间隔（毫秒）", ""), end),
	}
	if quic {
		options[0].Hint = "仅分片 ClientHello，长度为 8–1024 字节，默认 256 字节。"
	} else {
		delay := placeholder(f("fragment-fallback-delay", "回退延迟", false), "500ms")
		delay.Hint = "指定间隔时优先使用该值。只指定长度时不等待。其余情况根据网络往返时间或回退延迟计算。"
		options = append(options, placeholder(textDefault("fragment-opts.packets", "数据包", "tlshello"), "tlshello / 1-3"), delay)
	}
	return append(fields, withGroup("TLS 设置/分片设置", options...)...)
}

func validateTLSFragments(n Node) error {
	if n.fragmentMode() != "custom" || n.TextOption("fragment") != "true" {
		return nil
	}
	for _, stem := range []string{"length", "interval"} {
		lo, hi := n.TextOption("fragment-opts."+stem+"-min"), n.TextOption("fragment-opts."+stem+"-max")
		if lo == "" && hi == "" {
			continue
		}
		minimum, maximum := 0, 65535
		if stem == "length" {
			minimum = 1
			if n.supportsQUICFragments() {
				minimum, maximum = 8, 1024
			}
		}
		a, ea := strconv.Atoi(lo)
		b, eb := strconv.Atoi(hi)
		if ea != nil || eb != nil || a < minimum || b < a || b > maximum {
			return fmt.Errorf("分片 %s 范围无效，需为 %d–%d", stem, minimum, maximum)
		}
	}
	return validateFragmentTiming(n.TextOption("fragment-opts.packets"), n.TextOption("fragment-fallback-delay"))
}

func validateFragmentTiming(packets, raw string) error {
	if packets != "" && !strings.EqualFold(packets, "tlshello") {
		if _, _, err := integerRange(packets, 1, 1000); err != nil {
			return fmt.Errorf("分片数据包需为 tlshello、序号或范围（1–1000）")
		}
	}
	if raw != "" {
		if d, err := time.ParseDuration(raw); err != nil || d <= 0 {
			return fmt.Errorf("回退延迟需为正时长，例如 500ms")
		}
	}
	return nil
}

// PutTLSFragments emits only active options. An absent interval uses the
// transport default, while an explicit zero requests no delay.
func (n Node) PutTLSFragments(dst map[string]any) {
	var s TLSSettings
	switch n.fragmentMode() {
	case "system":
		if n.TLS == nil || !n.TLS.Enabled || n.UsesQUIC() && !n.supportsQUICFragments() {
			return
		}
		s = *n.TLS
		if n.UsesQUIC() {
			s.RecordFragment, s.Packets, s.FallbackDelay = false, "", ""
		}
	case "custom":
		value := func(stem string) string {
			lo, hi := n.TextOption("fragment-opts."+stem+"-min"), n.TextOption("fragment-opts."+stem+"-max")
			if lo == hi {
				return lo
			}
			return lo + "-" + hi
		}
		s = TLSSettings{Enabled: n.TextOption("fragment") == "true", RecordFragment: n.TextOption("record-fragment") == "true",
			Length: value("length"), Interval: value("interval"), Packets: n.TextOption("fragment-opts.packets"), FallbackDelay: n.TextOption("fragment-fallback-delay")}
	default:
		return
	}
	if s.RecordFragment {
		dst["record_fragment"] = true
	}
	if s.Enabled {
		dst["fragment"] = true
		putValue := func(k, v string) {
			if v != "" {
				dst[k] = v
			}
		}
		putValue("fragment_length", s.Length)
		putValue("fragment_interval", s.Interval)
		putValue("fragment_packets", s.Packets)
		putValue("fragment_fallback_delay", s.FallbackDelay)
	}
}

// Import the same TLS fields from JSON, query strings and subscription maps.
func importTLSFragments(n *Node, take func(string) string) error {
	for _, key := range []string{"fragment_mode", "fragment", "record_fragment", "fragment_fallback_delay", "fragment_packets", "fragment_length", "fragment_interval"} {
		value := take(key)
		name := strings.ReplaceAll(key, "_", "-")
		if name != key {
			alias := take(name)
			if value == "" {
				value = alias
			}
		}
		if value == "" {
			continue
		}
		switch key {
		case "fragment", "record_fragment":
			enabled, err := importedBool(value)
			if err != nil {
				return fmt.Errorf("%s：%w", key, err)
			}
			n.SetOption(name, enabled)
		case "fragment_mode", "fragment_fallback_delay":
			n.SetOption(name, value)
		case "fragment_packets":
			n.SetOption("fragment-opts.packets", value)
		default:
			stem := strings.TrimPrefix(key, "fragment_")
			lo, hi, err := integerRange(value, 0, 65535)
			if err != nil {
				return fmt.Errorf("%s：%w", key, err)
			}
			n.SetOption("fragment-opts."+stem+"-min", lo)
			n.SetOption("fragment-opts."+stem+"-max", hi)
		}
	}
	return nil
}

package profile

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func finishImportedNode(n *Node) error {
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
		if seconds, err := strconv.Atoi(low); err == nil {
			n.SetOption("hop-interval", strconv.Itoa(seconds)+"s")
		}
		if rangeValue && n.Option("hop-interval-max") == nil {
			if seconds, err := strconv.Atoi(high); err == nil {
				n.SetOption("hop-interval-max", strconv.Itoa(seconds)+"s")
			} else {
				return errors.New("Hysteria2 最大跳跃间隔无效")
			}
		}
	}
	for _, key := range []string{"hop-interval", "hop-interval-max"} {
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

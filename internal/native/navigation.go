package native

import (
	"strings"
)

func iconName(text string) string {
	for _, r := range []struct{ match, name string }{
		{"流量统计", "data"}, {"活动连接", "monitor"}, {"网络与 TUN", "layers"}, {"代理泄漏检测", "shield"}, {"路由", "route"}, {"代理", "layers"},
		{"TLS 设置", "shield"}, {"TCP", "tcp"}, {"UDP", "udp"}, {"DNS设置", "server"},
		{"测试", "test"}, {"关于", "info"}, {"通用", "settings"}, {"备份", "folder"},
		{"返回", "back"}, {"取消", "close"}, {"添加", "add"},
		{"删除", "delete"}, {"编辑", "edit"}, {"更新", "refresh"}, {"分享", "share"},
	} {
		if strings.Contains(text, r.match) {
			return r.name
		}
	}
	return ""
}
func actionIcon(text, kind string) string {
	if strings.Contains(kind, "no-icon") || strings.Contains(kind, "icon-") || strings.Contains(kind, "switch") || strings.Contains(kind, "disclosure") {
		return ""
	}
	if icon := iconName(text); icon != "" {
		return " icon-" + icon
	}
	return ""
}

// Only comments are renamed; executable rules and URLs retain their exact meaning.
func displayConfigContent(content string) string {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if !strings.HasPrefix(trim, "#") && !strings.HasPrefix(trim, "//") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "shadowrocket/config") {
			lines[i] = "# Source: historical public configuration index; see the bundled provenance report."
			continue
		}
		for {
			lower := strings.ToLower(line)
			idx := strings.Index(lower, "shadowrocket")
			if idx < 0 {
				break
			}
			line = line[:idx] + "ProxySail" + line[idx+12:]
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}

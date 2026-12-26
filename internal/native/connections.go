package native

import (
	"fmt"
	"net"
	"strings"

	"github.com/zatxm/proxysail-app/internal/engine"
)

func (u *UI) loadConnections() {
	if u.flowBusy || u.detail != "connections" {
		return
	}
	u.flowBusy = true
	go func() {
		rows, err := u.backend.Connections("")
		u.post(update{background: true, apply: func() {
			u.flowBusy = false
			if u.detail != "connections" {
				return
			}
			if err != nil {
				u.err = err.Error()
				return
			}
			u.flows = rows
			u.flowChanged = true
		}})
	}()
}
func (v *nativeView) connectionPage() {
	u := v.ui
	v.flowList = v.box("", false, 10, false)
	v.pack(v.body, v.searchBox("flows", "搜索连接", func() { u.flowPage = 0; u.flowChanged = true }), v.flowList)
	u.flowChanged = true
}
func (v *nativeView) refreshFlows() {
	u := v.ui
	u.flowChanged = false
	v.clear(v.flowList)
	query := strings.ToLower(u.field("flows").Text())
	type row struct{ id, title, detail string }
	var filtered []row
	for _, flow := range u.flows {
		m := flow.Metadata
		host := m.Host
		if host == "" {
			host = m.DestinationIP
		}
		title := net.JoinHostPort(host, m.DestinationPort)
		detail := strings.Join([]string{m.Network, m.Process, flow.Rule, flow.RulePayload, strings.Join(flow.Chains, " / ")}, " ")
		if query != "" && !strings.Contains(strings.ToLower(title+" "+detail), query) {
			continue
		}
		filtered = append(filtered, row{flow.ID, title, fmt.Sprintf("%s   ↑ %s  ↓ %s", detail, formatBytes(flow.Upload), formatBytes(flow.Download))})
	}
	total := len(filtered)
	u.flowPage = min(u.flowPage, max(0, (total-1)/pageSize))
	start, end, _ := pageBounds(total, u.flowPage)
	pages := (total + pageSize - 1) / pageSize
	if total == 0 {
		v.pack(v.flowList, v.box("panel", false, 0, false, v.label("暂无记录", "help")))
	}
	for _, r := range filtered[start:end] {
		stop := v.button("断开连接", "link icon-only icon-close", false, false, func() {
			u.savingSettings = true
			u.submit(func() error { _, err := u.backend.Connections(r.id); return err }, u.loadConnections)
		})
		v.pack(v.flowList, v.box("panel", true, 8, false, v.box("", false, 4, true, v.dataLabel(r.title, "node-name wrap"), v.dataLabel(r.detail, "help wrap")), stop))
	}
	if pages > 1 {
		v.pack(v.flowList, v.pageBar(u.flowPage, pages, total, func(page int) { u.flowPage = page; u.flowChanged = true; u.notify() }))
	}
}

type connectionView struct {
	flows                 []engine.Flow
	flowPage              int
	flowBusy, flowChanged bool
}

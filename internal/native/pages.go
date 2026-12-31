package native

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/routing"
	"github.com/zatxm/proxysail-app/internal/ruledata"
	"github.com/zatxm/proxysail-app/internal/traffic"
)

func (v *nativeView) row(title, value string, locked bool, action func()) *widget {
	if action != nil {
		return v.button(title+"\t"+value, "row-button action-row chevron"+actionIcon(title, ""), locked, false, action)
	}
	label := v.label(title, "node-name")
	if value != "" {
		label = v.box("row-label-value", true, 10, false, label, v.label(value, "help inline-value"))
	}
	return v.box("group-row", true, 12, false, v.icon(iconName(title)), label, v.spacer())
}
func (v *nativeView) boundRow(title string, value func() string, locked bool, action func()) *widget {
	w := v.row(title, value(), locked, action)
	w.update = func() { w.setText(title + "\t" + value()) }
	return w
}
func (v *nativeView) boundSetting(title string, value func() string, locked bool, action func()) *widget {
	w := v.boundRow(title, value, locked, action)
	w.setClasses(w.classes + " settings-row")
	return w
}
func onOff(b bool) string {
	if b {
		return "开启"
	}
	return "关闭"
}

func (v *nativeView) settingsRow(title, value string, locked bool, action func()) *widget {
	w := v.row(title, value, locked, action)
	w.setClasses(w.classes + " settings-row")
	return w
}
func (v *nativeView) group(title string, rows ...*widget) {
	if title != "" {
		v.pack(v.body, v.label(title, "section-title"))
	}
	v.pack(v.body, v.settingsCard(rows...))
}
func (v *nativeView) settingsCard(rows ...*widget) *widget {
	group := v.box("panel group", false, 0, false)
	for i, row := range rows {
		if i > 0 {
			v.pack(group, v.create("separator", props{}))
		}
		v.pack(group, row)
	}
	return group
}
func (u *UI) editConfigFile(f profile.ConfigFile) {
	u.fileID = f.ID
	u.field("fileName").SetText(f.Name)
	u.field("fileContent").SetText(displayConfigContent(f.Content))
	if f.ID == "default" {
		u.openEditor("config-view")
	} else {
		u.openEditor("config-file")
	}
}
func (u *UI) exportData(kind, id string) {
	u.saveFile(func(directory string) (string, error) { return u.backend.ExportDataTo(kind, id, directory) })
}

func (v *nativeView) configPage() {
	u := v.ui
	if u.detail == "routing-control" {
		v.routingControlPage()
		return
	}
	if u.detail == "routing-groups" {
		v.routingGroupsPage()
		return
	}
	if u.detail == "rule-test" {
		v.routingTestPage()
		return
	}
	autoRegion := v.translate("自动匹配")
	if region := ruledata.Region(""); region != "" {
		autoRegion += " · " + strings.ToUpper(region)
	}
	countryOptions := []option{{"", autoRegion}}
	regions := ruledata.Regions(u.state.Config.Settings.Language)
	codes := make([]string, 0, len(regions))
	for code := range regions {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	for _, code := range codes {
		countryOptions = append(countryOptions, option{code, strings.ToUpper(code) + " · " + regions[code]})
	}
	country := v.selectWidget(u.state.Config.Settings.RuleRegion, countryOptions, false, func(value string) { u.changeSettings(func(s *profile.Settings) { s.RuleRegion = value }) })
	country.update = func() { country.setOptions(countryOptions, u.state.Config.Settings.RuleRegion) }
	country.setClasses("region-select")
	country.setTooltip("自动匹配根据系统语言和时区推测国家和地区。")
	updateNow := v.button("立即更新", "link icon-only compact-icon icon-refresh", false, false, func() {
		u.submit(func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			return u.backend.UpdateRuleData(ctx)
		}, func() { u.notice, u.noticeClass = "规则库已更新", "success" })
	})
	summary := v.dataLabel("", "help node-title rule-update-summary")
	summary.update = func() {
		settings := u.state.Config.Settings
		if settings.RulesAutoUpdate() {
			if settings.RulesUpdateDays() == 1 {
				summary.setText(v.translate("每天"))
			} else {
				summary.setText(fmt.Sprintf(v.translate("每%d天更新"), settings.RulesUpdateDays()))
			}
		} else {
			summary.setText(v.translate("不自动更新"))
		}
	}
	region := v.box("", true, 8, false, v.label("国家/地区", "field-label tight-label"), country)
	updateSettings := v.button("设置", "link icon-only compact-icon icon-settings", false, false, u.editRuleUpdate)
	updateSettings.setTooltip("自动更新设置")
	updates := v.box("", true, 1, false, summary, updateSettings, updateNow)
	add := v.button("创建", "link icon-only icon-add", true, false, u.importConfig)
	more := v.moreButton(func() []menuEntry {
		return []menuEntry{
			{"测试规则", func() { u.openDetail("rule-test") }},
			{"自定义规则", func() { u.openPage("rules") }},
			{"策略组", func() { u.openDetail("routing-groups") }},
		}
	})
	toolbar := v.box("", true, 8, false, updates)
	if !v.mobile {
		v.pack(toolbar, region)
	}
	v.pack(toolbar, v.spacer(), add, more)
	v.pack(v.body, toolbar)
	if v.mobile {
		v.pack(v.body, v.box("", true, 0, false, region, v.spacer()))
	}
	list := v.box("routing-files", false, 0, false)
	start, end, pager := v.listRange("config-files", len(u.state.Config.Files))
	for i := start; i < end; i++ {
		f := u.state.Config.Files[i]
		p, err := routing.Parse(f.Content)
		info := fmt.Sprintf("%d 条规则 · %s", len(p.Rules), formatBytes(int64(len(f.Content))))
		if err != nil {
			info = err.Error()
		}
		rowClass := "node-row routing-file-row"
		if i == start {
			rowClass += " routing-file-first"
		}
		if i == end-1 {
			rowClass += " routing-file-last"
		}
		var open *widget
		if f.ID == "default" {
			open = v.button("查看", "link icon-only icon-info", false, false, func() { u.editConfigFile(f) })
		} else {
			open = v.button("编辑", "link icon-only icon-edit", true, false, func() { u.editConfigFile(f) })
		}
		fileMenu := v.moreButton(func() []menuEntry {
			entries := []menuEntry{
				{"分流控制", func() { u.openRoutingFile(f) }},
				{"复制", func() {
					u.submit(func() error { return u.backend.CopyConfigFile(f.ID) }, nil)
				}},
				{"导出", func() { u.exportData("config", f.ID) }},
			}
			// The rule file in use cannot be deleted.
			if f.ID != "default" && f.ID != u.state.Config.ActiveFile {
				entries = append(entries, menuEntry{"删除", func() { u.confirm = &deletion{kind: "file", id: f.ID, name: f.Name}; u.notify() }})
			}
			return entries
		})
		row := v.box(rowClass, true, 8, false, v.box("", false, 5, true, v.dataLabel(f.Name, "node-name node-title wrap"), v.label(info, "help wrap")), open, fileMenu)
		row.text = f.Name
		row.update = func() {
			class := rowClass
			if f.ID == u.state.Config.ActiveFile {
				class += " node-selected"
			}
			row.setClasses(class)
		}
		row.event = func(event, value string) {
			if !u.locked() && f.ID != u.state.Config.ActiveFile {
				u.submit(func() error { return u.backend.ActivateConfigFile(f.ID) }, nil)
			}
		}
		v.controls = append(v.controls, control{row, false, false})
		if i > start {
			v.pack(list, v.create("separator", props{}))
		}
		v.pack(list, row)
	}
	v.pack(v.body, v.box("panel group list-frame routing-file-frame", false, 0, false, list))
	if pager != nil {
		v.pack(v.body, pager)
	}
}
func (v *nativeView) dataPage() {
	u := v.ui
	if u.detail == "connections" {
		v.connectionPage()
		return
	}
	if u.detail == "network-logs" {
		v.networkLogPage()
		return
	}
	v.uptime = v.label("", "stat-value")
	v.connections = v.label("", "stat-value")
	v.download = v.label("", "stat-traffic")
	v.upload = v.label("", "stat-traffic")
	v.totalDown = v.label("", "stat-traffic")
	v.totalUp = v.label("", "stat-traffic")
	card := func(icon, title string, values ...*widget) *widget {
		caption := v.dataLabel("", "node-name")
		caption.update = func() {
			key := title
			if key == "连接" && u.state.Config.Settings.Language == "en" {
				key = "连接数"
			}
			caption.setText(v.translate(key))
		}
		caption.update()
		header := v.box("", true, 8, false, v.create("icon", props{text: icon, classes: "stat-icon"}), caption)
		return v.box("panel stat", false, 10, true, append([]*widget{header}, values...)...)
	}
	cards := []*widget{
		card("clock", "连接时间", v.uptime),
		card("monitor", "连接", v.connections),
		card("pie", "总流量", v.totalUp, v.totalDown),
		card("speed", "速度", v.upload, v.download),
	}
	if v.compactWindow() {
		v.pack(v.body, v.box("stats-grid", true, 14, false, cards[:2]...), v.box("stats-grid", true, 14, false, cards[2:]...))
	} else {
		v.pack(v.body, v.box("stats-grid", true, 14, false, cards...))
	}

	v.pack(v.body, v.settingsCard(v.settingsRow("活动连接", "", false, func() { u.openDetail("connections"); u.loadConnections() }), v.settingsRow("流量统计", "", false, v.trafficStats)))
	v.pack(v.body, v.box("", true, 8, false, v.label("日志", "section-title"), v.spacer(), v.button("查看日志", "link icon-only icon-logs", false, false, u.openNetworkLogs)))
	retention := v.selectWidget(strconv.Itoa(u.state.Config.Settings.LogRetention), []option{{"0", "关闭"}, {"1", "1 天"}, {"3", "3 天"}, {"7", "7 天"}, {"30", "30 天"}}, false, func(value string) {
		days, _ := strconv.Atoi(value)
		u.changeSettings(func(s *profile.Settings) { s.LogRetention = days })
	})
	retention.setClasses("fit")
	retention.update = func() { retention.setOptions(retention.options, strconv.Itoa(u.state.Config.Settings.LogRetention)) }
	toggle := func(title, hint string, value func() bool, change func(*profile.Settings)) *widget {
		b := v.button(title, "switch", false, false, func() { u.changeSettings(change) })
		b.update = func() {
			class := "button switch"
			if value() {
				class += " switch-on"
			}
			b.setClasses(class)
		}
		text := v.box("", false, 4, true, v.label(title, "node-name wrap"), v.label(hint, "help wrap"))
		return v.box("group-row", true, 12, false, text, b)
	}
	proxy := toggle("记录代理日志", "每个连接结束时记录目标、匹配规则、出站、耗时和流量；被拒绝或失败的连接立即记录", func() bool { return u.state.Config.Settings.ProxyLog }, func(s *profile.Settings) { s.ProxyLog = !s.ProxyLog })
	dns := toggle("记录DNS日志", "记录每次DNS查询的域名、类型、结果和耗时", func() bool { return u.state.Config.Settings.DNSLog }, func(s *profile.Settings) { s.DNSLog = !s.DNSLog })
	redact := toggle("网络日志脱敏", "新记录省略目标、域名、进程、匹配条件、响应和错误详情。", func() bool { return u.state.Config.Settings.RedactLogs }, func(s *profile.Settings) { s.RedactLogs = !s.RedactLogs })
	v.group("", v.box("group-row", true, 12, false, v.box("", false, 4, true, v.label("自动删除", "node-name wrap"), v.label("超过保留天数的代理、DNS和应用日志会被删除", "help wrap")), retention), proxy, dns, redact)
}
func (u *UI) changeSettings(change func(*profile.Settings)) {
	u.changeSettingsThen(change, nil)
}

func (u *UI) changeSettingsThen(change func(*profile.Settings), applied func()) {
	if u.busy {
		return
	}
	s := u.state.Config.Settings
	change(&s)
	notice, class := u.notice, u.noticeClass
	u.savingSettings = true
	u.submit(func() error { return u.backend.SaveSettings(s) }, func() {
		u.state.Config.Settings = s
		if applied != nil {
			applied()
		}
	})
	u.notice, u.noticeClass = notice, class
}
func (v *nativeView) settingsPage() {
	if v.ui.detail == "backups" {
		v.backupsPage()
		return
	}
	u := v.ui
	if u.detail == "proxy-settings" {
		v.proxyPage()
		return
	}
	if u.detail == "dns-query" {
		v.dnsQueryPage()
		return
	}
	if u.detail == "test-settings" {
		v.connectivityPage()
		return
	}
	if u.detail == "udp-settings" {
		v.udpPage()
		return
	}
	if u.detail == "tcp-settings" {
		v.tcpPage()
		return
	}
	if u.detail == "general" {
		v.generalPage()
		return
	}
	v.group("应用",
		v.settingsRow("通用", "", false, func() { u.openDetail("general") }),
		v.settingsRow("备份和同步", "", false, u.openBackups),
		v.settingsRow("连通性测试", "", false, u.openConnectivity),
		v.settingsRow("代理泄漏检测", "", false, func() { u.openExternal("https://browserleaks.com/ip") }),
		v.settingsRow("关于", appmeta.Version, false, func() { u.popup = &popup{kind: "about", title: "关于"}; u.notify() }),
	)

	dnsRow := v.settingsRow("DNS设置", "", false, u.openDNS)
	dnsRow.setClasses(dnsRow.classes + " settings-align")
	proxyRow := v.boundSetting("代理", func() string {
		if v.mobile && !u.state.Config.Settings.Proxy.MobileListener {
			return ""
		}
		return fmt.Sprintf("%s:%d", u.state.Config.Settings.Proxy.ListenHost(), u.state.Config.Settings.Port)
	}, false, u.openProxy)
	proxyRow.setClasses(proxyRow.classes + " settings-align")
	networkRow := v.settingsRow("网络与TUN", "", false, u.editNetwork)
	networkRow.setClasses(networkRow.classes + " settings-align")
	tcpRow := v.settingsRow("TCP", "", false, u.openTCP)
	tcpRow.setClasses(tcpRow.classes + " settings-align")
	udpRow := v.settingsRow("UDP", "", false, u.openUDP)
	udpRow.setClasses(udpRow.classes + " settings-align")
	routingRow := v.settingsRow("路由规则", "", false, func() { u.openPage("config") })
	routingRow.setClasses(routingRow.classes + " settings-align")
	tlsRow := v.boundSetting("TLS设置", func() string { return v.translate(onOff(u.state.Config.Settings.TLS.Active())) }, false, u.editTLS)
	tlsRow.setClasses(tlsRow.classes + " settings-align")
	v.group("连接", proxyRow, networkRow, tcpRow, udpRow, tlsRow, routingRow, dnsRow)
}
func (u *UI) testVisibleNodes() {
	v := u.view
	if v == nil || len(v.nodeEntries) == 0 {
		u.testNodes(u.matchingNodes(u.browser.source))
		return
	}
	// Use the displayed filter and sort order, starting at the current viewport.
	start := max(0, v.scrollPosition().row)
	nodes := make([]*profile.Node, len(v.nodeEntries))
	for i := range nodes {
		nodes[i] = v.nodeEntries[(i+start)%len(nodes)].node
	}
	u.testNodes(nodes)
}

func (u *UI) testNodes(nodes []*profile.Node) {
	if len(nodes) == 1 && u.status.Connected && u.status.ActiveNode == nodes[0].ID {
		// The connected row displays its live probe rather than the batch result.
		u.connectedProbeID = ""
		u.probeConnectedNode()
		u.notify()
		return
	}
	if u.testing || len(nodes) == 0 {
		return
	}
	u.testing = true
	u.testControl = u.actionID
	u.testSource, u.testTotal = u.browser.source, len(nodes)
	u.testPending = make(map[string]bool, len(nodes))
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.ID
		u.testPending[n.ID] = false
	}
	u.notify()
	workers := min(len(nodes), u.state.Config.Settings.TestWorkers())
	active := u.connectedProbeID
	go func() {
		var wg sync.WaitGroup
		jobs := make(chan string)
		for range workers {
			wg.Go(func() {
				for id := range jobs {
					u.post(update{background: true, apply: func() { u.testPending[id] = true }})
					var ms int64
					var err error
					if id == active {
						ms, err = u.backend.TestConnectedNode(context.Background(), id)
					} else {
						ms, err = u.backend.TestNode(id)
					}
					u.post(update{background: true, apply: func() {
						u.finishNodeTest(id, ms, err, id == active)
					}})
				}
			})
		}
		for _, id := range ids {
			select {
			case jobs <- id:
			case <-u.done:
				close(jobs)
				return
			}
		}
		close(jobs)
		wg.Wait()
		u.post(update{background: true, apply: func() {
			u.testing = false
			u.testControl = 0
			u.testPending = nil
			if u.browser.filter.order == "delay" {
				u.nodesDirty = true
			}
		}})
	}()
}

func (u *UI) finishNodeTest(id string, ms int64, err error, live bool) {
	delete(u.testPending, id)
	delete(u.testErrors, id)
	if err != nil {
		ms = -1
		message := strings.ToLower(err.Error())
		if !strings.Contains(message, "deadline exceeded") && !strings.Contains(message, "timeout") && !strings.Contains(message, "timed out") {
			u.testErrors[id] = err.Error()
		}
	}
	u.delays[id] = ms
	if live && u.connectedProbeID == id {
		u.connectedDelay, u.connectedProbeError = ms, u.testErrors[id]
	}
}

func confirmText(d *deletion) string {
	if d.kind == "subscription" {
		return "删除订阅「" + plainNodeName(d.name) + "」及其所有节点？"
	}
	if d.kind == "node" {
		return "删除「" + plainNodeName(d.name) + "」？"
	}
	if d.kind == "localnodes" {
		return "确定删除所有本地节点？"
	}
	return "删除「" + d.name + "」？"
}

func (v *nativeView) trafficStats() {
	u := v.ui
	u.savingSettings = true
	var stats traffic.Stats
	u.submit(func() error {
		var err error
		stats, err = u.backend.TrafficStats()
		return err
	}, func() {
		var report strings.Builder
		row := func(name string, t traffic.Totals) {
			fmt.Fprintf(&report, "%s   ↑ %s   ↓ %s\n", name, formatBytes(t.Upload), formatBytes(t.Download))
		}
		row(time.Now().Format("2006-01"), stats.Totals)
		report.WriteString(v.translate("仅统计本月保留的代理日志，按连接结束时间汇总。") + "\n")
		section := func(title string, data map[string]traffic.Totals) {
			if len(data) == 0 {
				return
			}
			report.WriteString("\n" + v.translate(title) + "\n")
			var keys []string
			for k := range data {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				a, b := data[keys[i]], data[keys[j]]
				if title == "按日" || a.Download+a.Upload == b.Download+b.Upload {
					return keys[i] > keys[j]
				}
				return a.Download+a.Upload > b.Download+b.Upload
			})
			if title != "按日" {
				keys = keys[:min(len(keys), 10)]
			}
			for _, k := range keys {
				label := k
				if k == "" {
					label = v.translate("其他")
				} else if title == "按节点" {
					for _, n := range u.state.Config.Nodes {
						if n.ID == k {
							label = plainNodeName(n.Name)
							break
						}
					}
				}
				row(label, data[k])
			}
		}
		section("按日", stats.Days)
		section("按节点", stats.Nodes)
		section("按域名", stats.Domains)
		section("按进程", stats.Processes)
		section("按规则", stats.Rules)
		u.popup = &popup{kind: "message", title: "流量统计", link: report.String()}
	})
}

package native

import (
	"context"
	"fmt"
	"github.com/goccy/go-json"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/traffic"
)

const pageSize = 40

type field struct{ value string }

func (f *field) SetText(value string) { f.value = value }
func (f *field) Text() string         { return f.value }

type update struct {
	network      *traffic.Page
	networkQuery logQuery
	version      int64
	state        *desktop.State
	status       desktop.Status
	err          error
	job          bool
	background   bool
	apply        func()
}
type deletion struct {
	kind, id, name string
	prompt         string
	run            func()
}
type UI struct {
	connectionView
	browser                                      nodeBrowser
	wantConnection                               bool
	retryAt                                      time.Time
	retryDelay                                   time.Duration
	subscriptionRunning                          bool
	subscriptionRetry                            map[string]time.Time
	startupUpdates                               bool
	lastCheck                                    time.Time
	syncPrefs                                    cloudbackup.Preferences
	syncDraft                                    cloudbackup.Target
	syncBusy                                     bool
	syncStatus, syncClass                        string
	syncAction, syncTarget                       string
	syncTests                                    map[string]syncProbe
	nextCloudSync                                time.Time
	checkingUpdate, updatingApp, updateInstalled bool
	nextAppCheck                                 time.Time
	pendingUpdate                                *popup
	automaticUpdatePrompt                        bool
	appUpdateStatus, failedUpdateDir             string
	updatePercent                                int
	updateProgressHidden                         bool
	networkQuery                                 atomic.Value
	networkPolling                               atomic.Bool
	appLogPolling                                atomic.Bool
	memoryVisible                                atomic.Bool
	networkPage                                  traffic.Page
	logRequest                                   uint64
	logControl                                   int
	logPending                                   bool
	history                                      []screen
	popup                                        *popup
	fileID, detail                               string
	result                                       string
	version                                      atomic.Int64
	traffic                                      atomic.Bool
	backend                                      *desktop.App
	state                                        desktop.State
	status                                       desktop.Status
	page, editor                                 string
	draft                                        profile.Node
	rule                                         profile.Rule
	confirm                                      *deletion
	busy                                         bool
	actionID, busyControl, testControl           int
	testing                                      bool
	testSource                                   string
	testTotal                                    int
	testPending                                  map[string]bool // false while queued, true while probing
	testErrors                                   map[string]string
	savingSettings                               bool
	err, notice, noticeClass                     string
	fields                                       map[string]*field
	delays                                       map[string]int64
	connectedProbe                               context.CancelFunc
	connectedProbeID                             string
	connectedProbeError                          string
	connectedDelay                               int64
	updates                                      chan update
	done                                         chan struct{}
	notify                                       func()
	view                                         *nativeView
	dirty, nodesDirty                            bool
	scrollTarget                                 *scrollPosition
	fileDialogOpen                               bool
	focus                                        string
}

func newUI(backend *desktop.App, notify func()) *UI {
	u := &UI{backend: backend, page: "home", fields: map[string]*field{}, delays: map[string]int64{}, updates: make(chan update, 4), done: make(chan struct{}), notify: notify}
	u.networkQuery.Store(logQuery{Kind: "proxy"})
	u.networkPage.Kind = "proxy"
	u.testErrors = make(map[string]string)
	u.state = backend.GetState()
	u.syncPrefs, _ = backend.SyncPreferences()
	for id, ms := range u.state.NodeDelays {
		u.delays[id] = ms
	}
	u.status = backend.GetConnectionStatus()
	u.field("port").SetText(strconv.Itoa(u.state.Config.Settings.Port))
	return u
}
func (u *UI) field(id string) *field {
	if f := u.fields[id]; f != nil {
		return f
	}
	f := &field{}
	u.fields[id] = f
	return f
}
func (u *UI) render() { u.dirty = true; u.notify() }
func (u *UI) post(next update) {
	select {
	case <-u.done:
		return
	default:
	}
	select {
	case u.updates <- next:
		u.notify()
	case <-u.done:
	}
}
func (u *UI) snapshot() desktop.Status {
	var status desktop.Status
	if u.traffic.Load() {
		status = u.backend.GetStatus()
	} else {
		status = u.backend.GetConnectionStatus()
	}
	if u.memoryVisible.Load() {
		status.Memory = u.backend.MemoryUsage()
	}
	return status
}
func (u *UI) poll() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var lastStatus desktop.Status
	var lastVersion int64 = -1
	var lastQuery logQuery
	var lastRevision uint64
	var lastMaintenance time.Time
	for {
		select {
		case <-u.done:
			return
		case <-ticker.C:
			version := u.version.Load()
			status := u.snapshot()
			if lastMaintenance.IsZero() || time.Since(lastMaintenance) >= 10*time.Second || status.Connected != lastStatus.Connected {
				lastMaintenance = time.Now()
				u.post(update{background: true, apply: func() {
					if version == u.version.Load() {
						u.maintain(time.Now(), status)
					}
				}})
			}
			next := update{version: version, status: status}
			if u.networkPolling.Load() {
				q := u.networkQuery.Load().(logQuery)
				if q != lastQuery || version != lastVersion || u.backend.LogRevision(q.Kind) != lastRevision {
					if p, err := u.backend.NetworkLogs(q.Kind, q.Page); err == nil {
						lastQuery, lastRevision = q, p.Revision
						next.network = &p
						next.networkQuery = q
					}
				}
			}
			if status == lastStatus && version == lastVersion &&
				next.network == nil && !u.appLogPolling.Load() && !(u.traffic.Load() && status.Connected) {
				continue
			}
			lastStatus, lastVersion = status, version
			u.post(next)
		}
	}
}
func (u *UI) submit(fn func() error, apply func()) {
	u.runJob(fn, apply, !u.savingSettings)
}

func (u *UI) runJob(fn func() error, apply func(), readState bool) {
	if u.busy {
		return
	}
	u.busy = true
	u.busyControl = u.actionID
	u.notify()
	u.version.Add(1)
	u.err = ""
	u.notice, u.noticeClass = "", ""
	go func() {
		err := fn()
		next := update{job: true, err: err, apply: apply}
		if err == nil && readState {
			s := u.backend.GetState()
			next.state = &s
		}
		next.status = u.snapshot()
		u.post(next)
	}()
}
func (u *UI) submitSubscription(id string, back bool, save func(*profile.ImportReport) (int, error)) {
	var report profile.ImportReport
	var count int
	u.submit(func() error {
		var err error
		count, err = save(&report)
		if err != nil && id != "" {
			return fmt.Errorf("订阅更新失败，未保存本次更改。\n%w", err)
		}
		return err
	}, func() {
		if back {
			u.back()
		}
		msg := fmt.Sprintf("订阅添加成功，共 %d 个节点。", count)
		if id != "" {
			msg = fmt.Sprintf("订阅更新成功，收到 %d 个节点。", count)
			total := 0
			for _, n := range u.state.Config.Nodes {
				if n.Source == id {
					total++
				}
			}
			if total > count {
				if report.Skipped > 0 {
					msg += fmt.Sprintf("\n另保留 %d 个原有节点。", total-count)
				} else {
					msg += fmt.Sprintf("\n另保留 %d 个仍在使用的节点。", total-count)
				}
			}
		}
		u.popup = &popup{kind: "message", title: "提示", link: msg, messageClass: "success", importIssues: report.Summary(), previous: u.popup}
	})
}

func (u *UI) drain() {
	for {
		select {
		case next := <-u.updates:
			if next.background {
				if next.apply != nil {
					next.apply()
				}
				continue
			}
			if !next.job && next.version != u.version.Load() {
				continue
			}
			if next.status.Memory.Processes == 0 && u.memoryVisible.Load() {
				next.status.Memory = u.status.Memory
			}
			u.status = next.status
			if u.detail == "connections" && !u.busy {
				u.loadConnections()
			}
			if next.network != nil && u.networkPolling.Load() && next.networkQuery == u.networkQuery.Load().(logQuery) {
				u.networkPage = *next.network
			}
			if next.job {
				u.busy = false
				u.busyControl = 0
				u.savingSettings = false
				u.version.Add(1)
				if next.err != nil {
					u.err = next.err.Error()
				} else {
					if next.state != nil {
						if !slices.Equal(u.state.Config.Subscriptions, next.state.Config.Subscriptions) {
							// A password-only rotation is invisible in a masked node.
							// Refresh local probe state for this subscription only.
							updated := make(map[string]string, len(next.state.Config.Subscriptions))
							for _, sub := range next.state.Config.Subscriptions {
								updated[sub.ID] = sub.UpdatedAt
							}
							for _, sub := range u.state.Config.Subscriptions {
								if stamp, ok := updated[sub.ID]; ok && stamp == sub.UpdatedAt {
									delete(updated, sub.ID)
								} else {
									updated[sub.ID] = sub.UpdatedAt
								}
							}
							for _, n := range u.state.Config.Nodes {
								if _, changed := updated[n.Source]; changed {
									delete(u.delays, n.ID)
									delete(u.testErrors, n.ID)
									if u.connectedProbeID == n.ID {
										u.connectedProbeID = ""
									}
								}
							}
						}
						for id, ms := range next.state.NodeDelays {
							u.delays[id] = ms
							delete(u.testErrors, id)
						}
						before, after := u.state.Config, next.state.Config
						u.state = *next.state
						if before.Settings.Port != after.Settings.Port && u.field("port").Text() == strconv.Itoa(before.Settings.Port) {
							u.field("port").SetText(strconv.Itoa(after.Settings.Port))
						}
						u.refreshConfig(before)
					}
					beforePage, beforeEditor, beforeDetail := u.page, u.editor, u.detail
					if next.apply != nil {
						next.apply()
					}
					if beforePage != u.page || beforeEditor != u.editor || beforeDetail != u.detail {
						u.notice, u.noticeClass = "", ""
					}
				}
			}
		default:
			u.probeConnectedNode()
			return
		}
	}
}

// Only rebuild screens that render the changed collections.
func (u *UI) refreshConfig(before profile.Config) {
	after := u.state.Config
	nodes := !slices.Equal(before.Subscriptions, after.Subscriptions) || !reflect.DeepEqual(before.Nodes, after.Nodes)
	if nodes && len(u.delays) > 0 {
		active := make(map[string]int64, min(len(u.delays), len(after.Nodes)))
		for _, n := range after.Nodes {
			if ms, ok := u.delays[n.ID]; ok {
				active[n.ID] = ms
			}
		}
		u.delays = active
	}
	if u.editor != "" {
		if nodes && u.editor == "dns-settings" {
			u.render()
		}
		return
	}
	if u.page == "home" && (nodes || !slices.Equal(before.RecentNodes, after.RecentNodes)) {
		u.nodesDirty = true
	}
	if u.page != "config" && u.page != "rules" {
		return
	}
	policies := nodes || !reflect.DeepEqual(before.PolicyGroups, after.PolicyGroups)
	switch {
	case u.page == "rules":
		if policies || !slices.Equal(before.Rules, after.Rules) {
			u.render()
		}
	case u.detail == "routing-groups":
		if policies {
			u.render()
		}
	case u.detail == "" || u.detail == "routing-control":
		if !slices.Equal(before.Files, after.Files) || u.detail == "routing-control" && policies {
			u.render()
		}
	}
}

type screen struct {
	page, editor, detail, fileID, result string
	draft                                profile.Node
	rule                                 profile.Rule
	fields                               map[string]string
	position                             scrollPosition
}

func (u *UI) pushScreen() {
	f := map[string]string{}
	for key, value := range u.fields {
		f[key] = value.Text()
	}
	u.history = append(u.history, screen{u.page, u.editor, u.detail, u.fileID, u.result, u.draft.Clone(), u.rule, f, u.view.scrollPosition()})
}
func (u *UI) back() {
	if u.busy {
		return
	}
	if u.confirm != nil {
		u.confirm = nil
		u.notify()
		return
	}
	if len(u.history) == 0 {
		u.navigate("home")
		return
	}
	last := u.history[len(u.history)-1]
	u.history[len(u.history)-1] = screen{}
	u.history = u.history[:len(u.history)-1]
	u.page, u.editor, u.detail, u.fileID, u.result = last.page, last.editor, last.detail, last.fileID, last.result
	u.draft, u.rule = last.draft, last.rule
	u.fields = map[string]*field{}
	for key, value := range last.fields {
		u.field(key).SetText(value)
	}
	if _, ok := last.fields["port"]; !ok {
		u.field("port").SetText(strconv.Itoa(u.state.Config.Settings.Port))
	}
	u.err = ""
	u.notice, u.noticeClass = "", ""
	u.scrollTarget = &last.position
	u.render()
}
func (u *UI) navigate(page string) {
	var home scrollPosition
	if u.view != nil && u.view.nodeViewport != nil {
		home = u.view.scrollPosition()
	} else if len(u.history) > 0 && u.history[0].page == "home" {
		home = u.history[0].position
	}
	u.history = nil
	if page != "home" {
		u.history = append(u.history, screen{page: "home", position: home, fields: map[string]string{
			"search": u.field("search").Text(), "search.draft": u.field("search.draft").Text(),
		}})
		home = scrollPosition{}
	}
	u.clearEditor()
	u.detail = ""
	u.result = ""
	u.page = page
	u.confirm = nil
	u.err = ""
	u.notice, u.noticeClass = "", ""
	u.scrollTarget = &home
	u.render()
}
func (u *UI) openDetail(detail string) {
	if u.detail != detail || u.editor != "" {
		u.pushScreen()
	}
	u.detail = detail
	u.editor = ""
	u.result = ""
	u.scrollTarget = &scrollPosition{}
	u.render()
}
func (u *UI) openEditor(kind string) {
	if u.editor != kind {
		u.pushScreen()
	}
	u.editor = kind
	u.confirm = nil
	u.err = ""
	u.scrollTarget = &scrollPosition{}
	u.render()
}
func (u *UI) clearEditor() {
	u.editor = ""
	u.field("password").SetText("")
	u.field("subPassword").SetText("")
	for key, f := range u.fields {
		if strings.HasPrefix(key, "opt.") {
			f.SetText("")
		}
	}
	u.field("content").SetText("")
	u.field("fileContent").SetText("")
}
func (u *UI) settings(mode string) {
	u.changeSettings(func(s *profile.Settings) { s.Mode = mode })
}

func (u *UI) toggleAutoSelect(group string) {
	enabled := !u.state.Config.Settings.AutoSelectEnabled(group)
	u.submit(func() error { return u.backend.SetAutoSelect(group, enabled) }, nil)
}
func (u *UI) editNode(node profile.Node) {
	if node.Kind() == "mieru" {
		node = node.Clone()
		if value := node.TextOption("transport"); value != "" {
			node.SetOption("transport", strings.ToLower(value))
		}
	}
	if node.Kind() == "brook" && node.TextOption("network") == "tcp" {
		node = node.Clone()
		node.SetOption("network", "none")
	}
	if u.editor != "node" {
		for _, key := range []string{"subURL", "subProxy", "subUDP", "subInsecure", "subFastOpen", "subMax", "subUA", "subUA.custom", "subPassword", "subFilter", "subKeepRules"} {
			u.field(key).SetText("")
		}
		for _, key := range []string{"subUDP", "subInsecure", "subFastOpen", "subProxy"} {
			u.field(key).SetText("false")
		}
	}
	if node.Port == 0 {
		node.Port = 443
		if node.Kind() == "ss" || node.Kind() == "ssr" {
			node.Port = 8388
		}
	}
	if node.Kind() == "ssr" && node.Method == "" {
		node.Method = node.TextOption("cipher")
	}
	if node.Method == "" {
		node.Method = profile.DefaultSSMethod
	}
	node = node.Clone()
	profile.NormalizeSS(&node)
	if node.TextOption("xhttp-extra") != "" {
		if extra, err := node.XHTTPExtraSettings(); err == nil {
			if node.Option("xhttp.NoGRPCHeader") == nil {
				node.SetOption("xhttp.NoGRPCHeader", extra.NoGRPCHeader)
			}
			if node.Option("xhttp.XPaddingBytes") == nil && len(extra.Padding) > 0 {
				value := string(extra.Padding)
				if strings.HasPrefix(value, "\"") {
					_ = json.Unmarshal(extra.Padding, &value)
				}
				node.SetOption("xhttp.XPaddingBytes", value)
			}
		}
	}
	u.draft = node
	for _, spec := range profile.NodeFields(node) {
		value := node.TextOption(spec.Key)
		if spec.Key == "plugin" {
			value = node.Plugin
		}
		if value == "" {
			value = spec.Default
		}
		u.field("opt." + spec.Key).SetText(value)
	}
	for key, value := range map[string]string{"name": node.Name, "server": node.Server, "nodePort": strconv.Itoa(node.Port), "password": "", "pluginOpts": node.PluginOpts} {
		u.field(key).SetText(value)
	}
	u.openEditor("node")
}

func (u *UI) editSubscription(s profile.Subscription) {
	u.editNode(profile.Node{Type: "subscribe", ID: s.ID, Name: s.Name})
	maximum := ""
	if s.MaxNodes > 0 {
		maximum = strconv.Itoa(s.MaxNodes)
	}
	u.field("subUA.custom").SetText("")
	for key, value := range map[string]string{"subURL": s.URL, "subProxy": strconv.FormatBool(s.UseAppProxy), "subUDP": s.UDP, "subInsecure": s.Insecure, "subFastOpen": s.FastOpen, "subMax": maximum, "subUA": s.UserAgent, "subPassword": "", "subFilter": s.Filter, "subKeepRules": strconv.FormatBool(s.KeepRules)} {
		if key == "subUDP" || key == "subInsecure" || key == "subFastOpen" {
			value = strconv.FormatBool(value == "true")
		}
		u.field(key).SetText(value)
	}
	u.render()
}

func (u *UI) saveEditor() {
	var fn func() error
	switch u.editor {
	case "node":
		if u.draft.Type == "subscribe" {
			name, address := strings.TrimSpace(u.field("name").Text()), strings.TrimSpace(u.field("subURL").Text())
			if name == "" {
				if parsed, err := url.Parse(address); err == nil {
					name = parsed.Hostname()
				}
			}
			maximum := 0
			if value := strings.TrimSpace(u.field("subMax").Text()); value != "" {
				var err error
				maximum, err = strconv.Atoi(value)
				if err != nil || maximum < 1 || maximum > profile.MaxNodes {
					u.err = "最大值需为 1–100000，留空表示不限"
					return
				}
			}
			sub := profile.Subscription{ID: u.draft.ID, Name: name, URL: address, UDP: u.field("subUDP").Text(), Insecure: u.field("subInsecure").Text(), FastOpen: u.field("subFastOpen").Text(), MaxNodes: maximum, UserAgent: u.field("subUA").Text(), Password: u.field("subPassword").Text(), Filter: u.field("subFilter").Text(), KeepRules: u.field("subKeepRules").Text() == "true", UseAppProxy: u.field("subProxy").Text() == "true"}
			u.submitSubscription(sub.ID, true, func(r *profile.ImportReport) (int, error) { return u.backend.SaveSubscriptionOptions(sub, r) })
			return
		}
		n := u.draft.Clone()
		n.Name = u.field("name").Text()
		n.Server = u.field("server").Text()
		n.Password = u.field("password").Text()
		if profile.DetailedProtocol(n.Kind()) && profile.NodePasswordField(n.Kind()) && n.Kind() != "shadowtls" && n.ID == "" && n.Password == "" {
			u.err = "请填写密码"
			return
		}
		n.PluginOpts = u.field("pluginOpts").Text()
		switch {
		case n.UsesXDrive():
			n.Server, n.Port = "", 0
		case n.Kind() == "tailscale":
			n.Server, n.Port = "login.tailscale.com", 443
		default:
			port, err := strconv.Atoi(u.field("nodePort").Text())
			if err != nil {
				u.err = "服务器端口必须是数字"
				return
			}
			n.Port = port
		}
		if strings.TrimSpace(n.Name) == "" {
			switch {
			case n.UsesXDrive():
				n.Name = u.field("opt.xdrive.remote_folder").Text()
			case n.Kind() == "tailscale":
				n.Name = u.field("opt.exit-node").Text()
			default:
				n.Name = ssRemark(n.Server, n.Port)
			}
		}
		for _, spec := range profile.NodeFields(n) {
			value := u.field("opt." + spec.Key).Text()
			if spec.Key == "plugin" {
				n.Plugin = value
				if n.Plugin == "none" {
					n.Plugin = ""
				}
				continue
			}
			if spec.Secret && value == "" && n.ID != "" {
				continue
			}
			if value == "" {
				n.SetOption(spec.Key, "")
				continue
			}
			var v any = value
			if spec.Kind == "number" {
				number, err := strconv.Atoi(value)
				if err != nil {
					u.err = spec.Title + "必须是数字"
					return
				}
				v = number
			}
			if value == "true" || value == "false" {
				v = value == "true"
			}
			n.SetOption(spec.Key, v)
		}
		fn = func() error { return u.backend.SaveNode(n) }
	case "dns-settings":
		u.saveDNS()
		return
	case "import":
		if u.field("nodeImportMethod").Text() == "subscription" {
			address := strings.TrimSpace(u.field("nodeImportURL").Text())
			keepRules := u.field("nodeImportRules").Text() == "true"
			sub := profile.Subscription{URL: address, KeepRules: keepRules, UseAppProxy: u.field("nodeImportProxy").Text() == "true", UserAgent: u.field("nodeImportUA").Text()}
			u.submitSubscription("", true, func(r *profile.ImportReport) (int, error) { return u.backend.ImportSubscriptionOptions(sub, r) })
			return
		}
		content := u.field("content").Text()
		if u.field("nodeImportMethod").Text() == "file" {
			content = u.field("nodeImportPath").Text()
		}
		var report profile.ImportReport
		var count int
		u.submit(func() error {
			var err error
			count, err = u.backend.Import(content, &report)
			return err
		}, func() {
			u.back()
			if report.Skipped > 0 || report.RulesSkipped {
				u.popup = &popup{kind: "message", title: "导入完成", link: fmt.Sprintf("成功导入 %d 个节点。", count), messageClass: "success", importIssues: report.Summary(), previous: u.popup}
			}
		})
		return
	case "subscription":
		name, url := u.field("subName").Text(), u.field("subURL").Text()
		u.submitSubscription("", true, func(r *profile.ImportReport) (int, error) {
			return u.backend.SaveSubscriptionOptions(profile.Subscription{Name: name, URL: url}, r)
		})
		return
	case "config-file", "config-import":
		id, name, content := u.fileID, u.field("fileName").Text(), u.field("fileContent").Text()
		if strings.TrimSpace(name) == "" {
			u.err = "请填写名称"
			return
		}
		if strings.TrimSpace(content) == "" {
			u.err = "配置内容不能为空"
			return
		}
		fn = func() error { return u.backend.SaveConfigFile(id, name, content) }
	case "restore-backup":
		content := u.field("content").Text()
		fn = func() error { return u.backend.ImportBackup(content) }
	default:
		return
	}
	u.submit(fn, u.back)
}

func pageBounds(count, page int) (int, int, int) {
	pages := max(1, (count+pageSize-1)/pageSize)
	page = max(0, min(page, pages-1))
	start := page * pageSize
	return start, min(count, start+pageSize), page
}

func (u *UI) locked() bool { return u.busy }
func (u *UI) nodeLocked(id string) bool {
	active := u.status.ActiveNode
	if active == "" && u.state.Config.Settings.Mode != "direct" {
		active = u.state.Config.Selected
	}
	return u.status.Connected && id != "" && id == active
}
func (u *UI) deleteConfirmed() {
	d := u.confirm
	if d == nil {
		return
	}
	if d.kind == "logs" {
		u.submit(func() error { return u.backend.ClearLogs(d.id) }, func() {
			u.confirm = nil
			u.networkPage = traffic.Page{Kind: d.id}
			u.fetchNetworkLogs(d.id, 0)
		})
		return
	}
	var removed []string
	for _, n := range u.state.Config.Nodes {
		if d.kind == "localnodes" && u.state.Config.NodeGroup(n) == "" || d.kind == "node" && n.ID == d.id || d.kind == "subscription" && n.Source == d.id {
			removed = append(removed, n.ID)
		}
	}
	u.submit(func() error {
		if d.kind == "localnodes" {
			return u.backend.DeleteLocalNodes()
		}
		if d.kind == "routing-group" {
			return u.backend.DeletePolicyGroup(d.id)
		}
		if d.kind == "file" {
			return u.backend.DeleteConfigFile(d.id)
		}
		if d.kind == "subscription" {
			return u.backend.DeleteSubscription(d.id)
		}
		return u.backend.DeleteNode(d.id)
	}, func() {
		for _, id := range removed {
			delete(u.delays, id)
			delete(u.testErrors, id)
		}
		u.confirm = nil
		u.notice, u.noticeClass = "", ""
		if u.editor == "node" && u.draft.ID == d.id || u.editor == "config-file" && u.fileID == d.id {
			u.back()
			return
		}
		u.notify()
	})
}
func (u *UI) connect() {
	if u.busy {
		return
	}
	connected := u.status.Connected
	u.wantConnection = false
	u.retryDelay = 0
	u.submit(func() error {
		if connected {
			return u.backend.Disconnect()
		}
		return u.backend.Connect()
	}, func() { u.wantConnection = !connected })
}
func (u *UI) probeConnectedNode() {
	if u.status.Switching {
		return
	}
	id := u.status.ActiveNode
	if !u.status.Connected {
		id = ""
	}
	if id == u.connectedProbeID {
		return
	}
	if u.connectedProbe != nil {
		u.connectedProbe()
		u.connectedProbe = nil
	}
	u.connectedProbeID, u.connectedDelay, u.connectedProbeError = id, 0, ""
	if id == "" {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	u.connectedProbe = cancel
	go func() {
		ms, err := u.backend.TestConnectedNode(ctx, id)
		var reason string
		if err != nil {
			ms, reason = -1, err.Error()
		}
		u.post(update{background: true, apply: func() {
			if ctx.Err() == nil && u.status.Connected && u.status.ActiveNode == id {
				u.connectedDelay, u.connectedProbeError = ms, reason
				if u.browser.filter.order == "delay" {
					u.nodesDirty = true
				}
			}
		}})
	}()
}

func formatBytes(value int64) string {
	if value < 1000 {
		return fmt.Sprintf("%d B", value)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	n := float64(value) / 1000
	i := 0
	for n >= 1000 && i < len(units)-1 {
		n /= 1000
		i++
	}
	if n < 10 {
		return fmt.Sprintf("%.1f %s", n, units[i])
	}
	return fmt.Sprintf("%.0f %s", n, units[i])
}
func (u *UI) openPage(page string) {
	u.pushScreen()
	u.page = page
	u.detail = ""
	u.editor = ""
	u.scrollTarget = &scrollPosition{}
	u.render()
}

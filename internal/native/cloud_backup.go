package native

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/desktop"
)

func (u *UI) reloadSyncPreferences() {
	prefs, err := u.backend.SyncPreferences()
	if err != nil {
		u.err = err.Error()
		return
	}
	u.syncPrefs = prefs
	if u.page == "settings" && u.detail == "backups" {
		u.render()
	}
}

type syncProbe struct {
	target cloudbackup.Target
	status string
	failed bool
}

func (v *nativeView) cloudBackupPage() {
	u := v.ui
	prefs := u.syncPrefs
	active := prefs.Active()
	rows := make([]*widget, 0, max(1, len(prefs.Targets)))
	for _, p := range prefs.Targets {
		rows = append(rows, v.syncServiceRow(p))
	}
	if len(rows) == 0 {
		label := v.label("暂无记录", "")
		label.pointer.Muted()
		empty := v.box("", false, 0, false, label)
		empty.pointer.Height(56).Center().FillWidth()
		rows = append(rows, empty)
	}

	ready := active.ID != "" && !u.syncBusy
	var controls []*widget
	if !v.mobile {
		auto := v.settingToggle("自动同步", func() bool { return prefs.Auto }, func(on bool) {
			if on && active.PassRef == "" {
				u.backupPassword("enable-auto", active.ID, "")
				return
			}
			u.setAutoSync(active, "", "", on)
		})
		v.controls[len(v.controls)-1].disabled = !ready
		hint := v.label("开启后立即同步，应用运行期间每5分钟同步一次。", "wrap")
		hint.pointer.Muted().FontSize(13)
		info := v.box("", false, 4, true, v.label("自动同步", ""), hint)
		row := v.box("", true, 10, false, v.backupIcon("refresh"), info, auto)
		row.pointer.Padding(12, 18).FillWidth()
		controls = append(controls, row)
	}

	syncInfo := v.box("", false, 4, true, v.label("同步操作", ""))
	if u.syncStatus != "" {
		status := v.label(u.syncStatus, "wrap")
		status.pointer.Muted().FontSize(13)
		v.pack(syncInfo, status)
	}
	action := func(icon, label, mode string) *widget {
		w := v.backupIconButton(icon, label, !ready, func() { u.cloudAction(active, mode) })
		if u.syncBusy && (u.syncAction == mode || u.syncAction == "auto" && mode == "sync") {
			v.syncControl = w
		}
		return w
	}
	sync := v.box("", true, 10, false, v.backupIcon("sync"), syncInfo,
		action("sync", "立即同步", "sync"),
		action("cloud-upload", "覆盖云端备份", "overwrite"),
		action("cloud-download", "从云端恢复", "restore"))
	sync.pointer.MinHeight(52).Padding(8, 18).FillWidth()
	controls = append(controls, sync)
	add := v.backupIconButton("plus", "添加同步服务", u.syncBusy, func() { u.editSyncTarget(cloudbackup.Target{}) })
	cloud := v.box("", false, 10, false, v.backupCard(rows...), v.backupCard(controls...))
	cloud.pointer.FillWidth()
	v.backupSection("云备份", cloud, add)

	var content []*widget
	for _, item := range []struct{ category, title, icon string }{
		{cloudbackup.AppCategory, "应用设置", "sliders"},
		{cloudbackup.NodesCategory, "节点和订阅", "network-sharing"},
		{cloudbackup.ProxyCategory, "代理", "layers"},
		{cloudbackup.TransportCategory, "TCP/UDP", "tcp"},
		{cloudbackup.RulesCategory, "路由规则", "route"},
		{cloudbackup.DNSCategory, "DNS设置", "globe"},
		{cloudbackup.DataCategory, "数据设置", "logs"},
	} {
		category := item.category
		control := v.settingToggle(item.title, func() bool { return prefs.Includes(category) }, func(on bool) {
			var categories []string
			for _, id := range cloudbackup.Categories {
				if id == category && on || id != category && prefs.Includes(id) {
					categories = append(categories, id)
				}
			}
			u.saveSyncPreferences(func() error { return u.backend.SetSyncCategories(categories) })
		})
		v.controls[len(v.controls)-1].disabled = u.syncBusy
		content = append(content, v.generalRow(item.icon, item.title, control))
	}
	v.settingsSection("备份内容", v.settingsCard(content...))
}

func (v *nativeView) syncServiceRow(target cloudbackup.Target) *widget {
	u := v.ui
	active := target.ID == u.syncPrefs.ActiveID
	name := v.dataLabel(target.Kind, "")
	name.pointer.Bold()
	title := v.box("", true, 8, false, name)
	if active {
		badge := v.box("", false, 0, false)
		var label string
		badge.update = func() {
			text := v.translate("已启用")
			if text != label {
				badge.pointer.Children(ui.Badge(text))
				label = text
			}
		}
		badge.update()
		v.pack(title, badge)
	}
	address := v.dataLabel(target.Label(), "wrap")
	address.pointer.Muted()
	info := v.box("", false, 4, true, title, address)
	if probe := u.syncTests[target.ID]; probe.target == target && probe.status != "" {
		status := v.label(probe.status, "wrap")
		if probe.failed {
			status.pointer.TextColor(proxysailTheme(v.theme).Danger)
		}
		v.pack(info, status)
	}
	edit := v.backupIconButton("edit", "修改", u.syncBusy, func() { u.editSyncTarget(target) })
	var more *widget
	more = v.backupIconButton("more", "更多", u.syncBusy, func() {
		item := func(label string, disabled bool, action func()) ui.MenuItem {
			return ui.MenuItem{Label: v.translate(label), Disabled: disabled, Action: func() { more.runMenu(action) }}
		}
		items := []ui.MenuItem{
			item("测试", false, func() { u.cloudAction(target, "test") }),
			item("备份", active, func() { u.cloudAction(target, "upload") }),
			item("启用", active, func() {
				u.saveSyncPreferences(func() error { return u.backend.ConfigureSync(target.ID, "enable", true) })
			}),
		}
		if (target.Kind == "GitHub Gist" || target.Kind == "Gitee") && target.URL == "" {
			items = append(items, item("创建私密代码片段", false, func() { u.cloudAction(target, "create-snippet") }))
		}
		items = append(items, item("删除", false, func() {
			u.confirm = &deletion{kind: "sync-target", prompt: fmt.Sprintf("确定删除同步服务「%s」？", target.Kind),
				run: func() {
					u.saveSyncPreferences(func() error { return u.backend.ConfigureSync(target.ID, "delete", false) })
				}}
			u.notify()
		}))
		bounds := more.pointer.Bounds()
		v.doc.ContextMenu(more.pointer, bounds.X, bounds.Y+bounds.H, items...)
	})
	if u.syncBusy && u.syncTarget == target.ID && (u.syncAction == "test" || u.syncAction == "upload" || u.syncAction == "create-snippet") {
		v.syncControl = more
	}
	row := v.box("", true, 8, false, info, edit, more)
	row.pointer.Padding(12, 18).FillWidth()
	return row
}

func (u *UI) saveSyncPreferences(save func() error) {
	u.submit(save, u.reloadSyncPreferences)
}

func (u *UI) setAutoSync(target cloudbackup.Target, password, secret string, enabled bool) {
	u.submit(func() error {
		if password != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			if err := u.backend.SaveSyncTarget(ctx, target, secret, password, desktop.SyncTargetOptions{}); err != nil {
				return err
			}
		}
		return u.backend.ConfigureSync(target.ID, "auto", enabled)
	}, func() {
		u.reloadSyncPreferences()
		if enabled {
			u.nextCloudSync = time.Time{}
			u.tickCloudSync(time.Now())
		}
	})
}

func (u *UI) clearBackupSecrets() {
	for _, name := range []string{"sync.secret", "sync.password", "backup.password", "backup.confirm", "backup.secret"} {
		if field := u.fields[name]; field != nil {
			field.SetText("")
		}
	}
}

func (u *UI) backupPassword(action, id, path string) {
	u.clearBackupSecrets()
	title := "备份密码"
	if action == "export" {
		title = "导出加密备份"
	}
	if action == "import" {
		title = "恢复备份"
	}
	switch action {
	case "sync":
		title = "立即同步"
	case "restore":
		title = "从云端恢复"
	case "overwrite":
		title = "覆盖云端备份"
	case "upload":
		title = "备份"
	case "test":
		title = "测试连接"
	case "create-snippet":
		title = "创建私密代码片段"
	case "enable-auto":
		title = "自动同步"
	}
	u.popup = &popup{kind: "backup-password", title: title, backupAction: action, backupTarget: id, backupPath: path}
	u.notify()
}

func (v *nativeView) backupPasswordFields(box *widget) {
	u := v.ui
	p := u.popup
	needsPassword := p.backupAction != "test" && p.backupAction != "create-snippet"
	if needsPassword {
		if p.backupTarget == "" {
			v.pack(box, v.field("backup.password", "备份密码", "至少8个字符", true))
		} else {
			v.pack(box, v.backupSecretField("backup.password", "备份密码", "至少8个字符", nil))
		}
	}
	if p.backupAction == "export" {
		v.pack(box, v.field("backup.confirm", "再次输入密码", "", true))
	}
	var target cloudbackup.Target
	for _, service := range u.syncPrefs.Targets {
		if service.ID == p.backupTarget {
			target = service
			break
		}
	}
	if target.ID != "" && target.KeyRef == "" {
		v.pack(box, v.backupSecretField("backup.secret", "访问凭据", "可选", nil))
	}
	feedback := v.label("", "wrap")
	feedback.pointer.TextColor(proxysailTheme(v.theme).Danger)
	feedback.setVisible(false)
	confirm := func() {
		pass, secret := u.field("backup.password").Text(), u.field("backup.secret").Text()
		if needsPassword && target.PassRef == "" && len([]rune(pass)) < 8 {
			feedback.setText("备份密码至少需要8个字符")
			feedback.setVisible(true)
			return
		}
		if p.backupAction == "export" && pass != u.field("backup.confirm").Text() {
			feedback.setText("两次输入的密码不同")
			feedback.setVisible(true)
			return
		}
		u.closePopup()
		switch p.backupAction {
		case "enable-auto":
			u.setAutoSync(target, pass, secret, true)
		case "export":
			u.saveFile(func(dir string) (string, error) { return u.backend.ExportEncryptedBackup(dir, pass) })
		case "import":
			u.confirm = &deletion{kind: "backup-restore", prompt: "确定恢复选中的备份内容？", run: func() {
				u.submit(func() error { return u.backend.RestoreEncryptedBackup(p.backupPath, pass) }, func() { u.render() })
			}}
			u.notify()
		default:
			u.startCloudSync(p.backupTarget, p.backupAction, pass, secret)
		}
	}
	for _, key := range []string{"backup.password", "backup.confirm", "backup.secret"} {
		if field := v.inputs[key]; field != nil {
			field.pointer.OnSubmit(confirm)
		}
	}
	v.pack(box, feedback, v.box("", true, 8, false, v.spacer(),
		v.button("取消", "backup-dialog-action no-icon", false, false, u.closePopup),
		v.button("继续", "backup-dialog-action primary no-icon", false, false, confirm)))
}

func (u *UI) cloudAction(target cloudbackup.Target, action string) {
	run := func() {
		needsPassword := action != "test" && action != "create-snippet"
		if needsPassword && target.PassRef == "" || target.KeyRef == "" {
			u.backupPassword(action, target.ID, "")
			return
		}
		u.startCloudSync(target.ID, action, "", "")
	}
	switch action {
	case "overwrite", "restore", "upload":
		prompt := "确定覆盖云端备份？"
		if action == "restore" {
			prompt = "确定从云端恢复选中的内容？"
		} else if action == "upload" {
			prompt = "将覆盖云端已选中的备份类别，未选中的类别会保留。"
		}
		u.confirm = &deletion{kind: "sync-confirm", prompt: prompt, run: run}
		u.notify()
	default:
		run()
	}
}

func (u *UI) startCloudSync(id, action, pass, secret string) {
	if u.syncBusy || u.busy {
		return
	}
	u.syncBusy = true
	u.syncAction, u.syncTarget = action, id
	var testTarget cloudbackup.Target
	if action == "test" {
		for _, target := range u.syncPrefs.Targets {
			if target.ID == id {
				testTarget = target
				break
			}
		}
		if u.syncTests == nil {
			u.syncTests = make(map[string]syncProbe)
		}
		delete(u.syncTests, id)
	} else {
		u.syncStatus = "正在同步…"
	}
	if u.page == "settings" && u.detail == "backups" {
		u.render()
	}
	revision := u.version.Load()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		go func() {
			select {
			case <-u.done:
				cancel()
			case <-ctx.Done():
			}
		}()
		err := u.backend.RunBackupSync(ctx, id, action, pass, secret)
		var state func()
		if err == nil && (action == "restore" || action == "sync" || action == "auto") {
			next := u.backend.GetState()
			state = func() {
				if u.version.Load() == revision {
					before := u.state.Config
					u.state = next
					if u.page == "home" && (!reflect.DeepEqual(before.Nodes, next.Config.Nodes) ||
						!reflect.DeepEqual(before.Subscriptions, next.Config.Subscriptions)) {
						u.nodesDirty = true
					} else if u.page != "home" && u.editor == "" && !reflect.DeepEqual(before, next.Config) {
						u.render()
					}
				}
			}
		}
		u.post(update{background: true, apply: func() {
			u.syncBusy = false
			if action == "test" {
				status := "连接成功"
				if err != nil {
					status = fmt.Sprintf("连接失败：%s", err)
				}
				u.syncTests[id] = syncProbe{testTarget, status, err != nil}
			} else {
				u.syncStatus = "同步完成"
				if err != nil {
					u.syncStatus = fmt.Sprintf("同步失败：%s", err)
					if action != "auto" {
						u.err = u.syncStatus
					}
				}
			}
			if state != nil {
				state()
			}
			u.reloadSyncPreferences()
		}})
	}()
}

func (u *UI) tickCloudSync(now time.Time) {
	p := u.syncPrefs
	if !p.Auto || p.ActiveID == "" || now.Before(u.nextCloudSync) || u.syncBusy || u.busy {
		return
	}
	u.nextCloudSync = now.Add(5 * time.Minute)
	u.startCloudSync(p.ActiveID, "auto", "", "")
}

func (u *UI) runCloudSync() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	u.post(update{background: true, apply: func() { u.tickCloudSync(time.Now()) }})
	for {
		select {
		case <-u.done:
			return
		case now := <-ticker.C:
			u.post(update{background: true, apply: func() { u.tickCloudSync(now) }})
		}
	}
}

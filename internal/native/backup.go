package native

import (
	"context"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/desktop"
)

func (u *UI) openBackups() { u.openDetail("backups") }

func (v *nativeView) backupsPage() {
	u := v.ui
	back := v.button("设置", "backup-back icon-back", false, false, u.back)
	back.setTooltip("返回设置")
	title := v.label("备份和同步", "")
	title.pointer.Bold().FontSize(20)
	header := v.box("", true, 16, false, back, title)
	header.pointer.FillWidth()
	v.pack(v.body, header)

	export := v.backupIconButton("export", "导出加密备份", u.syncBusy,
		func() { u.backupPassword("export", "", "") })
	restore := v.backupIconButton("restore-backup", "恢复备份", u.syncBusy, u.pickBackup)
	text := v.label("加密备份文件", "")
	text.setExpand(true)
	local := v.box("", true, 10, false, v.backupIcon("save"), text, export, restore)
	local.pointer.Height(52).Padding(0, 18).FillWidth()
	v.backupSection("本地备份", v.backupCard(local))
	v.cloudBackupPage()
}

func (v *nativeView) backupIcon(name string) *widget {
	return v.create("icon", props{text: name, classes: "backup-glyph"})
}

func (v *nativeView) backupIconButton(icon, label string, disabled bool, action func()) *widget {
	return v.button(label, "backup-icon icon-only icon-"+icon, false, disabled, action)
}

func (v *nativeView) backupCard(rows ...*widget) *widget {
	card := v.create("backup-card", props{})
	for i, row := range rows {
		if i > 0 {
			separator := v.create("separator", props{})
			separator.pointer.FillWidth()
			v.pack(card, separator)
		}
		v.pack(card, row)
	}
	return card
}

func (v *nativeView) backupSection(title string, content *widget, actions ...*widget) {
	heading := v.label(title, "")
	heading.pointer.Bold()
	if len(actions) > 0 {
		heading.setExpand(true)
		heading = v.box("", true, 4, false, append([]*widget{heading}, actions...)...)
		heading.pointer.FillWidth()
	}
	section := v.box("", false, 10, false, heading, content)
	section.pointer.FillWidth()
	v.pack(v.body, section)
}

func (v *nativeView) backupSecretField(key, title, placeholder string, reveal func()) *widget {
	field := v.input(key, placeholder, false, true, false)
	field.setFieldTitle(title)
	field.setExpand(true)
	var eye *widget
	show := false
	eye = v.backupIconButton("eye", "显示密码", false, func() {
		show = !show
		field.pointer.Password(!show)
		icon, label := "eye", "显示密码"
		if show {
			icon, label = "eye-off", "隐藏密码"
		}
		eye.setClasses("button backup-icon icon-only icon-" + icon)
		eye.setText(label)
		eye.pointer.Children(backupGlyph(icon))
		if show && reveal != nil {
			reveal()
		}
	})
	return v.backupInputGroup(field, eye)
}

func (v *nativeView) backupInputGroup(field, action *widget) *widget {
	group := v.box("", true, 0, false)
	group.pointer = ui.InputGroup(field.pointer, nil, action.pointer).FillWidth()
	group.content = group.pointer
	field.parent, action.parent = group, group
	return group
}

func (v *nativeView) showBackupDialog(p *popup) {
	service := p.kind == "sync-target"
	body := v.box("", false, 10, service)
	body.pointer.FillWidth()
	ctx, cancel := context.WithCancel(context.Background())
	if service {
		v.syncTargetFields(ctx, body)
	} else {
		v.backupPasswordFields(body)
	}
	panel := v.create("box", props{})
	panel.pointer = ui.Dialog(v.translate(p.title), body.pointer).Width(440)
	if service {
		panel.pointer.Width(590).Height(632)
	}
	panel.content, body.parent = panel.pointer, panel
	v.popupRoot = panel
	v.doc.ShowDialogWithDismiss(panel.pointer, func() {
		cancel()
		u := v.ui
		if u.popup == p {
			u.clearBackupSecrets()
			u.popup = p.previous
			u.err = ""
			u.notify()
		}
	})
}

func (v *nativeView) settingsSection(title string, content *widget, actions ...*widget) {
	heading := v.label(title, "node-name")
	heading.pointer.Bold()
	if len(actions) != 0 {
		heading = v.box("", true, 4, false, append([]*widget{heading, v.spacer()}, actions...)...)
	}
	v.pack(v.body, v.box("", false, 10, false, heading, content))
}

func (u *UI) pickBackup() {
	u.pickFile("恢复备份", "*", func(path string) {
		if desktop.IsEncryptedBackup(path) {
			u.backupPassword("import", "", path)
			return
		}
		if path != "" {
			u.confirm = &deletion{kind: "backup-restore", prompt: "导入将替换全部设置，是否继续？", run: func() {
				u.submit(func() error { return u.backend.ImportBackup(path) }, u.render)
			}}
			u.notify()
		}
	})
}

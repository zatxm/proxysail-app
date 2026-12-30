package native

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/profile"
)

const downloadingUpdate = "正在下载并校验安装包"
const installingUpdate = "正在安装更新"

func (v *nativeView) appUpdateSection() {
	u := v.ui
	timing := fmt.Sprintf("开启时和每次启动时检查，运行期间每%d小时检查一次。确认更新后自动下载、安装并重启。", appUpdateCheckHours)
	if v.mobile {
		timing = fmt.Sprintf("开启时和每次启动时检查，运行期间每%d小时检查一次。", appUpdateCheckHours)
	}
	auto := v.settingToggle("自动更新", func() bool { return u.state.Config.Settings.AutoCheckUpdates }, func(on bool) {
		u.changeSettingsThen(func(s *profile.Settings) { s.AutoCheckUpdates = on }, func() {
			if on {
				u.nextAppCheck = time.Time{}
				u.checkAppUpdate(true)
			}
		})
	})
	auto.setTooltip(timing)
	hint := v.label(timing, "help wrap")
	hint.pointer.FontSize(13)
	hint.update = func() { hint.setVisible(u.state.Config.Settings.AutoCheckUpdates) }
	hint.update()
	autoInfo := v.box("", false, 4, true, v.label("自动更新", ""), hint)
	autoRow := v.box("", true, 12, false, v.backupIcon("refresh"), autoInfo, auto)
	autoRow.pointer.Padding(8, 18).MinHeight(52).FillWidth()
	proxy := v.settingToggle("代理", func() bool { return u.state.Config.Settings.UpdateViaProxy }, func(on bool) {
		u.changeSettings(func(s *profile.Settings) { s.UpdateViaProxy = on })
	})
	label := v.label("代理", "")
	label.setExpand(true)
	proxyRow := v.box("", true, 12, false, v.backupIcon("port"), label, proxy)
	proxyRow.pointer.Padding(8, 18).MinHeight(52).FillWidth()

	check := v.backupIconButton("refresh", "检查更新", false, func() { u.checkAppUpdate(false) })
	v.updateCheck = check
	restart := v.button("重启", "backup-dialog-action no-icon", false, false, u.restartAfterUpdate)
	status := v.label("", "help wrap error")
	status.pointer.FontSize(13)
	status.setExpand(true)
	folder := v.backupIconButton("folder", "打开下载文件夹", false, func() {
		u.openUpdateFolder(u.failedUpdateDir)
	})
	feedback := v.box("", true, 8, false, status, folder)
	feedback.pointer.FillWidth()
	check.update = func() {
		tip := "检查更新"
		if u.updatingApp {
			tip = u.updatePhaseText()
		}
		if check.tooltip != tip {
			check.setTooltip(tip)
		}
		check.setVisible(!u.updateInstalled)
		restart.setVisible(u.updateInstalled)
		status.setText(u.appUpdateStatus)
		folder.setVisible(u.failedUpdateDir != "")
		feedback.setVisible(u.appUpdateStatus != "" && !u.checkingUpdate && !u.updatingApp)
	}
	check.update()
	current := v.label("当前版本", "help")
	current.pointer.FontSize(13)
	version := v.dataLabel(appmeta.Version, "inline-text")
	version.pointer.Bold()
	versionInfo := v.box("", false, 4, true, current, version, feedback)
	versionRow := v.box("", true, 10, false, v.backupIcon("info"), versionInfo, check, restart)
	versionRow.pointer.Padding(12, 18).FillWidth()
	v.backupSection("应用更新", v.backupCard(autoRow, proxyRow, versionRow))
}

func (v *nativeView) showUpdateDialog(p *popup) {
	u := v.ui
	message := func(text string) *widget {
		w := v.label(text, "")
		w.pointer = ui.WrappedText(w.displayText()).FillWidth()
		w.content = w.pointer
		return w
	}

	var body *widget
	var buttons []*widget
	width := float32(420)
	switch p.kind {
	case "app-update":
		width = 550
		version := v.dataLabel(appmeta.Version+" → "+strings.TrimPrefix(p.release.Tag, "v"), "")
		version.pointer.Bold()
		body = v.box("", false, 10, false, version)
		unavailable := v.mobile && p.release.Asset.Name == ""
		action := "更新"
		if u.canInstallAppRelease(p.release) {
			help := v.box("", false, 4, false,
				message("确认后将自动下载并安装。系统可能要求授权。"),
				message("更新会断开当前连接，安装成功后自动重启。"))
			help.pointer.FillWidth()
			v.pack(body, help)
		} else if unavailable {
			warning := message("适用于此设备的安装包暂不可下载，请稍后重试。")
			warning.setClasses("error")
			v.pack(body, warning)
			action = "查看版本说明"
		} else if v.mobile && strings.HasSuffix(p.release.Asset.Name, ".ipa") {
			v.pack(body, message("确认后下载并校验已签名的IPA。请按原安装方式完成更新。"))
		} else if v.mobile {
			v.pack(body, message("确认后将自动下载、校验并安装更新。请按系统提示授权或确认安装。"))
		}
		if p.release.Page != "" && !unavailable {
			buttons = append(buttons, v.backupIconButton("file-link", "查看版本说明", false, func() {
				u.openExternal(p.release.Page)
			}))
		}
		buttons = append(buttons,
			v.button("稍后", "backup-dialog-action no-icon", false, false, u.closePopup),
			v.button(action, "backup-dialog-action primary no-icon", false, false, func() {
				u.installAppRelease(p.release)
			}))
	default:
		body = message(p.link)
		buttons = append(buttons, v.button("确定", "backup-dialog-action primary no-icon", false, false, u.closePopup))
	}
	body.pointer.FillWidth()
	panel := v.create("box", props{})
	actions := make([]*ui.Element, 0, len(buttons))
	for _, button := range buttons {
		button.parent = panel
		actions = append(actions, button.pointer)
	}
	panel.pointer = ui.Dialog(v.translate(p.title), body.pointer, actions...).Width(width)
	panel.content, body.parent = panel.pointer, panel
	v.popupRoot = panel
	v.doc.ShowDialogWithDismiss(panel.pointer, func() {
		if u.popup == p {
			u.closePopup()
		}
	})
}

type appUpdateProgress struct {
	layer, title, bar, percent, close *ui.Element
}

func (v *nativeView) buildUpdateProgress() *ui.Element {
	p := &v.updateProgress
	p.title = ui.Text("").FontSize(14).Bold()
	p.percent = ui.Text("").Muted().FontSize(12).MinWidth(30)
	p.bar = ui.Progress(0).Width(144).Height(5).Grow(1)
	p.close = ui.Box(backupGlyph("close")).Size(24, 24).Center().Radius(7).
		OnClick(func() {
			v.ui.updateProgressHidden = true
			v.refreshUpdateProgress()
		})
	header := ui.Row(p.title, p.close).Justify(ui.SpaceBetween).Gap(10).FillWidth()
	track := ui.Row(p.bar, p.percent).Gap(8).FillWidth()
	p.layer = ui.Box(ui.Card(header, track).Padding(8, 12).Radius(9).Gap(5)).
		Padding(0, 14, 14, 0).Hidden(true)
	return p.layer
}

func (v *nativeView) refreshUpdateProgress() {
	u, p := v.ui, &v.updateProgress
	shown := u.updatingApp && !u.updateProgressHidden
	p.layer.Hidden(!shown)
	if shown {
		title := v.translate(u.updatePhaseText())
		if p.title.Text() != title {
			p.title.SetText(title)
			p.bar.Label(title)
			p.close.Label(v.translate("关闭弹窗"))
		}
		p.bar.SetValue(float64(u.updatePercent) / 100)
		p.percent.SetText(strconv.Itoa(u.updatePercent) + "%")
	}
}

type appUpdateNotice struct {
	layer, text *ui.Element
	cancel      func()
}

func (v *nativeView) buildUpdateNotice() *ui.Element {
	n := &v.updateNotice
	n.text = ui.WrappedText("").FontSize(13)
	card := ui.Card(n.text).Padding(8, 12).MaxWidth(440).Radius(8)
	n.layer = ui.Box(card).Padding(0, 14, 14, 0).Hidden(true)
	return n.layer
}

func (v *nativeView) showUpdateNotice(message string) {
	n := &v.updateNotice
	if n.cancel != nil {
		n.cancel()
	}
	text := v.translate(message)
	n.text.TextColor(proxysailTheme(v.theme).Danger).Padding(0, min(16, float32(utf8.RuneCountInString(text)+2)), 0, 0).SetText(text)
	n.layer.Hidden(false)
	if v.window != nil {
		n.cancel = v.window.After(4*time.Second, func() {
			n.cancel = nil
			n.layer.Hidden(true)
		})
	}
}

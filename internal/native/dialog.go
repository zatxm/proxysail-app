package native

import (
	"runtime"
	"slices"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/routing"
	"github.com/zatxm/proxysail-app/internal/ruledata"
	"github.com/zatxm/proxysail-app/internal/traffic"
)

type popup struct {
	networkLog                             *traffic.Entry
	routingRule                            routing.Rule
	kind, title, link, bitmap, qrError     string
	messageClass, importIssues             string
	deletion                               *deletion
	previous                               *popup
	release                                desktop.AppRelease
	backupAction, backupTarget, backupPath string
}

// Fego owns the active panel. Suspended panels keep their inputs, scroll
// positions and service contexts until the user actually dismisses them.
type popupLayer struct {
	popupShown            *popup
	popupRoot, popupError *widget
	cancel                func()
	parent                *popupLayer
}

func (v *nativeView) switchPopup(next *popup) {
	if v.parent != nil {
		v.modalBackdrop.Children().Hidden(true)
	}
	for v.popupRoot != nil && v.popupShown != next {
		if next != nil && next.previous == v.popupShown {
			parent := v.popupLayer
			v.popupLayer = popupLayer{parent: &parent}
			break
		}
		if v.cancel != nil {
			v.cancel()
		}
		v.forgetChildren(v.popupRoot)
		delete(v.widgets, v.popupRoot.id)
		if v.parent == nil {
			v.popupLayer = popupLayer{}
			break
		}
		v.popupLayer = *v.parent
	}
	v.popupShown = next
}

func (v *nativeView) presentPopup() {
	p := v.popupShown
	panel := v.popupRoot.pointer
	if theme := proxysailTheme(v.theme); darkColor(theme.Background) {
		panel.Background(theme.Raised)
	}
	v.doc.ShowDialogWithDismiss(panel, func() {
		// Replacing a panel with a child also triggers Fego's dismiss hook.
		if v.ui.popup == p && v.popupShown == p {
			v.ui.dismissPopup()
		}
	})
	if v.parent != nil {
		var parents []*ui.Element
		for layer := v.parent; layer != nil; layer = layer.parent {
			parents = append(parents, layer.popupRoot.pointer)
		}
		slices.Reverse(parents)
		v.modalBackdrop.Children(parents...).Hidden(false)
	}
}

func (u *UI) share(kind, id, name string) {
	var link string
	u.submit(func() error { var err error; link, err = u.backend.ShareLink(kind, id); return err }, func() {
		p := &popup{kind: "share", title: name, link: link}
		code, err := qrcode.New(link, qrcode.Low)
		if err != nil {
			p.qrError = "链接超出单个二维码容量，请复制链接。"
		} else {
			var b strings.Builder
			for _, row := range code.Bitmap() {
				for _, dark := range row {
					if dark {
						b.WriteByte('1')
					} else {
						b.WriteByte('0')
					}
				}
				b.WriteByte('\n')
			}
			p.bitmap = b.String()
		}
		u.popup = p
	})
}
func (u *UI) closePopup() {
	if !u.busy {
		u.dismissPopup()
	}
}

func (u *UI) dismissPopup() {
	if p := u.popup; p != nil {
		switch p.kind {
		case "confirm":
			u.confirm = nil
		case "sync-target", "backup-password":
			u.clearBackupSecrets()
		}
		u.popup = p.previous
	}
	u.err = ""
	u.notify()
}

const showAboutMemory = runtime.GOOS != "windows"

// memoryTooltip names the metric shown in the About dialog.
var memoryTooltip = func() string {
	if runtime.GOOS == "android" {
		return "应用实际占用内存（PSS），与系统设置中的应用内存一致"
	}
	return "所有进程RSS合计"
}()

// Wrap even paths without spaces, preserving all original characters.
func wrapDialogText(text string, columns int) string {
	var wrapped strings.Builder
	column := 0
	for _, r := range text {
		if r == '\n' {
			column = 0
			wrapped.WriteRune(r)
			continue
		}
		size := 1
		if r >= 0x2e80 || strings.ContainsRune("MW@%&", r) {
			size = 2
		}
		if column+size > columns {
			wrapped.WriteByte('\n')
			column = 0
		}
		wrapped.WriteRune(r)
		column += size
	}
	return wrapped.String()
}

func (u *UI) openConfirmation(d *deletion) {
	title := "确认"
	switch d.kind {
	case "node", "localnodes":
		title = "节点"
	case "file-rule", "rule":
		title = "规则"
	case "routing-group":
		title = "策略组"
	}
	parent := u.popup
	if parent != nil && parent.kind == "confirm" {
		parent = parent.previous
	}
	u.confirm = d
	u.popup = &popup{kind: "confirm", title: title, deletion: d, previous: parent}
}

func (v *nativeView) syncPopup() {
	u := v.ui
	if u.confirm != nil && (u.popup == nil || u.popup.kind == "confirm" && u.popup.deletion != u.confirm) {
		u.openConfirmation(u.confirm)
	}
	if u.confirm == nil && u.popup != nil && u.popup.kind == "confirm" {
		u.popup = u.popup.previous
	}
	if v.popupShown != u.popup {
		v.switchPopup(u.popup)
		u.memoryVisible.Store(showAboutMemory && u.popup != nil && u.popup.kind == "about")
		if u.popup == nil {
			v.doc.CloseDialog()
		} else if v.popupRoot != nil {
			v.presentPopup()
		} else {
			p := u.popup
			v.buildingPopup = true
			defer func() { v.buildingPopup = false }()
			if p.kind == "sync-target" || p.kind == "backup-password" {
				v.buildBackupDialog(p)
				v.presentPopup()
				return
			}
			switch p.kind {
			case "app-update", "update-check":
				v.buildUpdateDialog(p)
				v.presentPopup()
				return
			}
			title := "分享"
			if p.kind != "share" {
				title = p.title
			}
			close := v.button("关闭弹窗", "link icon-only icon-close dialog-dismiss", false, false, u.closePopup)
			header := v.box("", true, 12, false, v.label(title, "dialog-title"), v.spacer(), close)
			box := v.box("", false, 14, false)
			var footer *widget
			width, height := 600, 580
			if p.kind == "message" {
				width, height = 520, 0
				v.pack(box, v.dataLabel(v.translate(p.link), "node-name "+p.messageClass))
				if p.importIssues != "" {
					v.pack(box, v.dataLabel(v.translate(p.importIssues), "node-name error"))
				}
				footer = v.box("", true, 10, false, v.button("确认", "primary icon-check dialog-dismiss", false, false, u.closePopup))
				footer.pointer.Justify(ui.End)
			} else if p.kind == "confirm" {
				width, height = 500, 280
				d := p.deletion
				prompt := confirmText(d)
				if d.prompt != "" {
					prompt = d.prompt
				}
				prompt = v.translate(prompt)
				confirmClass := "primary icon-check"
				if d.kind != "backup-restore" {
					confirmClass = "danger icon-check"
				}
				v.pack(box, v.dataLabel(wrapDialogText(prompt, 54), "node-name"), v.spacer(), v.box("", true, 12, false, v.spacer(), v.button("取消", "secondary icon-close", false, false, u.closePopup), v.button("确认", confirmClass, false, false, func() {
					if d.run != nil {
						u.confirm = nil
						u.popup = nil
						d.run()
					} else {
						u.deleteConfirmed()
					}
				})))
				v.popupError = v.label("", "help error")
				v.popupError.setVisible(false)
				v.pack(box, v.popupError)
			} else if p.kind == "about" {
				width, height = 480, 0
				keyWidth := float32(110)
				if v.mobile {
					keyWidth = 92
				}
				row := func(label string, values ...*widget) {
					key := v.label(label, "field-label")
					key.pointer.Width(keyWidth)
					v.pack(box, v.box("", true, 10, false, append([]*widget{key}, values...)...))
				}
				row("名称", v.dataLabel(appmeta.Name, "node-name wrap"))
				row("版本号", v.dataLabel(appmeta.Version, "node-name inline-text"), v.spacer())
				row("Golang版本", v.dataLabel(runtime.Version(), "node-name wrap"))
				row(toolkitName+"版本", v.dataLabel(toolkitVersion(), "node-name wrap"))
				if showAboutMemory {
					u.status.Memory = u.backend.MemoryUsage()
					memory := v.dataLabel(formatBytes(u.status.Memory.RSS), "node-name wrap")
					memory.update = func() { memory.setText(formatBytes(u.status.Memory.RSS)) }
					memory.setTooltip(memoryTooltip)
					row("内存", memory)
				}
			} else if p.kind == "window-presets" {
				width, height = 460, 0
				v.windowPresetFields(box)
			} else if p.kind == "routing-group" {
				width, height = 560, 0
				v.routingGroupFields(box)
			} else if p.kind == "file-rule-editor" {
				width, height = 560, 0
				v.routingRuleFields(box)
			} else if p.kind == "speed-settings" || p.kind == "test-settings" {
				width, height = 620, 0
				v.connectivityEditor(box, p.kind == "speed-settings")
			} else if strings.HasPrefix(p.kind, "proxy-") {
				width, height = 620, 0
				if p.kind == "proxy-port" {
					width = 430
				}
				v.proxyFields(box, strings.TrimPrefix(p.kind, "proxy-"))
			} else if p.kind == "rule-update-settings" {
				width, height = 420, 0
				v.ruleUpdateEditor(box)
			} else if p.kind == "custom-rule-editor" {
				width, height = 560, 0
				v.customRuleEditor(box)
			} else if p.kind == "node-batch" {
				v.batchNodes(box)
			} else if p.kind == "network-settings" {
				width, height = 620, 0
				v.networkEditor(box)
			} else if p.kind == "tls-settings" {
				width, height = 620, 0
				v.tlsEditor(box)
			} else if p.kind == "tcp-settings" {
				width, height = 620, 0
				v.tcpEditor(box)
			} else if p.kind == "udp-settings" {
				width, height = 660, 0
				v.udpEditor(box)
			} else if p.kind == "network-log" {
				width, height = 700, 580
				v.networkLogDetail(box, p.networkLog)
			} else if p.kind == "dns-report" {
				width, height = 700, 620
				content := v.create("scroll", props{expand: true})
				v.pack(content, v.box("", false, 0, false, v.dataLabel(u.field("dns.report").Text(), "node-name wrap")))
				v.pack(box, content, v.box("", true, 8, false, v.spacer(), v.button("网页检测", "link icon-browser", false, false, func() { u.openExternal(dnsLeakURL) })))
			} else if p.kind == "dns-rule" {
				width, height = 520, 450
				targets := []option{{"direct", "直连DNS"}, {"proxy", "代理DNS"}, {"reject", "拒绝"}}
				targets = append(targets, option{"bootstrap", "引导DNS"})
				choice := func(label, key string, opts []option) *widget {
					return v.selectField(label, u.field(key).Text(), opts, func(value string) { u.field(key).SetText(value) })
				}
				v.pack(box, choice("类型", "dnsRuleType", []option{{"DOMAIN-SUFFIX", "域名后缀"}, {"DOMAIN", "完整域名"}, {"DOMAIN-KEYWORD", "域名关键词"}, {"DOMAIN-REGEX", "正则表达式"}, {"QUERY-TYPE", "查询类型"}}), v.field("dnsRuleValue", "匹配内容", "example.com", false), choice("解析器", "dnsRuleTarget", targets), v.spacer(), v.box("", true, 8, false, v.spacer(), v.button("添加", "primary icon-check", false, false, u.addDNSPolicy)))
				v.popupError = v.label("", "help error")
				v.popupError.setVisible(false)
				v.pack(box, v.popupError)
			} else {
				width, height = 500, 0
				name, code := profile.SplitNodeFlag(p.title)
				label := v.dataLabel(name, "node-name node-title wrap")
				if code != "" && ruledata.ValidRegion(code) {
					label = v.box("", true, 8, false, v.countryIcon(code), label)
				}
				v.pack(box, label)
				if p.bitmap != "" {
					qr := v.create("qr", props{})
					qr.raw = true
					qr.setText(p.bitmap)
					v.pack(box, v.box("", true, 0, false, v.spacer(), qr, v.spacer()))
				} else {
					v.pack(box, v.label(p.qrError, "help error"))
				}
				preview := p.link
				if link := []rune(preview); len(link) > 38 {
					preview = string(link[:37]) + "…"
				}
				link := v.box("share-link", true, 0, true, v.dataLabel(preview, "share-link-preview"))
				copied := v.label("", "help success")
				copyLink := v.button("复制链接", "primary icon-copy", false, false, func() {
					copyClipboard(p.link)
					copied.setText("已复制")
				})
				v.pack(box, v.box("", true, 8, false, v.label("链接地址", "field-label"), v.spacer(), copied),
					v.box("", true, 8, false, link, copyLink))
			}
			v.popupRoot = v.dialogPanel(header, box, footer)
			v.popupRoot.pointer.Width(float32(width)).MaxHeight(float32(height))
			v.presentPopup()
		}
	}
	if v.popupError != nil {
		v.popupError.setText(u.err)
		v.popupError.setVisible(u.err != "")
	}
}

// dialogPanel lays out a popup as a Fego dialog, a title row above a body, so
// Fego fits its text to narrow screens and scrolls a body that is too tall.
func (v *nativeView) dialogPanel(header, body, footer *widget) *widget {
	panel := v.create("box", props{classes: "dialog-surface"})
	// Fego scrolls the first child of an overflowing dialog body.
	body = v.box("", false, 0, false, body)
	panel.pointer = ui.Dialog("", ui.Box()).Children(header.pointer, body.pointer)
	panel.content = panel.pointer
	header.parent, body.parent = panel, panel
	panel.style()
	// Fego's dialog fitting subtracts the panel's right padding once for the
	// panel and again for its children, so the children carry it instead.
	panel.pointer.Padding(18, 0, 18, 18)
	header.pointer.Padding(0, 18, 0, 0)
	body.pointer.Padding(0, 18, 0, 0)
	if footer != nil {
		footer.pointer.Padding(0, 18, 0, 0)
		v.pack(panel, footer)
	}
	return panel
}

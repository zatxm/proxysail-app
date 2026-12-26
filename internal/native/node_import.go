package native

import (
	"path/filepath"
	"strings"
)

func (u *UI) importNodes() {
	u.field("content").SetText("")
	u.field("nodeImportMethod").SetText("manual")
	u.field("nodeImportPath").SetText("")
	u.field("nodeImportURL").SetText("")
	u.field("nodeImportUA").SetText("")
	u.field("nodeImportUA.custom").SetText("")
	u.field("nodeImportRules").SetText("false")
	u.field("nodeImportProxy").SetText("false")
	u.openEditor("import")
}

func (v *nativeView) nodeImportFields(box *widget) {
	u := v.ui
	const formats = "兼容ProxySail节点JSON、普通节点链接、Clash/ClashMeta、V2Ray/V2Fly、Shadowsocks、sing-box、Karing、Quantumult X和Loon订阅。"
	// Give the text wrapper a break between Chinese list items.
	hint := strings.ReplaceAll(v.translate(formats), "、", "、\u2009")
	v.pack(box, v.dataLabel(hint, "help wrap"))
	method := v.selectWidget(u.field("nodeImportMethod").Text(), []option{{"manual", "手动输入"}, {"subscription", "订阅"}, {"file", "导入文件"}}, false, func(value string) {
		u.field("nodeImportMethod").SetText(value)
		u.render()
	})
	v.inputs["nodeImportMethod"] = method
	scan := v.menuButton("扫描二维码", "scan", v.scanActions)
	if method.value == "file" {
		choose := v.filePickerButton("选择文件", func() {
			u.pickFile("导入节点", "*", v.importNodeFile)
		})
		v.pack(box, v.formRow("方式", method, choose, scan))
	} else {
		v.pack(box, v.formRow("方式", method, scan))
	}
	switch method.value {
	case "subscription":
		address := v.input("nodeImportURL", "https://…", false, false, false)
		v.pack(box, v.formRow("订阅地址", address), v.subscriptionAgent("nodeImportUA", "nodeImportURL"),
			v.formSwitch("nodeImportRules", "保留分流规则"))
		v.pack(box, v.formSwitch("nodeImportProxy", "通过当前代理下载订阅"))
	case "file":
		v.pack(box, v.label("支持节点配置文件和 PNG、JPEG 二维码图片。", "help wrap"))
		if path := u.field("nodeImportPath").Text(); path != "" {
			v.pack(box, v.dataLabel(path, "help"))
		}
	case "manual":
		content := v.input("content", "", true, false, false)
		content.pointer.Label(v.translate("导入节点"))
		v.pack(box, content)
	}
}

func (v *nativeView) importNodeFile(path string) {
	if path == "" {
		return
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jpg", ".jpeg", ".png":
		mobile := v.mobile
		v.ui.readScan(func() (string, error) { return decodeScanFile(path, mobile) })
	default:
		v.ui.field("nodeImportPath").SetText(path)
		v.ui.render()
	}
}

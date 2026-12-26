package native

import (
	"runtime"
	"strings"
)

func (v *nativeView) dnsQueryPage() {
	u := v.ui
	input := v.input("dnsHost", "example.com", false, false, false)
	input.setExpand(true)
	output := v.dataLabel(u.result, "wrap")
	results := v.create("scroll", props{classes: "scroll-gutter", expand: true})
	v.pack(results, v.box("panel", false, 12, false, v.label("查询结果", "field-label"), output))
	results.setVisible(u.result != "")
	results.update = func() {
		output.setText(u.result)
		results.setVisible(u.result != "")
	}
	query := func() {
		host := strings.TrimSpace(u.field("dnsHost").Text())
		u.result = ""
		if results.visible {
			results.scrollPosition(0)
			results.setVisible(false)
		}
		var result string
		u.savingSettings = true
		u.submit(func() error {
			var err error
			result, err = u.backend.DNSLookup(host)
			return err
		}, func() { u.result = result })
	}
	var cache *widget
	if runtime.GOOS != "ios" {
		view := v.button("查看持久缓存", "secondary no-icon", false, false, func() {
			u.savingSettings = true
			var data string
			u.submit(func() error { var err error; data, err = u.backend.SavedDNSCache(); return err }, func() {
				if data == "" {
					data = v.translate("暂无缓存")
				}
				u.result = data
			})
		})
		clear := v.button("清空持久缓存", "link icon-only icon-delete", false, false, func() {
			u.confirm = &deletion{kind: "dns-cache", prompt: "清空本地 DNS 缓存？", run: func() {
				u.savingSettings = true
				u.submit(u.backend.ClearDNSCache, func() { u.result = v.translate("暂无缓存") })
			}}
			u.notify()
		})
		cache = v.box("", true, 8, false, view, clear)
	}
	panel := v.box("panel", false, 18, false,

		v.box("", true, 12, false, v.label("域名", "field-label tight-label"), input, v.button("查询", "primary no-icon", false, false, query)),
		v.label("使用本机解析器诊断，只记录主动查询结果。", "help wrap"))
	if cache != nil {
		v.pack(panel, cache)
	}
	v.pack(v.body, panel,
		results)
}

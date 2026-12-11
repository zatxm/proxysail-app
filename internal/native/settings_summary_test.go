package native

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
)

func TestInlineValuesAtDisplayScale(t *testing.T) {
	v := &nativeView{ui: testUI(t), widgets: map[int]*widget{}}
	proxy := v.boundSetting("代理", func() string { return "127.0.0.1:65535" }, false, func() {})
	about := v.settingsRow("关于", "26.1205.123456", false, func() {})
	proxy.pointer.Children()
	about.pointer.Children()
	values := map[string]*ui.Element{
		"proxy address":        proxy.buttonValue,
		"settings version":     about.buttonValue,
		"about version":        v.dataLabel("26.1205.123456", "node-name inline-text").pointer,
		"application log time": v.dataLabel("2026-12-05 17:23:45.678", "help inline-text").pointer,
		"node count":           v.label("173 个", "help inline-text").pointer,
		"node delay":           v.label("14998ms", "help inline-text").pointer,
		"rule number":          v.label("19876", "help inline-text").pointer,
		"test concurrency":     v.dataLabel("20", "node-name inline-text").pointer,
		"page total":           phonePageTotal("/ 2000 · 79999条"),
	}
	for name, label := range values {
		t.Run(name, func(t *testing.T) {
			// The reference image widens only the clip, leaving the text in place.
			tester := ui.NewTester(ui.Row(label), 480, 64)
			defer tester.Close()
			for _, scale := range []float32{1, 1.25, 1.5, 1.75, 2, 2.25, 2.5} {
				label.Width(0)
				tester.Scale = scale
				tester.Send(fego.Event{Kind: fego.Resize})
				actual := tester.Snapshot()
				label.Width(224)
				if !bytes.Equal(actual.Pix, tester.Snapshot().Pix) {
					t.Errorf("text is clipped at display scale %g", scale)
				}
			}
		})
	}
}

func TestNativeWindowSettingsSummaryAndTextScroll(t *testing.T) {
	u := testUI(t)
	u.notify = requestIdle
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	u.navigate("settings")
	pump()
	u.openTCP()
	pump()
	if v.inputs["tcp.fingerprint"] != nil {
		t.Fatal("TCP summary contains inputs")
	}
	body := v.body
	u.editTCP()
	pump()
	v.inputs["tcp.fingerprint"].edit("Chrome150")
	v.inputs["tcp.maxRead"].edit("8192")
	if u.state.Config.Settings.TCP.DefaultFingerprint() == "Chrome150" {
		t.Fatal("TCP draft applied")
	}
	u.closePopup()
	pump()
	u.editTCP()
	pump()
	if v.inputs["tcp.fingerprint"].value == "Chrome150" {
		t.Fatal("cancel applied draft")
	}
	v.inputs["tcp.fingerprint"].edit("Chrome150")
	v.inputs["tcp.maxRead"].edit("8192")
	next := v.next
	u.saveTCP()
	waitJob(t, u)
	pump()
	if u.popup != nil || v.next != next || v.body != body || u.state.Config.Settings.TCP.ReadLimit() != 8192 || u.state.Config.Settings.TCP.DefaultFingerprint() != "Chrome150" {
		t.Fatal("TCP save rebuilt page or failed")
	}
	u.openPage("config")
	pump()
	readonly := u.state.Config.Files[0]
	readonly.Content = "[Rule]\n" + strings.Repeat("DOMAIN,example.com,DIRECT\n", 700) + "FINAL,DIRECT"
	u.editConfigFile(readonly)
	pump()
	text := v.inputs["fileContent"]
	original := text.nativeText()
	viewport := v.scroll.pointer.Bounds()
	header := v.header.pointer.Bounds()
	beforePosition := text.pointer.Bounds()
	v.tester.Send(fego.Event{Kind: fego.Scroll, X: beforePosition.X + 20, Y: beforePosition.Y + 10, DY: 200})
	pump()
	if v.scroll.scrollPosition(-1) < 1 || text.pointer.Bounds().Y >= beforePosition.Y || v.header.pointer.Bounds() != header {
		t.Fatal("long config must scroll with the page below a fixed toolbar", text.pointer.Bounds(), beforePosition)
	}
	v.scroll.scrollPosition(100_000)
	pump()
	if rect := text.pointer.Bounds(); rect.Y+rect.H > viewport.Y+viewport.H {
		t.Fatal("the end of the readonly config is clipped", rect, viewport)
	}
	text.edit("wrong")
	if text.nativeText() != original {
		t.Fatal("readonly buffer changed")
	}
	var content strings.Builder
	content.WriteString("[Rule]\n")
	for i := range 700 {
		fmt.Fprintf(&content, "DOMAIN,fixture%03d.test,DIRECT\n", i)
	}
	content.WriteString("FINAL,DIRECT")
	if err := u.backend.SaveConfigFile("", "long.conf", content.String()); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	for _, f := range u.state.Config.Files {
		if f.Name == "long.conf" {
			u.editConfigFile(f)
		}
	}
	pump()
	text = v.inputs["fileContent"]
	before := v.tester.Snapshot()
	text.scrollPosition(300)
	pump()
	if bytes.Equal(before.Pix, v.tester.Snapshot().Pix) || v.scroll.scrollPosition(-1) != 0 {
		t.Fatal("editable text must scroll internally")
	}
	text.edit("[Rule]\nFINAL,REJECT")
	if u.field("fileContent").Text() != text.nativeText() {
		t.Fatal("text buffer callback lost edits")
	}
}

package native

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestNativeWindowConnectivityAndFeedback(t *testing.T) {
	u := testUI(t)
	u.notify = requestIdle
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	u.navigate("settings")
	v.render()
	pump()
	u.openConnectivity()
	pump()
	if v.inputs["testTimeout"] != nil || v.inputs["speed.choice"] != nil {
		t.Fatal("connectivity summary contains editing controls")
	}
	var summary *widget
	for _, w := range v.widgets {
		if w.text == u.state.Config.Settings.SpeedTarget() && w.kind == "label" {
			summary = w
		}
	}
	if summary == nil {
		t.Fatal("applied URL missing")
	}
	u.editConnectivity(true)
	pump()
	choice := v.inputs["speed.choice"]
	choice.edit("custom")
	pump()
	v.inputs["speed.custom"].edit("https://example.com/speed")
	if u.state.Config.Settings.SpeedTarget() == "https://example.com/speed" {
		t.Fatal("draft applied")
	}
	initial := v.next
	u.saveConnectivity(true)
	waitJob(t, u)
	pump()
	if u.popup != nil || summary.text != "https://example.com/speed" || v.next != initial {
		t.Fatal("save rebuilt summary or left modal open")
	}
	if len(choice.options) != 5 || choice.options[4].value != "custom" {
		t.Fatal("custom URL appended to choices")
	}
	u.editConnectivity(false)
	pump()
	if v.inputs["testTimeout"].nativeText() != "5" || v.inputs["testConcurrency"].nativeText() != "20" {
		t.Fatal("defaults")
	}
	v.inputs["test.choice"].edit("custom")
	pump()
	if url := v.inputs["test.choice"].pointer.Bounds(); url.W == 0 {
		t.Fatal("missing URL selector")
	} else {
		for key, title := range map[string]string{"test.choice": "URL", "test.custom": "自定义URL", "testTimeout": "超时时长（秒）", "testConcurrency": "并发数量"} {
			input := v.inputs[key]
			r := input.pointer.Bounds()
			if input.fieldTitle != title || r.X != url.X || r.W != url.W {
				t.Fatalf("unaligned floating control %s: %q %v, want %q and width %v", key, input.fieldTitle, r, title, url.W)
			}

		}
	}
	v.inputs["test.custom"].edit("https://example.com/test")
	v.inputs["testTimeout"].edit("22")
	v.inputs["testConcurrency"].edit("7")
	u.saveConnectivity(false)
	waitJob(t, u)
	pump()
	s := u.backend.GetState().Config.Settings
	if s.TestURL != "https://example.com/test" || s.TestTimeout != 22 || s.TestConcurrency != 7 || s.TestMethod != "" || u.popup != nil {
		t.Fatal("latency save")
	}
	u.submit(func() error { return errors.New("failure fixture") }, nil)
	waitJob(t, u)
	pump()
	if u.popup == nil || u.popup.kind != "message" || u.popup.messageClass != "error" || u.popup.link != "failure fixture" {
		t.Fatal("failure modal")
	}
	u.closePopup()
	pump()
	if summary.text != "https://example.com/speed" {
		t.Fatal("feedback lost summary")
	}
	u.submit(func() error { return nil }, func() { u.back(); u.notice = "quiet navigation fixture" })
	waitJob(t, u)
	pump()
	if u.popup != nil || u.notice != "" {
		t.Fatal("navigation feedback")
	}
}

func TestNativeWindowLatencyUpdatesOnlyLabels(t *testing.T) {
	u := testUI(t)
	u.notify = requestIdle
	if _, err := u.backend.Import("ss://YWVzLTI1Ni1nY206cGFzcw@127.0.0.1:1#latency-fixture"); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	v.render()
	pump()
	id := u.state.Config.Nodes[0].ID
	list, search, label, next := v.nodeContainer, v.inputs["search"], v.delayLabels[id], v.next
	u.testVisibleNodes()
	waitJob(t, u)
	pump()
	if u.delays[id] != -1 || u.popup != nil || u.dirty || u.nodesDirty || v.next != next || v.nodeContainer != list || v.inputs["search"] != search || v.delayLabels[id] != label {
		t.Fatal("latency completion rebuilt controls or opened feedback")
	}
	u.openUDP()
	pump()
	if v.inputs["udp.ports"] != nil {
		t.Fatal("UDP summary contains inputs")
	}
	u.editUDP()
	pump()
	if u.field("udp.relay").Text() != "true" || u.field("udp.stun").Text() != "false" || u.field("udp.timeout").Text() != "30" || u.field("udp.ports").Text() != "" {
		t.Fatal("UDP defaults")
	}
	for _, w := range v.widgets {
		if w.text == "超时（秒）" {
			x, _, width, _ := w.bounds()
			inputX, _, _, _ := v.inputs["udp.timeout"].bounds()
			if inputX-x-width > 12 {
				t.Fatal("UDP timeout gap too large", inputX-x-width)
			}
		}
	}
	u.field("udp.ports").SetText("0")
	u.field("udp.stun").SetText("true")
	u.field("udp.timeout").SetText("12")
	next = v.next
	u.saveUDP()
	waitJob(t, u)
	pump()
	if u.backend.GetState().Config.Settings.UDP.Ports != "0" || !u.state.Config.Settings.UDP.BlockSTUN || v.next != next || u.popup != nil || v.inputs["udp.ports"] != nil {
		t.Fatal("UDP save rebuilt page or failed")
	}
	if err := u.backend.SaveConfigFile("", "switch.conf", "[Rule]\nFINAL,DIRECT"); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	u.openPage("config")
	pump()
	var row *widget
	var fileID string
	for _, f := range u.state.Config.Files {
		if f.Name == "switch.conf" {
			fileID = f.ID
		}
	}
	for _, w := range v.widgets {
		if w.text == "switch.conf" && hasClass(w.classes, "routing-file-row") {
			row = w
		}
	}
	if row == nil {
		t.Fatal("rule row missing")
	}
	next = v.next
	u.submit(func() error { return u.backend.ActivateConfigFile(fileID) }, nil)
	waitJob(t, u)
	pump()
	if v.next != next || !strings.Contains(row.classes, "node-selected") {
		t.Fatal("rule activation rebuilt the page")
	}

}

func TestNodeTestProgressWithoutInteraction(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		t.Run("mobile="+strconv.FormatBool(mobile), func(t *testing.T) {
			u := testUI(t)
			u.state.Config.Settings.Language = "zh"
			for i := range 509 {
				id := strconv.Itoa(i)
				u.state.Config.Nodes = append(u.state.Config.Nodes, profile.Node{ID: id, Name: id, Type: "vmess"})
			}
			v, err := newView(u)
			if err != nil {
				t.Fatal(err)
			}
			defer v.dispose()
			v.mobile, v.compact = mobile, mobile
			v.buildRoot()
			v.render()
			if mobile {
				v.tester.Width = 360
				v.tester.Send(fego.Event{Kind: fego.Resize})
			}
			v.mobileNodes.ScrollTo(380)
			v.tester.Step()
			first, _ := v.mobileNodes.Visible()
			row := v.mobileRows[first]
			id := v.nodeEntries[first].node.ID
			u.busy, u.testing = true, true
			u.testSource, u.testTotal = u.browser.source, 2
			u.testPending = map[string]bool{id: false, "second": false}
			u.delays[id] = 23
			check := func(label, count string) {
				t.Helper()
				v.flush()
				v.tester.Step()
				if v.mobileRows[first].row != row.row || v.homeList.total.text != count {
					t.Fatal("lost scroll position or test progress", v.homeList.total.text)
				}
				for _, w := range row.widgets {
					if w.kind == "label" && w.visible && w.pointer.Text() == label && w.pointer.Bounds().W > 0 {
						return
					}
				}
				t.Fatal("visible row did not display", label)
			}
			check("排队中", "0/2")
			u.testPending[id] = true
			check("测试中", "0/2")
			u.finishNodeTest(id, 0, errors.New("context deadline exceeded"), false)
			check("超时", "1/2")
			u.busy = false
			u.finishNodeTest(id, 0, errors.New("EOF"), false)
			v.flush()
			v.tester.Step()
			for _, w := range row.widgets {
				if w.icon == "unreachable" && w.visible && w.tooltip == "EOF" {
					w.activate()
				}
			}
			if u.popup == nil || u.popup.link != "EOF" {
				t.Fatal("non-timeout failure must show its reason on demand")
			}
			u.closePopup()
			u.finishNodeTest(id, 42, nil, false)
			check("42 ms", "1/2")
		})
	}
}

func TestNativeWindowConnectedNodeLatency(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err = http.ReadRequest(rw.Reader); err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		}
	}))
	defer proxy.Close()

	dir := t.TempDir()
	logger, logs, closeLogs := desktop.NewLogger(dir)
	t.Cleanup(func() { _ = closeLogs() })
	u := testUIWithLogger(t, dir, logger, logs)
	address, _ := url.Parse(proxy.URL)
	port, _ := strconv.Atoi(address.Port())
	node := profile.Node{Name: "Connected node", Type: "http", Server: address.Hostname(), Port: port}
	if err := u.backend.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	node = u.backend.GetState().Config.Nodes[0]
	if err := u.backend.SelectNode(node.ID); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	settings := u.state.Config.Settings
	settings.Port = listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	settings.Mode = "global"
	settings.TestURL = "http://probe.invalid/test?token=probe-test-secret"
	settings.TestTimeout = 2
	if err = u.backend.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	active = v
	defer func() { active = nil; v.dispose() }()
	v.render()
	pump()

	delay := v.delayLabels[node.ID]
	var offline, detail *widget
	for _, w := range v.widgets {
		if w.icon == "unreachable" {
			offline = w
		}
		if w.menu != nil && w.parent != nil && hasClass(w.parent.classes, "node-row") {
			detail = w
		}
	}
	if delay == nil || offline == nil || detail == nil {
		t.Fatal("missing node controls")
	}
	waitProbe := func() {
		t.Helper()
		waitJob(t, u)
		for deadline := time.Now().Add(3 * time.Second); u.connectedDelay == 0 && time.Now().Before(deadline); {
			pump()
			time.Sleep(time.Millisecond)
		}
		pump()
		if u.err != "" || u.popup != nil || !u.status.Connected || v.delayLabels[node.ID] != delay {
			t.Fatal("connectivity probe disturbed the connected page", u.err)
		}
	}
	u.connect()
	waitProbe()
	x, _, width, _ := delay.bounds()
	detailX, _, _, _ := detail.bounds()
	if u.connectedDelay <= 0 || !strings.HasSuffix(delay.text, "ms") || offline.visible || width == 0 || x+width > detailX {
		t.Fatal("connected delay should be visible to the left of the node actions", delay.text)
	}
	u.connectedDelay, u.connectedProbeError = -1, "previous failure"
	detail.choose(t, "延迟测试")
	waitProbe()
	if u.connectedDelay <= 0 || u.connectedProbeError != "" || offline.visible {
		t.Fatal("manual test did not replace the stale connected probe result")
	}
	u.connect()
	waitJob(t, u)
	pump()
	if u.connectedDelay != 0 || delay.text != "" || u.connectedProbeError != "" {
		t.Fatal("stale connected delay after disconnect")
	}

	unavailable := httptest.NewServer(http.NotFoundHandler())
	upstream := unavailable.Listener.Addr().(*net.TCPAddr)
	unavailable.Close()
	settings.Proxy.Upstream = profile.UpstreamProxy{
		Enabled: true, Type: "socks5", Server: upstream.IP.String(), Port: upstream.Port,
		Username: "upstream-user-fixture", Password: "upstream-password-fixture",
	}
	if err := u.backend.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	u.connect()
	waitProbe()
	x, _, width, _ = offline.bounds()
	if u.connectedDelay != -1 || !offline.visible || delay.visible || !strings.Contains(offline.tooltip, "前置代理 "+upstream.String()) || width == 0 || x+width > detailX {
		t.Fatal("unreachable warning should appear to the left of the node actions with a tooltip")
	}
	var failure string
	for _, entry := range logs.List() {
		if entry.Level == "warn" && strings.HasPrefix(entry.Message, "node connectivity test failed") {
			failure = entry.Message
		}
	}
	if !strings.Contains(failure, "dial tcp "+upstream.String()) || !strings.Contains(failure, "upstream="+upstream.String()) ||
		strings.Contains(failure, "probe-test-secret") || strings.Contains(failure, "upstream-password-fixture") || strings.Contains(failure, "upstream-user-fixture") {
		t.Fatalf("missing or unsafe connectivity log: %s", failure)
	}
	offline.click()
	pump()
	if u.popup == nil || u.popup.link != u.connectedProbeError {
		t.Fatal("clicking the error icon should show the probe failure")
	}
	u.closePopup()
	pump()
	detail.choose(t, "修改")
	pump()
	if u.editor != "node" || u.draft.ID != node.ID {
		t.Fatal("latency status changed the details action")
	}
}

func TestMobileConnectedNodeErrorOpensDetails(t *testing.T) {
	u := testUI(t)
	node := profile.Node{ID: "failed", Name: "Hysteria2 节点", Type: "hysteria2"}
	u.state.Config.Nodes = []profile.Node{node}
	u.state.Config.Selected = node.ID
	u.status.Connected, u.status.ActiveNode = true, node.ID
	u.connectedProbeID, u.connectedDelay = node.ID, -1
	u.connectedProbeError = "dial tcp 127.0.0.1:3067: connect: connection refused\n前置代理 " + strings.Repeat("proxy-host-", 12) + ".example:3067"
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.mobile, v.compact = true, true
	v.buildRoot()
	v.render()
	v.tester.Width, v.tester.Height = 320, 590
	v.tester.Send(fego.Event{Kind: fego.Resize})
	for _, w := range v.widgets {
		if w.icon != "unreachable" {
			continue
		}
		button := w.pointer.Bounds()
		if !w.visible || button.W < 44 || button.H < 44 {
			t.Fatalf("missing mobile tap target: %+v", button)
		}
		v.tester.Click(button.X+button.W/2, button.Y+button.H/2)
		v.flush()
		v.tester.Step()
		if u.popup == nil || u.popup.link != u.connectedProbeError || v.popupRoot == nil {
			t.Fatal("tapping the failure icon should show the error details")
		}
		panel := v.popupRoot.pointer.Bounds()
		if panel.X < 0 || panel.Y < 0 || panel.X+panel.W > 320 || panel.Y+panel.H > 590 {
			t.Fatalf("error dialog overflows the phone viewport: %+v", panel)
		}
		return
	}
	t.Fatal("missing error icon")
}

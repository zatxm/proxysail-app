package native

import (
	"strings"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/cloudbackup"
)

func TestMessageDialogDismissalAndScrolling(t *testing.T) {
	for _, screen := range []struct {
		name          string
		width, height int
		mobile        bool
	}{
		{"desktop", minWindowWidth, minWindowHeight, false},
		{"phone", 360, 640, true},
		{"phone-landscape", 640, 360, true},
	} {
		t.Run(screen.name, func(t *testing.T) {
			u := testUI(t)
			v, err := newView(u)
			if err != nil {
				t.Fatal(err)
			}
			v.mobile = screen.mobile
			v.tester = ui.NewDocumentTester(v.doc, screen.width, screen.height)
			t.Cleanup(v.dispose)
			v.render()

			find := func(text string) *widget { return popupWidget(t, v, text) }
			click := func(w *widget) {
				r := w.pointer.Bounds()
				v.tester.Click(r.X+r.W/2, r.Y+r.H/2)
			}
			scroll := func(w *widget) {
				r := w.pointer.Bounds()
				v.tester.Send(fego.Event{Kind: fego.Scroll, X: r.X + 1, Y: r.Y + 1, DY: 140})
			}

			const note = "当前没有可用的更新。"
			background := v.tester.Snapshot().RGBAAt(2, 2)
			about := &popup{kind: "about", title: "关于"}
			u.popup = about
			v.flush()
			v.tester.Step()
			parent := v.popupRoot
			bounds := parent.pointer.Bounds()
			shade := v.tester.Snapshot().RGBAAt(2, 2)
			u.notice = note
			v.flush()
			v.tester.Step()
			message := find(note)
			if shade == background || v.tester.Snapshot().RGBAAt(2, 2) != shade {
				t.Fatal("nested dialogs must share one backdrop")
			}
			if v.parent == nil || v.parent.popupRoot != parent || parent.pointer.Bounds() != bounds {
				t.Fatal("parent dialog moved or was discarded")
			}
			before := message.pointer.Bounds()
			scroll(message)
			if message.pointer.Bounds() != before {
				t.Fatal("single-line message should not scroll")
			}
			click(find("确认"))
			if u.popup != about || v.popupRoot != parent || v.parent != nil {
				t.Fatal("confirm must dismiss the message and return to About")
			}
			if got := v.tester.Snapshot().RGBAAt(2, 2); got != shade {
				t.Fatal("backdrop changed when returning to About", got, shade)
			}

			longNote := strings.Repeat("这是一条需要滚动查看的诊断信息。\n", 80)
			u.notice = longNote
			v.flush()
			v.tester.Step()
			close := find("关闭弹窗")
			confirm := find("确认")
			closeBounds, confirmBounds := close.pointer.Bounds(), confirm.pointer.Bounds()
			message = find(longNote)
			before = message.pointer.Bounds()
			scroll(message)
			if message.pointer.Bounds().Y >= before.Y {
				t.Fatal("a message taller than the viewport must scroll")
			}
			if close.pointer.Bounds() != closeBounds || confirm.pointer.Bounds() != confirmBounds {
				t.Fatal("scrolling must keep the close and confirm buttons in place")
			}
			click(close)
			if u.popup != about {
				t.Fatal("close must dismiss the message and return to About")
			}
			click(find("关闭弹窗"))
			if u.popup != nil || v.doc.OverlayOpen() {
				t.Fatal("close must dismiss the About dialog")
			}
			if got := v.tester.Snapshot().RGBAAt(2, 2); got != background {
				t.Fatal("backdrop remained after closing About", got, background)
			}
		})
	}
}

func popupWidget(t *testing.T, v *nativeView, text string) *widget {
	t.Helper()
	for _, w := range v.widgets {
		if w.text != text {
			continue
		}
		for p := w.parent; p != nil; p = p.parent {
			if p == v.popupRoot {
				return w
			}
		}
	}
	t.Fatalf("missing active dialog control %q", text)
	return nil
}

func TestNestedPopupPreservesDraft(t *testing.T) {
	u := testUI(t)
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.mobile = true
	v.tester = ui.NewDocumentTester(v.doc, 360, 640)
	u.navigate("settings")
	u.openBackups()
	v.render()
	u.editSyncTarget(cloudbackup.Target{Kind: "SSH"})
	v.flush()
	v.tester.Step()
	parent := v.popupRoot
	field := v.inputs["sync.password"]
	field.edit("draft-only")
	for p := field.parent; p != nil; p = p.parent {
		if p.kind == "scroll" {
			p.scrollPosition(1000)
			break
		}
	}
	v.tester.Step()
	before := field.pointer.Bounds()
	for _, msg := range []string{"操作失败", "连接失败"} {
		u.err = msg
		v.flush()
		v.tester.Step()
		if v.parent == nil || v.parent.popupRoot != parent || v.parent.parent != nil {
			t.Fatal("successive errors must not stack duplicate parent dialogs")
		}
	}
	v.mobileBack()
	v.tester.Step()
	if v.popupRoot != parent || v.inputs["sync.password"] != field || field.nativeText() != "draft-only" || field.pointer.Bounds() != before {
		t.Fatal("sync editor lost its draft or scroll position", before, field.pointer.Bounds())
	}
	v.doc.CloseDialog()
	v.flush()
	if u.popup != nil || u.field("sync.password").Text() != "" || v.popupRoot != nil {
		t.Fatal("dismissed sync editor retained credentials or dialog state")
	}

	u.backupPassword("import", "", "fixture.psbak")
	v.flush()
	parent = v.popupRoot
	v.inputs["backup.password"].edit("draft-only")
	popupWidget(t, v, "继续").click()
	if v.parent == nil || v.parent.popupRoot != parent || u.confirm == nil {
		t.Fatal("restore confirmation replaced the password dialog")
	}
	popupWidget(t, v, "取消").click()
	if u.confirm != nil || v.popupRoot != parent || v.inputs["backup.password"].nativeText() != "draft-only" {
		t.Fatal("restore cancellation discarded the form")
	}
	v.mobileBack()
	if u.field("backup.password").Text() != "" || v.doc.OverlayOpen() {
		t.Fatal("password or backdrop remained after Back")
	}
}

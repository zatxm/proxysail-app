package native

import (
	"strings"
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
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

			find := func(text string) *widget {
				t.Helper()
				for _, w := range v.widgets {
					if w.text == text {
						return w
					}
				}
				t.Fatalf("missing dialog control %q", text)
				return nil
			}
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
			u.notice = note
			v.flush()
			v.tester.Step()
			message := find(note)
			shade := v.tester.Snapshot().RGBAAt(2, 2)
			if shade == background {
				t.Fatal("dialog opened without a backdrop")
			}
			before := message.pointer.Bounds()
			scroll(message)
			if message.pointer.Bounds() != before {
				t.Fatal("single-line message should not scroll")
			}
			click(find("确认"))
			if u.popup != about {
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

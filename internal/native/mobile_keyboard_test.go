package native

import (
	"testing"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestPhoneKeyboardRevealsInput(t *testing.T) {
	for _, key := range []string{"name", "content", "subURL", "dns.filter", "proxy.password", "backup.confirm", "sync.password"} {
		t.Run(key, func(t *testing.T) {
			u := testUI(t)
			v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: true, compact: true}
			u.view = v
			v.buildRoot()
			v.tester = &ui.Tester{Document: v.doc, Width: 768, Height: 1200, Scale: 2}
			defer v.dispose()
			view := display{v}.Mount(v.tester)
			resize := func(height int) {
				v.tester.Height = height * 2
				view.Event(fego.Event{Kind: fego.Resize, Width: v.tester.Width, Height: v.tester.Height, Scale: 2})
				v.tester.Step()
			}
			v.render()
			resize(600)
			switch key {
			case "dns.filter":
				u.openDNS()
			case "content":
				u.importNodes()
			case "name", "subURL":
				u.editSubscription(profile.Subscription{ID: "sub", Name: "Example"})
			case "proxy.password":
				p := &u.state.Config.Settings.Proxy
				p.MobileListener, p.AllowLAN, p.Authentication = true, true, true
				u.editProxy("sharing")
			case "backup.confirm":
				u.backupPassword("export", "", "")
			case "sync.password":
				u.editSyncTarget(cloudbackup.Target{Kind: "SSH"})
			}
			v.flush()
			v.tester.Step()
			input := v.inputs[key]
			if input == nil {
				t.Fatal("missing input")
			}
			for p := input.parent; p != nil; p = p.parent {
				if p.kind == "scroll" && key != "subURL" {
					p.scrollPosition(10000)
					break
				}
			}
			input.focus()
			if !input.pointer.ContainsFocus() {
				t.Fatal("input did not get focus", input.pointer.Bounds())
			}
			for _, height := range []int{380, 320, 280, 250, 600} {
				resize(height)
				r := input.pointer.Bounds()
				for p := input.parent; p != nil; p = p.parent {
					b := p.pointer.Bounds()
					if (p.kind == "scroll" || p.parent == v.popupRoot && v.popupRoot != nil) && (r.Y < b.Y-1 || r.Y+r.H > b.Y+b.H+1) {
						t.Errorf("input %v outside %v", r, b)
					}
				}
				if r.Y < 0 || r.Y+r.H > float32(height) || !input.pointer.ContainsFocus() {
					t.Errorf("input %v hidden after resize to %d", r, height)
				}
			}
		})
	}
}

func TestEditorToolbar(t *testing.T) {
	for _, mobile := range []bool{false, true} {
		u := testUI(t)
		v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}, mobile: mobile, compact: mobile}
		u.view = v
		v.buildRoot()
		defer v.dispose()
		width := 1160
		if mobile {
			width = 320
		}
		v.tester = &ui.Tester{Document: v.doc, Width: width, Height: 640, Scale: 1}
		display{v}.Mount(v.tester).Event(fego.Event{Kind: fego.Resize, Width: width, Height: 640, Scale: 1})
		for _, lang := range []string{"zh", "en"} {
			u.state.Config.Settings.Language = lang
			v.render()
			v.tester.Step()
			mode := v.routing.pointer.Bounds()
			if v.routing.fieldTitle != "" || mode.W > 110 || mode.X+mode.W > float32(width-86) {
				t.Fatal("proxy selector overlaps actions", lang, mode)
			}
		}
		u.editNode(profile.Node{Type: "subscribe"})
		v.flush()
		if v.deleteEditor.visible || !v.save.visible || v.save.buttonCaption != nil || v.save.icon != "check" {
			t.Fatal("incorrect new subscription actions")
		}
		u.editSubscription(profile.Subscription{ID: "sub", Name: "Example"})
		v.flush()
		v.tester.Step()
		remove := v.deleteEditor
		if !remove.visible || remove.buttonCaption != nil || remove.icon != "delete" || remove.iconColor != proxysailTheme(v.theme).Danger {
			t.Fatal("missing red delete icon")
		}
		trash, check := remove.activityIcon.Bounds(), v.save.activityIcon.Bounds()
		gap := check.X - trash.X - trash.W
		if gap < 12 || gap > 16 || trash.Y != check.Y || check.X+check.W > float32(width) {
			t.Fatal("subscription actions out of place", trash, check)
		}
		for _, action := range []*widget{remove, v.save} {
			button, icon := action.pointer.Bounds(), action.activityIcon.Bounds()
			if icon.X+icon.W/2 != button.X+button.W/2 {
				t.Fatal("icon off center in its button", icon, button)
			}
		}
		v.tester.Click(trash.X+trash.W/2, trash.Y+trash.H/2)
		if u.confirm == nil || u.confirm.kind != "subscription" || u.confirm.id != "sub" {
			t.Fatal("deletion must ask for confirmation for the current subscription")
		}
		u.closePopup()
		u.back()
		v.flush()
		if _, err := u.backend.Import("ss://YWVzLTI1Ni1nY206cGFzcw@127.0.0.1:8388#sample"); err != nil {
			t.Fatal(err)
		}
		u.state = u.backend.GetState()
		node := u.state.Config.Nodes[0]
		u.editNode(node)
		v.flush()
		v.inputs["name"].edit("draft")
		remove.click()
		if u.confirm == nil || u.confirm.kind != "node" || u.confirm.id != node.ID {
			t.Fatal("wrong node deletion target")
		}
		u.closePopup()
		v.flush()
		if u.field("name").Text() != "draft" || len(u.backend.GetState().Config.Nodes) != 1 {
			t.Fatal("cancel lost the draft or deleted the node")
		}
		remove.click()
		u.deleteConfirmed()
		waitJob(t, u)
		v.flush()
		if u.editor != "" || u.popup != nil || len(u.state.Config.Nodes) != 0 || remove.visible {
			t.Fatal("confirmed deletion did not return to the list", u.err)
		}
	}
}

func TestFileToolbarDeletion(t *testing.T) {
	u := testUI(t)
	if err := u.backend.SaveConfigFile("", "sample.conf", "[Rule]\nFINAL,DIRECT"); err != nil {
		t.Fatal(err)
	}
	u.state = u.backend.GetState()
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	u.openPage("config")
	v.render()
	u.editConfigFile(u.state.Config.Files[0])
	v.flush()
	if v.deleteEditor.visible || v.save.visible {
		t.Fatal("default file must be read-only")
	}
	u.back()
	f := u.state.Config.Files[1]
	u.state.Config.ActiveFile = f.ID
	u.editConfigFile(f)
	v.flush()
	if v.deleteEditor.visible || !v.save.visible {
		t.Fatal("active file must only offer save")
	}
	u.state.Config.ActiveFile = "default"
	v.render()
	if !v.deleteEditor.visible {
		t.Fatal("missing delete for inactive file")
	}
	v.deleteEditor.click()
	if u.confirm == nil || u.confirm.kind != "file" || u.confirm.id != f.ID {
		t.Fatal("wrong configuration deletion target")
	}
	u.deleteConfirmed()
	waitJob(t, u)
	v.flush()
	if u.editor != "" || u.page != "config" || len(u.state.Config.Files) != 1 {
		t.Fatal("expected to return to the configuration list", u.err)
	}
}

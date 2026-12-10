package native

import "testing"

func TestMobileBackStepsOutBeforeBackground(t *testing.T) {
	u := testUI(t)
	u.notify = requestIdle
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	v.mobile = true
	active = v
	defer func() { active = nil; v.dispose() }()
	backgrounded := 0
	mobileBackground = func() { backgrounded++ }
	defer func() { mobileBackground = nil }()
	v.render()
	pump()

	homeMore(t, v).openMenu()
	if !v.doc.OverlayOpen() {
		t.Fatal("dropdown did not open")
	}
	v.mobileBack()
	if v.doc.OverlayOpen() || backgrounded != 0 {
		t.Fatal("Back must first close the dropdown")
	}
	u.navigate("settings")
	pump()
	u.openTCP()
	pump()
	u.editTCP()
	pump()
	v.mobileBack()
	if u.popup != nil || u.detail != "tcp-settings" {
		t.Fatal("Back must close the dialog and stay on the page")
	}
	v.mobileBack()
	if u.detail != "" || u.page != "settings" {
		t.Fatal("Back must return to the previous page")
	}
	v.mobileBack()
	if u.page != "home" || backgrounded != 0 {
		t.Fatal("Back must return home before leaving the app")
	}
	v.mobileBack()
	if u.page != "home" || backgrounded != 1 {
		t.Fatal("Back on the home screen must move the app to the background")
	}
}

func TestDNSLeakOpensWebWithoutCore(t *testing.T) {
	u := testUI(t)
	var opened []string
	mobileOpen = func(url string) error { opened = append(opened, url); return nil }
	defer func() { mobileOpen = nil }()
	u.diagnoseDNS()
	waitJob(t, u)
	if u.err != "" || u.popup != nil || len(opened) != 1 || opened[0] != dnsLeakURL {
		t.Fatalf("without a DNS core the web check must open directly: err=%q opened=%v", u.err, opened)
	}
}

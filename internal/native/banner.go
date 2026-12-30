package native

// Operation feedback is acknowledged explicitly. Progress stays nonblocking.
func (v *nativeView) dismissBanner(index int) {
	switch index {
	case 0:
		v.ui.err = ""
	case 1:
		v.ui.notice, v.ui.noticeClass = "", ""
		v.ui.testNotice = ""
	case 2:
		v.dismissedCoreError = v.ui.status.Error
	}
	v.ui.notify()
}
func (v *nativeView) refreshBanners() {
	u := v.ui
	for _, row := range v.bannerRows {
		row.setVisible(false)
	}
	for _, w := range []*widget{v.alert, v.notice, v.coreError} {
		w.setVisible(false)
	}
	if u.status.Error == "" {
		v.dismissedCoreError = ""
	}
	text, title, class := "", "提示", "error"
	if u.err != "" {
		text, title = u.err, "操作失败"
		u.err = ""
	} else if u.notice != "" {
		text, class = u.notice, u.noticeClass
		u.notice, u.noticeClass = "", ""
	} else if u.status.Error != "" && u.status.Error != v.dismissedCoreError {
		text, title = u.status.Error, "连接失败"
		v.dismissedCoreError = u.status.Error
	}
	if text != "" {
		if u.popup != nil && u.popup.kind == "message" && u.popup.title == title && u.popup.messageClass == class {
			next := *u.popup
			next.link += "\n" + text
			u.popup = &next
		} else {
			if u.popup != nil && v.popupShown != u.popup {
				v.syncPopup()
			}
			u.popup = &popup{kind: "message", title: title, link: text, messageClass: class, previous: u.popup}
		}
	}
}

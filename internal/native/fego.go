package native

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zatxm/fego/v26"
	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/i18n"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/resident"
	icons "github.com/zatxm/proxysail-app/packaging"
	"go.uber.org/zap"
)

var homeLogo, _ = png.Decode(bytes.NewReader(icons.WindowPNG))

type option struct{ value, label string }
type props struct {
	text, value, placeholder, classes              string
	horizontal, expand, disabled, secret, readOnly bool
	gap                                            int
}
type widget struct {
	pointer                     *ui.Element
	activityIcon                *ui.Element
	activityFramePending        bool
	buttonCaption               *ui.Element
	buttonValue                 *ui.Element
	icon                        string
	iconColor                   ui.Color
	content                     *ui.Element
	readonly                    bool
	id                          int
	kind, text, classes         string
	expand, visible, enabled    bool
	loading                     bool
	parent                      *widget
	event                       func(string, string)
	update                      func()
	view                        *nativeView
	raw                         bool
	placeholder, tooltip, value string
	fieldTitle                  string
	options                     []option
	menu                        func() []menuEntry
}

// menuEntry is one text action in a “更多” dropdown.
type menuEntry struct {
	label  string
	action func()
}
type control struct {
	widget           *widget
	config, disabled bool
}

type nativeView struct {
	popupLayer
	flowList                                            *widget
	lastWindow                                          windowState
	tray                                                *fego.Tray
	logger                                              *zap.Logger
	theme                                               string
	language                                            string
	window                                              *fego.Window
	compact, compactRouting, narrowHome, mobile         bool
	events                                              fego.View
	doc                                                 *ui.Document
	tester                                              *ui.Tester
	ui                                                  *UI
	widgets                                             map[int]*widget
	next                                                int
	shell, frame, scroll, main, body                    *widget
	editorScroll                                        *widget
	modalBackdrop                                       *ui.Element
	updateCheck                                         *widget
	updateProgress                                      appUpdateProgress
	updateNotice                                        appUpdateNotice
	bannerRows                                          [3]*widget
	dismissedCoreError                                  string
	title, alert, notice, coreError, back, header, save *widget
	deleteEditor                                        *widget
	nav                                                 map[string]*widget
	controls                                            []control
	inputs                                              map[string]*widget
	connection                                          *widget
	power                                               *widget
	routing                                             *widget
	download                                            *widget
	upload                                              *widget
	totalDown                                           *widget
	totalUp                                             *widget
	connections                                         *widget
	uptime                                              *widget
	nodeContainer, nodeScroll, nodeViewport             *widget
	homeList                                            *homeWidgets
	nodeEntries                                         []mobileNodeEntry
	mobileNodes                                         *ui.VirtualListView
	mobileRows                                          map[int]visibleNodeRow
	mobileVisible                                       [2]int
	buildingNode                                        *[]*widget
	delayLabels                                         map[string]*widget
	logContainer, logPager                              *widget
	logSignature                                        string
	renderedLogPage                                     logQuery
	syncControl                                         *widget
	// Fego wraps plain labels in dialogs itself; reflowing labels there would
	// be measured before the dialog fits its width.
	buildingPopup bool
}

var active *nativeView

// fegoApp is the application of the current UI run. Mobile hosts start a new
// run when Android recreates the activity after the previous one finished.
var fegoApp = fego.App

// mobileBackground moves the mobile app to the background instead of quitting
// when Back is pressed on the home screen.
var mobileBackground func()

func SetMobileBackground(fn func()) { mobileBackground = fn }

const toolkitName = "Fego"

func toolkitVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/zatxm/fego/v26" && strings.HasPrefix(dep.Version, "v") {
				return strings.TrimPrefix(dep.Version, "v")
			}
		}
	}
	return "26"
}

func newView(u *UI) (*nativeView, error) {
	v := &nativeView{ui: u, widgets: map[int]*widget{}, nav: map[string]*widget{}}
	u.view = v
	v.mobile = runtime.GOOS == "android" || runtime.GOOS == "ios"
	v.compact = v.mobile
	v.buildRoot()
	v.applyTheme()
	return v, nil
}
func attachWindow(v *nativeView) {
	overlays := ui.Column(v.buildUpdateNotice(), v.buildUpdateProgress()).AlignItems(ui.End).Gap(0)
	v.modalBackdrop = ui.Stack().AlignItems(ui.Center).Justify(ui.Center).Fill().Padding(16).Hidden(true)
	v.doc = ui.View(ui.Stack(v.shell.pointer.Fill(), overlays, v.modalBackdrop).AlignItems(ui.End).Justify(ui.End).Fill())
}
func Run(backend *desktop.App, logger *zap.Logger) error {
	appID, title := "org.proxysail.desktop", appmeta.Name
	mobile := runtime.GOOS == "android" || runtime.GOOS == "ios"
	if mobile {
		appID = "org.proxysail.mobile"
	}
	var windowIcon, trayIcon image.Image
	if !mobile {
		windowPNG, trayPNG := icons.PNG, icons.TrayPNG
		if runtime.GOOS == "linux" {
			appID = appmeta.ID
			windowPNG = icons.WindowPNG
		}
		if runtime.GOOS == "darwin" {
			trayPNG = icons.MenuPNG
		}
		var err error
		windowIcon, err = png.Decode(bytes.NewReader(windowPNG))
		if err != nil {
			return err
		}
		trayIcon, err = png.Decode(bytes.NewReader(trayPNG))
		if err != nil {
			return err
		}
	}
	fegoApp = fego.NewAppWithOptions(fego.AppOptions{ID: appID, Name: appmeta.Name, Icon: windowIcon})
	idleQueued.Store(false)
	u := newUI(backend, requestIdle)
	v, err := newView(u)
	if err != nil {
		return err
	}
	v.logger = logger
	active = v
	defer func() {
		close(u.done)
		u.clearFailedUpdate()
		if u.connectedProbe != nil {
			u.connectedProbe()
		}
		active = nil
		v.dispose()
	}()
	var openErr error
	var releaseCaptionIcon func()
	defer func() {
		if releaseCaptionIcon != nil {
			releaseCaptionIcon()
		}
	}()
	restoreBackend := selectDisplayBackend(u.state.Config.Settings.Display)
	defer restoreBackend()
	fegoApp.WhenReady(func() {
		initial := initialWindow(u.state.DataDir, u.state.Config.Settings)
		v.lastWindow = initial
		opts := fego.WindowOptions{Title: title, Width: initial.Width, Height: initial.Height, Content: display{v}}
		if !mobile {
			opts.MinWidth, opts.MinHeight = minWindowWidth, minWindowHeight
			// Fego uses the application name when Title is empty.
			opts.Title = " "
		}
		v.window, openErr = fegoApp.NewWindow(opts)
		if openErr != nil {
			return
		}
		if runtime.GOOS == "windows" {
			var err error
			releaseCaptionIcon, err = clearCaptionIcon()
			if err != nil {
				logger.Warn("hide window caption icon", zap.Error(err))
			}
		}
		if mobile {
			v.window.OnClose(func(e *fego.CloseEvent) {
				// Android Back: keep the UI and VPN alive and step back instead.
				e.PreventDefault()
				v.mobileBack()
			})
		}
		v.render()
		if !mobile {
			tray, err := fegoApp.NewTray(fego.TrayOptions{Icon: trayIcon, Menu: v.trayMenu()})
			if err != nil {
				logger.Warn("initialize system tray", zap.Error(err))
			}
			v.tray = tray
		}
		v.window.OnReady(func() {
			if !mobile {
				v.window.SetMaximized(initial.Maximized)
				if !initial.Maximized && runtime.GOOS == "linux" {
					v.window.SetSize(initial.Width, initial.Height)
				}
			}
			if !mobile && v.tray != nil && u.state.Config.Settings.StartHidden {
				v.window.Hide()
			}
			u.startAutomation()
			u.checkAppUpdate(true)
			releaseMemory()
		})
		go u.poll()
		go u.runAppUpdates()
		go u.runCloudSync()
		go u.backend.RunRuleUpdates(u.done)
	})
	err = fegoApp.Run()
	v.saveWindowState()
	if openErr != nil {
		return openErr
	}
	return err
}

// mobileBack closes the open menu or dialog, then the current page, and
// finally sends the app to the background.
func (v *nativeView) mobileBack() {
	u := v.ui
	switch {
	case u.popup != nil || u.confirm != nil:
		u.closePopup()
	case v.doc.OverlayOpen():
		v.send(fego.Event{Kind: fego.KeyDown, Key: "Escape"})
		v.send(fego.Event{Kind: fego.KeyUp, Key: "Escape"})
	case u.editor != "" || u.detail != "" || u.page != "home":
		u.back()
	case mobileBackground != nil:
		mobileBackground()
	}
	v.flush()
}

func (v *nativeView) trayMenu() fego.Menu {
	return fego.Menu{
		{Label: v.translate("显示主窗口"), OnClick: v.window.Activate},
		{Label: v.translate("退出"), OnClick: fegoApp.Quit},
	}
}

var idleQueued atomic.Bool

var releasing atomic.Bool

// releaseMemory returns freed heap and clean program pages to the system,
// after startup and whenever a phone app leaves the foreground.
func releaseMemory() {
	if releasing.CompareAndSwap(false, true) {
		go func() {
			defer releasing.Store(false)
			debug.FreeOSMemory()
			resident.ReleaseExecutablePages()
		}()
	}
}

func requestIdle() {
	if idleQueued.CompareAndSwap(false, true) {
		if !fegoApp.Post(func() { idleQueued.Store(false); pump() }) {
			idleQueued.Store(false)
		}
	}
}
func pump() {
	if active != nil {
		active.ui.drain()
		active.flush()
		if active.tester != nil {
			active.tester.Step()
		}
	}
}
func (v *nativeView) applyTheme() {
	t := v.ui.state.Config.Settings.Appearance
	if t == "" {
		t = "light"
	}
	if v.theme == t {
		return
	}
	v.theme = t
	theme := proxysailTheme(t)
	if v.mobile {
		theme.FontSize = mobileBaseFont
	}
	v.doc.Theme(theme)
	for _, w := range v.widgets {
		w.style()
	}
	// Source rows capture the theme's icon and selection colors when built.
	if h := v.homeList; h != nil && h.side != nil {
		h.side.content.Children(v.sourceButtons("", false)...)
	}
}
func (w *widget) dispatch(event, value string) {
	if !w.enabled || w.event == nil {
		return
	}
	v := w.view
	last := v.ui.actionID
	v.ui.actionID = w.id
	w.event(event, value)
	v.ui.actionID = last
	if v.tester != nil {
		v.flush()
	} else {
		requestIdle()
	}
}
func (w *widget) activate() {
	w.dispatch("click", "")
}
func (v *nativeView) create(kind string, p props) *widget {
	v.next++
	w := &widget{view: v, id: v.next, kind: kind, text: p.text, classes: p.classes, placeholder: p.placeholder, value: p.value, visible: true, enabled: !p.disabled, expand: p.expand, readonly: p.readOnly}
	switch kind {
	case "backup-card":
		w.pointer = ui.Card().Radius(12).Padding(0).Gap(0).FillWidth()
	case "box", "qr":
		if p.horizontal {
			w.pointer = ui.Row().AlignItems(ui.Center)
		} else {
			w.pointer = ui.Column()
		}
		w.pointer.Gap(float32(p.gap))
		routingFile := hasClass(p.classes, "routing-file-row")
		if routingFile || hasClass(p.classes, "home-node-row") {
			w.content = w.pointer.MinHeight(listRowHeight).Padding(11, 16).FillWidth().Clip()
			if routingFile {
				w.activityIcon = w.lineIcon(18).Hidden(true)
				w.content.Append(w.activityIcon)
			}
			// The selection canvas fills the row behind wrapped content of any height.
			w.pointer = ui.Stack(ui.Canvas(1, 1, w.paintRowSelection).Fill(), w.content)
		}
	case "scroll":
		w.content = ui.Column().Gap(0)
		w.pointer = ui.ScrollView(w.content)
	case "entry", "text":
		if p.readOnly {
			if hasClass(p.classes, "wrap") && !v.buildingPopup {
				w.content = ui.WrappedText(p.value)
			} else {
				w.content = ui.Text(p.value)
			}
			if kind == "text" {
				w.pointer = ui.ScrollView(w.content).MinHeight(200)
			} else {
				w.pointer = w.content
			}
		} else {
			if kind == "text" {
				w.pointer = ui.TextArea(p.value)
			} else {
				w.pointer = ui.TextInput(p.value)
			}
			w.pointer.Password(p.secret).Placeholder(v.translate(p.placeholder)).OnChange(func(val string) { w.value = val; w.dispatch("change", val) })
		}
	case "select":
		w.pointer = ui.Box().Gap(0)
	case "separator":
		w.pointer = ui.Separator()
	case "icon":
		w.icon = p.text
		if hasClass(p.classes, "backup-glyph") {
			w.pointer = backupGlyph(w.icon)
		} else {
			w.pointer = w.lineIcon(20)
		}
	case "button":
		if strings.Contains(p.classes, "switch") {
			w.pointer = ui.Switch("", false).OnToggle(func(bool) { w.activate() })
		} else if hasClass(p.classes, "backup-icon") {
			w.pointer = ui.Box(backupGlyph(buttonIcon(p.classes))).Size(34, 34).Center().Radius(7).OnClick(w.activate)
		} else if hasClass(p.classes, "backup-back") {
			w.buttonCaption = ui.Text(w.displayText())
			w.pointer = ui.Row(backupGlyph("back"), w.buttonCaption).OnClick(w.activate)
		} else if hasClass(p.classes, "backup-dialog-action") {
			if hasClass(p.classes, "primary") {
				w.pointer = ui.PrimaryButton(w.displayText(), w.activate)
			} else {
				w.pointer = ui.Button(w.displayText(), w.activate)
			}
		} else if hasClass(p.classes, "nav-item") {
			// Clip Fego's outer focus ring to the navigation slot, keeping the full hit area.
			w.content = ui.Canvas(44, 44, w.paintNavigation).OnClick(w.activate)
			w.pointer = ui.Box(w.content).Size(44, 44).Clip()
		} else if lineButton(p.classes) {
			w.activityIcon = w.lineIcon(18)
			w.pointer = ui.Row(w.activityIcon).Gap(7).Clip().OnClick(w.activate)
			if !hasClass(p.classes, "icon-only") {
				if hasClass(p.classes, "wrap") {
					w.buttonCaption = ui.WrappedText("")
				} else {
					// One pixel of slack keeps Fego's dialog fitting from
					// splitting a caption that exactly fills its button.
					w.buttonCaption = ui.Text("").Clip().Padding(0, 1, 0, 0)
				}
				w.pointer.Append(w.buttonCaption)
				if hasClass(p.classes, "chevron") {
					w.buttonValue = ui.Text("").MaxWidth(300).Clip()
					w.pointer.Append(ui.Box().Grow(1), w.buttonValue, ui.Canvas(15, 18, func(p *ui.Painter) {
						w.paintLineIcon(p, "chevron")
					}))
				}
			}
		} else {
			w.pointer = ui.Button(w.displayText(), w.activate)
		}
	default:
		switch {
		case hasClass(p.classes, "wrap") && !v.buildingPopup:
			w.pointer = ui.WrappedText(w.displayText())
		case v.buildingPopup:
			// Dialog fitting wraps only text that really overflows its row.
			w.pointer = ui.Text(w.displayText()).Padding(0, 1, 0, 0)
		default:
			w.pointer = ui.Text(w.displayText())
		}
	}
	if w.content == nil {
		w.content = w.pointer
	}
	w.pointer.Disabled(p.disabled)
	if w.expand {
		w.pointer.Grow(1)
	}
	if v.buildingNode != nil {
		*v.buildingNode = append(*v.buildingNode, w)
	} else {
		v.widgets[w.id] = w
	}
	w.style()
	w.localize()
	return w
}
func (v *nativeView) pack(parent *widget, children ...*widget) {
	elements := make([]*ui.Element, 0, len(children))
	for _, c := range children {
		elements = append(elements, c.pointer)
		c.parent = parent
		if c.event != nil && c.kind == "box" && c != v.popupRoot {
			c.pointer.OnClick(func() { c.dispatch("click", "") })
		}
	}
	parent.content.Append(elements...)
}
func (v *nativeView) clear(parent *widget) {
	v.forgetChildren(parent)
	parent.content.Children()
}

func (v *nativeView) forgetChildren(parent *widget) {
	ids := []int{}
	for id, w := range v.widgets {
		for p := w.parent; p != nil; p = p.parent {
			if p == parent {
				ids = append(ids, id)
				break
			}
		}
	}
	for _, id := range ids {
		delete(v.widgets, id)
	}
	controls := v.controls[:0]
	for _, c := range v.controls {
		if _, ok := v.widgets[c.widget.id]; ok {
			controls = append(controls, c)
		}
	}
	clear(v.controls[len(controls):])
	v.controls = controls
	for key, w := range v.inputs {
		if _, ok := v.widgets[w.id]; !ok {
			delete(v.inputs, key)
		}
	}
}

func (v *nativeView) dispose() {
	for layer := &v.popupLayer; layer != nil; layer = layer.parent {
		if layer.cancel != nil {
			layer.cancel()
		}
	}
	if v.tester != nil {
		v.tester.Close()
	}
	clear(v.widgets)
}
func (v *nativeView) show() {
	if v.window == nil && v.tester == nil {
		v.tester = ui.NewDocumentTester(v.doc, 1160, 800)
	}
}
func (v *nativeView) translate(s string) string {
	return i18n.Text(v.ui.state.Config.Settings.Language, s)
}
func (w *widget) displayText() string {
	if w.raw || w.kind == "icon" || w.kind == "box" {
		return w.text
	}
	return w.view.translate(w.text)
}

func (w *widget) localize() {
	if w.kind != "button" && w.kind != "label" {
		return
	}
	label := w.displayText()
	if strings.Contains(w.classes, "switch") {
		if w.tooltip != "" {
			label = w.view.translate(w.tooltip)
			w.pointer.Tooltip(label)
		}
		w.pointer.Label(label)
		return
	}
	if w.kind == "button" {
		if lineButton(w.classes) {
			w.icon = buttonIcon(w.classes)
			if w.buttonValue != nil {
				title, value, _ := strings.Cut(w.text, "\t")
				w.buttonCaption.SetText(w.view.translate(title))
				setInlineText(w.buttonValue, w.view.translate(value))
				w.buttonValue.Hidden(value == "")
			} else if w.buttonCaption != nil {
				w.buttonCaption.SetText(label)
			}
			accessible, tip := label, ""
			if w.tooltip != "" {
				accessible = w.view.translate(w.tooltip)
				tip = accessible
			} else if hasClass(w.classes, "icon-only") {
				// The caption is hidden, so the hint names the action.
				tip = label
			}
			if w.icon == "more" {
				tip = ""
			}
			w.content.Label(accessible).Tooltip(tip).Refresh()
			return
		}
	}
	if w.loading {
		label = "… " + label
	}
	if hasClass(w.classes, "inline-text") {
		setInlineText(w.pointer, label)
	} else {
		w.pointer.SetText(label)
	}
}

func (w *widget) setText(s string) {
	if w == nil || w.text == s {
		return
	}
	w.text = s
	if w.kind == "qr" {
		lines := strings.Fields(s)
		n := len(lines)
		img := image.NewGray(image.Rect(0, 0, n, n))
		for y, line := range lines {
			for x, c := range line {
				if c == '0' {
					img.SetGray(x, y, color.Gray{255})
				}
			}
		}
		w.pointer.Children(ui.Image(img).Width(200).Height(200))
		return
	}
	w.localize()
}
func (w *widget) setClasses(s string) {
	if w.classes != s {
		w.classes = s
		w.style()
		w.localize()
	}
}
func (w *widget) setTooltip(s string) {
	w.tooltip = s
	text := w.view.translate(s)
	w.pointer.Label(text).Tooltip(text)
	if w.kind == "button" {
		w.localize()
	}
}
func (w *widget) setEnabled(b bool) {
	if w.enabled != b {
		w.enabled = b
		w.pointer.Disabled(!b)
		w.style()
	}
}
func (w *widget) setVisible(b bool) {
	if w.visible != b {
		w.visible = b
		w.pointer.Hidden(!b)
	}
}
func (w *widget) setExpand(b bool) {
	if w.expand != b {
		w.expand = b
		if b {
			w.pointer.Grow(1)
		} else {
			w.pointer.Grow(0)
		}
	}
}
func (w *widget) setOptions(o []option, val string) {
	if w.value == val && slices.Equal(o, w.options) {
		return
	}
	w.options = slices.Clone(o)
	w.value = val
	w.localizeOptions()
}
func (w *widget) localizeOptions() {
	labels := make([]string, len(w.options))
	selected := -1
	for i, o := range w.options {
		labels[i] = w.view.translate(o.label)
		if o.value == w.value {
			selected = i
		}
	}
	w.content = ui.Select(labels, selected).Radius(8).OnSelect(func(i int) { w.dispatch("change", w.options[i].value) })
	w.localizeFieldTitle()
	w.pointer.Children(w.content)
	if hasClass(w.classes, "fit") {
		w.pointer.Width(w.selectFitWidth())
	}
}

func (w *widget) setFieldTitle(title string) {
	w.fieldTitle = title
	w.localizeFieldTitle()
}
func (w *widget) localizeFieldTitle() {
	if w.fieldTitle != "" {
		w.content.FloatingLabel(w.view.translate(w.fieldTitle))
	}
}
func (w *widget) setValue(s string) { w.value = s; w.content.SetText(s) }
func (w *widget) setPlaceholder(s string) {
	w.placeholder = s
	w.pointer.Placeholder(w.view.translate(s))
}
func (v *nativeView) refreshLanguage() {
	lang := v.ui.state.Config.Settings.Language
	if lang == v.language {
		return
	}
	v.language = lang
	if v.tray != nil {
		if err := v.tray.SetMenu(v.trayMenu()); err != nil {
			v.logger.Warn("update system tray menu", zap.Error(err))
		}
	}
	for _, w := range v.widgets {
		w.localize()
		if w.tooltip != "" && w.kind != "button" {
			w.setTooltip(w.tooltip)
		}
		if w.placeholder != "" {
			w.setPlaceholder(w.placeholder)
		}
		if w.options != nil {
			w.localizeOptions()
		} else {
			w.localizeFieldTitle()
		}
		if hasClass(w.classes, "search-input") {
			w.content.Label(v.translate(w.tooltip))
		}
	}
}
func (w *widget) setLoading(b bool) {
	if w.loading == b {
		return
	}
	w.loading = b
	if hasClass(w.classes, "backup-icon") || hasClass(w.classes, "backup-dialog-action") {
		w.pointer.Busy(b)
		return
	}
	w.localize()
	if w.activityIcon != nil {
		if w.kind == "box" {
			w.activityIcon.Hidden(!b)
		}
		w.activityIcon.Refresh()
		w.scheduleActivityFrame()
	}
}

func (w *widget) scheduleActivityFrame() {
	v := w.view
	if !w.loading || v.window == nil || w.activityFramePending {
		return
	}
	w.activityFramePending = true
	time.AfterFunc(65*time.Millisecond, func() {
		fegoApp.Post(func() {
			w.activityFramePending = false
			if active != v || !w.loading || !v.containsWidget(w) {
				return
			}
			w.activityIcon.Refresh()
			w.scheduleActivityFrame()
		})
	})
}

func (w *widget) nativeText() string {
	if w.buttonCaption != nil {
		return w.buttonCaption.Text()
	}
	return w.content.Text()
}
func (w *widget) bounds() (int, int, int, int) {
	r := w.pointer.Bounds()
	return int(r.X), int(r.Y), int(r.W), int(r.H)
}
func fitNativeDialog() {
	if active != nil && active.popupRoot != nil {
		active.popupRoot.pointer.Refresh()
	}
}
func copyClipboard(s string) {
	if active != nil && active.window != nil {
		active.window.SetClipboard(s)
	}
}

// Minimum desktop client area, in logical pixels.
const minWindowWidth, minWindowHeight = profile.MinWindowWidth, profile.MinWindowHeight

type display struct{ v *nativeView }
type eventView struct {
	fego.View
	v *nativeView
}

func (d display) Mount(h fego.Host) fego.View {
	if window, ok := h.(*fego.Window); ok && !d.v.mobile {
		h = scaledWindow{window, d.v}
	}
	view := d.v.doc.Mount(h)
	d.v.events = view
	return eventView{view, d.v}
}
func (v *nativeView) compactWindow() bool { return v.compact }

// Forward Fego’s optional retained repaint hook through the event adapter.
func (d eventView) PaintIfDirty() {
	d.View.(interface{ PaintIfDirty() }).PaintIfDirty()
	d.v.pruneMobileNodeRows()
}

func (d eventView) Event(e fego.Event) {
	if e.Kind == fego.Focus && !e.Focused && d.v.mobile {
		releaseMemory()
	}
	if e.Kind == fego.Resize && e.Width > 0 && e.Height > 0 {
		v := d.v
		v.captureWindowState()
		scale := max(0.1, v.ui.state.Config.Settings.WindowPreset.FitScale(e.Width, e.Height, e.Scale))
		width := float32(e.Width) / scale
		compact := width < 940
		changed := compact != v.compact
		v.compact = compact
		narrow := v.mobile && width < 370
		narrowHome := !v.mobile && width < 1140
		toolbarChanged := (narrow != v.compactRouting || narrowHome != v.narrowHome) && v.routing != nil
		v.narrowHome = narrowHome
		v.compactRouting = narrow
		u := v.ui
		if toolbarChanged || changed && !v.mobile && v.nodeViewport != nil || v.window != nil && changed && (u.editor == "import" || u.editor == "" && u.detail == "" && u.page == "data") {
			v.render()
		}
	}
	if e.Kind == fego.KeyDown && e.Key == "Escape" && d.v.ui.popup != nil {
		d.v.ui.closePopup()
		d.v.flush()
		return
	}
	d.View.Event(e)
	if d.v.mobile && e.Kind == fego.Resize {
		d.v.revealFocusedInput()
	}
	d.v.pruneMobileNodeRows()
}

// The keyboard shrinks the window after Fego has already scrolled on focus.
// Use the new layout, including a dialog's independently scrollable body.
func (v *nativeView) revealFocusedInput() {
	for _, w := range v.widgets {
		if (w.kind != "entry" && w.kind != "text") || w.readonly || !w.pointer.ContainsFocus() {
			continue
		}
		for p := w.parent; p != nil; p = p.parent {
			if p.kind != "scroll" && (v.popupRoot == nil || p.parent != v.popupRoot) {
				continue
			}
			r, b := w.pointer.Bounds(), p.pointer.Bounds()
			if r.Y < b.Y {
				p.scrollBy(r.Y - b.Y - 6)
			} else if r.Y+r.H > b.Y+b.H {
				p.scrollBy(min(r.Y-b.Y, r.Y+r.H-b.Y-b.H+6))
			}
		}
		return
	}
}

func (d eventView) Close() {
	d.v.captureWindowState()
	d.View.Close()
}
func (v *nativeView) send(e fego.Event) {
	if v.tester != nil {
		v.tester.Send(e)
	} else if v.events != nil {
		v.events.Event(e)
	}
}
func (w *widget) focus() {
	r := w.pointer.Bounds()
	scale := float32(1)
	if w.view.tester != nil {
		scale = w.view.tester.Scale
	} else if w.view.window != nil {
		_, _, scale = (scaledWindow{w.view.window, w.view}).Size()
	}
	x, y := (r.X+2)*scale, (r.Y+r.H/2)*scale
	w.view.send(fego.Event{Kind: fego.PointerDown, X: x, Y: y, Button: 1})
	w.view.send(fego.Event{Kind: fego.PointerUp, X: x, Y: y, Button: 1})
}
func blurFocus() {
	if active != nil {
		active.send(fego.Event{Kind: fego.Focus, Focused: false})
	}
}
func (w *widget) scrollPosition(pos int) int {
	r := w.pointer.Bounds()
	c := w.content.Bounds()
	old := max(0, int(r.Y-c.Y))
	if pos >= 0 && pos != old {
		w.scrollBy(float32(pos - old))
	}
	return old
}
func (w *widget) scrollBy(delta float32) {
	if delta == 0 {
		return
	}
	r := w.pointer.Bounds()
	scale := float32(1)
	if w.view.tester != nil {
		scale = w.view.tester.Scale
	} else if w.view.mobile && w.view.window != nil {
		_, _, scale = w.view.window.Size()
	} else if w.view.window != nil {
		_, _, scale = (scaledWindow{w.view.window, w.view}).Size()
	}
	// Dispatch in the gutter so a nested input cannot consume the scroll.
	w.view.send(fego.Event{Kind: fego.Scroll, X: (r.X + r.W - 2) * scale, Y: (r.Y + r.H/2) * scale, DY: delta * scale})
}

type scrollPosition struct {
	row    int
	offset float32
}

func (v *nativeView) pageScroll() *widget {
	if v.editorScroll != nil {
		return v.editorScroll
	}
	return v.scroll
}

func (v *nativeView) scrollPosition() scrollPosition {
	if v == nil || v.scroll == nil {
		return scrollPosition{}
	}
	if v.nodeViewport == nil {
		return scrollPosition{offset: float32(v.pageScroll().scrollPosition(-1))}
	}
	// Virtual rows above the viewport can have estimated heights. Anchor to a visible row.
	top := v.nodeViewport.pointer.Bounds().Y
	if v.mobileNodes != nil {
		i, _ := v.mobileNodes.Visible()
		if w := v.mobileRows[i].row; w != nil {
			return scrollPosition{i, top - w.pointer.Bounds().Y}
		}
	} else if v.nodeScroll.scrollPosition(-1) > 0 {
		for i, e := range v.nodeEntries {
			r := e.row.pointer.Bounds()
			if r.Y+r.H > top {
				return scrollPosition{i, top - r.Y}
			}
		}
	}
	return scrollPosition{}
}

func (v *nativeView) restoreScroll(pos scrollPosition) {
	if v.nodeViewport != nil {
		if len(v.nodeEntries) == 0 {
			return
		}
		pos.row = min(pos.row, len(v.nodeEntries)-1)
		if v.mobileNodes != nil {
			first, last := v.mobileNodes.Visible()
			if pos.row == 0 || pos.row < first || pos.row > last || v.mobileRows[pos.row].row == nil {
				v.mobileNodes.ScrollTo(pos.row)
			}
		}
		if pos == (scrollPosition{}) {
			if v.mobileNodes == nil {
				v.nodeScroll.scrollPosition(0)
			}
			return
		}
	} else if int(pos.offset) == v.pageScroll().scrollPosition(-1) {
		return
	}
	if v.tester != nil {
		v.tester.Step()
	} else if painter, ok := v.events.(interface{ PaintIfDirty() }); ok {
		painter.PaintIfDirty()
	}
	if v.nodeViewport == nil {
		v.pageScroll().scrollPosition(int(pos.offset))
		return
	}
	row := v.nodeEntries[pos.row].row
	if v.mobileNodes != nil {
		row = v.mobileRows[pos.row].row
	}
	if row != nil {
		v.nodeViewport.scrollBy(row.pointer.Bounds().Y - v.nodeViewport.pointer.Bounds().Y + pos.offset)
	}
}

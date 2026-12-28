package native

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zatxm/fego/v26/qr"
	"github.com/zatxm/proxysail-app/internal/desktop"
)

func (v *nativeView) scanActions() []menuEntry {
	actions := []menuEntry{{"相机扫码", v.scanCamera}}
	if v.mobile {
		return append(actions, menuEntry{"从相册选择", v.scanImage})
	}
	return append(actions, menuEntry{"选择图片", v.scanImage}, menuEntry{"扫描屏幕", v.scanScreen})
}

func (v *nativeView) scanCamera() {
	imageLabel := "选择图片"
	if v.mobile {
		imageLabel = "从相册选择"
	}
	qr.ShowCamera(context.Background(), v.doc, qr.Options{
		Title: v.translate("扫描二维码"), SwitchLabel: v.translate("切换摄像头"),
		TorchLabel: v.translate("手电筒"), ImageLabel: v.translate(imageLabel), PickImage: v.scanImage,
	}, func(text string, err error) {
		if v.ui.editor != "import" || errors.Is(err, context.Canceled) {
			return
		}
		if err != nil {
			v.ui.err = "无法使用相机，请检查设备或选择二维码图片"
			if errors.Is(err, qr.ErrPermission) {
				v.ui.err = "请在系统设置中允许访问相机，或选择二维码图片"
			}
			v.ui.notify()
			return
		}
		v.ui.previewScan(text, nil)
	})
}

func (v *nativeView) scanImage() {
	if v.mobile {
		v.ui.readScan(func() (string, error) {
			if mobileFile == nil {
				return "", qr.ErrImage
			}
			path, err := mobileFile("", true)
			if err != nil {
				return "", qr.ErrImage
			}
			if path == "" {
				return "", context.Canceled
			}
			return decodeScanFile(path, true)
		})
		return
	}
	pattern := "*.png *.jpg *.jpeg *.PNG *.JPG *.JPEG"
	if runtime.GOOS == "windows" {
		pattern = "*.png;*.jpg;*.jpeg"
	}
	v.ui.pickFile("选择图片", pattern, func(path string) {
		if path != "" {
			v.ui.readScan(func() (string, error) { return qr.DecodeFile(path) })
		}
	})
}

func decodeScanFile(path string, mobileCopy bool) (string, error) {
	// Both mobile pickers return a private copy in a new cache directory.
	if mobileCopy {
		dir := filepath.Dir(path)
		if strings.HasPrefix(filepath.Base(dir), "import-") || strings.HasPrefix(filepath.Base(dir), "proxysail-import-") {
			defer os.Remove(dir)
			defer os.Remove(path)
		}
	}
	return qr.DecodeFile(path)
}

func (v *nativeView) scanScreen() {
	w := v.window
	if w == nil || v.ui.busy {
		return
	}
	// Capture after the window has left the desktop so it cannot cover the code.
	w.Hide()
	w.Update(func() {
		if v.ui.busy || v.ui.editor != "import" {
			w.Activate()
			return
		}
		v.ui.readScan(func() (string, error) {
			defer w.Activate()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			return qr.ScanScreen(ctx)
		})
	})
}

func (u *UI) readScan(read func() (string, error)) {
	var text string
	var err error
	// A preview does not change the config. Avoid cloning every node on each scan.
	u.runJob(func() error {
		text, err = read()
		return nil
	}, func() { u.previewScan(text, err) }, false)
}

func (u *UI) previewScan(raw string, err error) {
	if u.editor != "import" || errors.Is(err, context.Canceled) {
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, qr.ErrNotFound):
			u.err = "未识别到二维码"
		case errors.Is(err, qr.ErrImage):
			u.err = "无法读取二维码图片"
		default:
			u.err = "无法扫描屏幕，请检查录屏权限或选择二维码图片"
		}
		u.notify()
		return
	}
	text, subscription, err := desktop.PreviewNodeQR(raw)
	if err != nil {
		u.err = err.Error()
		u.notify()
		return
	}
	if subscription {
		u.field("nodeImportMethod").SetText("subscription")
		u.field("nodeImportURL").SetText(text)
	} else {
		u.field("nodeImportMethod").SetText("manual")
		u.field("content").SetText(text)
	}
	u.err = ""
	u.scrollTarget = &scrollPosition{}
	u.render()
}

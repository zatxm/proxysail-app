package native

import (
	"math"
	"os"
	"path/filepath"
	"runtime"

	"github.com/goccy/go-json"
	"github.com/zatxm/fego/v26"
	"github.com/zatxm/proxysail-app/internal/profile"
	"go.uber.org/zap"
)

type windowState struct {
	Width, Height int
	Maximized     bool
}

func initialWindow(dir string, settings profile.Settings) windowState {
	mode := settings.WindowMode()
	state := windowState{profile.DefaultWindowWidth, profile.DefaultWindowHeight, mode == "maximized"}
	if mode == "last" {
		var last windowState
		data, err := os.ReadFile(filepath.Join(dir, "window.json"))
		if err == nil && json.Unmarshal(data, &last) == nil &&
			(profile.WindowSize{Width: last.Width, Height: last.Height}).Valid() {
			return last
		}
	}
	return state
}

func (v *nativeView) captureWindowState() {
	if v.mobile || v.window == nil {
		return
	}
	w, h, scale := v.window.Size()
	if scale <= 0 || w <= 0 || h <= 0 {
		return
	}
	v.lastWindow.Maximized = v.window.Maximized()
	size := profile.WindowSize{Width: int(math.Round(float64(float32(w) / scale))), Height: int(math.Round(float64(float32(h) / scale)))}
	if !v.lastWindow.Maximized && size.Valid() {
		v.lastWindow.Width, v.lastWindow.Height = size.Width, size.Height
	}
}

func (v *nativeView) saveWindowState() {
	if v.mobile || v.lastWindow.Width == 0 || v.ui.state.DataDir == "" {
		return
	}
	dir := v.ui.state.DataDir
	data, err := json.Marshal(v.lastWindow)
	if err == nil {
		var file *os.File
		file, err = os.CreateTemp(dir, ".window-*")
		if err == nil {
			defer os.Remove(file.Name())
			_, err = file.Write(data)
			if closeErr := file.Close(); err == nil {
				err = closeErr
			}
			if err == nil {
				err = os.Rename(file.Name(), filepath.Join(dir, "window.json"))
			}
		}
	}
	if err != nil && v.logger != nil {
		v.logger.Warn("save window state", zap.Error(err))
	}
}

// Automatic prefers Wayland in a Wayland session. An explicit Fego override wins.
func selectDisplayBackend(choice string) func() {
	if runtime.GOOS != "linux" || os.Getenv("FEGO_BACKEND") != "" {
		return func() {}
	}
	if choice != "wayland" && choice != "x11" {
		if os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("XDG_SESSION_TYPE") != "wayland" {
			return func() {}
		}
		choice = "wayland"
	}
	if os.Setenv("FEGO_BACKEND", choice) != nil {
		return func() {}
	}
	return func() { _ = os.Unsetenv("FEGO_BACKEND") }
}

type scaledWindow struct {
	*fego.Window
	view *nativeView
}

func (w scaledWindow) Size() (int, int, float32) {
	width, height, scale := w.Window.Size()
	return width, height, w.view.ui.state.Config.Settings.WindowPreset.FitScale(width, height, scale)
}

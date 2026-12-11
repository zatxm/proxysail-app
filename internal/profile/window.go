package profile

import (
	"errors"
	"fmt"
	"slices"
)

const (
	MinWindowWidth, MinWindowHeight         = 960, 594
	DefaultWindowWidth, DefaultWindowHeight = 1160, 800
)

type WindowSize struct{ Width, Height int }

var suggestedWindowSizes = []WindowSize{
	{DefaultWindowWidth, DefaultWindowHeight}, {1280, 720}, {1440, 900},
	{1600, 900}, {1920, 1080}, {2560, 1440},
}

func (s WindowSize) String() string { return fmt.Sprintf("%d × %d", s.Width, s.Height) }

func (s WindowSize) Valid() bool {
	// Leave room for Fego's client-side Wayland title bar and borders.
	return s.Width >= MinWindowWidth && s.Height >= MinWindowHeight &&
		s.Width <= 16374 && s.Height <= 16340 && (s.Width+10)*(s.Height+44) <= 64<<20
}

func (s WindowSize) FitScale(width, height int, systemScale float32) float32 {
	if s.Width <= 0 || s.Height <= 0 || width <= 0 || height <= 0 {
		return systemScale
	}
	return min(float32(width)/float32(s.Width), float32(height)/float32(s.Height))
}

func (s Settings) WindowPresets() []WindowSize {
	presets := s.WindowSizes
	if presets == nil {
		presets = suggestedWindowSizes
	}
	return append([]WindowSize{{}}, presets...)
}

func (s Settings) WindowMode() string {
	switch s.StartupWindow {
	case "last", "maximized":
		return s.StartupWindow
	default:
		return "default"
	}
}

func (s Settings) validateWindow() error {
	switch s.StartupWindow {
	case "", "default", "last", "maximized":
	default:
		return errors.New("启动后窗口选项无效")
	}
	switch s.Display {
	case "", "auto", "wayland", "x11":
	default:
		return errors.New("窗口系统选项无效")
	}
	if len(s.WindowSizes) > 64 || !slices.Contains(s.WindowPresets(), s.WindowPreset) {
		return errors.New("分辨率预设无效")
	}
	seen := map[WindowSize]bool{}
	for _, size := range s.WindowSizes {
		if !size.Valid() || seen[size] {
			return errors.New("分辨率预设无效或重复")
		}
		seen[size] = true
	}
	return nil
}

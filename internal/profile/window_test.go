package profile

import (
	"path/filepath"
	"testing"
)

func TestEmptyWindowPresetListPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	config := Default()
	config.Settings.WindowSizes = []WindowSize{}
	config.Settings.StartupWindow = "last"
	config.Settings.Display = "wayland"
	if err := Save(path, config); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := loaded.Settings
	if s.WindowSizes == nil || len(s.WindowPresets()) != 1 || s.WindowMode() != "last" || s.Display != "wayland" {
		t.Fatalf("unexpected saved window settings: %+v", s.WindowPresets())
	}
}

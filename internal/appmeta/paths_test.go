package appmeta

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PROXYSAIL_HOME", "")
	t.Setenv("TMPDIR", os.Getenv("TMPDIR"))
	t.Setenv("XDG_CACHE_HOME", os.Getenv("XDG_CACHE_HOME"))
	dir, err := DataDir()
	if err != nil || dir != filepath.Join(home, ".proxysail") {
		t.Fatalf("%q %v", dir, err)
	}
	if err = Prepare(dir); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"", "logs", "runtime", "cache"} {
		info, err := os.Stat(filepath.Join(dir, sub))
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("directory %s: %v %v", sub, info, err)
		}
	}
	if os.Getenv("TMPDIR") != filepath.Join(dir, "runtime") || os.Getenv("XDG_CACHE_HOME") != filepath.Join(dir, "cache") {
		t.Fatal("runtime paths escape application root")
	}
	override := filepath.Join(home, "isolated")
	t.Setenv("PROXYSAIL_HOME", override)
	got, err := DataDir()
	if err != nil || got != override {
		t.Fatal(got, err)
	}
}

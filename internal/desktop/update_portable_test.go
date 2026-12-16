package desktop

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsUpdatePackage(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		for format, suffix := range map[string]string{"": "setup.exe", "portable": "portable.zip"} {
			if got := updatePackage("1.2.3", "windows", arch, format); got != "ProxySail-1.2.3-windows-"+arch+"-"+suffix {
				t.Fatal(got)
			}
		}
	}
}

func TestUnpackPortableUpdate(t *testing.T) {
	payload := []string{"ProxySail.exe", "proxysail-core.exe", "proxysail-tun-worker.exe", "wintun.dll", "wintun-LICENSE.txt", "ProxySail-notices.zip"}
	for _, test := range []struct {
		name  string
		files []string
	}{
		{"valid", append(payload, "user-data/")},
		{"missing", payload[:5]},
		{"duplicate", append(payload, payload[0])},
		{"userdata", append(payload, "user-data/config.json")},
		{"escape", append(payload, "../ProxySail.exe")},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "portable.zip")
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			w := zip.NewWriter(f)
			for _, file := range test.files {
				out, err := w.Create(file)
				if err != nil {
					t.Fatal(err)
				}
				if file != "user-data/" {
					if _, err = out.Write([]byte(file)); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err = w.Close(); err != nil {
				t.Fatal(err)
			}
			if err = f.Close(); err != nil {
				t.Fatal(err)
			}
			stage := t.TempDir()
			err = unpackPortableUpdate(path, stage)
			if test.name != "valid" {
				if err == nil {
					t.Fatal("invalid archive accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range payload {
				if b, err := os.ReadFile(filepath.Join(stage, file)); err != nil || string(b) != file {
					t.Fatal(file, err)
				}
			}
			if _, err := os.Stat(filepath.Join(stage, "user-data")); !os.IsNotExist(err) {
				t.Fatal("user data must not be staged")
			}
		})
	}
}

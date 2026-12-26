//go:build !windows

package native

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func startupFile() (string, error) {
	if runtime.GOOS == "darwin" {
		home, err := os.UserHomeDir()
		return filepath.Join(home, "Library", "LaunchAgents", "org.proxysail.desktop.plist"), err
	}
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "autostart", "org.proxysail.desktop.desktop"), err
}
func startsOnLogin() bool {
	p, err := startupFile()
	if err != nil {
		return false
	}
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}
func setStartsOnLogin(on bool) error {
	path, err := startupFile()
	if err != nil {
		return err
	}
	if !on {
		err = os.Remove(path)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.ContainsAny(exe, "\r\n") {
		return errors.New("应用路径无效")
	}
	var data string
	if runtime.GOOS == "darwin" {
		var name strings.Builder
		if err := xml.EscapeText(&name, []byte(exe)); err != nil {
			return err
		}
		data = fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>org.proxysail.desktop</string><key>ProgramArguments</key><array><string>%s</string></array><key>RunAtLoad</key><true/></dict></plist>`, name.String())
	} else {
		exe = strings.NewReplacer("\\", "\\\\\\\\", "%", "%%", "$", "\\\\$", "\"", "\\\\\"", "\x60", "\\\\\x60").Replace(exe)
		data = fmt.Sprintf("[Desktop Entry]\nType=Application\nName=ProxySail\nExec=\"%s\"\n", exe)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".proxysail-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

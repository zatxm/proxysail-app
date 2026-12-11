//go:build darwin && !ios

package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func applyAppInstaller(path, executable, latest string) (bool, error) {
	bundle := filepath.Dir(filepath.Dir(filepath.Dir(executable)))
	if filepath.Base(bundle) != "ProxySail.app" || filepath.Join(bundle, "Contents", "MacOS", "ProxySail") != executable {
		return false, errors.New("未找到当前ProxySail应用包，请从发布页下载并手动安装。")
	}
	if bundle == "/Applications/ProxySail.app" {
		const install = `on run argv
    do shell script "/usr/sbin/installer -pkg " & (quoted form of (item 1 of argv)) & " -target /" with administrator privileges
end run`
		if err := runUpdateInstaller("/usr/bin/osascript", "-e", install, path); err != nil {
			return false, err
		}
		return false, verifyUpdatedExecutable(executable, latest)
	}

	// A user-selected bundle location must stay in place when updated.
	stage, err := os.MkdirTemp(filepath.Dir(bundle), ".proxysail-update-*")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(stage)
	expanded := filepath.Join(stage, "expanded")
	if err := runUpdateInstaller("/usr/sbin/pkgutil", "--expand-full", path, expanded); err != nil {
		return false, err
	}
	var updated string
	err = filepath.WalkDir(expanded, func(name string, item os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if item.IsDir() && item.Name() == "ProxySail.app" && strings.Contains(name, string(os.PathSeparator)+"Payload"+string(os.PathSeparator)) {
			updated = name
			return filepath.SkipAll
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if updated == "" {
		return false, errors.New("安装包中找不到ProxySail应用包")
	}
	if err := runUpdateInstaller("/usr/bin/codesign", "--verify", "--deep", "--strict", updated); err != nil {
		return false, err
	}
	if err := verifyUpdatedExecutable(filepath.Join(updated, "Contents", "MacOS", "ProxySail"), latest); err != nil {
		return false, err
	}
	return false, unix.RenameatxNp(unix.AT_FDCWD, updated, unix.AT_FDCWD, bundle, unix.RENAME_SWAP)
}

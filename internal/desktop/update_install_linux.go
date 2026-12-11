//go:build linux && !android

package desktop

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func applyAppInstaller(path, executable, latest string) (bool, error) {
	if strings.HasSuffix(path, ".tar.gz") {
		return false, installPortableUpdate(path, executable, latest)
	}
	program, args := linuxUpdateInstaller(path)
	if program == "" {
		return false, errors.New("此系统没有适用的安装工具，请从发布页下载并手动安装。")
	}
	if os.Geteuid() != 0 {
		args = append([]string{program}, args...)
		program = "/usr/bin/pkexec"
	}
	if err := runUpdateInstaller(program, args...); err != nil {
		return false, err
	}
	return false, verifyUpdatedExecutable(executable, latest)
}

func linuxUpdateInstaller(path string) (string, []string) {
	switch {
	case strings.HasSuffix(path, ".deb"):
		return "/usr/bin/apt-get", []string{"--yes", "--no-remove", "install", path}
	case strings.HasSuffix(path, ".rpm"):
		if _, err := os.Stat("/usr/bin/zypper"); err == nil {
			return "/usr/bin/zypper", []string{"--non-interactive", "install", "--allow-unsigned-rpm", "--no-recommends", path}
		}
		return "/usr/bin/dnf", []string{"--assumeyes", "install", path}
	case strings.HasSuffix(path, ".pkg.tar.zst"):
		return "/usr/bin/pacman", []string{"--noconfirm", "--upgrade", path}
	default:
		return "", nil
	}
}

func installPortableUpdate(archive, executable, latest string) error {
	dir, err := os.MkdirTemp(filepath.Dir(archive), "payload-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer file.Close()
	zip, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer zip.Close()
	stream := tar.NewReader(zip)
	root := strings.TrimSuffix(filepath.Base(archive), ".tar.gz")
	total := int64(0)
	for {
		h, err := stream.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(h.Name, "/")
		if name == root && h.Typeflag == tar.TypeDir {
			continue
		}
		relative, ok := strings.CutPrefix(name, root+"/")
		if !ok || !filepath.IsLocal(relative) || filepath.ToSlash(filepath.Clean(relative)) != relative || h.Size < 0 || h.Size > maxUpdateSize-total {
			return errors.New("便携安装包内容无效")
		}
		path := filepath.Join(dir, relative)
		if h.Typeflag == tar.TypeDir {
			if err = os.MkdirAll(path, 0700); err != nil {
				return err
			}
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return errors.New("便携安装包包含非普通文件")
		}
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		dest, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		n, writeErr := io.Copy(dest, stream)
		closeErr := dest.Close()
		if err = errors.Join(writeErr, closeErr); err != nil {
			return err
		}
		if n != h.Size {
			return io.ErrUnexpectedEOF
		}
		total += n
	}
	if err = os.Chmod(filepath.Join(dir, "proxysail"), 0755); err != nil {
		return err
	}
	if err = verifyUpdatedExecutable(filepath.Join(dir, "proxysail"), latest); err != nil {
		return err
	}
	prefix := filepath.Dir(filepath.Dir(filepath.Dir(executable)))
	cmd := exec.Command("/bin/bash", filepath.Join(dir, "install.sh"))
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PROXYSAIL_INSTALL_PREFIX="+prefix)
	if err = cmd.Run(); err != nil {
		return err
	}
	return verifyUpdatedExecutable(executable, latest)
}

package desktop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/childproc"
)

const maxUpdateSize = 512 << 20
const releaseRoot = "https://github.com/" + appRepository + "/releases"

type UpdateAsset struct {
	Name, URL, SHA256 string
	Size              int64
}

func updatePackage(version, system, architecture, format string) string {
	if architecture != "amd64" && architecture != "arm64" {
		return ""
	}
	switch system {
	case "ios":
		if architecture == "arm64" {
			return "ProxySail-" + version + "-iOS.ipa"
		}
	case "android":
		if architecture == "amd64" {
			architecture = "x86_64"
		}
		return "ProxySail-" + version + "-Android-" + architecture + ".apk"
	case "windows":
		if format == "portable" {
			return "ProxySail-" + version + "-windows-" + architecture + "-portable.zip"
		}
		return "ProxySail-" + version + "-windows-" + architecture + "-setup.exe"
	case "darwin":
		return "ProxySail-" + version + "-macos-" + architecture + ".pkg"
	case "linux":
		machine := "x86_64"
		if architecture == "arm64" {
			machine = "aarch64"
		}
		switch format {
		case "deb":
			return "proxysail_" + version + "_" + architecture + ".deb"
		case "rpm":
			return "proxysail-" + version + "-1." + machine + ".rpm"
		case "arch":
			return "proxysail-" + version + "-1-" + machine + ".pkg.tar.zst"
		case "portable":
			return "proxysail-" + version + "-linux-" + architecture + ".tar.gz"
		}
	}
	return ""
}

func updateFormat(executable string) string {
	if appmeta.Portable() {
		return "portable"
	}
	if runtime.GOOS != "linux" {
		return ""
	}
	// The Debian installer places the application under the desktop user's home.
	if home, err := os.UserHomeDir(); err == nil && executable == filepath.Join(home, ".local", "opt", "proxysail", "proxysail") {
		if _, err := os.Stat("/var/lib/proxysail/install-user"); err == nil {
			return "deb"
		}
	}
	if executable != "/usr/bin/proxysail" && executable != "/bin/proxysail" {
		if filepath.Base(executable) == "proxysail" && filepath.Base(filepath.Dir(executable)) == "proxysail" {
			if _, err := os.Stat(filepath.Join(filepath.Dir(executable), "uninstall.sh")); err == nil {
				return "portable"
			}
		}
		return ""
	}
	source, _ := os.ReadFile("/etc/os-release")
	for _, line := range strings.Split(string(source), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok || key != "ID" && key != "ID_LIKE" {
			continue
		}
		for _, id := range strings.Fields(strings.Trim(value, "\"'")) {
			switch id {
			case "ubuntu", "debian":
				return "deb"
			case "fedora", "rhel", "centos", "suse", "opensuse", "opensuse-tumbleweed", "opensuse-leap":
				return "rpm"
			case "arch", "archlinux":
				return "arch"
			}
		}
	}
	return ""
}

func (a *App) DownloadAppUpdate(ctx context.Context, release AppRelease, directory string, progress func(int)) (string, error) {
	exe, _ := os.Executable()
	version := strings.TrimPrefix(release.Tag, "v")
	asset := release.Asset
	name := updatePackage(version, runtime.GOOS, runtime.GOARCH, updateFormat(exe))
	digest, digestErr := hex.DecodeString(asset.SHA256)
	if !appReleaseTag.MatchString(release.Tag) || name == "" || asset.Name != name ||
		asset.URL != releaseRoot+"/download/"+release.Tag+"/"+name ||
		digestErr != nil || len(digest) != sha256.Size || asset.Size < 1 || asset.Size > maxUpdateSize {
		return "", errors.New("适用于此设备的安装包暂不可下载，请稍后重试。")
	}
	client, closeClient, err := a.appUpdateClient()
	if err != nil {
		return "", err
	}
	defer closeClient()
	path := filepath.Join(directory, name)
	return path, downloadAppUpdate(ctx, client, asset, path, progress)
}

// InstallAppUpdate keeps the verified package for manual recovery on desktop only.
func (a *App) InstallAppUpdate(ctx context.Context, release AppRelease, progress func(int), installAPK func(path, version string) error) (handedOff bool, failedDirectory string, err error) {
	version := strings.TrimPrefix(release.Tag, "v")
	directory, err := os.MkdirTemp("", "proxysail-update-*")
	if err != nil {
		return false, "", err
	}
	defer func() {
		if !handedOff && failedDirectory == "" {
			_ = os.RemoveAll(directory)
		}
	}()
	path, err := a.DownloadAppUpdate(ctx, release, directory, progress)
	if err != nil {
		return false, "", err
	}
	if err = ctx.Err(); err != nil {
		return false, "", err
	}
	if installAPK != nil {
		// Android copies the APK into an install session and controls the app lifecycle.
		return false, "", installAPK(path, version)
	}
	exe, err := os.Executable()
	if err != nil {
		return false, "", err
	}
	if err = a.Disconnect(); err != nil {
		return false, directory, err
	}
	handedOff, err = applyAppInstaller(path, exe, version)
	if err != nil {
		return false, directory, err
	}
	return handedOff, "", nil
}
func verifyUpdatedExecutable(executable, latest string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	output, err := childproc.CommandContext(ctx, executable, "--version").Output()
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(output)) != latest {
		return errors.New("安装后的版本与更新版本不符")
	}
	return nil
}

func runUpdateInstaller(program string, args ...string) error {
	// Once a package transaction starts, let the system finish it even if the window closes.
	log, err := os.CreateTemp("", "proxysail-installer-*.log")
	if err != nil {
		return err
	}
	defer os.Remove(log.Name())
	defer log.Close()
	cmd := childproc.Command(program, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		if stat, statErr := log.Stat(); statErr == nil {
			const limit = 1024
			tail, _ := io.ReadAll(io.NewSectionReader(log, max(0, stat.Size()-limit), limit))
			if message := strings.TrimSpace(string(tail)); message != "" {
				return fmt.Errorf("%w：%s", err, message)
			}
		}
		return err
	}
	return nil
}
func downloadAppUpdate(ctx context.Context, client *http.Client, asset UpdateAsset, path string, report func(int)) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ProxySail/"+appmeta.Version)
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub HTTP %d", res.StatusCode)
	}
	if res.ContentLength >= 0 && res.ContentLength != asset.Size {
		return errors.New("安装包大小校验失败")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".proxysail-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	checksum := sha256.New()
	output := io.MultiWriter(file, checksum)
	if report != nil && asset.Size > 0 {
		output = io.MultiWriter(output, &updateDownloadProgress{total: asset.Size, report: report})
	}
	n, copyErr := io.Copy(output, io.LimitReader(res.Body, asset.Size+1))
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr, ctx.Err()); err != nil {
		return err
	}
	if n != asset.Size {
		return errors.New("安装包大小校验失败")
	}
	if hex.EncodeToString(checksum.Sum(nil)) != asset.SHA256 {
		return errors.New("安装包SHA-256校验失败")
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	if report != nil {
		report(100)
	}
	return nil
}

type updateDownloadProgress struct {
	total, received int64
	percent         int
	last            time.Time
	report          func(int)
}

func (p *updateDownloadProgress) Write(data []byte) (int, error) {
	p.received += int64(len(data))
	percent := min(99, int(p.received*100/p.total))
	if percent > p.percent && time.Since(p.last) >= 100*time.Millisecond {
		p.percent, p.last = percent, time.Now()
		p.report(percent)
	}
	return len(data), nil
}

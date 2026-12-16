package appmeta

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"time"
)

const Name = "ProxySail"
const ID = "proxysail"
const versionLayout = "06.0102.150405"

var versionLocation = time.FixedZone("UTC+8", 8*60*60)
var commitTime = buildCommitTime()
var Version = buildVersion()

func CommitTime() time.Time { return commitTime }

func ParseVersion(version string) (time.Time, error) {
	return time.ParseInLocation(versionLayout, version, versionLocation)
}

func buildVersion() string {
	if commitTime.IsZero() {
		return "dev"
	}
	return commitTime.In(versionLocation).Format(versionLayout)
}

func buildCommitTime() time.Time {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.time" {
				committed, _ := time.Parse(time.RFC3339, setting.Value)
				return committed
			}
		}
	}
	return time.Time{}
}

// Set only by the Windows portable build. A folder beside an installed
// executable must never override the data path selected during installation.
var portableBuild string

func Portable() bool { return portableBuild == "1" }

func DataDir() (string, error) {
	if Portable() {
		exe, err := os.Executable()
		if err != nil {
			return "", err
		}
		return filepath.Join(filepath.Dir(exe), "user-data"), nil
	}
	if override := os.Getenv("PROXYSAIL_HOME"); override != "" {
		return filepath.Abs(override)
	}
	if dir, err := installedDataDir(); dir != "" || err != nil {
		return dir, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".proxysail"), nil
}
func Prepare(dir string) error {
	for _, name := range []string{"", "logs", "runtime", "cache"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(path, 0700); err != nil {
			return err
		}
		if err := os.Chmod(path, 0700); err != nil {
			return err
		}
	}
	// Child cores and library caches stay inside the same application data directory.
	for key, value := range map[string]string{"TMPDIR": filepath.Join(dir, "runtime"), "XDG_CACHE_HOME": filepath.Join(dir, "cache")} {
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	return nil
}

package childproc

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
)

// Only hand web links to the default browser, never a program or shell verb.
func OpenURL(target string) error {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return errors.New("invalid browser URL")
	}
	return open(target)
}

func OpenDirectory(path string) error {
	if !filepath.IsAbs(path) {
		return os.ErrInvalid
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return os.ErrInvalid
	}
	return open(path)
}

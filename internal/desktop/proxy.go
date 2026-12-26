package desktop

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/goccy/go-json"
)

type SystemProxy struct{ Path string }

// Publish the complete recovery state before the first OS setting changes.
func (p SystemProxy) save(values any) error {
	if _, err := os.Stat(p.Path); err == nil {
		return errors.New("上次的系统代理尚未恢复，请先断开并重试")
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p.Path), ".proxy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(values)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), p.Path)
}

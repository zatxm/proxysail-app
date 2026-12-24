package mobilevpn

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	json "github.com/goccy/go-json"
)

// The iOS packet tunnel runs in a separate sandbox. Send only the referenced
// binary sets, using the existing 1 MiB tunnel startup message.
func PackRuleSets(route map[string]any, dir string) error {
	sets, _ := route["rule_set"].([]any)
	if len(sets) == 0 {
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	remaining := int64(1 << 20)
	for _, value := range sets {
		set, _ := value.(map[string]any)
		path, _ := set["path"].(string)
		name, err := filepath.Rel(dir, path)
		if err != nil || !strings.HasSuffix(name, ".srs") || !filepath.IsLocal(name) {
			return errors.New("invalid VPN rule set path")
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(f, remaining+1))
		f.Close()
		if err != nil {
			return err
		}
		remaining -= int64(len(data))
		if remaining < 0 {
			return errors.New("iOS VPN 配置不能超过 1 MiB")
		}
		delete(set, "path")
		set["data"] = data
	}
	return nil
}

func TunnelConfig(raw []byte, dir, cache string) ([]byte, error) {
	var cfg map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	exp, _ := cfg["experimental"].(map[string]any)
	if file, ok := exp["cache_file"].(map[string]any); ok {
		file["path"] = filepath.Join(cache, "dns-cache")
	}
	route, _ := cfg["route"].(map[string]any)
	sets, _ := route["rule_set"].([]any)
	for i, value := range sets {
		set, _ := value.(map[string]any)
		encoded, _ := set["data"].(string)
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(data) == 0 || set["type"] != "local" || set["format"] != "binary" {
			return nil, errors.New("invalid VPN rule set")
		}
		path := filepath.Join(dir, fmt.Sprintf("%d.srs", i))
		if err := os.WriteFile(path, data, 0600); err != nil {
			return nil, err
		}
		delete(set, "data")
		set["path"] = path
	}
	return json.Marshal(cfg)
}

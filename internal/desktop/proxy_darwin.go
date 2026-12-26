//go:build !ios

package desktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/childproc"
)

func ProxySupported() bool { return true }

func networkSetup(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := childproc.CommandContext(ctx, "/usr/sbin/networksetup", args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(out), "** Error:") {
		return "", fmt.Errorf("networksetup %s: %s", args[0], strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

type macProxy struct {
	Service, Kind, Host string
	Port, Applied       int
	Enabled             bool
}

func (v macProxy) read() (macProxy, error) {
	text, err := networkSetup("-get"+v.Kind, v.Service)
	if err != nil {
		return v, err
	}
	v.Host, v.Port, v.Enabled = "", 0, false
	seen := false
	for line := range strings.SplitSeq(text, "\n") {
		k, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch k {
		case "Server":
			v.Host = value
		case "Port":
			v.Port, _ = strconv.Atoi(value)
		case "Enabled", "Auto Proxy Discovery":
			v.Enabled = value == "Yes" || value == "On"
			seen = true
		case "Authenticated Proxy Enabled":
			if value == "1" || value == "Yes" {
				return v, errors.New("请先关闭原有的认证系统代理")
			}
		}
	}
	if !seen {
		return v, fmt.Errorf("networksetup: %s", text)
	}
	return v, nil
}

func (v macProxy) set(enabled bool) error {
	key := v.Kind + "state"
	switch v.Kind {
	case "proxyautodiscovery":
		key = v.Kind
	case "autoproxyurl":
		key = "autoproxystate"
	}
	value := "off"
	if enabled {
		value = "on"
	}
	_, err := networkSetup("-set"+key, v.Service, value)
	return err
}

func (p SystemProxy) Enable(port int) error {
	lines, err := networkSetup("-listallnetworkservices")
	if err != nil {
		return err
	}
	var saved []macProxy
	_, lines, _ = strings.Cut(lines, "\n")
	for name := range strings.SplitSeq(lines, "\n") {
		if name == "" || strings.HasPrefix(name, "*") {
			continue
		}
		for _, kind := range []string{"webproxy", "securewebproxy", "socksfirewallproxy", "autoproxyurl", "proxyautodiscovery"} {
			v, err := (macProxy{Service: name, Kind: kind, Applied: port}).read()
			if err != nil {
				return err
			}
			if (kind == "autoproxyurl" || kind == "proxyautodiscovery") && !v.Enabled {
				continue
			}
			saved = append(saved, v)
		}
	}
	if len(saved) == 0 {
		return errors.New("找不到可用的网络服务")
	}
	if err = p.save(saved); err != nil {
		return err
	}
	for _, v := range saved {
		if v.Kind == "autoproxyurl" || v.Kind == "proxyautodiscovery" {
			err = v.set(false)
		} else {
			_, err = networkSetup("-set"+v.Kind, v.Service, "127.0.0.1", strconv.Itoa(port), "off")
		}
		if err != nil {
			return errors.Join(err, p.Restore())
		}
	}
	return nil
}

func (p SystemProxy) Restore() error {
	raw, err := os.ReadFile(p.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved []macProxy
	if err = json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	var failed error
	for _, v := range saved {
		cur, err := v.read()
		if err == nil {
			if v.Kind == "autoproxyurl" || v.Kind == "proxyautodiscovery" {
				if !cur.Enabled {
					err = v.set(v.Enabled)
				}
			} else if cur.Host == "127.0.0.1" && cur.Port == v.Applied {
				if v.Host != "" && v.Port > 0 {
					_, err = networkSetup("-set"+v.Kind, v.Service, v.Host, strconv.Itoa(v.Port), "off")
				}
				if err == nil && (!v.Enabled || !cur.Enabled) {
					err = v.set(false)
				}
			}
		}
		failed = errors.Join(failed, err)
	}
	if failed != nil {
		return failed
	}
	return os.Remove(p.Path)
}

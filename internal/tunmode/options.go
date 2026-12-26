package tunmode

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

type Options struct {
	MTU       int    `json:"mtu,omitempty"`
	Manual    bool   `json:"manual,omitempty"`
	Relaxed   bool   `json:"relaxed,omitempty"`
	SystemDNS bool   `json:"systemDNS,omitempty"`
	Exclude   string `json:"exclude,omitempty"`
	Apps      string `json:"apps,omitempty"`
	AllowOnly bool   `json:"allowOnly,omitempty"`
}

var packageName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$`)

func (o Options) Validate() error {
	if o.MTU != 0 && (o.MTU < 1280 || o.MTU > 1500) {
		return fmt.Errorf("MTU 必须为 1280–1500")
	}
	if len(o.Exclude) > 2048 || len(strings.Fields(o.Exclude)) > 32 {
		return fmt.Errorf("最多排除 32 个网段")
	}
	for _, value := range strings.Fields(o.Exclude) {
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Bits() == 0 || p != p.Masked() {
			return fmt.Errorf("无效的排除网段：%s", value)
		}
	}
	if len(o.Apps) > 8192 || o.AllowOnly && strings.TrimSpace(o.Apps) == "" {
		return fmt.Errorf("请检查应用包名列表")
	}
	for _, name := range strings.Fields(o.Apps) {
		if !packageName.MatchString(name) {
			return fmt.Errorf("无效的应用包名：%s", name)
		}
	}
	return nil
}

type optionsKey struct{}

func WithOptions(ctx context.Context, o Options) context.Context {
	return context.WithValue(ctx, optionsKey{}, o)
}
func FromContext(ctx context.Context) Options { o, _ := ctx.Value(optionsKey{}).(Options); return o }

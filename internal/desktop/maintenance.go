package desktop

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zatxm/proxysail-app/internal/profile"
	"go.uber.org/zap"
)

func (a *App) httpTestNodeContext(ctx context.Context, node profile.Node, s profile.Settings, connected bool) (int64, error) {
	node.DialProxy = &s.Proxy.Upstream
	node.TCP = &s.TCP
	timeout := s.TestSeconds()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	probe := a.engine.ProbeHTTP
	if connected {
		probe = a.engine.ProbeConnected
	}
	ms, err := probe(ctx, node, s)
	// A timed-out standalone Core process can report "signal: killed".
	if err != nil && ctx.Err() != nil {
		return 0, ctx.Err()
	}
	return ms, err
}

var probeErrorURL = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+`)

func (a *App) reportNodeProbeFailure(node profile.Node, upstream profile.UpstreamProxy, err error) error {
	cause := safeProbeError(node, upstream, err)
	fields := []zap.Field{zap.String("node", node.Name), zap.String("protocol", node.Kind()), zap.String("error", cause)}
	if upstream.Enabled {
		address := net.JoinHostPort(upstream.Server, strconv.Itoa(upstream.Port))
		fields = append(fields, zap.String("upstream", address))
		cause = fmt.Sprintf("%s\n前置代理 %s", cause, address)
	}
	a.log.Warn("node connectivity test failed", fields...)
	return errors.New(cause)
}

func safeProbeError(node profile.Node, upstream profile.UpstreamProxy, err error) string {
	message := probeErrorURL.ReplaceAllString(err.Error(), "[URL]")
	secrets := []string{upstream.Username, upstream.Password}
	collect := func(n profile.Node) {
		secrets = append(secrets, n.Password, n.TextOption("username"), n.TextOption("uuid"))
		if protocol, ok := profile.ProtocolByID(n.Kind()); ok {
			for _, field := range protocol.Fields {
				if field.Secret {
					secrets = append(secrets, n.TextOption(field.Key))
				}
			}
		}
	}
	collect(node)
	if node.Dialer != nil {
		for _, hop := range node.Dialer.Nodes {
			collect(hop)
		}
	}
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]string, 0, 2*len(secrets))
	for _, secret := range secrets {
		if secret != "" {
			pairs = append(pairs, secret, "[redacted]")
		}
	}
	message = strings.NewReplacer(pairs...).Replace(message)
	message = strings.Join(strings.Fields(message), " ")
	const maxReasonLength = 512
	if text := []rune(message); len(text) > maxReasonLength {
		message = string(text[:maxReasonLength]) + "…"
	}
	return message
}

func (a *App) ClearLogs(kind string) error {
	if kind == "app" {
		return a.logs.Clear()
	}
	return a.networkLogs.Clear(kind)
}
func (a *App) pruneLogs() {
	days := a.config.Settings.LogRetention
	_ = a.networkLogs.Prune(days)
	if days <= 0 {
		return
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	dir := filepath.Join(filepath.Dir(a.path), "logs")
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "app-") {
			continue
		}
		if info, err := entry.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}

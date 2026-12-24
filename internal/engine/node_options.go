package engine

import (
	"context"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func nodeConnectionIssue(n profile.Node) error {
	raw, err := json.Marshal(map[string]any{"outbounds": appendUpstream([]any{coreOutbound(n)}, n.DialProxy), "route": map[string]any{"final": "proxy"}})
	if err != nil {
		return err
	}
	program, err := coreipc.Executable(FindCore())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, err = coreipc.RunCommand(ctx, program, coreipc.Request{Op: "check", Config: raw})
	return err
}
func NodeOptionsIssue(n profile.Node) string {
	if err := nodeConnectionIssue(n); err != nil {
		return err.Error()
	}
	return ""
}

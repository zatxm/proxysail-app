package engine

import (
	"context"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func nodeConnectionIssue(n profile.Node) error {
	config := map[string]any{"route": map[string]any{"final": "proxy"}}
	setOutbounds(config, appendUpstream(appendNode(nil, n, "proxy", n.DialProxy), n.DialProxy))
	raw, err := json.Marshal(config)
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

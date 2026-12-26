package engine

import (
	"bytes"
	"context"

	"github.com/goccy/go-json"

	"net/http"
	"net/url"
	"time"
)

type fallbackGroup struct {
	rotate   bool
	tag      string
	members  []string
	url      string
	interval int
}

func monitorFallback(control, secret string, done <-chan struct{}, group fallbackGroup) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	query := "/delay?timeout=5000&expected=200-399&url=" + url.QueryEscape(group.url)
	chosen := ""
	start := 0
	for {
		for offset := range group.members {
			if ctx.Err() != nil {
				return
			}
			i := (start + offset) % len(group.members)
			member := group.members[i]
			if controllerRequest(ctx, control, secret, http.MethodGet, "/proxies/"+url.PathEscape(member)+query, nil, nil) != nil {
				continue
			}
			if member != chosen {
				body, _ := json.Marshal(map[string]string{"name": member})
				if controllerRequest(ctx, control, secret, http.MethodPut, "/proxies/"+url.PathEscape(group.tag), bytes.NewReader(body), nil) != nil {
					continue
				}
				chosen = member
			}
			if group.rotate {
				start = (i + 1) % len(group.members)
			}
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(group.interval) * time.Second):
		}
	}
}

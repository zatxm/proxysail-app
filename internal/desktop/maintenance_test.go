package desktop

import (
	"errors"
	"strings"
	"testing"

	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestSafeProbeErrorRedactsURLAndCredentials(t *testing.T) {
	node := profile.Node{Password: "private-node-password"}
	upstream := profile.UpstreamProxy{Username: "agent", Password: "agent-key"}
	cause := errors.New(`Get "https://example.test/check?token=private-token": upstream agent with agent-key and private-node-password: connection refused`)
	got := safeProbeError(node, upstream, cause)
	if !strings.Contains(got, "connection refused") || strings.Contains(got, "private-") || strings.Contains(got, "agent") {
		t.Fatalf("unexpected sanitized reason: %s", got)
	}
}

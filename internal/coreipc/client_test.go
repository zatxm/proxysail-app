package coreipc

import (
	"context"
	"os"
	"testing"
	"time"
)

// Run on the target OS with the actual stripped backend used by the installer.
func TestBundledBackendPipes(t *testing.T) {
	path := os.Getenv("PROXYSAIL_CORE_TEST_BINARY")
	if path == "" {
		t.Skip("requires the built application backend")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	req := Request{Op: "check", ID: 37, Config: []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`)}
	reply, err := RunCommand(ctx, path, req)
	if err != nil || reply.ID != req.ID {
		t.Fatalf("check through bundled IPC backend: id=%d err=%v", reply.ID, err)
	}
}

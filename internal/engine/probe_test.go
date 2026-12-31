package engine

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-core/v26"
)

type probeSession struct {
	coreipc.Session
	last coreipc.Request
}

func (p *probeSession) Call(ctx context.Context, req coreipc.Request) (coreipc.Response, error) {
	p.last = req
	return p.Session.Call(ctx, req)
}

func TestConnectedProbeUsesOnlyActiveGlobalRoute(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	server, err := proxysail.New(ctx, []byte(`{"inbounds":[{"tag":"peer","type":"socks","listen":"127.0.0.1"}],"outbounds":[{"type":"direct","tag":"direct"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	addr, err := net.ResolveTCPAddr("tcp", server.Address("peer"))
	if err != nil {
		t.Fatal(err)
	}
	node := profile.Node{ID: "active", Name: "test", Type: "socks5", Server: "127.0.0.1", Port: addr.Port}
	c := profile.Default()
	c.Settings.Mode, c.Settings.TestURL = "global", origin.URL
	c.Selected, c.Nodes = node.ID, []profile.Node{node}
	e := New("", t.TempDir(), nil)
	defer e.Stop()
	for _, bypass := range []bool{false, true} {
		c.Settings.BypassLAN, c.Settings.Port = bypass, freePort(t)
		if err := e.Start(c); err != nil {
			t.Fatal(err)
		}
		recorder := &probeSession{Session: e.runtime}
		e.runtime = recorder
		for _, tc := range []struct {
			id    string
			batch bool
		}{{"active", false}, {"other", false}, {"active", true}, {"active", false}} {
			testNode := node
			testNode.ID = tc.id
			probe := e.ProbeConnected
			if tc.batch {
				probe = e.ProbeHTTP
			}
			ms, err := probe(ctx, testNode, c.Settings)
			wantActive := !bypass && !tc.batch && tc.id == node.ID
			if err != nil || ms < 1 || (recorder.last.Op == "probe-active") != wantActive || (len(recorder.last.Config) == 0) != wantActive {
				t.Fatalf("bypass=%t probe=%+v op=%s latency=%d err=%v", bypass, tc, recorder.last.Op, ms, err)
			}
		}
		e.Stop()
	}
}

type Probe struct{ runtime *proxysail.Runtime }

func (p *Probe) DialContext(ctx context.Context, address string) (net.Conn, error) {
	return p.runtime.Dial(ctx, "tcp", address)
}
func (p *Probe) Close() error { return p.runtime.Close() }
func (e *Engine) ProbeClient(ctx context.Context, n profile.Node) (*Probe, error) {
	raw, err := probeConfig(n, profile.Settings{})
	if err != nil {
		return nil, err
	}
	rt, err := proxysail.New(ctx, raw)
	if err != nil {
		return nil, err
	}
	if err = rt.Start(); err != nil {
		rt.Close()
		return nil, err
	}
	return &Probe{rt}, nil
}

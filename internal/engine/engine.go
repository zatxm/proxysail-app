package engine

import (
	"context"
	"errors"
	"fmt"
	"github.com/goccy/go-json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/mobilevpn"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/routing"
	"github.com/zatxm/proxysail-app/internal/traffic"
	"github.com/zatxm/proxysail-app/internal/tunmode"
	"go.uber.org/zap"
)

type Status struct {
	Connected     bool   `json:"connected"`
	StartedAt     int64  `json:"startedAt"`
	Upload        int64  `json:"upload"`
	Download      int64  `json:"download"`
	UploadRate    int64  `json:"uploadRate"`
	DownloadRate  int64  `json:"downloadRate"`
	Connections   int    `json:"connections"`
	Error         string `json:"error"`
	CoreAvailable bool   `json:"coreAvailable"`
}

type Engine struct {
	mu          sync.Mutex
	runtime     coreipc.Session
	probeNodeID string
	mobile      coreipc.Launcher
	proxy       *url.URL
	cancel      context.CancelFunc

	traffic        *traffic.Store
	trafficQueue   *trafficQueue
	dnsPorts       []int
	dnsServers     []any
	dnsConfig      profile.Config
	fallbackGroups []fallbackGroup

	front                      *proxyFront
	path, dir, control, secret string
	done                       chan struct{}
	status                     Status
	lastSample                 time.Time
	log                        *zap.Logger
}

func New(path, dir string, log *zap.Logger) *Engine {
	if log == nil {
		log = zap.NewNop()
	}
	return &Engine{path: path, dir: dir, log: log}
}
func FindCore() string                                      { exe, _ := os.Executable(); return exe }
func (e *Engine) CorePath() string                          { return e.path }
func (e *Engine) Start(c profile.Config) error              { return e.StartContext(context.Background(), c) }
func (e *Engine) SetMobileLauncher(launch coreipc.Launcher) { e.mobile = launch }
func (e *Engine) StartContext(ctx context.Context, c profile.Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.runtime != nil {
		return errors.New("请先断开连接")
	}
	if err := os.MkdirAll(e.dir, 0700); err != nil {
		return err
	}
	success := false
	defer func() {
		if !success {
			e.cleanup()
		}
	}()
	node := selectedNode(c)
	mobile := e.mobile != nil
	ios := mobile && runtime.GOOS == "ios"
	useTunnel := mobile || c.Settings.TUN
	opts := c.Settings.Tunnel
	if runtime.GOOS != "linux" {
		opts.Manual, opts.Relaxed = false, false
	}
	if !mobile && runtime.GOOS != "linux" {
		opts.MTU, opts.Exclude, opts.SystemDNS = 0, "", false
	}
	if runtime.GOOS != "android" {
		opts.Apps, opts.AllowOnly = "", false
	}
	if err := opts.Validate(); err != nil {
		return err
	}
	if c.Settings.Mode != "direct" && node.ID == "" {
		return errors.New("请先选择一个节点")
	}
	if c.Settings.Mode == "rule" {
		var parsed routing.Parsed
		var err error
		if c.Routing != nil {
			parsed = *c.Routing
		} else {
			parsed, err = profile.EffectiveRouting(c)
			if err != nil {
				return err
			}
		}
		if err = profile.InsertCustomRouting(&parsed, c.Rules); err != nil {
			return err
		}
		c.Rules = nil
		if err = routing.ResolveSets(ctx, &parsed, e.path, e.dir); err != nil {
			return err
		}
		c.Routing = &parsed
	}
	publicPort := c.Settings.Port
	useFront := c.Settings.Mode == "rule" && c.Routing != nil && len(c.Routing.Rewrites) > 0
	if c.Routing != nil {
		for _, rule := range c.Routing.Rules {
			useFront = useFront || c.Settings.Mode == "rule" && rule.Type == "USER-AGENT"
		}
	}
	useFront = useFront && !mobile
	// Reserve the public port before allocating private listeners.
	var reservations []net.Listener
	private := mobile && !c.Settings.Proxy.MobileListener
	if !private {
		reservation, portErr := net.Listen("tcp", net.JoinHostPort(c.Settings.Proxy.ListenHost(), fmt.Sprint(publicPort)))
		if portErr != nil {
			return fmt.Errorf("本地代理端口不可用：%w", portErr)
		}
		reservations = append(reservations, reservation)
	}
	releaseReservations := func() {
		for _, l := range reservations {
			l.Close()
		}
		reservations = nil
	}
	defer releaseReservations()
	reserve := func() (int, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		reservations = append(reservations, l)
		return l.Addr().(*net.TCPAddr).Port, nil
	}
	if useFront {
		var err error
		c.Settings.Port, err = reserve()
		if err != nil {
			return err
		}
		c.ForceProxyPort, err = reserve()
		if err != nil {
			return err
		}
		c.ForceDirectPort, err = reserve()
		if err != nil {
			return err
		}
		c.PolicyPorts = map[string]int{}
		for _, rule := range c.Routing.Rules {
			if rule.Type == "USER-AGENT" && rule.Action != "proxy" && rule.Action != "direct" && rule.Action != "reject" && c.PolicyPorts[rule.Action] == 0 {
				c.PolicyPorts[rule.Action], err = reserve()
				if err != nil {
					return err
				}
			}
		}
	}
	p := c.Settings.Proxy
	if private {
		// Other apps can reach loopback. Use fresh credentials and never inherit LAN sharing.
		var err error
		publicPort, err = reserve()
		if err != nil {
			return err
		}
		p = profile.ProxySettings{Authentication: true, Username: "proxysail", Password: profile.ID(), Upstream: p.Upstream}
		c.Settings.Proxy, c.Settings.Port = p, publicPort
	}
	e.proxy = &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", fmt.Sprint(publicPort))}
	if p.Authentication {
		e.proxy.User = url.UserPassword(p.Username, p.Password)
	}
	e.secret = profile.ID()
	controlPort, controlErr := reserve()
	if controlErr != nil {
		return controlErr
	}
	if mobile {
		c.Settings.Interface = ""
	}
	config := buildConfig(c, net.JoinHostPort("127.0.0.1", fmt.Sprint(controlPort)), e.secret, useTunnel)
	if c.Settings.DNS != nil && (c.Settings.DNS.Persist || c.Settings.DNS.FakeIP) {
		config["experimental"].(map[string]any)["cache_file"] = map[string]any{"enabled": true, "path": filepath.Join(e.dir, "dns-cache"), "cache_id": "proxysail", "store_dns": c.Settings.DNS.Persist, "store_fakeip": c.Settings.DNS.FakeIP}
	}
	var err error
	if useFront {
		in := config["inbounds"].([]any)[0].(map[string]any)
		in["listen"] = "127.0.0.1"
		delete(in, "users")
	}
	if err := e.preparePolicies(ctx, c, config); err != nil {
		return err
	}
	if useTunnel {
		in := tunmode.Inbound(c.Settings.UDP.Seconds())
		inbounds := config["inbounds"].([]any)
		route := config["route"].(map[string]any)
		if mobile {
			in["auto_route"], in["strict_route"], in["dns_mode"] = false, false, "hijack"
			if ios {
				if err := mobilevpn.PackRuleSets(route, filepath.Join(filepath.Dir(e.dir), "rules-data")); err != nil {
					return err
				}
			}
		}
		if opts.MTU != 0 {
			in["mtu"] = opts.MTU
		}
		if opts.SystemDNS {
			in["dns_mode"] = "disabled"
		}
		if opts.Manual {
			in["auto_route"] = false
		}
		if opts.Manual || opts.Relaxed {
			in["strict_route"] = false
		}
		config["inbounds"] = append(inbounds, in)
		if !opts.SystemDNS {
			route["rules"] = append([]any{map[string]any{"inbound": []string{"tun-in"}, "port": []int{53}, "action": "hijack-dns"}}, route["rules"].([]any)...)
		}
		if !mobile && c.Settings.Interface == "" {
			route["auto_detect_interface"] = true
		}
	}

	ports, release, err := configureDNSChecks(config)
	if err != nil {
		return err
	}
	defer release()
	raw, err := json.Marshal(config)
	if err != nil {
		return err
	}
	// The lifetime belongs to Stop; a completed UI operation must not terminate the core.
	runCtx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	stopStartup := context.AfterFunc(ctx, cancel)
	defer stopStartup()
	var record func(traffic.Entry)
	if e.traffic != nil {
		e.trafficQueue = newTrafficQueue(e.traffic, e.log)
		push, selected := e.trafficQueue.push, c.Selected
		record = func(entry traffic.Entry) {
			if entry.Kind == "proxy" && (entry.Outbound == "proxy" || entry.Outbound == "" && entry.Policy == "proxy") {
				entry.Node = selected
			}
			push(entry)
		}
	}
	release()
	releaseReservations()
	startup, cancelStartup := context.WithTimeout(runCtx, 100*time.Second)
	defer cancelStartup()
	request := coreipc.Request{Op: "start", Config: raw, TUN: useTunnel, Tunnel: opts, Logging: e.logging(c.Settings.ProxyLog)}
	var session coreipc.Session
	if mobile {
		session, err = e.mobile(startup, request, record)
	} else {
		program, findErr := coreipc.Executable(e.path)
		if findErr != nil {
			return findErr
		}
		session, err = coreipc.Launch(startup, program, request, record)
	}
	if err != nil {
		return err
	}
	e.runtime = session
	// Only an unconditional global route guarantees the probe uses the selected node.
	if c.Settings.Mode == "global" && !c.Settings.BypassLAN {
		e.probeNodeID = c.Selected
	}
	e.control = session.ControllerAddress()
	if ios && e.control == "" {
		e.control = net.JoinHostPort("127.0.0.1", fmt.Sprint(controlPort))
	}
	e.done = make(chan struct{})
	for _, group := range e.fallbackGroups {
		go monitorFallback(e.control, e.secret, e.done, group)
	}
	e.dnsPorts = ports
	e.dnsServers = probeServers(config["dns"].(map[string]any))
	e.dnsConfig = profile.Config{Selected: c.Selected, Settings: profile.Settings{Mode: c.Settings.Mode, TUN: c.Settings.TUN, DNS: c.Settings.DNS}}
	for _, n := range c.Nodes {
		if n.ID == c.Selected || c.Settings.DNS != nil && n.ID == c.Settings.DNS.ProxyNode {
			e.dnsConfig.Nodes = append(e.dnsConfig.Nodes, profile.Node{ID: n.ID, Name: n.Name})
		}
	}
	if useFront {
		e.front, err = newProxyFront(publicPort, c.Settings.Port, c.ForceProxyPort, c.ForceDirectPort, *c.Routing, c.Settings.Proxy, c.PolicyPorts, e.path)
		if err != nil {
			e.cleanup()
			return err
		}
	}

	stopStartup()
	if err = ctx.Err(); err != nil {
		return err
	}
	success = true
	e.status = Status{Connected: true, CoreAvailable: true, StartedAt: time.Now().UnixMilli()}
	e.lastSample = time.Now()
	return nil
}
func (e *Engine) cleanup() {
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	if e.done != nil {
		close(e.done)
		e.done = nil
	}
	e.fallbackGroups = nil
	if e.front != nil {
		e.front.Close()
		e.front = nil
	}
	if e.runtime != nil {
		e.runtime.Close()
		e.runtime = nil
	}
	// After the runtime stops logging, flush its connection records.
	if e.trafficQueue != nil {
		e.trafficQueue.close()
		e.trafficQueue = nil
	}
	e.dnsPorts = nil
	e.probeNodeID = ""
	e.proxy = nil
	e.dnsServers = nil
	e.dnsConfig = profile.Config{}
}
func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cleanup()
	e.status = Status{CoreAvailable: true}
}
func (e *Engine) Connected() bool { return e.State().Connected }
func (e *Engine) ProxyURL() *url.URL {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.connected() || e.proxy == nil {
		return nil
	}
	address := *e.proxy
	return &address
}
func (e *Engine) State() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status.CoreAvailable = true
	e.status.Connected = e.connected()
	return e.status
}
func (e *Engine) Snapshot() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.connected() {
		e.status.CoreAvailable = true
		return e.status
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	response, err := e.runtime.Call(ctx, coreipc.Request{Op: "stats"})
	if err != nil || response.Stats == nil {
		return e.status
	}
	stats := response.Stats
	now := time.Now()
	elapsed := now.Sub(e.lastSample).Seconds()
	up, down := int64(stats.Uplink), int64(stats.Downlink)
	if elapsed > 0 {
		e.status.UploadRate = int64(float64(up-e.status.Upload) / elapsed)
		e.status.DownloadRate = int64(float64(down-e.status.Download) / elapsed)
	}
	e.status.Upload, e.status.Download, e.status.Connections = up, down, int(stats.Connections)
	e.lastSample = now
	return e.status
}
func selectedNode(c profile.Config) profile.Node {
	for _, n := range c.Nodes {
		if n.ID == c.Selected {
			return n
		}
	}
	return profile.Node{}
}

func (e *Engine) connected() bool {
	if e.runtime == nil {
		return false
	}
	select {
	case <-e.runtime.Done():
		message := "ProxySail网络后端已退出"
		if err := e.runtime.Err(); err != nil {
			message += "：" + err.Error()
		}
		e.cleanup()
		e.status = Status{CoreAvailable: true, Error: message}
		return false
	default:
	}
	return true
}

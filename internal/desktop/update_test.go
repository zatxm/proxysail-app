package desktop

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/corebackend"
	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/traffic"
	"github.com/zatxm/proxysail-core/v26/native"
)

func TestAppUpdateProxyRequiresConnection(t *testing.T) {
	a := testApp(t)
	settings := a.GetState().Config.Settings
	settings.UpdateViaProxy = true
	if err := a.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	a.client.Transport = releaseRoundTrip(func(*http.Request) (*http.Response, error) {
		t.Error("check tried a direct request with the proxy enabled")
		return nil, errors.New("unexpected request")
	})
	for _, mobile := range []bool{false, true} {
		a.mobile = mobile
		if _, err := a.LatestAppRelease(t.Context()); !errors.Is(err, ErrUpdateProxyDisconnected) {
			t.Fatalf("check without a proxy connection (mobile=%t): %v", mobile, err)
		}
	}
}

func TestMobileUpdatePackage(t *testing.T) {
	if got := updatePackage("1.2.3", "ios", "arm64", ""); got != "ProxySail-1.2.3-iOS.ipa" {
		t.Fatal(got)
	}
	for arch, abi := range map[string]string{"amd64": "x86_64", "arm64": "arm64"} {
		if got := updatePackage("1.2.3", "android", arch, ""); got != "ProxySail-1.2.3-Android-"+abi+".apk" {
			t.Fatal(got)
		}
	}
}

func TestAppUpdateUsesConnectedProxy(t *testing.T) {
	t.Run("desktop", func(t *testing.T) { checkUpdateProxy(t, autoSelectApp(t)) })
	t.Run("mobile", func(t *testing.T) {
		a := testApp(t)
		a.config.Settings.Mode = "global"
		a.UseMobileLauncher(func(ctx context.Context, req coreipc.Request, record func(traffic.Entry)) (coreipc.Session, error) {
			device, peer := net.Pipe()
			t.Cleanup(func() { peer.Close() })
			return coreipc.LaunchEmbedded(ctx, req, record, func(ctx context.Context, r io.Reader, w io.Writer) error {
				return corebackend.RunAttached(ctx, r, w, func(context.Context) (corebackend.Tunnel, error) {
					return corebackend.Tunnel{Device: device, Info: native.DesktopTUNInfo{Name: "test-vpn"}}, nil
				})
			})
		})
		checkUpdateProxy(t, a)
	})
}

func checkUpdateProxy(t *testing.T, a *App) {
	const payload = "test installer"
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer origin.Close()
	var checks, downloads atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Error("update must use an HTTPS tunnel")
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		switch r.Host {
		case "api.github.com:443":
			checks.Add(1)
			w.WriteHeader(http.StatusBadGateway)
		case origin.Listener.Addr().String():
			downloads.Add(1)
			autoProxyTunnel(w, r)
		default:
			t.Errorf("unexpected tunnel target: %s", r.Host)
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer upstream.Close()
	node := autoHTTPNode("update-test", upstream.URL)
	a.config.Nodes, a.config.Selected = []profile.Node{node}, node.ID
	a.config.Settings.Proxy = profile.ProxySettings{Authentication: true, Username: "test-user", Password: "test-password"}
	a.config.Settings.UpdateViaProxy = true
	if err := a.Connect(); err != nil {
		t.Fatal(err)
	}
	defer a.Disconnect()
	if a.mobile {
		address := a.engine.ProxyURL()
		if address == nil || address.Hostname() != "127.0.0.1" || address.User == nil || address.User.Username() == "test-user" {
			t.Fatal("mobile app requests must use a private authenticated listener")
		}
		// Cancel the actual DNS traffic but exercise all resolver and VPN branches.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		report, err := a.engine.DNSDiagnostics(ctx, a.GetState().Config)
		if err != nil || !strings.Contains(report, "UDP/53") || !strings.Contains(report, "TCP/53") {
			t.Fatal("mobile DNS diagnostics skipped the embedded VPN", err, report)
		}
	}

	if _, err := a.LatestAppRelease(t.Context()); err == nil || checks.Load() != 1 {
		t.Fatalf("the GitHub check did not reach the connected proxy: %v, %d requests", err, checks.Load())
	}
	client, closeClient, err := a.appUpdateClient()
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient()
	client.Transport.(*http.Transport).TLSClientConfig = origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	asset := UpdateAsset{URL: origin.URL, Size: int64(len(payload)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))}
	if err := downloadAppUpdate(t.Context(), client, asset, filepath.Join(t.TempDir(), "installer"), nil); err != nil || downloads.Load() != 1 {
		t.Fatalf("installer download over the connected proxy: %v, %d requests", err, downloads.Load())
	}
	// The local test certificate is untrusted by a normal sync client. The
	// tunnel still proves that the test reached the proxy before TLS rejected it.
	target := cloudbackup.Target{Kind: "WebDAV", URL: origin.URL + "/backup.psbak", UseAppProxy: true}
	if err := a.ProbeSyncTarget(t.Context(), target, "", SyncTargetOptions{}); err == nil || downloads.Load() != 2 {
		t.Fatalf("sync connection test did not use the connected proxy: %v, %d requests", err, downloads.Load())
	}
	sub := profile.Subscription{URL: origin.URL, UseAppProxy: true}
	if _, err := a.downloadSubscription(sub); err == nil || downloads.Load() != 3 {
		t.Fatalf("subscription did not use the connected proxy: %v, %d requests", err, downloads.Load())
	}
}

func TestDownloadAppUpdateVerifiesInstaller(t *testing.T) {
	const payload = "test installer"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer server.Close()
	dir := t.TempDir()
	asset := UpdateAsset{URL: server.URL, Size: int64(len(payload)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))}
	path := filepath.Join(dir, "installer")
	last := 0
	if err := downloadAppUpdate(t.Context(), server.Client(), asset, path, func(percent int) {
		last = percent
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != payload || last != 100 {
		t.Fatalf("failed to complete the verified download: %v, progress %d", err, last)
	}
	asset.SHA256 = strings.Repeat("0", 64)
	if err := downloadAppUpdate(t.Context(), server.Client(), asset, filepath.Join(dir, "invalid"), nil); err == nil {
		t.Fatal("accepted an installer with a bad checksum")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("failed download left temporary files: %v, count %d", err, len(files))
	}
}

type releaseRoundTrip func(*http.Request) (*http.Response, error)

func (fn releaseRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestLatestAppRelease(t *testing.T) {
	a := testApp(t)
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		tag     string
		version time.Time
		wantErr bool
	}{
		{
			name:    "tag date takes precedence over release metadata",
			status:  200,
			body:    `{"tag_name":"v26.1207.153656","created_at":"2026-12-07T07:36:57Z","published_at":"2026-12-07T07:37:22Z","html_url":"https://example.invalid"}`,
			tag:     "v26.1207.153656",
			version: time.Date(2026, 12, 7, 7, 36, 56, 0, time.UTC),
		},
		{
			name:    "tag date just after local midnight",
			status:  200,
			body:    `{"tag_name":"v26.1208.000001"}`,
			tag:     "v26.1208.000001",
			version: time.Date(2026, 12, 7, 16, 0, 1, 0, time.UTC),
		},
		{
			name:    "legacy version falls back to release metadata",
			status:  200,
			body:    `{"tag_name":"v1.0.0","created_at":"2026-11-23T02:43:02Z"}`,
			tag:     "v1.0.0",
			version: time.Date(2026, 11, 23, 2, 43, 2, 0, time.UTC),
		},
		{name: "missing", status: 404, body: `{"message":"Not Found"}`},
		{name: "rate limit", status: 403, body: `{"message":"rate limit"}`, wantErr: true},
		{name: "invalid tag", status: 200, body: `{"tag_name":"../settings","created_at":"2026-11-23T02:43:02Z"}`, wantErr: true},
		{name: "missing legacy release date", status: 200, body: `{"tag_name":"v1.0.0"}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.client.Transport = releaseRoundTrip(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.String() != appReleaseAPI || req.Header.Get("Authorization") != "" {
					t.Fatalf("unexpected release request: %s %s", req.Method, req.URL)
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			release, err := a.LatestAppRelease(context.Background())
			if (err != nil) != tc.wantErr || release.Tag != tc.tag {
				t.Fatalf("result %+v, error %v", release, err)
			}
			if tc.tag != "" && (release.Page != "https://github.com/zatxm/proxysail-app/releases/tag/"+tc.tag || !release.VersionTime.Equal(tc.version)) {
				t.Fatalf("unexpected release page or version time: %+v", release)
			}
		})
	}
}

package desktop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/appmeta"
)

const appRepository = "zatxm/proxysail-app"
const appReleaseAPI = "https://api.github.com/repos/" + appRepository + "/releases/latest"

var appReleaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

var ErrUpdateProxyDisconnected = errors.New("请先连接ProxySail，再通过代理更新。")

type AppRelease struct {
	Tag         string
	Page        string
	VersionTime time.Time
	Asset       UpdateAsset
}

func (a *App) appUpdateClient() (*http.Client, func(), error) {
	a.mu.Lock()
	useProxy := a.config.Settings.UpdateViaProxy
	a.mu.Unlock()
	address, err := a.connectedProxyURL(useProxy)
	if err != nil {
		return nil, nil, ErrUpdateProxyDisconnected
	}
	client := *a.client
	client.Timeout = 0 // Checks and downloads have different request deadlines.
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		host := req.URL.Hostname()
		if len(via) >= 10 || req.URL.Scheme != "https" || req.URL.User != nil ||
			(host != "github.com" && host != "api.github.com" && !strings.HasSuffix(host, ".githubusercontent.com")) {
			return errors.New("GitHub更新地址重定向无效")
		}
		return nil
	}
	if address == nil {
		return &client, func() {}, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(address)
	client.Transport = transport
	return &client, transport.CloseIdleConnections, nil
}

func (a *App) LatestAppRelease(ctx context.Context) (AppRelease, error) {
	var result AppRelease
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, closeClient, err := a.appUpdateClient()
	if err != nil {
		return result, err
	}
	defer closeClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, appReleaseAPI, nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ProxySail")
	resp, err := client.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		return result, nil
	case http.StatusOK:
	default:
		return result, fmt.Errorf("GitHub Releases: HTTP %d", resp.StatusCode)
	}
	var release struct {
		Tag        string    `json:"tag_name"`
		CreatedAt  time.Time `json:"created_at"`
		Draft      bool      `json:"draft"`
		Prerelease bool      `json:"prerelease"`
		Assets     []struct {
			Name, State, Digest string
			Size                int64
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&release); err != nil {
		return result, fmt.Errorf("decode GitHub release: %w", err)
	}
	if len(release.Tag) > 64 || !appReleaseTag.MatchString(release.Tag) || release.Draft || release.Prerelease {
		return result, errors.New("invalid GitHub release metadata")
	}
	// On annotated tags GitHub's created_at can be later than the commit's version.
	versionTime, err := appmeta.ParseVersion(strings.TrimPrefix(release.Tag, "v"))
	if err != nil {
		if release.CreatedAt.IsZero() {
			return result, errors.New("invalid GitHub release metadata")
		}
		versionTime = release.CreatedAt
	}
	result = AppRelease{Tag: release.Tag, Page: releaseRoot + "/tag/" + release.Tag, VersionTime: versionTime}
	executable, _ := os.Executable()
	want := updatePackage(strings.TrimPrefix(release.Tag, "v"), runtime.GOOS, runtime.GOARCH, updateFormat(executable))
	for _, asset := range release.Assets {
		digest, ok := strings.CutPrefix(asset.Digest, "sha256:")
		decoded, err := hex.DecodeString(digest)
		if want != "" && asset.Name == want && asset.State == "uploaded" && asset.Size > 0 &&
			asset.Size <= maxUpdateSize && ok && err == nil && len(decoded) == sha256.Size {
			result.Asset = UpdateAsset{want, releaseRoot + "/download/" + release.Tag + "/" + want, strings.ToLower(digest), asset.Size}
			break
		}
	}
	return result, nil
}

package cloudbackup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/goccy/go-json"
	"github.com/zalando/go-keyring"
)

const credentialsService = "org.proxysail.desktop.backup"

type Preferences struct {
	Targets    []Target
	ActiveID   string
	Auto       bool
	Categories []string
	Scope      int `json:",omitempty"`
}

func (p Preferences) Active() Target {
	for _, target := range p.Targets {
		if target.ID == p.ActiveID {
			return target
		}
	}
	return Target{}
}

func (p Preferences) Includes(category string) bool {
	return p.Categories == nil || slices.Contains(p.Categories, category)
}

func (p Preferences) Filter(records Records) Records {
	selected := make(Records)
	for key, value := range records {
		category, _, _ := strings.Cut(key, "/")
		if slices.Contains(Categories, category) && p.Includes(category) {
			selected[key] = value
		}
	}
	return selected
}

func (p Target) OAuth() bool { return p.isDrive() || p.Kind == BaiduDrive }

func (p Target) Defaults() Target {
	if p.File == "" {
		switch {
		case p.isSnippet():
			p.File = defaultSnippetFile
		case p.Kind == GoogleDrive && !p.GoogleVisible:
			p.File = defaultDriveFile
		case p.OAuth():
			p.File = defaultDriveDirectory + "/" + defaultDriveFile
		default:
			p.File = defaultRemoteFile
		}
	}
	return p
}

func (p *Target) Prepare() error {
	*p = p.Defaults()
	if p.describesObjectURL() && p.Endpoint != "" {
		if err := p.BuildObjectURL(); err != nil {
			return err
		}
	}
	return p.validate()
}

// Mobile has no desktop keyring. Register the platform store before starting sync.
func SetMobileHandlers(store func(ref string, value *string) (string, error), open func(string) error) {
	mobileSecret, openAuthorization = store, open
}

var mobileSecret func(ref string, value *string) (string, error)

func StoreSecret(ref, value string) error {
	if mobileSecret != nil {
		_, err := mobileSecret(ref, &value)
		return err
	}
	return keyring.Set(credentialsService, ref, value)
}
func ReadSecret(ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	if mobileSecret != nil {
		return mobileSecret(ref, nil)
	}
	return keyring.Get(credentialsService, ref)
}
func RemoveSecret(ref string) {
	if ref == "" {
		return
	}
	if mobileSecret != nil {
		empty := ""
		_, _ = mobileSecret(ref, &empty)
	} else {
		_ = keyring.Delete(credentialsService, ref)
	}
}

func (p Target) Probe(ctx context.Context, secret string) error {
	_, err := remoteObject(ctx, p, secret, "probe", nil, "")
	return redactTransport(err)
}

func Restore(ctx context.Context, target Target, secret, pass string) (Records, error) {
	object, err := remoteObject(ctx, target, secret, "GET", nil, "")
	if err != nil {
		return nil, redactTransport(err)
	}
	if object.version == "" {
		return nil, errors.New("远程服务尚无备份")
	}
	return Open(object.data, pass)
}

func BaselineName(p Target) string {
	parts := []string{
		p.ID, p.Kind, p.URL, p.Endpoint, p.Bucket, p.File, p.User, p.Region, p.Account, p.API,
	}
	if p.FileServer() {
		parts = append(parts, p.fileServerAddress(), p.HostKey)
	}
	return "sync-" + shaText([]byte(strings.Join(parts, "\x00")))[:32] + ".psbak"
}

// mergePortable combines changes against the last common backup.
func mergePortable(base, local, remote Records) (Records, error) {
	out := maps.Clone(local)
	keys := map[string]bool{}
	for _, r := range []Records{base, local, remote} {
		for k := range r {
			keys[k] = true
		}
	}
	for k := range keys {
		b, x, y := base[k], local[k], remote[k]
		if bytes.Equal(x, y) || bytes.Equal(y, b) {
			continue
		}
		if !bytes.Equal(x, b) {
			category, _, _ := strings.Cut(k, "/")
			return nil, fmt.Errorf("同步冲突 · %s", category)
		}
		if y == nil {
			delete(out, k)
		} else {
			out[k] = y
		}
	}
	return out, nil
}

func Sync(ctx context.Context, prefs Preferences, target Target, secret, password string, local, baseline, defaults Records,
	action string, validate func(Records) error) (Records, []byte, error) {
	overwrite := action == "overwrite"
	local = prefs.Filter(local)
	base := prefs.Filter(baseline)
	var shared Records
	object, err := remoteObject(ctx, target, secret, "GET", nil, "")
	if err != nil {
		return nil, nil, backupFailureAt("read-remote", redactTransport(err))
	}
	if object.version != "" && !overwrite {
		shared, err = Open(object.data, password)
		if err != nil {
			return nil, nil, backupFailureAt("decrypt-remote", err)
		}
	} else if len(base) > 0 && !overwrite {
		return nil, nil, errors.New("远程备份已移除，请重新配置同步目标")
	}
	merged := local
	if !overwrite && action != "upload" && object.version != "" {
		remote := prefs.Filter(shared)
		for key, val := range defaults {
			if base[key] == nil && local[key] != nil && remote[key] != nil &&
				(bytes.Equal(local[key], val) || bytes.Equal(remote[key], val)) {
				base[key] = val
			}
		}
		merged, err = mergePortable(base, local, remote)
		if err != nil {
			return nil, nil, err
		}
	}
	if err = validate(merged); err != nil {
		return nil, nil, err
	}

	// Preserve unchecked data in the cloud and keep its last local baseline.
	upload := make(Records, len(shared)+len(merged))
	synced := make(Records, len(baseline)+len(merged))
	for key, val := range shared {
		category, _, _ := strings.Cut(key, "/")
		if !prefs.Includes(category) {
			upload[key] = val
		}
	}
	if !overwrite {
		for key, val := range baseline {
			category, _, _ := strings.Cut(key, "/")
			if !prefs.Includes(category) {
				synced[key] = val
			}
		}
	}
	maps.Copy(upload, merged)
	maps.Copy(synced, merged)
	sealed := object.data
	equal := func(a, b json.RawMessage) bool { return bytes.Equal(a, b) }
	writeRemote := object.version == "" || !maps.EqualFunc(upload, shared, equal)
	if writeRemote {
		sealed, err = Seal(upload, password)
		if err != nil {
			return nil, nil, err
		}
	}
	localBaseline := sealed
	if !maps.EqualFunc(upload, synced, equal) {
		localBaseline, err = Seal(synced, password)
		if err != nil {
			return nil, nil, err
		}
	}
	if writeRemote {
		if _, err = remoteObject(ctx, target, secret, "PUT", sealed, object.version); err != nil {
			return nil, nil, backupFailureAt("write-remote", redactTransport(err))
		}
	}
	return merged, localBaseline, nil
}

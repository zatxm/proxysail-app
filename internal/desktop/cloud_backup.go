package desktop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/profile"
	"github.com/zatxm/proxysail-app/internal/ruledata"
)

type backupNodes struct {
	Nodes            []profile.Node
	Subscriptions    []profile.Subscription
	Overlays         []profile.RuleOverlay
	Selected         string
	AutoSelectGroups []string
	Refs             []subscriptionRef `json:"subscriptionRefs,omitempty"`
}

type backupRules struct {
	Files        []profile.ConfigFile
	Rules        []profile.Rule
	PolicyGroups []profile.PolicyGroup
	Active       string
}

const (
	nodesRecord      = cloudbackup.NodesCategory + "/config"
	rulesRecord      = cloudbackup.RulesCategory + "/config"
	generationRecord = cloudbackup.RulesCategory + "/generation"
)

func backupRecords(c profile.Config) (cloudbackup.Records, error) {
	out, err := cloudbackup.SettingsRecords(c.Settings)
	if err != nil {
		return nil, err
	}
	snapshot, err := makeBackupSnapshot(c)
	if err != nil {
		return nil, err
	}
	c = snapshot.Config
	values := map[string]any{
		nodesRecord: backupNodes{c.Nodes, c.Subscriptions, c.RuleOverlays, c.Selected, c.Settings.AutoSelectGroups, snapshot.Refs},
		rulesRecord: backupRules{c.Files, c.Rules, c.PolicyGroups, c.ActiveFile},
	}
	for key, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		out[key] = raw
	}
	return out, nil
}

func (a *App) restoreRecords(records cloudbackup.Records, current profile.Config) (profile.Config, error) {
	cfg := current
	var nodes backupNodes
	if raw := records[nodesRecord]; raw != nil {
		if err := json.Unmarshal(raw, &nodes); err != nil {
			return cfg, err
		}
		cfg.Nodes, cfg.Subscriptions, cfg.RuleOverlays, cfg.Selected = nodes.Nodes, nodes.Subscriptions, nodes.Overlays, nodes.Selected
		cfg.Settings.AutoSelectGroups = nodes.AutoSelectGroups
		if records[rulesRecord] == nil {
			cfg.PolicyGroups = localPolicyGroups(current)
		}
	}
	if raw := records[rulesRecord]; raw != nil {
		var rules backupRules
		if err := json.Unmarshal(raw, &rules); err != nil {
			return cfg, err
		}
		cfg.Files, cfg.Rules, cfg.PolicyGroups, cfg.ActiveFile = rules.Files, rules.Rules, rules.PolicyGroups, rules.Active
		if records[nodesRecord] == nil {
			for _, g := range current.PolicyGroups {
				if id, ok := strings.CutPrefix(g.Source, "overlay:"); ok && current.HasNodeGroup(id) {
					cfg.PolicyGroups = append(cfg.PolicyGroups, g)
				}
			}
		}
	}
	if err := cloudbackup.ApplySettingsRecords(records, &cfg.Settings); err != nil {
		return cfg, err
	}
	profile.EnsureFiles(&cfg)
	if records[nodesRecord] != nil {
		return a.restoreSubscriptions(backupSnapshot{cfg, nodes.Refs}, current)
	}
	return cfg, cfg.ValidateSnapshot()
}

func (a *App) syncPath() string { return filepath.Join(filepath.Dir(a.path), "sync.json") }

func (a *App) SyncPreferences() (cloudbackup.Preferences, error) {
	var prefs cloudbackup.Preferences
	data, err := os.ReadFile(a.syncPath())
	if os.IsNotExist(err) {
		return prefs, nil
	}
	if err != nil {
		return prefs, err
	}
	if err = json.Unmarshal(data, &prefs); err != nil {
		return prefs, err
	}
	if prefs.Scope == 0 && slices.Contains(prefs.Categories, cloudbackup.AppCategory) {
		prefs.Categories = append(prefs.Categories, cloudbackup.ProxyCategory, cloudbackup.TransportCategory, cloudbackup.DNSCategory)
	}
	for i := range prefs.Targets {
		target := &prefs.Targets[i]
		target.UseAppProxy = target.UseAppProxy || target.Proxy != ""
		target.Proxy, target.PreferDirect = "", false
	}
	return prefs, nil
}

func (a *App) writeSyncPreferences(prefs cloudbackup.Preferences) error {
	prefs.Scope = 1
	data, err := json.Marshal(prefs)
	if err != nil {
		return err
	}
	return writePrivateFile(a.syncPath(), data)
}

func (a *App) SetSyncCategories(categories []string) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	if len(categories) == 0 {
		return errors.New("请至少选择一项备份内容")
	}
	for _, category := range categories {
		if !slices.Contains(cloudbackup.Categories, category) {
			return errors.New("备份内容无效")
		}
	}
	prefs, err := a.SyncPreferences()
	if err != nil {
		return err
	}
	prefs.Categories = categories
	return a.writeSyncPreferences(prefs)
}

type SyncTargetOptions struct {
	Authorization *SyncAuthorization
	TrustHost     *cloudbackup.SSHHostKeyCheck
	UseGitHubCLI  bool
}

type SyncAuthorization struct {
	target          cloudbackup.Target
	secret, account string
}

func (a *App) AuthorizeSyncTarget(ctx context.Context, target cloudbackup.Target, secret string) (*SyncAuthorization, error) {
	if target.Kind == cloudbackup.GoogleDrive {
		target.GoogleVisible = true
	}
	if err := target.Prepare(); err != nil {
		return nil, err
	}
	if secret == "" && target.Kind != cloudbackup.OneDrive {
		saved, err := a.syncDraftCredential(target, "", SyncTargetOptions{})
		if err != nil {
			return nil, err
		}
		var login struct{ Secret string }
		if saved != "" {
			if err := json.Unmarshal([]byte(saved), &login); err != nil {
				return nil, errors.New("无法读取已保存的凭据")
			}
			secret = login.Secret
		}
	}
	routed, err := a.proxySyncTarget(target)
	if err != nil {
		return nil, err
	}
	secret, account, err := cloudbackup.AuthorizeDrive(ctx, routed, secret)
	if err != nil {
		return nil, err
	}
	return &SyncAuthorization{target, secret, account}, nil
}

func (a *App) SaveSyncTarget(ctx context.Context, target cloudbackup.Target, secret, password string, options SyncTargetOptions) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	prefs, err := a.SyncPreferences()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(prefs.Targets, func(p cloudbackup.Target) bool { return p.ID == target.ID })
	var old cloudbackup.Target
	if i < 0 {
		target.ID = profile.ID()
	} else {
		old = prefs.Targets[i]
	}
	target.KeyRef, target.PassRef, target.AutoRef = old.KeyRef, old.PassRef, ""
	target.Account = old.Account
	target.UseAppProxy = target.UseAppProxy || target.Proxy != ""
	target.Proxy, target.PreferDirect = "", false
	if target.Kind == cloudbackup.GoogleDrive && (options.Authorization != nil || target.KeyRef == "") {
		target.GoogleVisible = true
	}
	if err = target.Prepare(); err != nil {
		return err
	}
	if !sameSyncAccount(old, target) {
		target.KeyRef, target.Account = "", ""
	}
	if target.Kind == "GitHub Gist" && options.UseGitHubCLI {
		target.KeyRef, secret = "", ""
	}
	if target.OAuth() && (options.Authorization != nil || target.KeyRef == "" || secret != "") {
		auth := options.Authorization
		if auth == nil {
			auth, err = a.AuthorizeSyncTarget(ctx, target, secret)
			if err != nil {
				return err
			}
		}
		secret, target.Account, err = auth.credential(target)
		if err != nil {
			return err
		}
		target.GoogleVisible = auth.target.GoogleVisible
	}
	if password != "" && len([]rune(password)) < 8 {
		return errors.New("备份密码至少需要8个字符")
	}
	var staged []string
	defer func() {
		if len(staged) != 0 {
			for _, ref := range staged {
				cloudbackup.RemoveSecret(ref)
			}
		}
	}()
	store := func(value string, ref *string) error {
		if value == "" {
			return nil
		}
		key := profile.ID()
		if err := cloudbackup.StoreSecret(key, value); err != nil {
			return err
		}
		staged = append(staged, key)
		*ref = key
		return nil
	}
	if err = store(secret, &target.KeyRef); err != nil {
		return err
	}
	if err = store(password, &target.PassRef); err != nil {
		return err
	}
	if i < 0 {
		prefs.Targets = append(prefs.Targets, target)
		if prefs.ActiveID == "" {
			prefs.ActiveID = target.ID
		}
	} else {
		prefs.Targets[i] = target
	}
	if prefs.ActiveID == target.ID && target.PassRef == "" {
		prefs.Auto = false
	}
	if err = a.writeSyncPreferences(prefs); err != nil {
		return err
	}
	staged = nil
	if old.KeyRef != target.KeyRef {
		cloudbackup.RemoveSecret(old.KeyRef)
	}
	if old.PassRef != target.PassRef {
		cloudbackup.RemoveSecret(old.PassRef)
	}
	if old.ID != "" && cloudbackup.BaselineName(old) != cloudbackup.BaselineName(target) {
		_ = os.Remove(filepath.Join(filepath.Dir(a.path), cloudbackup.BaselineName(old)))
	}
	return nil
}

func sameSyncAccount(old, target cloudbackup.Target) bool {
	if target.FileServer() {
		return old.Kind == target.Kind && old.Endpoint == target.Endpoint && old.Port == target.Port &&
			old.User == target.User && old.KeyFile == target.KeyFile
	}
	resourceChanged := old.URL != target.URL && target.Kind != "GitHub Gist" && target.Kind != "Gitee"
	return old.Kind == target.Kind && old.User == target.User && old.API == target.API &&
		old.Endpoint == target.Endpoint && old.Bucket == target.Bucket && old.Region == target.Region &&
		old.AllowHTTP == target.AllowHTTP && !resourceChanged
}

func (auth *SyncAuthorization) credential(target cloudbackup.Target) (string, string, error) {
	if !sameSyncAccount(auth.target, target) || auth.target.UseAppProxy != target.UseAppProxy {
		return "", "", errors.New("同步服务已更改，请重新授权")
	}
	return auth.secret, auth.account, nil
}

func (a *App) proxySyncTarget(target cloudbackup.Target) (cloudbackup.Target, error) {
	target.KnownHostsFile = filepath.Join(filepath.Dir(a.path), "known_hosts")
	address, err := a.connectedProxyURL(target.UseAppProxy)
	return target.ThroughAppProxy(address), err
}

func (a *App) syncDraftCredential(target cloudbackup.Target, secret string, options SyncTargetOptions) (string, error) {
	if options.Authorization != nil {
		secret, _, err := options.Authorization.credential(target)
		return secret, err
	}
	if options.UseGitHubCLI && target.Kind == "GitHub Gist" {
		return "", nil
	}
	if secret == "" && target.ID != "" {
		prefs, err := a.SyncPreferences()
		if err != nil {
			return "", err
		}
		for _, saved := range prefs.Targets {
			if target.ID == saved.ID && sameSyncAccount(saved, target) {
				return cloudbackup.ReadSecret(saved.KeyRef)
			}
		}
	}
	return secret, nil
}

func (a *App) ProbeSyncTarget(ctx context.Context, target cloudbackup.Target, secret string, options SyncTargetOptions) error {
	if err := target.Prepare(); err != nil {
		return err
	}
	secret, err := a.syncDraftCredential(target, secret, options)
	if err != nil {
		return err
	}
	routed, err := a.proxySyncTarget(target)
	if err != nil {
		return err
	}
	if options.TrustHost != nil {
		a.syncMu.Lock()
		data, err := options.TrustHost.UpdatedKnownHosts(routed)
		if err == nil {
			err = writePrivateFile(routed.KnownHostsFile, data)
		}
		a.syncMu.Unlock()
		if err != nil {
			return err
		}
	}
	return routed.Probe(ctx, secret)
}

func (a *App) CreateSyncSnippet(ctx context.Context, target cloudbackup.Target, secret string, options SyncTargetOptions) (string, error) {
	if err := target.Prepare(); err != nil {
		return "", err
	}
	secret, err := a.syncDraftCredential(target, secret, options)
	if err != nil {
		return "", err
	}
	routed, err := a.proxySyncTarget(target)
	if err != nil {
		return "", err
	}
	return cloudbackup.CreateSnippet(ctx, routed, secret)
}

func (a *App) ConfigureSync(id, action string, on bool) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	prefs, err := a.SyncPreferences()
	if err != nil {
		return err
	}
	var removed cloudbackup.Target
	switch action {
	case "auto":
		if on && prefs.Active().PassRef == "" {
			return errors.New("请先在同步服务中保存备份密码")
		}
		prefs.Auto = on
	case "enable", "delete":
		i := slices.IndexFunc(prefs.Targets, func(p cloudbackup.Target) bool { return p.ID == id })
		if i < 0 {
			return errors.New("同步服务不存在")
		}
		if action == "enable" {
			prefs.ActiveID = id
			prefs.Auto = prefs.Auto && prefs.Active().PassRef != ""
		} else {
			removed = prefs.Targets[i]
			prefs.Targets = slices.Delete(prefs.Targets, i, i+1)
			if prefs.ActiveID == id {
				prefs.ActiveID, prefs.Auto = "", false
			}
		}
	case "stop":
		if prefs.ActiveID == id {
			prefs.ActiveID, prefs.Auto = "", false
		}
	default:
		return errors.New("同步操作无效")
	}
	if err = a.writeSyncPreferences(prefs); err != nil {
		return err
	}
	if removed.ID != "" {
		cloudbackup.RemoveSecret(removed.KeyRef)
		cloudbackup.RemoveSecret(removed.PassRef)
		_ = os.Remove(filepath.Join(filepath.Dir(a.path), cloudbackup.BaselineName(removed)))
	}
	return nil
}

func (a *App) snapshotConfig() profile.Config {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.config
}

func (a *App) applyBackupRecords(records cloudbackup.Records, expected profile.Config, local bool) error {
	if len(records) == 0 {
		return errors.New("备份不包含选中的内容")
	}
	next, err := a.restoreRecords(records, expected)
	if err != nil {
		return err
	}
	return a.commitBackup(records, expected, next, local)
}

func (a *App) commitBackup(records cloudbackup.Records, expected, next profile.Config, local bool) error {
	var staged string
	root := a.ruleDataDir()
	if local && records[generationRecord] != nil {
		a.ruleUpdateMu.Lock()
		defer a.ruleUpdateMu.Unlock()
		var source []byte
		if err := json.Unmarshal(records[generationRecord], &source); err != nil {
			return err
		}
		if err := ruledata.Ensure(root); err != nil {
			return err
		}
		var err error
		staged, err = ruledata.Unpack(root, bytes.NewReader(source))
		if err != nil {
			return err
		}
	}
	a.connectionMu.Lock()
	defer a.connectionMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	committed := false
	defer func() {
		if staged != "" && !committed {
			_ = os.RemoveAll(staged)
		}
	}()
	if !reflect.DeepEqual(expected, a.config) {
		return errors.New("设置已更改，请重新执行同步或恢复")
	}
	if staged == "" {
		if reflect.DeepEqual(next, a.config) {
			return nil
		}
		return a.commit(next)
	}
	previous, err := ruledata.Current(root)
	if err != nil {
		return err
	}
	if err = ruledata.Activate(root, staged); err != nil {
		return err
	}
	rollback := func() error { return ruledata.Activate(root, previous) }
	if err = a.commitWithRuleData(next, true, rollback); err != nil {
		revertErr := rollback()
		if revertErr != nil {
			committed = true
		}
		return errors.Join(err, revertErr)
	}
	committed = true
	return ruledata.CompactInactive(root)
}

func (a *App) ExportEncryptedBackup(directory, pass string) (string, error) {
	prefs, err := a.SyncPreferences()
	if err != nil {
		return "", err
	}
	records, err := backupRecords(a.snapshotConfig())
	if err != nil {
		return "", err
	}
	records = prefs.Filter(records)
	if prefs.Includes(cloudbackup.RulesCategory) {
		a.ruleUpdateMu.Lock()
		current, e := ruledata.Current(a.ruleDataDir())
		if e == nil {
			var archive bytes.Buffer
			e = ruledata.WriteGeneration(current, &archive)
			if e == nil {
				records[generationRecord], e = json.Marshal(archive.Bytes())
			}
		}
		a.ruleUpdateMu.Unlock()
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return "", e
		}
	}
	data, err := cloudbackup.Seal(records, pass)
	if err != nil {
		return "", err
	}
	name := filepath.Join(directory, "proxysail-"+time.Now().UTC().Format("20060102-150405.000000000")+".psbak")
	if err = writePrivateFile(name, data); err != nil {
		return "", err
	}
	return name, nil
}

func loadSealedBackup(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const limit = 64 << 20
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if len(data) > limit {
		return nil, errors.New("备份超过64MiB")
	}
	return data, err
}

func (a *App) RestoreEncryptedBackup(path, pass string) error {
	prefs, err := a.SyncPreferences()
	if err != nil {
		return err
	}
	current := a.snapshotConfig()
	data, err := loadSealedBackup(path)
	if err != nil {
		return err
	}
	records, err := cloudbackup.Open(data, pass)
	if err != nil {
		return err
	}
	return a.applyBackupRecords(prefs.Filter(records), current, true)
}

func (a *App) RunBackupSync(ctx context.Context, id, action, pass string) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	prefs, err := a.SyncPreferences()
	if err != nil {
		return err
	}
	target := prefs.Active()
	if id != "" {
		i := slices.IndexFunc(prefs.Targets, func(p cloudbackup.Target) bool { return p.ID == id })
		if i < 0 {
			return errors.New("同步服务不存在")
		}
		target = prefs.Targets[i]
	}
	if target.ID == "" {
		return errors.New("请先启用同步服务")
	}
	if action == "auto" && !prefs.Auto {
		return nil
	}
	target, err = a.proxySyncTarget(target)
	if err != nil {
		return err
	}
	secret, err := cloudbackup.ReadSecret(target.KeyRef)
	if err != nil {
		return err
	}
	if action == "test" {
		return target.Probe(ctx, secret)
	}
	if action == "create-snippet" {
		name, err := cloudbackup.CreateSnippet(ctx, target, secret)
		if err != nil {
			return err
		}
		for i, p := range prefs.Targets {
			if p.ID == target.ID {
				prefs.Targets[i].URL = name
			}
		}
		return a.writeSyncPreferences(prefs)
	}
	if pass == "" {
		pass, err = cloudbackup.ReadSecret(target.PassRef)
		if err != nil {
			return err
		}
	}
	if len([]rune(pass)) < 8 {
		return errors.New("备份密码至少需要8个字符")
	}
	if action == "restore" {
		snapshot := a.snapshotConfig()
		remote, err := cloudbackup.Restore(ctx, target, secret, pass)
		if err != nil {
			return err
		}
		remote = prefs.Filter(remote)
		delete(remote, generationRecord)
		if len(remote) == 0 {
			return errors.New("备份不包含选中的内容")
		}
		if err = a.applyBackupRecords(remote, snapshot, false); err != nil {
			return err
		}
		baseline, err := cloudbackup.Seal(remote, pass)
		if err != nil {
			return err
		}
		return writePrivateFile(filepath.Join(filepath.Dir(a.path), cloudbackup.BaselineName(target)), baseline)
	}
	syncBothWays := action == "auto" || action == "sync"
	if !syncBothWays && action != "overwrite" && action != "upload" {
		return fmt.Errorf("同步操作无效：%s", action)
	}
	current := a.snapshotConfig()
	local, err := backupRecords(current)
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(a.path), cloudbackup.BaselineName(target))
	var baseline cloudbackup.Records
	if syncBothWays {
		data, err := loadSealedBackup(path)
		if err == nil {
			baseline, err = cloudbackup.Open(data, pass)
		}
		if err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	def := profile.Default()
	profile.EnsureFiles(&def)
	defaults, err := backupRecords(def)
	if err != nil {
		return err
	}
	var next profile.Config
	merged, sealed, err := cloudbackup.Sync(ctx, prefs, target, secret, pass, local, baseline, defaults, action,
		func(records cloudbackup.Records) error {
			if records[generationRecord] != nil {
				return errors.New("云备份不能替换本地规则库")
			}
			if len(records) == 0 {
				return errors.New("备份不包含选中的内容")
			}
			next = current
			for key, raw := range records {
				if !bytes.Equal(raw, local[key]) {
					var err error
					next, err = a.restoreRecords(records, current)
					return err
				}
			}
			return nil
		})
	if err != nil {
		return err
	}
	if syncBothWays {
		if err = a.commitBackup(merged, current, next, false); err != nil {
			return err
		}
	}
	return writePrivateFile(path, sealed)
}

func IsEncryptedBackup(path string) bool { return strings.EqualFold(filepath.Ext(path), ".psbak") }

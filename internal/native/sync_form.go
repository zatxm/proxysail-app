package native

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/desktop"
)

func (u *UI) editSyncTarget(target cloudbackup.Target) {
	if target.Kind == "" {
		target.Kind = "WebDAV"
	}
	u.syncDraft = target
	u.popup = &popup{kind: "sync-target", title: "配置同步服务"}
	u.notify()
}

type syncForm struct {
	v                         *nativeView
	dialog                    *popup
	ctx                       context.Context
	original, target          cloudbackup.Target
	scroll, fields, msg, save *widget
	trust                     *widget
	pending                   *cloudbackup.SSHHostKeyCheck
	auth                      *desktop.SyncAuthorization
	shownPassword, mobileKey  string
}

// Keep the service selector and footer in place while swapping the provider's form.
func (v *nativeView) syncTargetFields(ctx context.Context, box *widget) {
	u := v.ui
	f := syncForm{v: v, dialog: u.popup, ctx: ctx, original: u.syncDraft}
	var choices []option
	for _, kind := range cloudbackup.Kinds {
		choices = append(choices, option{kind, kind})
	}
	kind := v.selectWidget(f.original.Kind, choices, false, f.show)
	v.inputs["sync.kind"] = kind
	f.fields = v.box("", false, 10, false)
	f.fields.pointer.FillWidth().Padding(2, 8, 6, 0)
	f.scroll = v.create("scroll", props{expand: true})
	f.scroll.pointer.FillWidth()
	f.msg = v.label("", "wrap")
	f.msg.pointer.FillWidth()
	f.trust = v.button("信任并连接", "backup-dialog-action no-icon", false, false, func() { f.test(f.pending) })
	test := v.button("测试连接", "backup-dialog-action no-icon", false, false, func() { f.test(nil) })
	f.save = v.button("保存", "backup-dialog-action primary no-icon", false, false, f.submit)
	cancel := v.button("取消", "backup-dialog-action no-icon", false, false, u.closePopup)
	var footer *widget
	if v.mobile {
		footer = v.box("", false, 8, false, v.box("", true, 0, false, test),
			v.box("", true, 8, false, v.spacer(), cancel, f.save))
	} else {
		footer = v.box("", true, 8, false, test, v.spacer(), cancel, f.save)
	}
	footer.pointer.FillWidth()
	selector := v.formRow("同步服务", kind)
	if v.mobile {
		// Leave room for the focused field even with the keyboard open.
		v.pack(f.scroll, v.box("", false, 10, false, selector, f.fields, f.msg, f.trust))
		v.pack(box, f.scroll, footer)
	} else {
		v.pack(f.scroll, f.fields)
		v.pack(box, selector, f.scroll, f.msg, f.trust, footer)
	}
	f.show(f.original.Kind)
}

func (f *syncForm) show(kind string) {
	v, u := f.v, f.v.ui
	f.scroll.scrollPosition(0)
	v.clear(f.fields)
	u.clearBackupSecrets()
	f.auth, f.shownPassword, f.mobileKey = nil, "", ""
	p := f.original.FormTarget()
	if kind != p.Kind {
		p = cloudbackup.Target{ID: p.ID, Kind: kind}
	}
	if p.Kind == cloudbackup.GoogleDrive && p.KeyRef == "" {
		p.GoogleVisible = true
	}
	f.target = p
	defaults := (cloudbackup.Target{Kind: p.Kind, GoogleVisible: p.GoogleVisible}).Defaults()
	file, directory := p.Defaults().File, ""
	if p.OAuth() || p.FileServer() {
		directory, file = path.Split(file)
		directory = strings.TrimSuffix(directory, "/")
		if p.OAuth() && directory == "" && (p.Kind != cloudbackup.GoogleDrive || p.GoogleVisible) {
			directory = "/"
		}
	}
	if p.Kind == "S3" && p.Region == "" {
		p.Region = "us-east-1"
	}
	for key, value := range map[string]string{
		"endpoint": p.Endpoint, "url": p.URL, "user": p.User, "file": file, "directory": directory,
		"bucket": p.Bucket, "region": p.Region, "api": p.API,
		"proxy": strconv.FormatBool(p.UseAppProxy), "http": strconv.FormatBool(p.AllowHTTP),
		"pathStyle": strconv.FormatBool(!p.VirtualHost), "cli": strconv.FormatBool(!v.mobile && kind == "GitHub Gist" && f.original.ID != "" && kind == f.original.Kind && p.KeyRef == ""),
	} {
		u.field("sync." + key).SetText(value)
	}
	input := func(key, label, hint string) *widget { return v.field("sync."+key, label, hint, false) }
	secret := func(label string) *widget { return f.secret("secret", label, p.KeyRef, "") }
	pass := f.secret("password", "备份密码", p.PassRef, "至少8个字符")
	var fields []*widget
	httpHelp := "HTTP会明文传输登录凭据，仅在可信网络中启用。"
	switch kind {
	case "SSH", "SFTP", "FTP":
		fields = f.fileServerFields(input, p)
		f.resetAuthorizationOnChange("endpoint")
		f.resetAuthorizationOnChange("port")
		pair := f.pair(input("directory", "远程目录", "proxysail"), input("file", "文件名", path.Base(defaults.File)))
		fields = append(fields, pair, pass)
	case "WebDAV":
		fields = []*widget{f.hint("备份在本机加密。测试连接时会检查登录并创建所需的子目录。"),
			input("endpoint", "服务器地址", "https://dav.example.com/dav"), input("user", "用户", ""), secret("密码"),
			input("file", "文件", defaults.File), pass,
			v.box("", false, 3, false, v.formSwitch("sync.http", "允许不安全的远程HTTP"), f.hint(httpHelp))}
	case "S3":
		location := f.pair(input("region", "区域", "us-east-1"), input("bucket", "存储桶", ""))
		login := f.pair(input("user", "访问密钥ID", ""), secret("访问密钥"))
		options := v.box("", !v.mobile, 24, false, v.formSwitch("sync.pathStyle", "路径式寻址"), v.formSwitch("sync.http", "允许不安全的远程HTTP"))
		fields = []*widget{input("endpoint", "端点", "https://s3.us-east-1.amazonaws.com"), location,
			input("file", "对象键", defaults.File), login, pass, options, f.hint(httpHelp)}
	case "Gitea", "GitLab":
		server := "https://gitea.com"
		help := "加密备份保存到已有的私密仓库，每次更新都会提交到默认分支。令牌需要write:repository权限。"
		if kind == "GitLab" {
			server = "https://gitlab.com"
			help = "加密备份保存到已有的私密项目，每次更新都会提交到默认分支。使用具有api权限的项目访问令牌。"
		}
		fields = []*widget{f.hint(help), secret("访问令牌"), input("endpoint", "服务器地址（可选）", server),
			input("url", "仓库", "owner/proxysail-backup"), input("file", "文件路径", defaults.File), pass}
	case "GitHub Gist", "Gitee":
		api := "https://api.github.com"
		if kind == "Gitee" {
			api = "https://gitee.com/api/v5"
		}
		fields = []*widget{f.hint("备份在本机加密。代码片段ID留空时，首次同步会创建私密代码片段。")}
		key := secret("访问令牌")
		id := input("url", "代码片段ID（可选）", "")
		create := v.backupIconButton("file-add", "创建私密代码片段", false, f.createSnippet)
		id = v.backupInputGroup(id, create)
		if !v.mobile && kind == "GitHub Gist" {
			fields = append(fields, v.formSwitch("sync.cli", "使用GitHub CLI登录"))
			key.update = func() { key.setVisible(!f.checked("cli")) }
			key.update()
		}
		fields = append(fields, key, id, input("file", "文件名", defaults.File), input("api", "API地址（可选）", api), pass)
	default:
		fields = f.driveFields(input, p)
		dir, defaultFile := path.Split(defaults.File)
		location := f.pair(input("directory", "文件目录", strings.TrimSuffix(dir, "/")), input("file", "文件名", defaultFile))
		fields = append(fields, location, pass)
	}
	for _, row := range fields {
		if row != nil {
			v.pack(f.fields, row)
		}
	}
	proxy := v.formSwitch("sync.proxy", "代理")
	f.resetAuthorizationOnChange("proxy")
	v.pack(f.fields, proxy)
	f.feedback("", "")
	f.save.update = func() {
		label := "保存"
		if f.stopping() {
			label = "停止同步"
		}
		if f.save.text != label {
			f.save.setText(label)
		}
	}
	f.save.update()
}

func (f *syncForm) secret(key, label, ref, hint string) *widget {
	var reveal func()
	if ref != "" && key == "password" {
		hint = "••••••••"
		reveal = func() {
			u := f.v.ui
			field := u.field("sync.password")
			if field.Text() != "" {
				return
			}
			var value string
			f.run(5*time.Second, func(context.Context) error {
				var err error
				value, err = cloudbackup.ReadSecret(ref)
				return err
			}, func(err error) {
				if err != nil {
					f.feedback("无法读取已保存的凭据", "error")
					return
				}
				f.shownPassword = value
				field.SetText(value)
				f.v.inputs["sync.password"].setValue(value)
			})
		}
	} else if ref != "" {
		hint = "留空保留已保存的凭据"
	}
	row := f.v.backupSecretField("sync."+key, label, hint, reveal)
	f.v.inputs["sync."+key].pointer.PersistentPlaceholder(ref != "")
	return row
}

func (f *syncForm) hint(text string) *widget {
	w := f.v.label(text, "help wrap")
	w.pointer.FillWidth().Muted()
	return w
}

func (f *syncForm) pair(left, right *widget) *widget {
	if right == nil {
		return left
	}
	if !f.v.mobile {
		left.setExpand(true)
		right.setExpand(true)
	}
	return f.v.box("", !f.v.mobile, 10, false, left, right)
}

func (f *syncForm) driveFields(input func(string, string, string) *widget, p cloudbackup.Target) []*widget {
	v := f.v
	intro := "在Google Cloud启用Drive API。\n创建桌面应用凭据，各设备使用同一应用和账号。"
	client, secret := "OAuth客户端ID", "OAuth客户端密钥"
	if p.Kind == cloudbackup.OneDrive {
		intro = "在微软应用注册中添加桌面重定向地址http://localhost，授予Files.ReadWrite.AppFolder委托权限。各设备使用同一应用和账号。"
	}
	if p.Kind == cloudbackup.BaiduDrive {
		intro = "在百度网盘开放平台登记回调地址http://127.0.0.1:8787/oauth/callback。授权时选中应用专用目录。"
		client, secret = "AppKey", "SecretKey"
	}
	fields := []*widget{f.hint(intro)}
	if p.Kind == cloudbackup.GoogleDrive && !p.GoogleVisible && p.KeyRef != "" {
		fields = append(fields, f.hint("当前授权使用旧版隐藏目录。重新授权后可使用网盘中的可见目录。"))
	}
	if p.Kind == cloudbackup.BaiduDrive {
		fields = append(fields, input("url", "应用名称", ""))
	}
	fields = append(fields, input("user", client, ""))
	if p.Kind != cloudbackup.OneDrive {
		fields = append(fields, f.secret("secret", secret, p.KeyRef, ""))
	}
	state := v.label("", "help")
	state.update = func() {
		label, class := "尚未授权", "help"
		if f.auth != nil || p.KeyRef != "" && p.User == f.read("user") && p.URL == f.read("url") && f.read("secret") == "" {
			label, class = "已授权", "help success"
		}
		state.setClasses(class)
		state.setText(label)
	}
	for _, key := range []string{"user", "secret", "url"} {
		f.resetAuthorizationOnChange(key)
	}
	button := v.backupIconButton("open", "浏览器授权", false, f.authorize)
	button.pointer.Size(30, 30)
	return append(fields, v.box("", true, 6, false, state, button))
}

func (f *syncForm) resetAuthorizationOnChange(key string) {
	if field := f.v.inputs["sync."+key]; field != nil {
		original := field.event
		field.event = func(event, value string) {
			original(event, value)
			f.auth = nil
			f.feedback("", "")
		}
	}
}

func (f *syncForm) read(key string) string {
	return strings.TrimSpace(f.v.ui.field("sync." + key).Text())
}
func (f *syncForm) checked(key string) bool { return f.read(key) == "true" }

func (f *syncForm) draft() (cloudbackup.Target, string, desktop.SyncTargetOptions, error) {
	u := f.v.ui
	p := f.target
	p.Endpoint, p.URL, p.User, p.File = f.read("endpoint"), f.read("url"), f.read("user"), f.read("file")
	p.Bucket, p.Region, p.API = f.read("bucket"), f.read("region"), f.read("api")
	p.UseAppProxy, p.AllowHTTP, p.VirtualHost = f.checked("proxy"), f.checked("http"), !f.checked("pathStyle")
	options := desktop.SyncTargetOptions{Authorization: f.auth, UseGitHubCLI: f.checked("cli")}
	secret := u.field("sync.secret").Text()
	if p.FileServer() {
		var err error
		p.Port, err = strconv.Atoi(f.read("port"))
		if err != nil || p.Port < 1 || p.Port > 65535 {
			return p, "", options, errors.New("端口须为1到65535")
		}
		if p.Kind != "FTP" {
			p.KeyFile = ""
			if f.v.inputs["sync.auth"].value == "key" {
				p.KeyFile = f.read("keyFile")
				if f.v.mobile {
					p.KeyFile = cloudbackup.DeviceSSHKey
					switch {
					case f.mobileKey != "":
						secret = f.mobileKey + "\x00" + secret
					case f.target.KeyFile != p.KeyFile || f.target.KeyRef == "" || secret != "" || p.Endpoint != f.target.Endpoint || p.User != f.target.User || p.Port != f.target.FileServerPort():
						return p, "", options, errors.New("请选择私钥文件")
					}
				}
				if p.KeyFile == "" {
					return p, "", options, errors.New("请选择私钥文件")
				}
			}
		}
	}
	if p.OAuth() || p.FileServer() {
		if strings.ContainsAny(p.File, "/\\") {
			return p, "", options, errors.New("请输入有效的文件名")
		}
		if f.auth != nil {
			p.GoogleVisible = p.Kind == cloudbackup.GoogleDrive
		}
		if p.File == "" {
			p.File = path.Base(p.Defaults().File)
		}
		dir := strings.Trim(f.read("directory"), "/")
		if p.FileServer() {
			dir = strings.TrimRight(f.read("directory"), "/")
			if strings.HasPrefix(f.read("directory"), "/") {
				return p, "", options, errors.New("请输入有效的远程文件路径")
			}
		}
		if dir != "" {
			p.File = dir + "/" + p.File
		}
	}
	return p, secret, options, nil
}

func (f *syncForm) feedback(text, class string) {
	f.pending = nil
	f.trust.setVisible(false)
	f.msg.setClasses("wrap feedback " + class)
	f.msg.setText(text)
	f.msg.setVisible(text != "")
}

func (f *syncForm) run(timeout time.Duration, work func(context.Context) error, done func(error)) {
	u := f.v.ui
	var result error
	u.submit(func() error {
		ctx, cancel := context.WithTimeout(f.ctx, timeout)
		defer cancel()
		result = work(ctx)
		return nil
	}, func() {
		if u.popup == f.dialog {
			done(result)
		}
	})
}

func (f *syncForm) test(approval *cloudbackup.SSHHostKeyCheck) {
	p, secret, options, err := f.draft()
	options.TrustHost = approval
	if err == nil {
		err = f.validateCredentials(p, secret, options)
	}
	if err != nil {
		f.feedback(err.Error(), "error")
		return
	}
	f.feedback("", "")
	f.run(30*time.Second, func(ctx context.Context) error {
		return f.v.ui.backend.ProbeSyncTarget(ctx, p, secret, options)
	}, func(err error) {
		if host, ok := errors.AsType[*cloudbackup.SSHHostKeyCheck](err); ok {
			current, _, _, draftErr := f.draft()
			if draftErr != nil || !host.Matches(current) {
				return
			}
			message, action, class := "首次连接，请核对服务器密钥。", "信任并连接", ""
			if host.Changed() {
				message, action, class = "服务器密钥已变更。请先通过服务器控制台核对新密钥。", "已核对，信任新密钥", "error"
			}
			f.feedback(f.v.translate(message)+"\n"+host.Address+"\n"+host.Fingerprint, class)
			f.pending = host
			f.trust.setText(action)
			f.trust.setVisible(true)
			return
		}
		if err != nil {
			f.feedback(fmt.Sprintf(f.v.translate("连接失败：%s"), f.v.translate(err.Error())), "error")
			return
		}
		f.feedback("连接成功", "success")
	})
}

func (f *syncForm) createSnippet() {
	p, secret, options, err := f.draft()
	if err == nil {
		err = f.validateCredentials(p, secret, options)
	}
	if err != nil {
		f.feedback(err.Error(), "error")
		return
	}
	var id string
	f.feedback("", "")
	f.run(30*time.Second, func(ctx context.Context) error {
		var err error
		id, err = f.v.ui.backend.CreateSyncSnippet(ctx, p, secret, options)
		return err
	}, func(err error) {
		if err != nil {
			f.feedback(err.Error(), "error")
			return
		}
		f.v.ui.field("sync.url").SetText(id)
		f.v.inputs["sync.url"].setValue(id)
	})
}

func (f *syncForm) authorize() {
	p, secret, _, err := f.draft()
	if err != nil {
		f.feedback(err.Error(), "error")
		return
	}
	var auth *desktop.SyncAuthorization
	f.feedback("请在浏览器中完成授权", "")
	f.run(3*time.Minute, func(ctx context.Context) error {
		var err error
		auth, err = f.v.ui.backend.AuthorizeSyncTarget(ctx, p, secret)
		return err
	}, func(err error) {
		if err != nil {
			f.feedback(err.Error(), "error")
			return
		}
		f.auth = auth
		f.feedback("授权成功，保存后生效", "success")
	})
}

func (f *syncForm) stopping() bool {
	p := f.original
	if p.ID == "" || p.ID != f.v.ui.syncPrefs.ActiveID || p.Kind != f.target.Kind {
		return false
	}
	switch p.Kind {
	case "WebDAV", "S3":
		return f.read("endpoint") == ""
	case "Gitea", "GitLab":
		return f.read("url") == ""
	}
	return false
}

func (f *syncForm) submit() {
	u := f.v.ui
	stop := f.stopping()
	p, secret, options, err := f.draft()
	if err == nil && !stop {
		err = f.validateCredentials(p, secret, options)
	}
	if err != nil && !stop {
		f.feedback(err.Error(), "error")
		return
	}
	password := u.field("sync.password").Text()
	if password == f.shownPassword {
		password = ""
	}
	f.feedback("", "")
	f.run(3*time.Minute, func(ctx context.Context) error {
		if stop {
			return u.backend.ConfigureSync(p.ID, "stop", false)
		}
		return u.backend.SaveSyncTarget(ctx, p, secret, password, options)
	}, func(err error) {
		if err != nil {
			f.feedback(err.Error(), "error")
			return
		}
		u.closePopup()
		u.reloadSyncPreferences()
	})
}

func (f *syncForm) validateCredentials(p cloudbackup.Target, secret string, options desktop.SyncTargetOptions) error {
	if p.OAuth() && options.Authorization == nil && (p.KeyRef == "" || p.User != f.target.User || p.URL != f.target.URL || secret != "") {
		return errors.New("请先授权云盘账号")
	}
	if secret != "" || p.KeyRef != "" || options.UseGitHubCLI {
		return nil
	}
	switch p.Kind {
	case "S3":
		return errors.New("请输入访问密钥")
	case "GitHub Gist", "Gitee", "Gitea", "GitLab":
		return errors.New("请输入访问令牌")
	}
	return nil
}

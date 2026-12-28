package native

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zalando/go-keyring"
	"github.com/zatxm/fego/v26/ui"
	"github.com/zatxm/proxysail-app/internal/cloudbackup"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/profile"
)

func TestNativeWindowBackups(t *testing.T) {
	u := testUI(t)
	if _, err := u.backend.CreateBackup(); err != nil {
		t.Fatal(err)
	}
	u.navigate("settings")
	u.openBackups()
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
	v.tester.Step()

	button := func(text string) *widget {
		t.Helper()
		for _, c := range v.controls {
			if c.widget.text == text && c.widget.visible {
				return c.widget
			}
		}
		t.Fatalf("missing button %q", text)
		return nil
	}
	for _, name := range []string{"自动同步", "立即同步", "覆盖云端备份", "从云端恢复"} {
		if w := button(name); !w.visible || w.enabled {
			t.Fatalf("%s must be visible and disabled until a service is configured", name)
		}
	}
	export := button("导出加密备份")
	if button("恢复备份").parent != export.parent || len(u.backend.Backups()) != 1 {
		t.Fatal("local actions not grouped or existing backups were removed")
	}
	for label, icon := range map[string]string{
		"导出加密备份": "export", "恢复备份": "restore-backup", "立即同步": "sync",
		"覆盖云端备份": "cloud-upload", "从云端恢复": "cloud-download", "添加同步服务": "plus",
	} {
		control := button(label)
		if !hasClass(control.classes, "backup-icon") || !hasClass(control.classes, "icon-"+icon) {
			t.Fatalf("%s is missing its SshSail icon", label)
		}
	}
	card := button("应用设置").parent.parent
	icons := map[string]bool{}
	previous := 0
	for _, name := range []string{"应用设置", "节点和订阅", "代理", "TCP/UDP/TLS", "路由规则", "DNS设置", "数据设置"} {
		control := button(name)
		if control.parent.parent != card || control.id <= previous {
			t.Fatalf("%s is outside the ordered backup categories", name)
		}
		previous = control.id
		icon := ""
		for _, w := range v.widgets {
			if w.parent == control.parent && w.kind == "icon" {
				icon = w.icon
			}
		}
		if icon == "" || icons[icon] {
			t.Fatalf("%s lacks its own icon", name)
		}
		icons[icon] = true
	}
	export.click()
	v.inputs["backup.password"].edit("password-one")
	v.inputs["backup.confirm"].edit("password-two")
	button("继续").click()
	if u.popup == nil || u.popup.kind != "backup-password" {
		t.Fatal("password mismatch should keep the dialog open")
	}
	u.closePopup()
	v.flush()

	button("添加同步服务").click()
	proxy := v.inputs["sync.proxy"]
	if proxy == nil || !hasClass(proxy.classes, "switch") || v.inputs["sync.direct"] != nil {
		t.Fatal("sync settings must use a single proxy switch")
	}
	proxy.click()
	if u.field("sync.proxy").Text() != "true" || u.popup == nil || u.popup.kind != "sync-target" {
		t.Fatal("proxy switch should not open another dialog")
	}
	v.inputs["sync.endpoint"].edit("https://dav.example.org")
	button("保存").click()
	waitJob(t, u)
	v.flush()
	prefs, err := u.backend.SyncPreferences()
	if err != nil || !prefs.Active().UseAppProxy || u.popup != nil {
		t.Fatalf("proxy setting was not saved: %v", err)
	}
	if !hasClass(button("修改").classes, "backup-icon") || !hasClass(button("更多").classes, "backup-icon") {
		t.Fatal("the sync service row is missing the SshSail actions")
	}
	button("立即同步").click()
	v.flush()
	if u.popup == nil || u.popup.kind != "backup-password" || v.inputs["backup.password"] == nil {
		t.Fatal("a missing backup password must still be requested")
	}
	for id, input := range v.inputs {
		if input.visible && id != "backup.password" {
			t.Fatalf("unexpected input %q in backup password prompt", id)
		}
	}
	u.closePopup()
	v.flush()
	u.changeSettings(func(s *profile.Settings) { s.Language = "en" })
	waitJob(t, u)
	v.flush()
	assertEnglishWidgets(t, v)
}

func TestCloudActionsWithoutStoredLoginSecret(t *testing.T) {
	keyring.MockInit()
	u := testUI(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	target := cloudbackup.Target{Kind: "WebDAV", URL: server.URL + "/backup.psbak"}
	if err := u.backend.SaveSyncTarget(t.Context(), target, "", "backup-password", desktop.SyncTargetOptions{}); err != nil {
		t.Fatal(err)
	}
	u.reloadSyncPreferences()
	target = u.syncPrefs.Active()
	u.cloudAction(target, "test")
	waitJob(t, u)
	if u.popup != nil || u.syncTests[target.ID].class != "success" {
		t.Fatal("testing should use the configured service directly", u.syncTests[target.ID].status)
	}
	u.cloudAction(target, "overwrite")
	if u.confirm == nil || u.syncBusy {
		t.Fatal("overwrite must require confirmation")
	}
	u.confirm.run()
	waitJob(t, u)
	if u.popup != nil || u.syncClass != "success" {
		t.Fatal("overwrite should proceed after confirmation", u.syncStatus)
	}
}

func checkSyncSecretLayout(t *testing.T, v *nativeView, title string) {
	t.Helper()
	v.tester.Step()
	field := v.inputs["sync.secret"]
	if field.fieldTitle != title || v.inputs["sync.hostKey"] != nil {
		t.Fatalf("unexpected sync fields for %s", title)
	}
	for _, c := range v.controls {
		if c.widget.parent == field.parent && c.widget.text == "显示密码" {
			eye, row := c.widget.pointer.Bounds(), field.parent.pointer.Bounds()
			if eye.W == 0 || eye.X+eye.W < row.X+row.W-8 || eye.X+eye.W > row.X+row.W {
				t.Fatalf("%s eye is not at the right edge: eye=%v row=%v", title, eye, row)
			}
			return
		}
	}
	t.Fatalf("missing password eye for %s", title)
}

func TestSyncServiceFormMatchesProviderLayout(t *testing.T) {
	keyring.MockInit()
	u := testUI(t)
	u.navigate("settings")
	u.openBackups()
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.render()
	u.editSyncTarget(cloudbackup.Target{})
	v.flush()
	v.tester.Step()
	input := func(key, title string) *widget {
		t.Helper()
		w := v.inputs["sync."+key]
		if w == nil || w.fieldTitle != title {
			t.Fatalf("missing %q with title %q", key, title)
		}
		return w
	}
	button := func(text string) *widget {
		t.Helper()
		for _, c := range v.controls {
			if c.widget.text == text && c.widget.visible {
				return c.widget
			}
		}
		t.Fatalf("missing button %q", text)
		return nil
	}
	kind, panel, save := input("kind", "同步服务"), v.popupRoot, button("保存")
	for _, pair := range [][2]string{{"endpoint", "服务器地址"}, {"user", "用户"}, {"secret", "密码"}, {"file", "文件"}, {"password", "备份密码"}} {
		input(pair[0], pair[1])
	}
	button("保存").click()
	waitJob(t, u)
	v.flush()
	if v.popupRoot != panel || u.err != "" {
		t.Fatal("invalid service should show feedback inline")
	}
	var feedback *widget
	for _, w := range v.widgets {
		if w.visible && hasClass(w.classes, "feedback") {
			feedback = w
			break
		}
	}
	if feedback == nil || !hasClass(feedback.classes, "error") {
		t.Fatal("invalid settings should show a red error")
	}
	dav := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusMultiStatus)
	}))
	defer dav.Close()
	input("endpoint", "服务器地址").edit(dav.URL)
	v.inputs["sync.http"].click()
	button("测试连接").click()
	waitJob(t, u)
	v.flush()
	if !feedback.visible || feedback.text != "连接成功" || !hasClass(feedback.classes, "success") {
		t.Fatal("a successful probe should replace the error with green feedback", feedback.text)
	}
	kind.edit("S3")
	v.tester.Step()
	if feedback.visible || hasClass(feedback.classes, "success") {
		t.Fatal("changing service should reset the previous result")
	}
	if v.popupRoot != panel || v.inputs["sync.kind"] != kind || button("保存") != save {
		t.Fatal("changing service replaced the dialog or its footer")
	}
	region, bucket := input("region", "区域").pointer.Bounds(), input("bucket", "存储桶").pointer.Bounds()
	user, secret := input("user", "访问密钥ID").pointer.Bounds(), input("secret", "访问密钥").parent.pointer.Bounds()
	if region.Y != bucket.Y || region.X >= bucket.X || user.Y != secret.Y || user.X >= secret.X || !v.inputs["sync.pathStyle"].pointer.Checked() {
		t.Fatal("S3 should use the paired rows and default to path-style addressing", region, bucket, user, secret)
	}
	input("endpoint", "端点").edit("https://storage.example.org")
	input("bucket", "存储桶").edit("backups")
	input("user", "访问密钥ID").edit("fixture-access-id")
	input("secret", "访问密钥").edit("fixture-token")
	input("password", "备份密码").edit("fixture-backup-password")
	v.inputs["sync.proxy"].click()
	save.click()
	waitJob(t, u)
	v.flush()
	p := u.syncPrefs.Active()
	if u.popup != nil || p.Kind != "S3" || p.VirtualHost || !p.UseAppProxy || p.Region != "us-east-1" || p.URL != "https://storage.example.org/backups/proxysail/backup.psbak" || p.KeyRef == "" || p.PassRef == "" {
		t.Fatal("S3 form did not save the selected settings")
	}
	button("修改").click()
	v.tester.Step()
	kind = input("kind", "同步服务")
	kind.edit("GitHub Gist")
	input("url", "代码片段ID（可选）")
	input("api", "API地址（可选）")
	button("创建私密代码片段")
	button("使用GitHub CLI登录").click()
	if v.inputs["sync.secret"].parent.visible {
		t.Fatal("CLI sign-in should hide the token input")
	}
	kind.edit("GitLab")
	input("endpoint", "服务器地址（可选）")
	input("file", "文件路径")
	kind.edit(cloudbackup.OneDrive)
	input("directory", "文件目录")
	input("file", "文件名")
	button("浏览器授权")
	if v.inputs["sync.secret"] != nil {
		t.Fatal("OneDrive should use a public OAuth client without a secret")
	}
	for service, port := range map[string]string{"SSH": "22", "SFTP": "22", "FTP": "21"} {
		kind.edit(service)
		input("endpoint", "主机地址")
		input("user", "用户名")
		input("directory", "远程目录")
		input("file", "文件名")
		if input("port", "端口").nativeText() != port {
			t.Fatalf("%s has the wrong default port", service)
		}
		checkSyncSecretLayout(t, v, "密码")
		if service != "FTP" {
			auth := input("auth", "认证方式")
			if input("user", "用户名").pointer.Bounds().Y != auth.pointer.Bounds().Y {
				t.Fatal("username and SSH authentication should share a row")
			}
			auth.edit("key")
			key := input("keyFile", "私钥文件")
			if requireFilePicker(t, v, "选择私钥文件").parent != key.parent {
				t.Fatal("private key picker must stay inside the key input")
			}
			checkSyncSecretLayout(t, v, "私钥口令")
			input("auth", "认证方式").edit("password")
			checkSyncSecretLayout(t, v, "密码")
		}
	}
	kind.edit("S3")
	if input("endpoint", "端点").nativeText() != p.Endpoint || input("bucket", "存储桶").nativeText() != p.Bucket || !v.inputs["sync.proxy"].pointer.Checked() {
		t.Fatal("switching back lost the saved service settings")
	}
	field := input("password", "备份密码")
	if field.nativeText() != "" {
		t.Fatal("saved password was loaded before an explicit reveal")
	}
	for _, c := range v.controls {
		if c.widget.parent == field.parent && c.widget.text == "显示密码" {
			c.widget.click()
			break
		}
	}
	waitJob(t, u)
	v.flush()
	if field.nativeText() != "fixture-backup-password" {
		t.Fatal("the password eye did not load the saved secret")
	}
	input("endpoint", "端点").edit("")
	button("停止同步").click()
	waitJob(t, u)
	v.flush()
	if u.syncPrefs.ActiveID != "" || len(u.syncPrefs.Targets) != 1 || u.syncPrefs.Targets[0] != p {
		t.Fatal("stopping sync should retain the saved service")
	}
}

func TestMobileSettingsParity(t *testing.T) {
	keyring.MockInit()
	u := testUI(t)
	u.navigate("settings")
	u.openBackups()
	v, err := newView(u)
	if err != nil {
		t.Fatal(err)
	}
	defer v.dispose()
	v.mobile, v.compact = true, true
	v.tester = ui.NewDocumentTester(v.doc, 360, 640)
	v.render()
	u.editSyncTarget(cloudbackup.Target{})
	v.flush()
	v.tester.Step()
	input := func(key string) *widget {
		t.Helper()
		w := v.inputs[key]
		if w == nil {
			t.Fatalf("missing mobile field %q", key)
		}
		return w
	}
	kind := input("sync.kind")
	for _, k := range cloudbackup.Kinds {
		kind.edit(k)
		input("sync.proxy")
		input("sync.password")
		if k == "GitHub Gist" {
			input("sync.secret")
			if v.inputs["sync.cli"] != nil {
				t.Fatal("mobile sync should not require the desktop CLI")
			}
		}
		if k == "SFTP" || k == "SSH" {
			checkSyncSecretLayout(t, v, "密码")
			input("sync.auth").edit("key")
			if requireFilePicker(t, v, "选择私钥文件").parent != input("sync.keyFile").parent {
				t.Fatal("mobile picker must stay inside the private key field")
			}
			checkSyncSecretLayout(t, v, "私钥口令")
		}
	}
	u.closePopup()
	u.editNode(profile.Node{Type: "subscribe"})
	v.render()
	input("subProxy")
	u.importNodes()
	u.field("nodeImportMethod").SetText("subscription")
	v.render()
	input("nodeImportProxy")
	n, err := profile.ParseURI("trojan://fixture@proxy.example:443?fp=HelloQQ_11_1")
	if err != nil {
		t.Fatal(err)
	}
	u.editNode(n)
	v.render()
	if input("opt.client-fingerprint").value != "HelloQQ_11_1" {
		t.Fatal("mobile editor changed the imported client fingerprint")
	}
}

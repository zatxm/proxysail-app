package native

import (
	"strconv"

	"github.com/zatxm/proxysail-app/internal/cloudbackup"
)

func (f *syncForm) fileServerFields(input func(string, string, string) *widget, p cloudbackup.Target) []*widget {
	v, u := f.v, f.v.ui
	u.field("sync.port").SetText(strconv.Itoa(p.FileServerPort()))
	u.field("sync.hostKey").SetText(p.HostKey)
	u.field("sync.keyFile").SetText(p.KeyFile)
	address := f.pair(input("endpoint", "主机地址", "server.example.com"), input("port", "端口", strconv.Itoa(p.FileServerPort())))
	user := input("user", "用户名", "")
	secret := f.secret("secret", "密码", p.KeyRef, "")
	if v.mobile {
		secret = v.backupSecretField("sync.secret", "密码", "", nil)
	}
	fields := []*widget{address, user}
	if p.Kind == "FTP" {
		return append(fields, secret, f.hint("FTP会明文传输登录凭据。备份文件在本机加密。"))
	}
	hostKey := input("hostKey", "SSH主机指纹", "SHA256:…")
	fields = append(fields, hostKey, f.hint("请从服务器管理员获取SSH主机指纹。留空时使用本机known_hosts验证。"))
	if v.mobile {
		return append(fields, secret)
	}
	keyFile := input("keyFile", "私钥文件", "")
	pick := v.backupIconButton("file-add", "选择私钥文件", false, func() {
		u.pickFile("选择私钥文件", "", func(file string) {
			if file != "" && u.popup == f.dialog && v.inputs["sync.keyFile"] == keyFile {
				u.field("sync.keyFile").SetText(file)
				keyFile.setValue(file)
			}
		})
	})
	keyRow := v.backupInputGroup(keyFile, pick)
	selected := "password"
	if p.KeyFile != "" {
		selected = "key"
	}
	setAuthentication := func(value string) {
		key := value == "key"
		keyRow.setVisible(key)
		label := "密码"
		if key {
			label = "私钥口令"
		}
		v.formRow(label, v.inputs["sync.secret"])
	}
	auth := v.selectWidget(selected, []option{{"password", "密码"}, {"key", "私钥"}}, false, func(value string) {
		u.field("sync.secret").SetText("")
		v.inputs["sync.secret"].setValue("")
		setAuthentication(value)
	})
	v.inputs["sync.auth"] = auth
	setAuthentication(selected)
	return append(fields, v.formRow("认证方式", auth), keyRow, secret)
}

package native

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zatxm/proxysail-app/internal/cloudbackup"
)

func (f *syncForm) fileServerFields(input func(string, string, string) *widget, p cloudbackup.Target) []*widget {
	v, u := f.v, f.v.ui
	u.field("sync.port").SetText(strconv.Itoa(p.FileServerPort()))
	u.field("sync.keyFile").SetText(p.KeyFile)
	port := input("port", "端口", strconv.Itoa(p.FileServerPort()))
	address := f.pair(input("endpoint", "主机地址", "server.example.com"), port)
	if !v.mobile {
		port.setExpand(false)
		port.pointer.Width(112)
	}
	user := input("user", "用户名", "")
	secret := f.secret("secret", "密码", p.KeyRef, "")
	if p.Kind == "FTP" {
		return []*widget{address, user, secret, f.hint("FTP会明文传输登录凭据。备份文件在本机加密。")}
	}
	keyFile := input("keyFile", "私钥文件", "")
	if v.mobile {
		keyFile.pointer.ReadOnly(true)
		if p.KeyFile == cloudbackup.DeviceSSHKey {
			keyFile.setValue(v.translate("已保存"))
		}
	}
	pick := v.filePickerButton("选择私钥文件", func() {
		u.pickFile("选择私钥文件", "", func(file string) {
			if v.mobile && file != "" {
				dir := filepath.Dir(file)
				// Only the private copies created by the two mobile document pickers.
				if strings.HasPrefix(filepath.Base(dir), "import-") || strings.HasPrefix(filepath.Base(dir), "proxysail-import-") {
					defer os.Remove(dir)
					defer os.Remove(file)
				}
			}
			if file != "" && u.popup == f.dialog && v.inputs["sync.keyFile"] == keyFile {
				if v.mobile {
					raw, err := cloudbackup.ReadSSHKeyFile(file)
					if err != nil {
						f.feedback(err.Error(), "error")
						return
					}
					f.mobileKey = string(raw)
					clear(raw)
					keyFile.setValue(filepath.Base(file))
					return
				}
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
		v.inputs["sync.secret"].setFieldTitle(label)
	}
	auth := v.selectWidget(selected, []option{{"password", "密码"}, {"key", "私钥"}}, false, func(value string) {
		u.field("sync.secret").SetText("")
		v.inputs["sync.secret"].setValue("")
		setAuthentication(value)
	})
	v.inputs["sync.auth"] = auth
	setAuthentication(selected)
	return []*widget{address, f.pair(user, v.formRow("认证方式", auth)), keyRow, secret}
}

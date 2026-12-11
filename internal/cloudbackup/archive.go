package cloudbackup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"github.com/goccy/go-json"
)

const backupMagic = "ProxySail-backup-v1\n"
const maxBackup = 64 << 20

type Records map[string]json.RawMessage

type backupEnvelope struct {
	Format  string
	Records Records
}

func Seal(records Records, pass string) ([]byte, error) {
	if len([]rune(pass)) < 8 {
		return nil, errors.New("备份密码至少需要8个字符")
	}
	data, err := json.Marshal(backupEnvelope{"proxysail/3", records})
	if err != nil {
		return nil, err
	}
	if len(data) > maxBackup-128 {
		return nil, errors.New("备份超过64MiB")
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pass, salt, 600000, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(c)
	if err != nil {
		return nil, err
	}
	header := append([]byte(backupMagic), salt...)
	return box.Seal(header, nil, data, header), nil
}
func Open(data []byte, pass string) (Records, error) {
	start := len(backupMagic) + 16
	if len(data) < start+28 || len(data) > maxBackup || !bytes.HasPrefix(data, []byte(backupMagic)) {
		return nil, errors.New("无效的ProxySail备份")
	}
	key, err := pbkdf2.Key(sha256.New, pass, data[len(backupMagic):start], 600000, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	c, _ := aes.NewCipher(key)
	box, _ := cipher.NewGCMWithRandomNonce(c)
	plain, err := box.Open(nil, nil, data[start:], data[:start])
	if err != nil {
		return nil, errors.New("备份密码错误或文件损坏")
	}
	defer clear(plain)
	var e backupEnvelope
	if err = json.Unmarshal(plain, &e); err != nil || (e.Format != "proxysail/1" && e.Format != "proxysail/2" && e.Format != "proxysail/3") || e.Records == nil {
		return nil, errors.New("无效的ProxySail备份")
	}
	if e.Format != "proxysail/3" {
		if err := splitLegacySettings(e.Records, e.Format); err != nil {
			return nil, err
		}
	}
	return e.Records, nil
}
func backupBytes(r io.Reader) ([]byte, error) {
	data, e := io.ReadAll(io.LimitReader(r, maxBackup+1))
	if len(data) > maxBackup {
		return nil, errors.New("备份超过64MiB")
	}
	return data, e
}

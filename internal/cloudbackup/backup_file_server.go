package cloudbackup

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/zatxm/proxysail-app/internal/cloudbackup/ftpclient"
)

func (p Target) FileServer() bool { return p.Kind == "SSH" || p.Kind == "SFTP" || p.Kind == "FTP" }

func (p Target) FileServerPort() int {
	if p.Port != 0 {
		return p.Port
	}
	if p.Kind == "FTP" {
		return 21
	}
	return 22
}

func (p Target) fileServerAddress() string {
	return net.JoinHostPort(strings.Trim(p.Endpoint, "[]"), strconv.Itoa(p.FileServerPort()))
}

func (p Target) validateFileServer() error {
	host := strings.Trim(p.Endpoint, "[]")
	if host == "" || strings.ContainsAny(host, "@/\\?#") || strings.IndexFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 ||
		(strings.ContainsAny(p.Endpoint, "[]:") && net.ParseIP(host) == nil) {
		return errors.New("请输入主机名或IP地址")
	}
	if p.FileServerPort() < 1 || p.FileServerPort() > 65535 {
		return errors.New("端口须为1到65535")
	}
	if p.User == "" || strings.IndexFunc(p.User, unicode.IsControl) >= 0 {
		return errors.New("请输入用户名")
	}
	if !validRemoteFile(p.File) {
		return errors.New("请输入有效的远程文件路径")
	}
	if p.Kind != "FTP" && p.HostKey != "" {
		sum, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(p.HostKey, "SHA256:"))
		if !strings.HasPrefix(p.HostKey, "SHA256:") || err != nil || len(sum) != sha256.Size {
			return errors.New("请输入有效的SSH主机SHA256指纹")
		}
	}
	return nil
}

type syncFileRemote interface {
	Getwd() (string, error)
	Lstat(string) (fs.FileInfo, error)
	Open(string) (io.ReadCloser, error)
	WriteFile(string, io.Reader) error
	Mkdir(string) error
	RemoveDirectory(string) error
	Remove(string) error
	Rename(string, string) error
	Close() error
}

func fileServerObject(ctx context.Context, p Target, secret, method string, data []byte, previous string) (remoteBackup, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	dial, err := p.fileDialer()
	if err != nil {
		return remoteBackup{}, err
	}
	var remote syncFileRemote
	if p.Kind == "FTP" {
		remote, err = ftpclient.Dial(ctx, p.fileServerAddress(), p.User, secret, ftpclient.Dialer(dial))
	} else {
		remote, err = connectSyncSSH(ctx, p, secret, dial)
	}
	if err != nil {
		return remoteBackup{}, err
	}
	defer remote.Close()

	home, err := remote.Getwd()
	if err != nil {
		return remoteBackup{}, err
	}
	if !path.IsAbs(home) || strings.IndexFunc(home, unicode.IsControl) >= 0 {
		return remoteBackup{}, errors.New("远程工作目录无效")
	}
	write := method == "probe" || method == "PUT"
	if err := prepareSyncFileDirectory(remote, home, path.Dir(p.File), write); err != nil {
		if !write && errors.Is(err, fs.ErrNotExist) {
			return remoteBackup{}, nil
		}
		return remoteBackup{}, err
	}
	file := path.Join(home, p.File)
	switch method {
	case "probe":
		return remoteBackup{}, nil
	case "GET", "version":
		obj, err := readSyncFile(remote, file, method == "GET")
		if err == nil && obj.version == "" {
			if _, lockErr := remote.Lstat(syncFileLock(file)); lockErr == nil {
				return remoteBackup{}, errSyncFileBusy
			} else if !errors.Is(lockErr, fs.ErrNotExist) {
				return remoteBackup{}, lockErr
			}
		}
		return obj, err
	case "PUT":
		return remoteBackup{}, writeSyncFile(remote, file, data, previous)
	}
	return remoteBackup{}, errors.New("无效的同步操作")
}

// File-server synchronization follows SSHSail's staged write and version check.
func prepareSyncFileDirectory(remote syncFileRemote, home, folder string, create bool) error {
	if folder == "." {
		return nil
	}
	dir := home
	for segment := range strings.SplitSeq(folder, "/") {
		dir = path.Join(dir, segment)
		info, err := remote.Lstat(dir)
		if create && errors.Is(err, fs.ErrNotExist) {
			mkdirErr := remote.Mkdir(dir)
			if mkdirErr == nil {
				continue
			}
			info, err = remote.Lstat(dir)
			if err != nil {
				return mkdirErr
			}
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return errors.New("远程备份目录不可用")
		}
	}
	return nil
}

func readSyncFile(remote syncFileRemote, file string, download bool) (remoteBackup, error) {
	var obj remoteBackup
	info, err := remote.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return obj, nil
	}
	if err != nil {
		return obj, err
	}
	if !info.Mode().IsRegular() {
		return obj, errors.New("远程备份必须是普通文件")
	}
	if info.Size() > maxBackup {
		return obj, errors.New("备份超过64MiB")
	}
	f, err := remote.Open(file)
	if err != nil {
		return obj, err
	}
	defer f.Close()
	if download {
		obj.data, err = backupBytes(f)
		if err == nil {
			obj.version = shaText(obj.data)
		}
		return obj, err
	}
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(f, maxBackup+1))
	if n > maxBackup {
		return obj, errors.New("备份超过64MiB")
	}
	if err == nil {
		obj.version = hex.EncodeToString(digest.Sum(nil))
	}
	return obj, err
}

var errSyncFileBusy = errors.New("远程备份正在写入，请稍后重试")

func syncFileLock(file string) string {
	return path.Join(path.Dir(file), ".proxysail-sync-"+shaText([]byte(strings.ToLower(path.Base(file))))[:24]+".lock")
}

func writeSyncFile(remote syncFileRemote, file string, data []byte, previous string) (err error) {
	if len(data) > maxBackup {
		return errors.New("备份超过64MiB")
	}
	stage := path.Join(path.Dir(file), ".proxysail-sync-"+rand.Text()+".part")
	defer func() {
		if err != nil {
			_ = remote.Remove(stage)
		}
	}()
	if err := remote.WriteFile(stage, bytes.NewReader(data)); err != nil {
		return err
	}
	lock := syncFileLock(file)
	if err := remote.Mkdir(lock); err != nil {
		if _, statErr := remote.Lstat(lock); statErr == nil {
			return errSyncFileBusy
		}
		return err
	}
	defer func() {
		err = errors.Join(err, remote.RemoveDirectory(lock))
	}()
	current, err := readSyncFile(remote, file, false)
	if err != nil {
		return err
	}
	if current.version != previous {
		return errors.New("远程文件已更改，请重试")
	}
	if previous == "" {
		return remote.Rename(stage, file)
	}
	if replacer, ok := remote.(interface{ Replace(string, string) error }); ok {
		err := replacer.Replace(stage, file)
		if !errors.Is(err, errors.ErrUnsupported) {
			return err
		}
	}
	// FTP and older SFTP servers may not support replacing an existing file.
	saved := path.Join(path.Dir(file), ".proxysail-replace-"+rand.Text())
	if err := remote.Rename(file, saved); err != nil {
		return err
	}
	if err := remote.Rename(stage, file); err != nil {
		if restore := remote.Rename(saved, file); restore != nil {
			return fmt.Errorf("原备份保留在 %s: %w", saved, errors.Join(err, restore))
		}
		return err
	}
	return remote.Remove(saved)
}

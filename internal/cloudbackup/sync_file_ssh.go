package cloudbackup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHHostKeyCheck stops the handshake before login. Only the interactive test can request approval.
type SSHHostKeyCheck struct {
	Address, Fingerprint string
	line, previous       string
}

func (h *SSHHostKeyCheck) Error() string {
	if h.Changed() {
		return "SSH服务器密钥已变更，请在同步服务中测试连接并核对新密钥"
	}
	return "请在同步服务中测试连接并确认服务器身份"
}

func (h *SSHHostKeyCheck) Matches(p Target) bool {
	return h != nil && (p.Kind == "SSH" || p.Kind == "SFTP") && h.Address == p.fileServerAddress()
}

func (h *SSHHostKeyCheck) Changed() bool { return h.previous != "" }

func syncSSHHostKey(p Target) (ssh.HostKeyCallback, error) {
	check, err := knownhosts.New(p.KnownHostsFile)
	if errors.Is(err, os.ErrNotExist) {
		check, err = knownhosts.New()
	}
	if err != nil {
		return nil, errors.New("无法读取应用的SSH主机密钥文件")
	}
	return func(host string, addr net.Addr, key ssh.PublicKey) error {
		err := check(host, addr, key)
		if err == nil {
			return nil
		}
		mismatch, ok := errors.AsType[*knownhosts.KeyError](err)
		if !ok {
			// Never allow a revoked key or an invalid certificate to be approved.
			return errors.New("SSH服务器身份验证失败")
		}
		h := &SSHHostKeyCheck{
			Address: host, Fingerprint: ssh.FingerprintSHA256(key),
			line: knownhosts.Line([]string{host}, key),
		}
		if len(mismatch.Want) != 0 {
			h.previous = knownhosts.Line([]string{host}, mismatch.Want[0].Key)
		}
		return h
	}, nil
}

// UpdatedKnownHosts replaces only the exact host and key shown for confirmation.
func (h *SSHHostKeyCheck) UpdatedKnownHosts(p Target) ([]byte, error) {
	stale := errors.New("SSH主机记录已变更，请重新测试连接")
	if !h.Matches(p) || h.line == "" {
		return nil, stale
	}
	data, err := os.ReadFile(p.KnownHostsFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("无法读取应用的SSH主机密钥文件")
	}
	name := knownhosts.Normalize(h.Address)
	var out bytes.Buffer
	found := false
	for line := range bytes.SplitAfterSeq(data, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) == 0 || string(fields[0]) != name {
			out.Write(line)
			continue
		}
		if found || string(bytes.TrimSpace(line)) != h.previous {
			return nil, stale
		}
		found = true
	}
	if found != h.Changed() {
		return nil, stale
	}
	if out.Len() > 0 && out.Bytes()[out.Len()-1] != '\n' {
		out.WriteByte('\n')
	}
	out.WriteString(h.line + "\n")
	return out.Bytes(), nil
}

// Mobile pickers return temporary copies. Keep the key with its passphrase in secure storage.
const DeviceSSHKey = "keychain://ssh"

func ReadSSHKeyFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("无法读取SSH私钥文件")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, errors.New("无效的SSH私钥文件")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, errors.New("无法读取SSH私钥文件")
	}
	return raw, nil
}

func syncSSHAuth(p Target, secret string) ([]ssh.AuthMethod, error) {
	if p.KeyFile == "" {
		return []ssh.AuthMethod{ssh.Password(secret)}, nil
	}
	var raw []byte
	if p.KeyFile == DeviceSSHKey {
		pem, pass, ok := strings.Cut(secret, "\x00")
		if !ok || len(pem) > 1<<20 {
			return nil, errors.New("请选择私钥文件")
		}
		raw, secret = []byte(pem), pass
	} else {
		var err error
		raw, err = ReadSSHKeyFile(p.KeyFile)
		if err != nil {
			return nil, err
		}
	}
	defer clear(raw)
	key, err := ssh.ParsePrivateKey(raw)
	if _, locked := errors.AsType[*ssh.PassphraseMissingError](err); locked && secret != "" {
		key, err = ssh.ParsePrivateKeyWithPassphrase(raw, []byte(secret))
	}
	if err != nil {
		return nil, errors.New("SSH私钥或口令无效")
	}
	return []ssh.AuthMethod{ssh.PublicKeys(key)}, nil
}

func connectSyncSSH(ctx context.Context, p Target, secret string, dial syncFileDial) (syncFileRemote, error) {
	check, err := syncSSHHostKey(p)
	if err != nil {
		return nil, err
	}
	auth, err := syncSSHAuth(p, secret)
	if err != nil {
		return nil, err
	}
	addr := p.fileServerAddress()
	wire, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = wire.Close() })
	_ = wire.SetDeadline(time.Now().Add(15 * time.Second))
	conn, channels, requests, err := ssh.NewClientConn(wire, addr, &ssh.ClientConfig{User: p.User, Auth: auth, HostKeyCallback: check})
	if err != nil {
		stop()
		_ = wire.Close()
		if host, ok := errors.AsType[*SSHHostKeyCheck](err); ok {
			return nil, host
		}
		return nil, err
	}
	_ = wire.SetDeadline(time.Time{})
	client := ssh.NewClient(conn, channels, requests)
	closeSSH := func() error { stop(); return client.Close() }
	session, err := client.NewSession()
	if err != nil {
		_ = closeSSH()
		return nil, err
	}
	if err = session.RequestSubsystem("sftp"); err != nil {
		_ = session.Close()
		if p.Kind == "SSH" && strings.Contains(err.Error(), "subsystem request failed") {
			return &sshShellBackup{client, closeSSH}, nil
		}
		_ = closeSSH()
		return nil, err
	}
	out, err := session.StdoutPipe()
	if err != nil {
		_ = closeSSH()
		return nil, err
	}
	in, err := session.StdinPipe()
	if err != nil {
		_ = closeSSH()
		return nil, err
	}
	s, err := sftp.NewClientPipe(out, in, sftp.MaxPacket(32<<10))
	if err != nil {
		_ = closeSSH()
		return nil, err
	}
	return &sftpBackup{s, closeSSH}, nil
}

type sftpBackup struct {
	*sftp.Client
	closeSSH func() error
}

func (s *sftpBackup) Close() error {
	// End the SSH connection first to unblock reads on the SFTP channel.
	_ = s.closeSSH()
	return s.Client.Close()
}

func (s *sftpBackup) Open(name string) (io.ReadCloser, error) { return s.Client.Open(name) }

func (s *sftpBackup) WriteFile(name string, source io.Reader) error {
	file, err := s.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	_, err = io.Copy(file, source)
	return errors.Join(err, file.Close())
}

func (s *sftpBackup) Replace(src, dst string) error {
	if _, ok := s.HasExtension("posix-rename@openssh.com"); !ok {
		return errors.ErrUnsupported
	}
	return s.PosixRename(src, dst)
}

// SSH can synchronize through a POSIX shell when the SFTP subsystem is disabled.
type sshShellBackup struct {
	client   *ssh.Client
	closeSSH func() error
}

func (s *sshShellBackup) Close() error { return s.closeSSH() }

func shellPath(name string) string { return "'" + strings.ReplaceAll(name, "'", "'\"'\"'") + "'" }

func (s *sshShellBackup) run(command string, in io.Reader) (string, error) {
	session, err := s.client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var stdout limitedSSHOutput
	session.Stdin, session.Stdout = in, &stdout
	if err := session.Run(command); err != nil {
		return "", fmt.Errorf("SSH文件操作失败: %w", err)
	}
	return strings.TrimSuffix(stdout.buffer.String(), "\n"), nil
}

type limitedSSHOutput struct{ buffer bytes.Buffer }

func (b *limitedSSHOutput) Write(data []byte) (int, error) {
	if b.buffer.Len()+len(data) > 4096 {
		return 0, errors.New("SSH输出超出限制")
	}
	return b.buffer.Write(data)
}

func (s *sshShellBackup) Getwd() (string, error) { return s.run("pwd -P", nil) }

func (s *sshShellBackup) Mkdir(name string) error {
	_, err := s.run("umask 077; mkdir -- "+shellPath(name), nil)
	return err
}

func (s *sshShellBackup) RemoveDirectory(name string) error {
	_, err := s.run("rmdir -- "+shellPath(name), nil)
	return err
}

func (s *sshShellBackup) Remove(name string) error {
	_, err := s.run("rm -- "+shellPath(name), nil)
	return err
}

func (s *sshShellBackup) Rename(src, dst string) error {
	from, to := shellPath(src), shellPath(dst)
	_, err := s.run("mv -n -- "+from+" "+to+" && [ ! -e "+from+" ]", nil)
	return err
}

func (s *sshShellBackup) Replace(src, dst string) error {
	_, err := s.run("mv -f -- "+shellPath(src)+" "+shellPath(dst), nil)
	return err
}

func (s *sshShellBackup) WriteFile(name string, source io.Reader) error {
	_, err := s.run("umask 077; set -C; cat > "+shellPath(name), source)
	return err
}

func (s *sshShellBackup) Lstat(name string) (fs.FileInfo, error) {
	p := shellPath(name)
	kind, err := s.run("if [ -L "+p+" ]; then echo link; elif [ -d "+p+" ]; then echo dir; elif [ -f "+p+" ]; then echo file; elif [ -e "+p+" ]; then echo other; else echo missing; fi", nil)
	if err != nil {
		return nil, err
	}
	info := sshBackupInfo{name: path.Base(name)}
	switch kind {
	case "link":
		info.mode = fs.ModeSymlink
	case "dir":
		info.mode = fs.ModeDir
	case "file":
	case "other":
		info.mode = fs.ModeIrregular
	case "missing":
		return nil, fs.ErrNotExist
	default:
		return nil, errors.New("远程文件类型无效")
	}
	return info, nil
}

type sshBackupInfo struct {
	name string
	mode fs.FileMode
}

func (i sshBackupInfo) Name() string      { return i.name }
func (i sshBackupInfo) Mode() fs.FileMode { return i.mode }
func (i sshBackupInfo) IsDir() bool       { return i.mode.IsDir() }
func (sshBackupInfo) Size() int64         { return 0 }
func (sshBackupInfo) ModTime() time.Time  { return time.Time{} }
func (sshBackupInfo) Sys() any            { return nil }

type sshBackupReader struct {
	*io.PipeReader
	session *ssh.Session
}

func (r sshBackupReader) Close() error {
	_ = r.PipeReader.Close()
	_ = r.session.Close()
	return nil
}

func (s *sshShellBackup) Open(name string) (io.ReadCloser, error) {
	session, err := s.client.NewSession()
	if err != nil {
		return nil, err
	}
	reader, writer := io.Pipe()
	session.Stdout = writer
	p := shellPath(name)
	go func() {
		defer session.Close()
		err := session.Run("[ ! -L " + p + " ] && [ -f " + p + " ] && exec cat -- " + p)
		_ = writer.CloseWithError(err)
	}()
	return sshBackupReader{reader, session}, nil
}

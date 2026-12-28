package cloudbackup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goccy/go-json"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestSyncSSHAppKnownHosts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	p := sshSyncFixture(t, t.TempDir(), "SFTP").Defaults()
	// A matching system key must not authorize the first app connection.
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	system := filepath.Join(dir, "known_hosts")
	if err := os.Rename(p.KnownHostsFile, system); err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile(system)
	if err != nil {
		t.Fatal(err)
	}
	check := func(changed bool) *SSHHostKeyCheck {
		t.Helper()
		err := p.Probe(t.Context(), "test-only")
		host, ok := errors.AsType[*SSHHostKeyCheck](err)
		if !ok || host.Changed() != changed || !host.Matches(p) {
			t.Fatalf("expected SSH host confirmation (changed=%t), got %v", changed, err)
		}
		return host
	}
	approve := func(host *SSHHostKeyCheck) {
		t.Helper()
		data, err := host.UpdatedKnownHosts(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.KnownHostsFile, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := p.Probe(t.Context(), "test-only"); err != nil {
			t.Fatal(err)
		}
	}
	first := check(false)
	other := p
	other.Port++
	if _, err := first.UpdatedKnownHosts(other); err == nil {
		t.Fatal("approval applied to a different port")
	}
	approve(first)
	// A changed system file has no effect on either protocol.
	if err := os.WriteFile(system, []byte("@revoked "+string(expected)), 0600); err != nil {
		t.Fatal(err)
	}
	p.Kind = "SSH"
	if err := p.Probe(t.Context(), "test-only"); err != nil {
		t.Fatal(err)
	}
	peer := sshSyncFixture(t, t.TempDir(), "SFTP")
	unrelated, err := os.ReadFile(peer.KnownHostsFile)
	if err != nil {
		t.Fatal(err)
	}
	stale := bytes.Replace(unrelated, []byte(knownhosts.Normalize(peer.fileServerAddress())), []byte(knownhosts.Normalize(p.fileServerAddress())), 1)
	if err := os.WriteFile(p.KnownHostsFile, append(bytes.Clone(unrelated), stale...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := first.UpdatedKnownHosts(p); err == nil {
		t.Fatal("stale confirmation replaced a newer host key")
	}
	approve(check(true))
	if got, err := os.ReadFile(p.KnownHostsFile); err != nil || !bytes.Equal(got, append(bytes.Clone(unrelated), expected...)) {
		t.Fatal("rotation should replace only the selected server key", err)
	}
	if err := os.WriteFile(p.KnownHostsFile, []byte("@revoked "+string(expected)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.Probe(t.Context(), "test-only"); err == nil || errors.As(err, &first) {
		t.Fatalf("revoked key must not offer approval: %v", err)
	}
}

func TestFileServerBackupRoundTrip(t *testing.T) {
	for _, kind := range []string{"SSH", "SFTP", "FTP"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			var p Target
			if kind == "FTP" {
				p = ftpSyncFixture(t, root)
			} else {
				if kind == "SSH" && runtime.GOOS == "windows" {
					t.Skip("POSIX shell fixture")
				}
				p = sshSyncFixture(t, root, kind)
			}
			// Include spaces and a quote to exercise remote shell path escaping.
			p.File = "proxysail/team's folder/backup.psbak"
			const secret = "test-only"
			const password = "archive-password"
			t.Run("credentials", func(t *testing.T) {
				if err := p.Probe(t.Context(), "incorrect"); err == nil {
					t.Fatal("accepted wrong credentials")
				}
				if kind != "FTP" {
					other := p
					other.KnownHostsFile = filepath.Join(t.TempDir(), "known_hosts")
					if err := other.Probe(t.Context(), secret); err == nil {
						t.Fatal("accepted untrusted SSH server")
					}
					if kind == "SSH" {
						other = p
						other.Kind = "SFTP"
						if err := other.Probe(t.Context(), secret); err == nil {
							t.Fatal("SFTP mode permitted a shell")
						}
					}
				}
			})
			if err := p.Probe(t.Context(), secret); err != nil {
				t.Fatal("probe", err)
			}
			if object, err := remoteObject(t.Context(), p, secret, "GET", nil, ""); err != nil || object.version != "" {
				t.Fatalf("missing backup: %v, %v", object.version, err)
			}
			key := Categories[0] + "/settings"
			records := Records{key: json.RawMessage(`{"value":1}`)}
			if _, _, err := Sync(t.Context(), Preferences{}, p, secret, password, records, nil, nil, "sync", func(Records) error { return nil }); err != nil {
				t.Fatal("sync encrypted backup", err)
			}
			got, err := Restore(t.Context(), p, secret, password)
			if err != nil || !bytes.Equal(got[key], records[key]) {
				t.Fatal("restore encrypted backup", got, err)
			}
			if _, err := Restore(t.Context(), p, secret, "wrong-password"); err == nil {
				t.Fatal("backup was not encrypted")
			}
			object, err := remoteObject(t.Context(), p, secret, "GET", nil, "")
			if err != nil {
				t.Fatal(err)
			}
			records[key] = json.RawMessage(`{"value":2}`)
			update, err := Seal(records, password)
			if err != nil {
				t.Fatal(err)
			}
			results := make(chan error, 2)
			for range 2 {
				go func() {
					_, err := remoteObject(t.Context(), p, secret, "PUT", update, object.version)
					results <- err
				}()
			}
			if a, b := <-results, <-results; (a == nil) == (b == nil) {
				t.Fatalf("expected one concurrent writer: %v, %v", a, b)
			}
			got, err = Restore(t.Context(), p, secret, password)
			if err != nil || !bytes.Equal(got[key], records[key]) {
				t.Fatal("restored old version after replacement", got, err)
			}
			files, err := os.ReadDir(filepath.Join(root, filepath.FromSlash("proxysail/team's folder")))
			if err != nil || len(files) != 1 || files[0].Name() != "backup.psbak" {
				t.Fatal("staging files left on server", files, err)
			}
		})
	}
}

func TestFTPPassiveChannelsUseAppProxy(t *testing.T) {
	p := ftpSyncFixture(t, t.TempDir())
	p.File = defaultRemoteFile
	var control, passive atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, err := net.SplitHostPort(r.Host)
		if err != nil || r.Method != http.MethodConnect || host != "ftp-only-through-proxy.invalid" ||
			r.Header.Get("Proxy-Authorization") != "Basic cHJveHk6cGFzcw==" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		upstream, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer upstream.Close()
		downstream, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer downstream.Close()
		if port == strconv.Itoa(p.Port) {
			control.Add(1)
		} else {
			passive.Add(1)
		}
		if _, err := stream.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || stream.Flush() != nil {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = io.Copy(upstream, stream.Reader)
			_ = upstream.(*net.TCPConn).CloseWrite()
		}()
		_, _ = io.Copy(downstream, upstream)
		_ = downstream.Close()
		<-done
	}))
	defer proxy.Close()
	address, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	address.User = url.UserPassword("proxy", "pass")
	p.Endpoint = "ftp-only-through-proxy.invalid"
	routed := p.ThroughAppProxy(address)
	if _, err := remoteObject(t.Context(), routed, "test-only", "PUT", []byte("backup"), ""); err != nil {
		t.Fatal(err)
	}
	out, err := remoteObject(t.Context(), routed, "test-only", "GET", nil, "")
	if err != nil || string(out.data) != "backup" || control.Load() < 2 || passive.Load() < 2 {
		t.Fatal("FTP was not routed over CONNECT", out, err, control.Load(), passive.Load())
	}
}

func TestSFTPPrivateKey(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	const phrase = "fixture-passphrase"
	block, err := ssh.MarshalPrivateKeyWithPassphrase(key, "loopback fixture", []byte(phrase))
	if err != nil {
		t.Fatal(err)
	}
	p := sshSyncFixture(t, t.TempDir(), "SFTP", signer.PublicKey())
	p.File = defaultRemoteFile
	p.KeyFile = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p.KeyFile, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.Probe(t.Context(), "wrong passphrase"); err == nil {
		t.Fatal("invalid key passphrase was accepted")
	}
	if err := p.Probe(t.Context(), phrase); err != nil {
		t.Fatal("private key sign-in failed", err)
	}
	raw, err := ReadSSHKeyFile(p.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	p.KeyFile = DeviceSSHKey
	if _, err := syncSSHAuth(p, phrase); err == nil {
		t.Fatal("missing device key was accepted")
	}
	if err := p.Probe(t.Context(), string(raw)+"\x00"+phrase); err != nil {
		t.Fatal("device key sign-in failed", err)
	}
}

func ftpSyncFixture(t *testing.T, root string) Target {
	t.Helper()
	if err := exec.Command("python3", "-c", "from pyftpdlib.servers import FTPServer").Run(); err != nil {
		t.Skip("requires pyftpdlib for loopback FTP")
	}
	const fixture = `
import sys
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
a=DummyAuthorizer()
a.add_user("demo","test-only",sys.argv[1],perm="elradfmwMT")
FTPHandler.authorizer=a
FTPHandler.auth_failed_timeout=0
s=FTPServer(("127.0.0.1",0),FTPHandler)
print(s.socket.getsockname()[1],flush=True)
s.serve_forever()
`
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	cmd := exec.CommandContext(ctx, "python3", "-c", fixture, root)
	t.Cleanup(cancel)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	return Target{Kind: "FTP", Endpoint: "127.0.0.1", Port: port, User: "demo"}
}

func sshSyncFixture(t *testing.T, root, kind string, identities ...ssh.PublicKey) Target {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if conn.User() == "demo" && string(password) == "test-only" {
			return nil, nil
		}
		return nil, os.ErrPermission
	}}
	if len(identities) > 0 {
		config.PasswordCallback = nil
		config.PublicKeyCallback = func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == "demo" && bytes.Equal(key.Marshal(), identities[0].Marshal()) {
				return nil, nil
			}
			return nil, os.ErrPermission
		}
	}
	config.AddHostKey(signer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { _ = listener.Close(); <-done })
	go func() {
		defer close(done)
		var peers sync.WaitGroup
		defer peers.Wait()
		for {
			wire, err := listener.Accept()
			if err != nil {
				return
			}
			peers.Go(func() {
				defer wire.Close()
				_ = wire.SetDeadline(time.Now().Add(15 * time.Second))
				conn, channels, requests, err := ssh.NewServerConn(wire, config)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						_ = incoming.Reject(ssh.UnknownChannelType, "")
						continue
					}
					ch, reqs, err := incoming.Accept()
					if err == nil {
						go serveBackupSession(t.Context(), root, kind == "SFTP", ch, reqs)
					}
				}
			})
		}
	}()
	p := Target{Kind: kind, Endpoint: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, User: "demo",
		KnownHostsFile: filepath.Join(t.TempDir(), "known_hosts")}
	line := knownhosts.Line([]string{p.fileServerAddress()}, signer.PublicKey())
	if err := os.WriteFile(p.KnownHostsFile, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}
func serveBackupSession(ctx context.Context, root string, subsystem bool, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	for req := range requests {
		switch {
		case subsystem && req.Type == "subsystem":
			server, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(root))
			_ = req.Reply(err == nil, nil)
			if err == nil {
				_ = server.Serve()
				_ = server.Close()
			}
			return
		case !subsystem && req.Type == "exec":
			var payload struct{ Command string }
			if ssh.Unmarshal(req.Payload, &payload) != nil {
				_ = req.Reply(false, nil)
				return
			}
			cmd := exec.CommandContext(ctx, "sh", "-c", payload.Command)
			cmd.Dir, cmd.Stdout, cmd.Stderr = root, ch, ch.Stderr()
			input, err := cmd.StdinPipe()
			if err != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			go func() { _, _ = io.Copy(input, ch); input.Close() }()
			var status uint32
			if cmd.Run() != nil {
				status = 1
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

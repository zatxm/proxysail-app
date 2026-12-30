//go:build android && cgo

package main

/*
#include <stdint.h>
#include <stdlib.h>
int lbAndroidStart(int64_t request);
int lbAndroidStop(int64_t request);
int lbAndroidProtect(int64_t request, int fd);
int lbAndroidOpen(const char *url);
int lbAndroidInstall(const char *path, const char *version);
int lbAndroidBackground(void);
*/
import "C"

import (
	"context"
	"errors"
	"github.com/goccy/go-json"
	"github.com/zatxm/proxysail-app/internal/tunmode"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/zatxm/proxysail-app/internal/corebackend"
	"github.com/zatxm/proxysail-app/internal/coreipc"
	appui "github.com/zatxm/proxysail-app/internal/native"
	"github.com/zatxm/proxysail-app/internal/traffic"
	"github.com/zatxm/proxysail-core/v26/native"
)

func init() {
	appui.SetAndroidInstaller(installAPK)
}

func installAPK(path, version string) error {
	file, tag := C.CString(path), C.CString(version)
	defer C.free(unsafe.Pointer(file))
	defer C.free(unsafe.Pointer(tag))
	switch C.lbAndroidInstall(file, tag) {
	case 1:
		return nil
	case 2:
		return errors.New("请允许ProxySail安装应用后重试")
	case 3:
		return errors.New("安装包版本或签名不匹配")
	default:
		return errors.New("无法启动安装，请检查剩余空间和安装权限")
	}
}

type vpnRequest struct {
	options string
	reply   chan int
	done    chan struct{}
	changes chan struct{}
}

var androidVPN = struct {
	sync.Mutex
	id      atomic.Int64
	pending map[int64]*vpnRequest
}{pending: make(map[int64]*vpnRequest)}

//export ProxySailAndroidOptions
func ProxySailAndroidOptions(id C.int64_t) *C.char {
	androidVPN.Lock()
	defer androidVPN.Unlock()
	if r := androidVPN.pending[int64(id)]; r != nil {
		return C.CString(r.options)
	}
	return nil
}

//export ProxySailAndroidAttached
func ProxySailAndroidAttached(id C.int64_t, fd C.int) C.int {
	androidVPN.Lock()
	defer androidVPN.Unlock()
	if r := androidVPN.pending[int64(id)]; r != nil {
		select {
		case r.reply <- int(fd):
			return 1
		default:
		}
	}
	return 0
}

//export ProxySailAndroidRevoked
func ProxySailAndroidRevoked(id C.int64_t) {
	androidVPN.Lock()
	defer androidVPN.Unlock()
	if r := androidVPN.pending[int64(id)]; r != nil {
		select {
		case <-r.done:
		default:
			close(r.done)
		}
	}
}

//export ProxySailAndroidNetworkChanged
func ProxySailAndroidNetworkChanged(id C.int64_t) {
	androidVPN.Lock()
	defer androidVPN.Unlock()
	if r := androidVPN.pending[int64(id)]; r != nil {
		select {
		case r.changes <- struct{}{}:
		default:
		}
	}
}

type androidDevice struct {
	*os.File
	closeOnce sync.Once
	stop      func()
	changes   <-chan struct{}
}

func (d *androidDevice) NetworkChanges() <-chan struct{} { return d.changes }

func (d *androidDevice) Close() error {
	d.closeOnce.Do(func() {
		_ = d.File.Close()
		d.stop()
	})
	return nil
}

func openAndroidTunnel(ctx context.Context) (corebackend.Tunnel, error) {
	id := androidVPN.id.Add(1)
	opts := tunmode.FromContext(ctx)
	data, err := json.Marshal(opts)
	if err != nil {
		return corebackend.Tunnel{}, err
	}
	request := &vpnRequest{options: string(data), reply: make(chan int, 1), done: make(chan struct{}), changes: make(chan struct{}, 1)}
	androidVPN.Lock()
	androidVPN.pending[id] = request
	androidVPN.Unlock()
	stop := func() {
		androidVPN.Lock()
		delete(androidVPN.pending, id)
		select {
		case fd := <-request.reply:
			if fd >= 0 {
				_ = os.NewFile(uintptr(fd), "proxysail-tun").Close()
			}
		default:
		}
		androidVPN.Unlock()
		C.lbAndroidStop(C.int64_t(id))
	}
	if C.lbAndroidStart(C.int64_t(id)) == 0 {
		stop()
		return corebackend.Tunnel{}, errors.New("无法申请 Android VPN 权限")
	}
	select {
	case <-ctx.Done():
		stop()
		return corebackend.Tunnel{}, ctx.Err()
	case fd := <-request.reply:
		if fd < 0 {
			stop()
			return corebackend.Tunnel{}, errors.New("未授权 Android VPN，或系统无法建立隧道")
		}
		device := &androidDevice{File: os.NewFile(uintptr(fd), "proxysail-tun"), stop: stop, changes: request.changes}
		// A nonzero mark enables the core's socket-protection callback.
		return corebackend.Tunnel{
			Device: device, Info: native.DesktopTUNInfo{Name: "android-vpn", Mark: 1}, Done: request.done,
			Protect: func(fd uintptr) error {
				if C.lbAndroidProtect(C.int64_t(id), C.int(fd)) == 0 {
					return errors.New("无法将连接排除在 Android VPN 之外")
				}
				return nil
			},
		}, nil
	}
}

func launchVPN(ctx context.Context, req coreipc.Request, log func(traffic.Entry)) (coreipc.Session, error) {
	return coreipc.LaunchEmbedded(ctx, req, log, func(run context.Context, in io.Reader, out io.Writer) error {
		return corebackend.RunAttached(run, in, out, openAndroidTunnel)
	})
}

func openExternal(url string) error {
	text := C.CString(url)
	defer C.free(unsafe.Pointer(text))
	if C.lbAndroidOpen(text) == 0 {
		return errors.New("无法打开链接")
	}
	return nil
}

// backgroundHandler leaves the app running when Back is pressed on the home screen.
var backgroundHandler = func() { C.lbAndroidBackground() }

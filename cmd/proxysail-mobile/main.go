//go:build (android || ios) && cgo

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"sync/atomic"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/corebackend"
	"github.com/zatxm/proxysail-app/internal/coreipc"
	"github.com/zatxm/proxysail-app/internal/desktop"
	"github.com/zatxm/proxysail-app/internal/i18n"
	"github.com/zatxm/proxysail-app/internal/native"
	"go.uber.org/zap"
)

var running, pending atomic.Bool
var home atomic.Pointer[string]

//export ProxySailHome
func ProxySailHome(path, zone, language *C.char) {
	i18n.SetSystemLocale(C.GoString(zone), C.GoString(language))
	s := C.GoString(path)
	home.Store(&s)
}

// FegoStart runs when an activity is created. If the previous UI is still
// shutting down after its activity finished, the UI starts again afterwards.
//
//export FegoStart
func FegoStart() {
	pending.Store(true)
	if running.CompareAndSwap(false, true) {
		go runUI()
	}
}

func runUI() {
	for {
		pending.Store(false)
		main()
		running.Store(false)
		if !pending.Load() || !running.CompareAndSwap(false, true) {
			return
		}
	}
}

func localBackend(ctx context.Context, in io.Reader, out io.Writer) error {
	return corebackend.RunAttached(ctx, in, out, func(context.Context) (corebackend.Tunnel, error) {
		return corebackend.Tunnel{}, errors.New("需要通过系统启动 VPN")
	})
}

// The backend and its VPN outlive the UI: Android can destroy and recreate
// the activity while the process and its VPN service keep running.
var session struct {
	sync.Mutex
	app    *desktop.App
	logger *zap.Logger
}

func backend() (*desktop.App, *zap.Logger) {
	session.Lock()
	defer session.Unlock()
	if session.app != nil {
		return session.app, session.logger
	}
	path := home.Load()
	if path == nil || !filepath.IsAbs(*path) {
		return nil, nil
	}
	dir := filepath.Join(*path, "proxysail")
	if err := appmeta.Prepare(dir); err != nil {
		return nil, nil
	}
	// The UI and the proxy core share this process; keep the heap as small
	// as the separate desktop processes keep theirs.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(64 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(80)
	}
	logger, logs, closeLogs := desktop.NewLogger(dir)
	coreipc.SetEmbeddedBackend(localBackend)
	native.SetMobileHandlers(openExternal, mobileFile)
	native.SetMobileBackground(backgroundHandler)
	app, err := desktop.New(dir, "", logger, logs)
	if err != nil {
		logger.Error("open mobile profile", zap.Error(err))
		closeLogs()
		return nil, nil
	}
	app.UseMobileLauncher(launchVPN)
	session.app, session.logger = app, logger
	return app, logger
}

func main() {
	app, logger := backend()
	if app == nil {
		return
	}
	if err := native.Run(app, logger); err != nil {
		logger.Error("start mobile UI", zap.Error(err))
	}
	_ = logger.Sync()
}

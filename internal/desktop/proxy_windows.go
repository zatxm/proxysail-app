package desktop

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"github.com/goccy/go-json"
	"golang.org/x/sys/windows"
)

var (
	wininet     = windows.NewLazySystemDLL("wininet.dll")
	queryOption = wininet.NewProc("InternetQueryOptionW")
	setOption   = wininet.NewProc("InternetSetOptionW")
	globalFree  = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

func ProxySupported() bool { return queryOption.Find() == nil && setOption.Find() == nil }

type winProxy struct {
	Flags          uint32
	Server, Bypass string
}

// INTERNET_PER_CONN_OPTIONW has an eight-byte union (DWORD, LPWSTR or FILETIME).
type connOption struct {
	ID    uint32
	Value uintptr
}
type optionList struct {
	Size         uint32
	Connection   *uint16
	Count, Error uint32
	Options      *connOption
}

func winProxyOptions(state *winProxy, write bool) error {
	const perConnection = 75
	options := [3]connOption{{ID: 10}, {ID: 2}, {ID: 3}} // FLAGS_UI, PROXY_SERVER, PROXY_BYPASS
	list := optionList{Count: 3, Options: &options[0]}
	list.Size = uint32(unsafe.Sizeof(list))
	size := list.Size
	if write {
		server, err := windows.UTF16PtrFromString(state.Server)
		if err != nil {
			return err
		}
		bypass, err := windows.UTF16PtrFromString(state.Bypass)
		if err != nil {
			return err
		}
		options[0] = connOption{ID: 1, Value: uintptr(state.Flags)}
		options[1].Value = uintptr(unsafe.Pointer(server))
		options[2].Value = uintptr(unsafe.Pointer(bypass))
		ok, _, err := setOption.Call(0, perConnection, uintptr(unsafe.Pointer(&list)), uintptr(size))
		runtime.KeepAlive(server)
		runtime.KeepAlive(bypass)
		if ok == 0 {
			return err
		}
		for _, id := range []uintptr{39, 37} { // SETTINGS_CHANGED, REFRESH
			if ok, _, err := setOption.Call(0, id, 0, 0); ok == 0 {
				return err
			}
		}
		return nil
	}
	if ok, _, err := queryOption.Call(0, perConnection, uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size))); ok == 0 {
		return err
	}
	state.Flags = uint32(options[0].Value)
	for i, dst := range []*string{&state.Server, &state.Bypass} {
		ptr := *(**uint16)(unsafe.Pointer(&options[i+1].Value))
		if ptr != nil {
			*dst = windows.UTF16PtrToString(ptr)
			globalFree.Call(uintptr(unsafe.Pointer(ptr)))
		}
	}
	return nil
}

func (p SystemProxy) Enable(port int) error {
	var before winProxy
	if err := winProxyOptions(&before, false); err != nil {
		return err
	}
	applied := winProxy{Flags: 3, Server: fmt.Sprintf("127.0.0.1:%d", port), Bypass: "localhost;127.*;[::1]"}
	if err := p.save([2]winProxy{before, applied}); err != nil {
		return err
	}
	if err := winProxyOptions(&applied, true); err != nil {
		return errors.Join(err, p.Restore())
	}
	return nil
}
func (p SystemProxy) Restore() error {
	raw, err := os.ReadFile(p.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved [2]winProxy
	if err = json.Unmarshal(raw, &saved); err != nil {
		return err
	}
	var current winProxy
	if err = winProxyOptions(&current, false); err != nil {
		return err
	}
	before, applied := saved[0], saved[1]
	if current.Server == applied.Server {
		if current.Bypass != applied.Bypass {
			before.Bypass = current.Bypass
		}
		if current.Flags != applied.Flags {
			before.Flags = current.Flags
		}
		if err = winProxyOptions(&before, true); err != nil {
			return err
		}
	}
	return os.Remove(p.Path)
}

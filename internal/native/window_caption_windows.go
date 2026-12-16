package native

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	captionUser32            = windows.NewLazySystemDLL("user32.dll")
	enumCaptionThreadWindows = captionUser32.NewProc("EnumThreadWindows")
	isCaptionWindowVisible   = captionUser32.NewProc("IsWindowVisible")
	createCaptionIcon        = captionUser32.NewProc("CreateIcon")
	sendCaptionMessage       = captionUser32.NewProc("SendMessageW")
	destroyCaptionIcon       = captionUser32.NewProc("DestroyIcon")
	findCaptionWindow        = syscall.NewCallback(func(hwnd uintptr, found *uintptr) uintptr {
		if visible, _, _ := isCaptionWindowVisible.Call(hwnd); visible != 0 {
			*found = hwnd
			return 0
		}
		return 1
	})
)

// Called on Fego's UI thread after creating the main window, before showing
// any other top-level windows. Keep the large icon used by the shell.
func clearCaptionIcon() (func(), error) {
	var hwnd uintptr
	enumCaptionThreadWindows.Call(uintptr(windows.GetCurrentThreadId()), findCaptionWindow, uintptr(unsafe.Pointer(&hwnd)))
	if hwnd == 0 {
		return nil, errors.New("main window was not found")
	}

	// A monochrome icon with AND=1 and XOR=0 leaves the caption pixels intact.
	// Each mask row is word-aligned, even for a one-pixel icon.
	andMask, xorMask := [2]byte{0xff, 0xff}, [2]byte{}
	icon, _, err := createCaptionIcon.Call(0, 1, 1, 1, 1, uintptr(unsafe.Pointer(&andMask[0])), uintptr(unsafe.Pointer(&xorMask[0])))
	if icon == 0 {
		return nil, err
	}
	const wmSetIcon, iconSmall = 0x0080, 0
	sendCaptionMessage.Call(hwnd, wmSetIcon, iconSmall, icon)
	return func() { destroyCaptionIcon.Call(icon) }, nil
}

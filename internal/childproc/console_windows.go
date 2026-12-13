package childproc

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// hideConsole runs a background helper without allocating a console. Its
// standard streams can still be used by the caller for IPC and diagnostics.
func hideConsole(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = new(syscall.SysProcAttr)
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
}

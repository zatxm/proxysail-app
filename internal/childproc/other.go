//go:build !windows

package childproc

import "os/exec"

func hideConsole(*exec.Cmd) {}

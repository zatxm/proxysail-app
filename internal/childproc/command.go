// Package childproc launches background helpers separately from user-facing apps.
package childproc

import (
	"context"
	"os/exec"
)

// Command prepares a background helper. The caller retains control of its
// standard streams, lifetime and exit status.
func Command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	hideConsole(cmd)
	return cmd
}

func CommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	hideConsole(cmd)
	return cmd
}

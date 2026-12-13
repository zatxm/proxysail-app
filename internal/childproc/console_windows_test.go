package childproc

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestHideConsole(t *testing.T) {
	for _, attr := range []*syscall.SysProcAttr{nil, {CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}} {
		cmd := &exec.Cmd{SysProcAttr: attr}
		flags := uint32(windows.CREATE_NO_WINDOW)
		if attr != nil {
			flags |= attr.CreationFlags
		}
		hideConsole(cmd)
		if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow || cmd.SysProcAttr.CreationFlags != flags {
			t.Fatalf("unexpected process attributes: %+v", cmd.SysProcAttr)
		}
	}
}

// Exercise an actual console-subsystem child without running the real updater,
// opening a browser, touching credentials or changing system settings.
func TestBackgroundPipesWithoutConsole(t *testing.T) {
	if os.Getenv("PROXYSAIL_CONSOLE_PROBE") == "1" {
		window, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow").Call()
		if window != 0 {
			t.Fatal("child process has a console")
		}
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("input=%s\n", data)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const arg = "-test.run=^TestBackgroundPipesWithoutConsole$"
	for _, cmd := range []*exec.Cmd{Command(exe, arg), CommandContext(ctx, exe, arg)} {
		cmd.Env = append(os.Environ(), "PROXYSAIL_CONSOLE_PROBE=1")
		cmd.Stdin = strings.NewReader("ping")
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "input=ping") {
			t.Fatalf("background process failed: %v, %q", err, output)
		}
	}
}

package desktop

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/zatxm/proxysail-app/internal/appmeta"
	"github.com/zatxm/proxysail-app/internal/childproc"
)

func applyAppInstaller(path, executable, latest string) (bool, error) {
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "''") + "'" }
	var args, stage string
	if appmeta.Portable() {
		var err error
		stage, err = os.MkdirTemp(filepath.Dir(executable), ".proxysail-update-*")
		if err != nil {
			return false, err
		}
		if err = unpackPortableUpdate(path, stage); err != nil {
			os.RemoveAll(stage)
			return false, err
		}
	} else {
		dataDir, err := appmeta.DataDir()
		if err != nil {
			return false, err
		}
		args = `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DATADIR="` + dataDir + `" /DIR="` + filepath.Dir(executable) + `"`
	}
	// The installer cannot replace the running executable. Wait for the UI process
	// to exit and release its settings lock before running the verified package.
	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$package = %s
$exe = %s
$stage = %s
$replaced = @()
try {
    $app = Get-Process -Id %d -ErrorAction SilentlyContinue
    if ($null -ne $app) { $app.WaitForExit() }
    if ($stage) {
        $root = [IO.Path]::GetDirectoryName($exe)
        foreach ($file in [IO.Directory]::GetFiles($stage)) {
            $dest = [IO.Path]::Combine($root, [IO.Path]::GetFileName($file))
            $backup = $file + '.old'
            if ([IO.File]::Exists($dest)) {
                [IO.File]::Replace($file, $dest, $backup)
            } else {
                [IO.File]::Move($file, $dest)
            }
            $replaced += @{Dest=$dest; Backup=$backup}
        }
    } else {
        $setup = Start-Process -FilePath $package -ArgumentList %s -Wait -PassThru
        if ($setup.ExitCode -ne 0) { throw "Installer exit code $($setup.ExitCode)" }
    }
    $probe = Join-Path ([IO.Path]::GetDirectoryName($package)) 'version.txt'
    $process = Start-Process -FilePath $exe -ArgumentList '--version' -NoNewWindow -RedirectStandardOutput $probe -Wait -PassThru
    if ($process.ExitCode -ne 0 -or (Get-Content -Raw -LiteralPath $probe).Trim() -ne %s) {
        throw 'Unexpected installed version'
    }
    Start-Process -FilePath $exe
    if ($stage) { Remove-Item -LiteralPath $stage -Force -Recurse -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $probe, $package -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath ([IO.Path]::GetDirectoryName($package)) -ErrorAction SilentlyContinue
} catch {
    $detail = $_.Exception.Message
    if ($stage) {
        try {
            foreach ($item in $replaced) {
                if ([IO.File]::Exists($item.Backup)) {
                    [IO.File]::Replace($item.Backup, $item.Dest, ($item.Backup + '.failed'))
                } else {
                    [IO.File]::Delete($item.Dest)
                }
            }
            Remove-Item -LiteralPath $stage -Force -Recurse -ErrorAction SilentlyContinue
        } catch {
            $detail += [Environment]::NewLine + $_.Exception.Message + [Environment]::NewLine + $stage
        }
    }
    Add-Type -AssemblyName System.Windows.Forms
    [void][Windows.Forms.MessageBox]::Show(%s + [Environment]::NewLine + $detail + [Environment]::NewLine + $package, 'ProxySail')
    if (Test-Path -LiteralPath $exe) { Start-Process -FilePath $exe }
}
`, quote(path), quote(executable), quote(stage), os.Getpid(), quote(args), quote(latest), quote("ProxySail 更新失败"))
	encoded := make([]byte, 0, 2*len(script))
	for _, ch := range utf16.Encode([]rune(script)) {
		encoded = binary.LittleEndian.AppendUint16(encoded, ch)
	}
	powershell := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := childproc.Command(powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(encoded))
	if err := cmd.Start(); err != nil {
		if stage != "" {
			os.RemoveAll(stage)
		}
		return false, err
	}
	go cmd.Wait()
	return true, nil
}

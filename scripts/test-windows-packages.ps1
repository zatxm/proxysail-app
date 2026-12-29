param([string]$Setup, [string]$Portable, [string]$Arch, [string]$Version)
$ErrorActionPreference = 'Stop'
$Setup = (Resolve-Path -LiteralPath $Setup).Path
$temp = Join-Path $env:RUNNER_TEMP ("ProxySail test " + [Guid]::NewGuid().ToString('N'))
$install = Join-Path $temp 'Installed'
$data = Join-Path $temp 'Installed data'
$key = 'HKCU:\Software\ProxySail'
$desktop = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'ProxySail.lnk'
$menu = Join-Path ([Environment]::GetFolderPath('Programs')) 'ProxySail.lnk'
$shell = New-Object -ComObject WScript.Shell
if ((Test-Path $key) -or (Test-Path $desktop) -or (Test-Path $menu)) { throw 'Requires a clean Windows runner' }

function Install-ProxySail([string]$Option) {
    $argsText = "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=`"$install`" /DATADIR=`"$data`" $Option"
    $p = Start-Process $Setup -ArgumentList $argsText -PassThru -Wait
    if ($p.ExitCode) { throw "Installer failed ($($p.ExitCode))" }
    if ((Get-ItemPropertyValue $key DataDir) -ne $data) { throw 'Installer did not save the chosen data folder' }
}

function Test-Launch([string]$Folder, [string]$DataFolder) {
    $bin = Join-Path $Folder 'ProxySail.exe'
    $stdout = Join-Path $temp 'version.txt'
    $probe = Start-Process $bin -ArgumentList '--version' -RedirectStandardOutput $stdout -PassThru -Wait
    if ($probe.ExitCode -or (Get-Content $stdout -Raw).Trim() -ne $Version) { throw "Wrong version in $Folder" }
    $app = Start-Process $bin -WorkingDirectory $temp -PassThru
    try {
        $lock = Join-Path $DataFolder 'app.lock'
        for ($i = 0; $i -lt 80; $i++) {
            $app.Refresh()
            if ($app.HasExited -or ((Test-Path $lock) -and $app.MainWindowHandle -ne [IntPtr]::Zero)) { break }
            Start-Sleep -Milliseconds 250
        }
        if ($app.HasExited -or !(Test-Path $lock) -or $app.MainWindowHandle -eq [IntPtr]::Zero) {
            throw "Application failed to open with data in $DataFolder"
        }
    } finally {
        if (!$app.HasExited) { Stop-Process -Id $app.Id -Force; $app.WaitForExit() }
    }
}

function Test-Shortcut([string]$Path) {
    if (!(Test-Path $Path) -or $shell.CreateShortcut($Path).TargetPath -ne (Join-Path $install 'ProxySail.exe')) {
        throw "Missing or incorrect shortcut: $Path"
    }
}

$uninstaller = Join-Path $install 'unins000.exe'
try {
    New-Item -ItemType Directory -Path $temp | Out-Null
    Install-ProxySail ''
    if (Test-Path $desktop) { throw 'Desktop shortcut should default to off' }
    Install-ProxySail '/MERGETASKS=desktopicon'
    Test-Shortcut $desktop
    Install-ProxySail ''
    Test-Shortcut $desktop
    Install-ProxySail '/MERGETASKS=!desktopicon'
    if (Test-Path $desktop) { throw 'Deselected desktop shortcut still present' }
    Test-Shortcut $menu
    foreach ($file in @("$install/proxysail-core.exe", "$env:ProgramFiles/ProxySail/TUN/wintun.dll", "$env:ProgramFiles/ProxySail/TUN/proxysail-tun-worker.exe")) {
        if (!(Test-Path $file -PathType Leaf)) { throw "Missing installed file: $file" }
    }
    $env:PROXYSAIL_CORE_TEST_BINARY = Join-Path $install 'proxysail-core.exe'
    go test -mod=readonly -count=1 -timeout=2m ./internal/childproc ./internal/coreipc
    if ($LASTEXITCODE) { throw 'Installed backend test failed' }
    Test-Launch $install $data

    $original = Join-Path $temp 'Portable original'
    $moved = Join-Path $temp 'Portable moved'
    Expand-Archive -LiteralPath $Portable -DestinationPath $original
    if (!(Test-Path "$original/user-data" -PathType Container)) { throw 'Portable data directory missing' }
    foreach ($file in @('ProxySail-notices.zip', 'wintun-LICENSE.txt')) {
        if (!(Test-Path "$original/$file" -PathType Leaf)) { throw "Missing portable file: $file" }
    }
    $target = if ($Arch -eq 'arm64') { 0xAA64 } else { 0x8664 }
    foreach ($file in @('ProxySail.exe', 'proxysail-core.exe', 'proxysail-tun-worker.exe', 'wintun.dll')) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $original $file))
        $header = [BitConverter]::ToInt32($bytes, 0x3C)
        if ([BitConverter]::ToUInt16($bytes, $header + 4) -ne $target) { throw "Wrong architecture: $file" }
    }
    Test-Launch $original "$original/user-data"
    if ((Get-ItemPropertyValue $key DataDir) -ne $data) { throw 'Portable app changed the installed data path' }
    Set-Content "$original/user-data/keep.txt" 'preserve'
    Remove-Item "$original/user-data/app.lock"
    Move-Item -LiteralPath $original -Destination $moved
    $p = Start-Process $uninstaller -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -PassThru -Wait
    if ($p.ExitCode -or (Test-Path $menu) -or (Test-Path "$install/ProxySail.exe")) { throw 'Uninstall failed' }
    $env:PROXYSAIL_CORE_TEST_BINARY = Join-Path $moved 'proxysail-core.exe'
    go test -mod=readonly -count=1 -timeout=2m ./internal/coreipc ./internal/tunbridge
    if ($LASTEXITCODE) { throw 'Portable backend test failed' }
    Test-Launch $moved "$moved/user-data"
    if ((Get-Content "$moved/user-data/keep.txt") -ne 'preserve') { throw 'Portable data lost after move' }
} finally {
    if (Test-Path $uninstaller) { Start-Process $uninstaller -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -Wait }
    if (Test-Path $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}

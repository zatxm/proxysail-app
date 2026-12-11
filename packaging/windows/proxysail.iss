[Setup]
AppId=org.proxysail.desktop
AppName=ProxySail
AppVersion={#Version}
DefaultDirName={localappdata}\Programs\ProxySail
DisableDirPage=no
PrivilegesRequired=admin
ArchitecturesAllowed={#Architecture}
ArchitecturesInstallIn64BitMode={#Architecture}
OutputDir=..\..\dist
OutputBaseFilename=ProxySail-{#Version}-windows-{#CPU}-setup
Compression=lzma2/max
SolidCompression=yes
SetupIconFile=proxysail.ico
UninstallDisplayIcon={app}\proxysail.ico
[Files]
Source: "proxysail.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\build\bin\ProxySail.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\build\bin\proxysail-core.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\build\bin\proxysail-tun-worker.exe"; DestDir: "{commonpf}\ProxySail\TUN"; Flags: ignoreversion
Source: "..\..\build\bin\wintun.dll"; DestDir: "{commonpf}\ProxySail\TUN"; Flags: ignoreversion
Source: "..\..\build\bin\wintun-LICENSE.txt"; DestDir: "{commonpf}\ProxySail\TUN"; Flags: ignoreversion
Source: "..\..\build\notices\*"; DestDir: "{app}\notices"; Flags: recursesubdirs
[InstallDelete]
Type: files; Name: "{app}\notices\THIRD_PARTY.md"
[Icons]
Name: "{userprograms}\ProxySail"; Filename: "{app}\ProxySail.exe"; IconFilename: "{app}\proxysail.ico"; AppUserModelID: "org.proxysail.desktop"
[Registry]
Root: HKCU; Subkey: "Software\ProxySail"; ValueType: string; ValueName: "DataDir"; ValueData: "{code:DataPath}"; Flags: uninsdeletevalue
[Code]
var DataPage: TInputDirWizardPage;
procedure InitializeWizard;
var Existing: String;
begin
  DataPage := CreateInputDirPage(wpSelectDir, 'User data folder',
    'Choose where to keep profiles, rules and logs.', '', False, '');
  DataPage.Add('Folder:');
  if not RegQueryStringValue(HKCU, 'Software\ProxySail', 'DataDir', Existing) then
    Existing := ExpandConstant('{%USERPROFILE}\.proxysail');
  DataPage.Values[0] := ExpandConstant('{param:DATADIR|' + Existing + '}');
end;
function DataPath(Param: String): String;
begin
  Result := DataPage.Values[0];
end;

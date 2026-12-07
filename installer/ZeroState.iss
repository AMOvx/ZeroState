; Optional Inno Setup script wrapping the consolidated 2-binary ZeroState distribution.
; Note: dist\ZeroStateSetup.exe is already a standalone branded self-installer & uninstaller!

[Setup]
AppName=ZeroState
AppVersion=1.0.0
AppPublisher=AMO
DefaultDirName={autopf}\ZeroState
DefaultGroupName=ZeroState
OutputDir=..\dist
OutputBaseFilename=ZeroState_InnoSetup_1.0.0
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
SetupIconFile=..\assets\zerostate.ico
UninstallDisplayIcon={app}\ZeroState.exe

[Files]
Source: "..\build\publish\ZeroState.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\ZeroStateCore.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\guide\index.html"; DestDir: "{app}\guide"; Flags: ignoreversion
Source: "..\assets\zerostate.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\ZeroState"; Filename: "{app}\ZeroState.exe"
Name: "{autodesktop}\ZeroState"; Filename: "{app}\ZeroState.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "autostart"; Description: "Start native ZeroState Tray Shield with Windows (0% idle CPU)"; GroupDescription: "Startup:"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ZeroState"; ValueData: """{app}\ZeroStateCore.exe"" tray"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\ZeroStateCore.exe"; Parameters: "guard --capture-baseline"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "create ZeroStateCore binPath= ""\""{app}\ZeroStateCore.exe\"" --service"" start= auto DisplayName= ""ZeroState Isolation Core"""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "failure ZeroStateCore reset= 86400 actions= restart/1000/restart/2000/run/5000 command= ""\""{app}\ZeroStateCore.exe\"" guard"""; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "start ZeroStateCore"; Flags: runhidden waituntilterminated
Filename: "schtasks.exe"; Parameters: "/Create /TN ZeroStateBootGuard /TR ""\""{app}\ZeroStateCore.exe\"" guard"" /SC ONSTART /RU SYSTEM /RL HIGHEST /F"; Flags: runhidden waituntilterminated
Filename: "{app}\ZeroStateCore.exe"; Parameters: "tray"; Flags: nowait runhidden; Tasks: autostart
Filename: "{app}\ZeroState.exe"; Description: "Launch ZeroState"; Flags: nowait postinstall skipifsilent
Filename: "{app}\guide\index.html"; Description: "Open ZeroState User Guide"; Flags: shellexec nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\ZeroStateCore.exe"; Parameters: "guard --force-baseline"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "stop ZeroStateCore"; Flags: runhidden waituntilterminated
Filename: "sc.exe"; Parameters: "delete ZeroStateCore"; Flags: runhidden waituntilterminated
Filename: "schtasks.exe"; Parameters: "/Delete /TN ZeroStateBootGuard /F"; Flags: runhidden waituntilterminated

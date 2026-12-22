[Setup]
AppId=skv-shim
AppName=skv-shim
AppVersion={#ShimVersion}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
ChangesEnvironment=yes
DefaultDirName={commonpf64}\skv-shim
DisableDirPage=yes
UsePreviousAppDir=no
CloseApplications=no
RestartApplications=no
OutputDir={#OutputPath}
OutputBaseFilename=skv-shim_{#ShimVersion}_amd64_Setup

[Files]
Source: "{#BinaryPath}\skv-shim.exe"; DestDir: "{app}"; Flags: ignoreversion restartreplace uninsrestartdelete
Source: "{#BinaryPath}\skv-shim-launcher.exe"; DestDir: "{app}"; Flags: ignoreversion restartreplace uninsrestartdelete

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "skv-shim"; ValueData: """{app}\skv-shim-launcher.exe"""; Flags: uninsdeletevalue

[Code]
const
  EnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  OwnerKey = 'Software\skv-shim';
  OwnerValue = 'AddedToPath';
  RegString = 1;
  RegExpandString = 2;

var
  PathUpdateFailed: Boolean;

{ Inno's string query alone cannot distinguish REG_SZ from REG_EXPAND_SZ
  or a missing value from a read error. Inno Setup 6 runs a 32-bit installer
  even in 64-bit install mode. Data and Size are always NULL. }
function RegGetValue(Key: LongInt; SubKey, Name: String; Flags: Cardinal;
  var ValueType: Cardinal; Data, Size: Cardinal): LongInt;
  external 'RegGetValueW@advapi32.dll stdcall';

function RegistryType(SubKey, Name: String): Cardinal;
var
  Status: LongInt;
begin
  { RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY | RRF_RT_ANY }
  Status := RegGetValue(HKLM, SubKey, Name, $1001FFFF, Result, 0, 0);
  if Status = 2 then { ERROR_FILE_NOT_FOUND }
    Result := 0
  else if (Status <> 0) or (Result = 0) then
    RaiseException('Cannot query machine PATH settings.');
end;

function WritePath(ValueType: Cardinal; Value: String): Boolean;
begin
  if ValueType = RegString then
    Result := RegWriteStringValue(HKLM, EnvironmentKey, 'Path', Value)
  else
    Result := RegWriteExpandStringValue(HKLM, EnvironmentKey, 'Path', Value);
end;

procedure UpdatePath(Installing: Boolean);
var
  ValueType, OriginalType: Cardinal;
  Value, App, Entry: String;
  Entries: TArrayOfString;
  I, Offset: Integer;
begin
  if not Installing then begin
    if RegistryType(OwnerKey, OwnerValue) = 0 then
      Exit;
    if not RegQueryDWordValue(HKLM, OwnerKey, OwnerValue, OriginalType) then
      RaiseException('Cannot read skv-shim PATH ownership.');
  end;

  ValueType := RegistryType(EnvironmentKey, 'Path');
  Value := '';
  if ValueType <> 0 then
    if not RegQueryStringValue(HKLM, EnvironmentKey, 'Path', Value) then
      RaiseException('Cannot read machine PATH.');

  App := ExpandConstant('{app}');
  Entries := StringSplitEx(Value, [';'], '"', stAll);
  Offset := 1;
  for I := 0 to GetArrayLength(Entries) - 1 do begin
    Entry := RemoveBackslashUnlessRoot(RemoveQuotes(Trim(Entries[I])));
    if Installing then begin
      if (CompareText(Entry, App) = 0) or
         ((ValueType = RegExpandString) and
          (CompareText(Entry, '%ProgramFiles%\skv-shim') = 0)) then
        Exit;
    end else if Entries[I] = App then begin
      { Remove one literal we added, preserving other spellings and later edits. }
      if Offset > 1 then
        Delete(Value, Offset - 1, Length(App) + 1)
      else
        Delete(Value, 1, Length(App) + 1);
      if (OriginalType = 0) and (Value = '') then begin
        if not RegDeleteValue(HKLM, EnvironmentKey, 'Path') then
          RaiseException('Cannot remove machine PATH created by skv-shim.');
      end else if not WritePath(ValueType, Value) then
        RaiseException('Cannot remove skv-shim from machine PATH.');
      Break;
    end;
    Offset := Offset + Length(Entries[I]) + 1;
  end;

  if Installing then begin
    if Value <> '' then
      Value := Value + ';';
    if not RegWriteDWordValue(HKLM, OwnerKey, OwnerValue, ValueType) then
      RaiseException('Cannot record skv-shim PATH ownership.');
    if not WritePath(ValueType, Value + App) then begin
      if not RegDeleteValue(HKLM, OwnerKey, OwnerValue) then
        RaiseException('Cannot update machine PATH or undo its ownership record.');
      RaiseException('Cannot add skv-shim to machine PATH.');
    end;
  end else begin
    if not RegDeleteValue(HKLM, OwnerKey, OwnerValue) then
      RaiseException('Cannot clear skv-shim PATH ownership.');
    RegDeleteKeyIfEmpty(HKLM, OwnerKey);
  end;
end;

procedure StartLoginAgent;
var
  Approval: AnsiString;
  ExitCode: Integer;
begin
  if RegQueryBinaryValue(HKLM,
      'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
      'skv-shim', Approval) then begin
    if Length(Approval) = 0 then exit;
    if (Ord(Approval[1]) and 1) <> 0 then exit;
  end;
  if not ExecAsOriginalUser(ExpandConstant('{app}\skv-shim-launcher.exe'),
      '', ExpandConstant('{app}'), SW_HIDE, ewNoWait, ExitCode) then
    Log('Could not start the user Agent; it will start at login.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then begin
    { Setup handles exceptions at this step, so also fail silent installs. }
    PathUpdateFailed := True;
    UpdatePath(True);
    PathUpdateFailed := False;
    StartLoginAgent;
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  Result := 0;
  if PathUpdateFailed then
    Result := 1;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    UpdatePath(False);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  { DisableDirPage alone still permits a /DIR override. }
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{commonpf64}\skv-shim')) <> 0 then
    Result := 'skv-shim must be installed in Program Files.';
end;

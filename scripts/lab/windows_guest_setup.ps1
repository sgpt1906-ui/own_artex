# BUILD ONLY / UNVERIFIED: prepare an ordinary-user guest account in a pristine
# owner-reviewed Windows image. This is not a host script. No elevation, drivers,
# autologon/password changes, machine-wide execution-policy changes or network.
# Complete setup BEFORE taking the reviewed immutable base-image hash.
param([Parameter(Mandatory=$true)][string]$AgentSource)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Use the ordinary disposable guest account, not administrator'}
$source=Get-Item -LiteralPath $AgentSource
if (-not $source.PSIsContainer -and $source.Name -eq 'windows_guest_agent.ps1') {
 $install=Join-Path $env:LOCALAPPDATA 'ArtexGuestBootstrap'
 New-Item -ItemType Directory -Path $install -Force | Out-Null
 if ((Get-Item -LiteralPath $install).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Non-reparse private install directory required'}
 $agent=Join-Path $install 'reviewed-agent.ps1'
 Copy-Item -LiteralPath $source.FullName -Destination $agent -Force
 $expected=(Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant()
 $bootstrap=@'
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$agent=Join-Path $root 'reviewed-agent.ps1'
$expected=Get-Content -LiteralPath (Join-Path $root 'agent.sha256') -Raw
if ((Get-FileHash -LiteralPath $agent -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected.Trim()) {throw 'Reviewed guest agent integrity mismatch'}
$deadline=[DateTime]::UtcNow.AddMinutes(5)
$configuration=$null
while ([DateTime]::UtcNow -lt $deadline) {
 $disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' | Where-Object {$_.VolumeName -eq 'ARTEX_GUEST'})
 if ($disks.Count -eq 1) {
  $candidate=Join-Path ($disks[0].DeviceID+'\') 'artex-bootstrap.json'
  if (Test-Path -LiteralPath $candidate) {$configuration=$candidate;break}
 }
 Start-Sleep -Seconds 2
}
if (-not $configuration) {throw 'Private read-only session bootstrap CD unavailable'}
& $agent -ConfigPath $configuration
'@
 [IO.File]::WriteAllText((Join-Path $install 'bootstrap.ps1'),$bootstrap,(New-Object Text.UTF8Encoding($false)))
 [IO.File]::WriteAllText((Join-Path $install 'agent.sha256'),$expected,(New-Object Text.UTF8Encoding($false)))
 $startup=[Environment]::GetFolderPath('Startup')
 $shortcutPath=Join-Path $startup 'ARTEX offline guest agent.lnk'
 if (Test-Path -LiteralPath $shortcutPath) {throw 'Existing guest startup entry requires explicit image-owner review'}
 $shell=New-Object -ComObject WScript.Shell
 $shortcut=$shell.CreateShortcut($shortcutPath)
 $shortcut.TargetPath=Join-Path $PSHOME 'powershell.exe'
 $shortcut.Arguments='-NoProfile -NonInteractive -File "'+(Join-Path $install 'bootstrap.ps1')+'"'
 $shortcut.WorkingDirectory=$install
 $shortcut.Save()
 Write-Output 'Ordinary-user offline startup prepared. No autologon or script-policy changes made. Review and re-hash the base image before use.'
} else {throw 'Explicit reviewed guest agent source file required'}

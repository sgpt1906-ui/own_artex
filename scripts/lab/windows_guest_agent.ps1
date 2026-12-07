# BUILD ONLY / UNVERIFIED: ordinary-user fixed-action Windows agent.
# Default: offline VM COM1. Explicit Stdio + DisposableHost: direct disposable
# Windows host, NOT isolation or tamper-resistant evidence. No network listener,
# admin elevation, arbitrary shell or caller-selected executable paths.
param(
 [Parameter(Mandatory=$true)][string]$ConfigPath,
 [ValidateSet('Serial','Stdio')][string]$Transport = 'Serial',
 [ValidateSet('OfflineGuest','DisposableHost')][string]$RuntimeContext = 'OfflineGuest',
 [switch]$DiagnosticStartup
)
if (($Transport -eq 'Stdio') -ne ($RuntimeContext -eq 'DisposableHost')) {throw 'Explicit matching transport and execution context required; no fallback'}
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Write-StartupStage([string]$stage) {
 if ($DiagnosticStartup) {[Console]::Error.WriteLine('ARTEX_STARTUP:'+ $stage);[Console]::Error.Flush()}
}
Write-StartupStage 'assemblies'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class ArtexDesktop {
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
 [DllImport("user32.dll")] public static extern bool SetCursorPos(int x,int y);
 [DllImport("user32.dll")] public static extern void mouse_event(uint flags,uint dx,uint dy,uint data,UIntPtr extra);
}
public static class ArtexBoundedLog {
 public static System.Threading.Tasks.Task Drain(System.IO.Stream input, string path, int maximum) {
  return System.Threading.Tasks.Task.Factory.StartNew(delegate {
   try {
    using (var file = new System.IO.FileStream(path, System.IO.FileMode.CreateNew, System.IO.FileAccess.Write, System.IO.FileShare.Read)) {
     byte[] buffer = new byte[8192]; int total = 0; int count;
     while ((count = input.Read(buffer, 0, buffer.Length)) > 0) {
      int keep = Math.Min(count, maximum - total);
      if (keep > 0) { file.Write(buffer, 0, keep); file.Flush(); total += keep; }
     }
    }
   } catch (System.IO.IOException) { }
     catch (System.ObjectDisposedException) { }
  }, System.Threading.Tasks.TaskCreationOptions.LongRunning);
 }
}
'@
Write-StartupStage 'config'
$config = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
if ($config.version -ne 1 -or $config.token.Length -lt 40 -or $config.session_id -notmatch '^[0-9a-f-]{36}$') { throw 'Invalid guest-only bootstrap' }
if ((Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $config.agent_sha256) { throw 'Guest agent version differs from session bootstrap' }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Guest analysis account must not be administrator' }
Write-StartupStage 'workspace'
$root = Join-Path $env:LOCALAPPDATA ('ArtexLab\' + $config.session_id)
New-Item -ItemType Directory -Path $root -Force | Out-Null
if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Private non-reparse guest directory required' }
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$rule = New-Object Security.AccessControl.FileSystemAccessRule($account,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
$acl.AddAccessRule($rule)
$systemRule = New-Object Security.AccessControl.FileSystemAccessRule('SYSTEM','FullControl','ContainerInherit,ObjectInherit','None','Allow')
$acl.AddAccessRule($systemRule)
Set-Acl -LiteralPath $root -AclObject $acl
foreach ($name in @('operations','files','transfers')) { New-Item -ItemType Directory -Path (Join-Path $root $name) -Force | Out-Null }
$script:processes = @{}
$script:transfers = @{}
$script:quit = $false
$script:maxEvidence = 33554432
$script:evidenceBytes = [long]0
$script:evidenceCache = @{}

function Assert-Keys($value,[string[]]$keys) {
 # Member enumeration of .Properties.Name throws under StrictMode for an
 # empty object. Fixed no-argument methods (hello/screen/status) require {}.
 $actual = @($value.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
 $expected = @($keys | Sort-Object)
 if (($actual -join ',') -ne ($expected -join ',')) { throw 'Invalid argument shape' }
}
function Assert-Id([string]$identity) {
 $parsed = [Guid]::Empty
 if (-not [Guid]::TryParseExact($identity,'D',[ref]$parsed) -or $parsed.ToString() -cne $identity -or $identity[14] -ne '4') { throw 'Opaque UUID4 required' }
 return $identity
}
function Write-PrivateJson([string]$path,$value) {
 $temporary = $path + '.part-' + [Guid]::NewGuid().ToString()
 $raw = ConvertTo-Json -InputObject $value -Depth 24 -Compress
 $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($raw)
 $stream = New-Object IO.FileStream($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
 try {
  # A plain PowerShell $null binds as an empty string for this .NET string
  # parameter. NullString preserves the intended absent backup filename.
  if ([IO.File]::Exists($path)) {[IO.File]::Replace($temporary,$path,[NullString]::Value)}
  else {[IO.File]::Move($temporary,$path)}
 } finally {if ([IO.File]::Exists($temporary)) {[IO.File]::Delete($temporary)}}
}

function Publish-File([byte[]]$bytes,[string]$kind) {
 if ($bytes.Length -gt $script:maxEvidence) { throw 'Evidence capacity' }
 $hasher=[Security.Cryptography.SHA256]::Create()
 try {$digest=([BitConverter]::ToString($hasher.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()} finally {$hasher.Dispose()}
 $cacheKey=$kind+':'+$digest
 if ($script:evidenceCache.ContainsKey($cacheKey)) {return $script:evidenceCache[$cacheKey]}
 if ($script:evidenceCache.Count -ge 4096 -or $script:evidenceBytes + $bytes.Length -gt 536870912) {throw 'Cumulative private evidence capacity'}
 $drive = Get-PSDrive -Name ([IO.Path]::GetPathRoot($root).TrimEnd('\').TrimEnd(':'))
 if ($drive.Free -lt ($bytes.Length + 67108864)) {throw 'Guest evidence disk reserve'}
 $identity = [Guid]::NewGuid().ToString()
 $path = Join-Path (Join-Path $root 'files') ($identity + '.bin')
 [IO.File]::WriteAllBytes($path,$bytes)
 $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
 $metadata = @{file_id=$identity;length=$bytes.Length;sha256=$hash;kind=$kind;untrusted=$true}
 if ($hash -cne $digest) {throw 'Published evidence digest mismatch'}
 Write-PrivateJson ($path + '.json') $metadata
 $script:evidenceBytes += $bytes.Length
 $script:evidenceCache[$cacheKey]=$metadata
 return $metadata
}
function Known-Process($params) {
 Assert-Keys $params @('process_id')
 $identity = Assert-Id $params.process_id
 if (-not $script:processes.ContainsKey($identity)) { throw 'Unknown launched process' }
 $entry = $script:processes[$identity]
 $process = Get-Process -Id $entry.pid -ErrorAction Stop
 if ($process.StartTime.ToUniversalTime().Ticks -ne $entry.started) { throw 'Launched process identity changed' }
 return $process
}
function Guest-Method([string]$method,$p) {
 switch ($method) {
  'guest.hello' {
   Assert-Keys $p @()
   return @{protocol=1;platform='windows';agent_sha256=$config.agent_sha256;ordinary_user=$true;network_listener=$false;sample_execution_available=$true;containment_verified=$false;execution_context=$RuntimeContext}
  }
  'guest.status' {
   Assert-Keys $p @()
   return @{session_id=$config.session_id;ordinary_user=$true;launched_processes=$script:processes.Count;untrusted=$true}
  }
  'guest.sample.begin' {
   Assert-Keys $p @('length','sha256')
   if ($p.length -isnot [long] -and $p.length -isnot [int]) { throw 'Integer sample size required' }
   if ($p.length -lt 1 -or $p.length -gt 536870912 -or $p.sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Bounded sample metadata required' }
   if ($script:transfers.Count -ge 4) { throw 'Transfer storage backpressure' }
   $drive = Get-PSDrive -Name ([IO.Path]::GetPathRoot($root).TrimEnd('\').TrimEnd(':'))
   if ($drive.Free -lt ($p.length + 67108864)) { throw 'Guest disk reserve' }
   $identity = [Guid]::NewGuid().ToString()
   $path = Join-Path (Join-Path $root 'transfers') ($identity + '.part')
   $stream = New-Object IO.FileStream($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   $stream.Dispose()
   $script:transfers[$identity] = @{path=$path;length=[long]$p.length;sha256=$p.sha256;offset=[long]0;committed=$false}
   return @{transfer_id=$identity;offset=0}
  }
  'guest.sample.chunk' {
   Assert-Keys $p @('transfer_id','offset','base64')
   $identity = Assert-Id $p.transfer_id
   if (-not $script:transfers.ContainsKey($identity)) { throw 'Unknown private transfer' }
   $entry = $script:transfers[$identity]
   if ($entry.committed -or $p.offset -ne $entry.offset -or $p.base64.Length -gt 87384) { throw 'Transfer cursor conflict' }
   $bytes = [Convert]::FromBase64String($p.base64)
   if ($bytes.Length -lt 1 -or $bytes.Length -gt 65536 -or $entry.offset + $bytes.Length -gt $entry.length) { throw 'Transfer chunk capacity' }
   $stream = New-Object IO.FileStream($entry.path,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try { $stream.Write($bytes,0,$bytes.Length);$stream.Flush($true) } finally { $stream.Dispose() }
   $entry.offset += $bytes.Length
   return @{offset=$entry.offset}
  }
  'guest.sample.commit' {
   Assert-Keys $p @('transfer_id')
   $identity = Assert-Id $p.transfer_id
   if (-not $script:transfers.ContainsKey($identity)) { throw 'Unknown private transfer' }
   $entry = $script:transfers[$identity]
   if ($entry.committed -or $entry.offset -ne $entry.length) { throw 'Incomplete private transfer' }
   $hash = (Get-FileHash -LiteralPath $entry.path -Algorithm SHA256).Hash.ToLowerInvariant()
   if ($hash -cne $entry.sha256) { throw 'Transferred sample digest mismatch' }
   $path = Join-Path (Join-Path $root 'transfers') ($identity + '.exe')
   Move-Item -LiteralPath $entry.path -Destination $path
   $entry.path=$path;$entry.committed=$true
   return @{sample_id=$identity;sha256=$hash;length=$entry.length;executed=$false}
  }
  'guest.sample.launch' {
   Assert-Keys $p @('sample_id')
   $identity = Assert-Id $p.sample_id
   if (-not $script:transfers.ContainsKey($identity) -or -not $script:transfers[$identity].committed) { throw 'Committed private sample required' }
   $entry = $script:transfers[$identity]
   if ((Get-FileHash -LiteralPath $entry.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.sha256) { throw 'Sample changed before launch' }
   $start = New-Object Diagnostics.ProcessStartInfo
   $start.FileName=$entry.path;$start.WorkingDirectory=(Split-Path -Parent $entry.path)
   if ($script:processes.Count -ge 8) {throw 'Session launched-process capacity'}
   $processId = [Guid]::NewGuid().ToString()
   $stdoutPath=Join-Path $root ('stdout-'+$processId+'.log')
   $stderrPath=Join-Path $root ('stderr-'+$processId+'.log')
   $start.UseShellExecute=$false;$start.Arguments=''
   $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
   # Never inherit CI, provider, storage or control credentials through the
   # sample's environment. This does not hide other same-account files or
   # establish host containment; DisposableHost remains explicitly unisolated.
   $start.EnvironmentVariables.Clear()
   $start.EnvironmentVariables['PATHEXT']='.COM;.EXE;.BAT;.CMD'
   foreach ($name in @('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','PATH','OS','COMSPEC','PROCESSOR_ARCHITECTURE')) {
    $value=[Environment]::GetEnvironmentVariable($name)
    if ($null -ne $value) {$start.EnvironmentVariables[$name]=$value}
   }
   $process = [Diagnostics.Process]::Start($start)
   $stdoutTask=[ArtexBoundedLog]::Drain($process.StandardOutput.BaseStream,$stdoutPath,8388608)
   $stderrTask=[ArtexBoundedLog]::Drain($process.StandardError.BaseStream,$stderrPath,8388608)
   $script:processes[$processId] = @{pid=$process.Id;started=$process.StartTime.ToUniversalTime().Ticks;sample_id=$identity;stdout=$stdoutPath;stderr=$stderrPath;stdout_task=$stdoutTask;stderr_task=$stderrTask;process_handle=$process}
   return @{process_id=$processId;pid=$process.Id;ordinary_user=$true;started=$true}
  }
  'guest.logs' {
   Assert-Keys $p @('process_id')
   $identity=Assert-Id $p.process_id
   if (-not $script:processes.ContainsKey($identity)) {throw 'Known launched process required'}
   $entry=$script:processes[$identity]
   $memory=New-Object IO.MemoryStream
   try {
    foreach ($name in @('stdout','stderr')) {
     $header=[Text.Encoding]::UTF8.GetBytes(("`n--- "+$name+" (maximum 8 MiB, may be truncated) ---`n"))
     $memory.Write($header,0,$header.Length)
     $path=$entry[$name]
     if (Test-Path -LiteralPath $path) {
      if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Non-reparse process log required'}
      $stream=New-Object IO.FileStream($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
      try {
       $buffer=New-Object byte[] 65536;$remaining=8388608
       while ($remaining -gt 0) {
        $count=$stream.Read($buffer,0,[Math]::Min($buffer.Length,$remaining))
        if ($count -eq 0) {break}
        $memory.Write($buffer,0,$count);$remaining-=$count
       }
      } finally {$stream.Dispose()}
     }
    }
    return (Publish-File ($memory.ToArray()) 'log')
   } finally {$memory.Dispose()}
  }
  'guest.processes' {
   Assert-Keys $p @()
   $rows = @()
   foreach ($identity in @($script:processes.Keys)) {
    $entry=$script:processes[$identity]
    try {
     $process=Get-Process -Id $entry.pid -ErrorAction Stop
     if ($process.StartTime.ToUniversalTime().Ticks -ne $entry.started) { continue }
     $rows += @{process_id=$identity;pid=$process.Id;name=$process.ProcessName;responding=$process.Responding;window_title=$process.MainWindowTitle}
    } catch { $rows += @{process_id=$identity;pid=$entry.pid;exited=$true} }
   }
   return @{processes=$rows;scope='agent-launched ordinary-user processes';untrusted=$true}
  }
  'guest.process.stop' {
   $process=Known-Process $p
   $process.Kill()
   return @{termination_requested=$true;descendant_cleanup_confirmed=$false}
  }
  'guest.screen' {
   Assert-Keys $p @()
   $bounds=[Windows.Forms.SystemInformation]::VirtualScreen
   if ($bounds.Width -lt 1 -or $bounds.Height -lt 1 -or $bounds.Width * $bounds.Height -gt 16777216) { throw 'Desktop capacity' }
   $bitmap=New-Object Drawing.Bitmap($bounds.Width,$bounds.Height)
   $graphics=[Drawing.Graphics]::FromImage($bitmap)
   $stream=New-Object IO.MemoryStream
   try {
    $graphics.CopyFromScreen($bounds.Left,$bounds.Top,0,0,$bounds.Size)
    $bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
    return (Publish-File ($stream.ToArray()) 'screenshot')
   } finally { $stream.Dispose();$graphics.Dispose();$bitmap.Dispose() }
  }
  'guest.ui' {
   $process=Known-Process $p
   if ($process.MainWindowHandle -eq [IntPtr]::Zero) { return @{elements=@();window_available=$false;untrusted=$true} }
   $window=[Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
   $walker=[Windows.Automation.TreeWalker]::ControlViewWalker
   $queue=New-Object 'Collections.Generic.Queue[object]'
   $queue.Enqueue($window);$rows=@();$deadline=[DateTime]::UtcNow.AddSeconds(5)
   while ($queue.Count -gt 0 -and $rows.Count -lt 512 -and [DateTime]::UtcNow -lt $deadline) {
    $node=$queue.Dequeue()
    try {
     $current=$node.Current
     $rows += @{name=$current.Name.Substring(0,[Math]::Min(1024,$current.Name.Length));automation_id=$current.AutomationId;control_type=$current.ControlType.ProgrammaticName;enabled=$current.IsEnabled}
     $child=$walker.GetFirstChild($node);$children=0
     while ($null -ne $child -and $children -lt 128) {$queue.Enqueue($child);$child=$walker.GetNextSibling($child);$children++}
    } catch { }
   }
   $raw=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @{elements=$rows;truncated=($queue.Count -gt 0);untrusted=$true} -Depth 8 -Compress))
   return (Publish-File $raw 'ui-tree')
  }
  'guest.input.click' {
   Assert-Keys $p @('process_id','x','y')
   $process=Known-Process ([pscustomobject]@{process_id=$p.process_id})
   $bounds=[Windows.Forms.SystemInformation]::VirtualScreen
   if ($p.x -lt $bounds.Left -or $p.x -ge $bounds.Right -or $p.y -lt $bounds.Top -or $p.y -ge $bounds.Bottom) { throw 'Desktop coordinate bounds' }
   if (-not [ArtexDesktop]::SetForegroundWindow($process.MainWindowHandle)) { throw 'Guest window focus unavailable' }
   [ArtexDesktop]::SetCursorPos([int]$p.x,[int]$p.y) | Out-Null
   [ArtexDesktop]::mouse_event(2,0,0,0,[UIntPtr]::Zero);[ArtexDesktop]::mouse_event(4,0,0,0,[UIntPtr]::Zero)
   return @{input_sent=$true;outcome_requires_observation=$true}
  }
  'guest.input.text' {
   Assert-Keys $p @('process_id','text')
   $process=Known-Process ([pscustomobject]@{process_id=$p.process_id})
   if ($p.text -isnot [string] -or $p.text.Length -gt 4096 -or $p.text.Contains([char]0)) { throw 'Bounded literal text required' }
   if (-not [ArtexDesktop]::SetForegroundWindow($process.MainWindowHandle)) { throw 'Guest window focus unavailable' }
   foreach ($character in $p.text.ToCharArray()) {
    $literal=[string]$character
    if ('+^%~()[]{}'.Contains($literal)) { $literal='{'+$literal+'}' }
    [Windows.Forms.SendKeys]::SendWait($literal)
   }
   return @{input_sent=$true;outcome_requires_observation=$true}
  }
  'guest.input.key' {
   Assert-Keys $p @('process_id','key')
   $process=Known-Process ([pscustomobject]@{process_id=$p.process_id})
   if ($p.key -notin @('ENTER','TAB','ESC','SPACE','UP','DOWN','LEFT','RIGHT','BACKSPACE')) { throw 'Fixed navigation key required' }
   if (-not [ArtexDesktop]::SetForegroundWindow($process.MainWindowHandle)) { throw 'Guest window focus unavailable' }
   $keys=if ($p.key -eq 'SPACE') {' '} else {'{'+$p.key+'}'}
   [Windows.Forms.SendKeys]::SendWait($keys)
   return @{input_sent=$true;outcome_requires_observation=$true}
  }
  'guest.files' {
   Assert-Keys $p @()
   $workspace=Join-Path $root 'transfers'
   $queue=New-Object 'Collections.Generic.Queue[object]'
   $queue.Enqueue(@{path=$workspace;depth=0});$rows=@();$truncated=$false
   while ($queue.Count -gt 0 -and $rows.Count -lt 1000) {
    $entry=$queue.Dequeue()
    foreach ($item in Get-ChildItem -LiteralPath $entry.path -Force -ErrorAction SilentlyContinue) {
     if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {continue}
     if ($item.PSIsContainer) {
      if ($entry.depth -lt 3) {$queue.Enqueue(@{path=$item.FullName;depth=($entry.depth+1)})} else {$truncated=$true}
     } else {
      $relative=$item.FullName.Substring($workspace.Length+1)
      $rows+=@{relative_path=$relative;length=$item.Length;modified_at=$item.LastWriteTimeUtc.ToString('o');untrusted=$true}
      if ($rows.Count -ge 1000) {$truncated=$true;break}
     }
    }
   }
   return @{files=$rows;truncated=($truncated -or $queue.Count -gt 0);scope='disposable sample working directory only';untrusted=$true}
  }
  'guest.file.capture' {
   Assert-Keys $p @('relative_path')
   if ($p.relative_path -isnot [string] -or $p.relative_path.Length -gt 1024 -or $p.relative_path.Contains(':') -or [IO.Path]::IsPathRooted($p.relative_path)) {throw 'Relative guest workspace file required'}
   $parts=$p.relative_path.Replace('/','\').Split('\')
   if (@($parts | Where-Object {$_ -in @('','.','..')}).Count -gt 0) {throw 'Guest path traversal denied'}
   $current=Join-Path $root 'transfers'
   foreach ($part in $parts) {
    $current=Join-Path $current $part
    $entry=Get-Item -LiteralPath $current -Force
    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Guest reparse path denied'}
   }
   $entry=Get-Item -LiteralPath $current -Force
   if ($entry.PSIsContainer -or $entry.Length -gt $script:maxEvidence) {throw 'Bounded regular guest file required'}
   $stream=New-Object IO.FileStream($current,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
   try {
    if ($stream.Length -gt $script:maxEvidence) {throw 'Guest file grew beyond capacity'}
    $memory=New-Object IO.MemoryStream
    try {
     $buffer=New-Object byte[] 65536;$remaining=$script:maxEvidence
     while ($remaining -gt 0) {
      $count=$stream.Read($buffer,0,[Math]::Min($buffer.Length,$remaining))
      if ($count -eq 0) {break}
      $memory.Write($buffer,0,$count);$remaining-=$count
     }
     if ($stream.ReadByte() -ne -1) {throw 'Guest file grew beyond capture capacity'}
     return (Publish-File ($memory.ToArray()) 'file')
    } finally {$memory.Dispose()}
   } finally {$stream.Dispose()}
  }
  'guest.file.read' {
   Assert-Keys $p @('file_id','offset')
   $identity=Assert-Id $p.file_id
   $path=Join-Path (Join-Path $root 'files') ($identity+'.bin')
   $metadata=Get-Content -LiteralPath ($path+'.json') -Raw | ConvertFrom-Json
   if ($p.offset -lt 0 -or $p.offset -gt $metadata.length) { throw 'Evidence offset bounds' }
   $stream=[IO.File]::OpenRead($path)
   try {
    $stream.Seek([long]$p.offset,[IO.SeekOrigin]::Begin) | Out-Null
    $buffer=New-Object byte[] 65536;$count=$stream.Read($buffer,0,$buffer.Length)
    return @{file_id=$identity;offset=$p.offset;length=$metadata.length;sha256=$metadata.sha256;base64=[Convert]::ToBase64String($buffer,0,$count);untrusted=$true}
   } finally {$stream.Dispose()}
  }
  'guest.shutdown' {
   Assert-Keys $p @()
   $script:quit=$true
   return @{agent_stopping=$true;guest_poweroff_confirmed=$false}
  }
  default { throw 'Unsupported guest method' }
 }
}

Write-StartupStage 'channel'
$port=$null
if ($Transport -eq 'Serial') {
 $port=New-Object IO.Ports.SerialPort('COM1',115200,[IO.Ports.Parity]::None,8,[IO.Ports.StopBits]::One)
 $port.Encoding=New-Object Text.UTF8Encoding($false)
 $port.NewLine="`n";$port.ReadTimeout=1000;$port.WriteTimeout=10000
 $port.Open()
} else {
 # No console is guaranteed under CreateProcessAsUser. Explicit UTF-8
 # standard-handle streams avoid console-codepage APIs on a pipe-only child.
 $encoding=New-Object Text.UTF8Encoding($false)
 $inputStream=[IO.StreamReader]::new([Console]::OpenStandardInput(),$encoding,$false,4096,$true)
 $outputStream=[IO.StreamWriter]::new([Console]::OpenStandardOutput(),$encoding,4096,$true)
}
try {
 Write-StartupStage 'read-frame'
 while (-not $script:quit) {
  $builder=New-Object Text.StringBuilder
  while ($true) {
   try {
    if ($Transport -eq 'Serial') {$character=$port.ReadChar()} else {$character=$inputStream.Read()}
   } catch [TimeoutException] {continue}
   if ($character -lt 0) {$script:quit=$true;break}
   if ($character -eq 10) {break}
   if ($builder.Length -ge 1048576) {throw 'Guest frame capacity exceeded'}
   [void]$builder.Append([char]$character)
  }
  if ($script:quit) {break}
  $identity=$null
  try {
   Write-StartupStage 'dispatch'
   $request=$builder.ToString() | ConvertFrom-Json
   Assert-Keys $request @('version','id','method','params','token')
   if ($request.version -ne 1 -or $request.token -cne $config.token) {throw 'Guest authorization rejected'}
   $identity=Assert-Id $request.id
   $operationPath=Join-Path (Join-Path $root 'operations') ($identity+'.json')
   $requestHash=[Security.Cryptography.SHA256]::Create()
   try {$digest=[BitConverter]::ToString($requestHash.ComputeHash([Text.Encoding]::UTF8.GetBytes(($request.method + ':' + (ConvertTo-Json -InputObject $request.params -Depth 16 -Compress))))).Replace('-','').ToLowerInvariant()} finally {$requestHash.Dispose()}
   if (Test-Path -LiteralPath $operationPath) {
    $existing=Get-Content -LiteralPath $operationPath -Raw | ConvertFrom-Json
    if ($existing.digest -cne $digest -or $existing.state -ne 'completed') {throw 'Operation conflict or ambiguous prior outcome; do not replay'}
    $response=$existing.response
   } else {
    Write-PrivateJson $operationPath @{digest=$digest;state='running'}
    $result=Guest-Method $request.method $request.params
    $response=@{version=1;id=$identity;ok=$true;result=$result}
    Write-PrivateJson $operationPath @{digest=$digest;state='completed';response=$response}
   }
  } catch {
   $response=@{version=1;id=$identity;ok=$false;error='Guest operation unavailable or ambiguous; do not replay side effects'}
  }
  Write-StartupStage 'response'
  $raw=ConvertTo-Json -InputObject $response -Depth 24 -Compress
  if ([Text.Encoding]::UTF8.GetByteCount($raw) -gt 1048576) {throw 'Guest response capacity'}
  if ($Transport -eq 'Serial') {$port.WriteLine($raw)} else {$outputStream.WriteLine($raw);$outputStream.Flush()}
 }
} finally {
 if ($null -ne $port) {$port.Close();$port.Dispose()}
 foreach ($entry in @($script:processes.Values)) {
  try {
   $process=Get-Process -Id $entry.pid -ErrorAction Stop
   if ($process.StartTime.ToUniversalTime().Ticks -eq $entry.started) {$process.Kill()}
  } catch { }
  try {$entry.process_handle.Dispose()} catch { }
 }
 # Descendants and other same-account processes are not cleanup-attested.
}

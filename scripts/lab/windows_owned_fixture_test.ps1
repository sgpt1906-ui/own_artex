# Run ONLY a compiled repository-owned harmless GUI fixture on a disposable host.
# No user-provided executable/input path, secrets, external communication or
# public artifacts. This measures desktop capture, not malware containment.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('artex-owned-win-' + [guid]::NewGuid().ToString('N'))
$process = $null
$phase = 'workspace'
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
    if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Reviewed .NET Framework compiler missing' }
    $source = Join-Path $PSScriptRoot 'fixtures/windows_owned_fixture.cs'
    if ((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Regular fixed fixture source required' }
    $executable = Join-Path $root 'owned-fixture.exe'
    $phase = 'compile'
    $compilerOutput = & $compiler /nologo /target:winexe /reference:System.Drawing.dll /reference:System.Windows.Forms.dll "/out:$executable" $source 2>&1
    if ($LASTEXITCODE -ne 0) { throw 'Owned fixture compilation failed' }
    $phase = 'launch'
    $process = Start-Process -FilePath $executable -ArgumentList ('"' + $root + '"') -PassThru
    $phase = 'desktop-fixture'
    if (-not $process.WaitForExit(30000)) { throw 'Owned fixture desktop deadline exceeded' }
    if ($process.ExitCode -ne 0) { throw 'Owned fixture desktop capture unavailable' }
    $phase = 'verify-events'
    $events = [IO.File]::ReadAllLines((Join-Path $root 'events.log'))
    if (($events -join ',') -ne 'counter=1,counter=2,counter=3,counter=4,counter=5') { throw 'Owned fixture event sequence mismatch' }
    $phase = 'verify-png'
    foreach ($counter in @(2, 4)) {
        $path = Join-Path $root "desktop-$counter.png"
        $bytes = [IO.File]::ReadAllBytes($path)
        if ($bytes.Length -lt 33 -or $bytes.Length -gt 32MB) { throw 'Desktop PNG size policy' }
        if ([BitConverter]::ToString($bytes[0..7]) -ne '89-50-4E-47-0D-0A-1A-0A') { throw 'Desktop screenshot PNG signature mismatch' }
        $first = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $second = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
        if ($first -cne $second) { throw 'Desktop screenshot read/hash mismatch' }
    }
    Write-Output 'PASS: repository-owned Windows EXE ran directly on disposable runner, emitted ordered logs and two private desktop PNG captures; no submitted EXE, ordinary-user isolation, remote control or containment proof'
} catch {
    $exitCode = if ($null -ne $process -and $process.HasExited) { $process.ExitCode } else { -1 }
    Write-Output "::error title=Owned Windows desktop runtime::phase=$phase child_exit=$exitCode; fixed fixture only, no submitted input"
    throw
} finally {
    if ($null -ne $process -and -not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}

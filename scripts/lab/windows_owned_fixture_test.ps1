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
    $exceptionType = $_.Exception.GetType().Name
    $hresult = $_.Exception.HResult
    $compilerCodes = @([regex]::Matches(($compilerOutput -join ' '), 'CS[0-9]{4}') | ForEach-Object { $_.Value } | Select-Object -Unique) -join ','
    $nativeExit = $LASTEXITCODE
    # Only this repository-owned fixture is involved. Preserve the fixed tool
    # failure reason but remove its temporary/source locations and annotation
    # control characters; never print environment or compiler output wholesale.
    $reason = $_.Exception.Message
    foreach ($privatePath in @($compiler, $source, $executable, $root)) {
        if ($privatePath) { $reason = $reason.Replace([string]$privatePath, '<fixture-path>') }
    }
    $reason = $reason.Replace('%','%25').Replace("`r",'%0D').Replace("`n",'%0A')
    if ($reason.Length -gt 300) { $reason = $reason.Substring(0,300) }
    Write-Output "::error title=Owned Windows desktop runtime::phase=$phase child_exit=$exitCode exception=$exceptionType hresult=$hresult native_exit=$nativeExit compiler_codes=$compilerCodes reason=$reason; fixed fixture only"
    throw
} finally {
    if ($null -ne $process -and -not $process.HasExited) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}

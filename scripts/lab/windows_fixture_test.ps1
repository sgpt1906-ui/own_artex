# Native Windows proof for this known harmless fixture only, NOT a malware boundary.
$ErrorActionPreference = 'Stop'
$outputDir = Join-Path $env:GITHUB_WORKSPACE '.lab-state/windows-fixture'
New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
$compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
if (-not (Test-Path $compiler)) { throw 'Required fixture compiler absent' }
$source = Join-Path $PSScriptRoot 'fixtures/windows/HarmlessFixture.cs'
$exe = Join-Path $outputDir 'HarmlessFixture.exe'
$registrySubkey = 'Software\ARTEXHarmlessFixture\' + [guid]::NewGuid().ToString()
$registryPath = 'HKCU:\' + $registrySubkey
try {
    & $compiler /nologo /target:exe "/out:$exe" $source
    if ($LASTEXITCODE -ne 0) { throw 'Fixture compilation failed' }
    $lines = & $exe $outputDir $registrySubkey
    if ($LASTEXITCODE -ne 0 -or $lines -ne 'ARTEX_FIXTURE_READY') { throw 'Fixture execution failed' }
    $observed = Get-Content -Raw (Join-Path $outputDir 'observed.txt')
    if ($observed -ne 'ARTEX harmless fixture') { throw 'Fixture file observation failed' }
    if ((Get-ItemProperty -Path $registryPath).Observed -ne 'yes') { throw 'Fixture registry observation failed' }
    $report = @{fixture_only=$true; native_execution=$true; file_observed=$true; registry_observed=$true; malware_containment=$false}
    $report | ConvertTo-Json | Set-Content (Join-Path $outputDir 'manifest.json')
    Write-Output 'PASS: harmless native Windows EXE compiled and executed; file and registry evidence verified'
} finally {
    if (Test-Path $registryPath) { Remove-Item -Recurse -Force $registryPath }
}

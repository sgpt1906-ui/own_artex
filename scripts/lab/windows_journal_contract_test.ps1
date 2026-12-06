# Harmless Windows-host function contract only. Never starts the guest agent,
# serial port, sample transfer/launch, desktop capture or machine policy changes.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null
$errors = $null
$source = Join-Path $PSScriptRoot 'windows_guest_agent.ps1'
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw 'Guest source syntax invalid' }
$names = @('Write-PrivateJson','Assert-Id','Assert-Keys')
$functions = @($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names},$false))
if ($functions.Count -ne $names.Count) { throw 'Exact journal/validation function definitions required' }
foreach ($definition in $functions) { . ([scriptblock]::Create($definition.Extent.Text)) }
$directory = Join-Path ([IO.Path]::GetTempPath()) ('artex-journal-fixture-' + [Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $directory | Out-Null
try {
 $journal = Join-Path $directory 'fixture.json'
 for ($revision = 0; $revision -lt 100; $revision++) {
  Write-PrivateJson $journal @{revision=$revision;fixture_only=$true;sample_execution=$false}
  $value = Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
  if ($value.revision -ne $revision -or $value.fixture_only -ne $true -or $value.sample_execution -ne $false) { throw 'Atomic journal roundtrip mismatch' }
  if (@(Get-ChildItem -LiteralPath $directory).Count -ne 1) { throw 'Private temporary journal was not cleaned' }
 }
 $identity = [Guid]::NewGuid().ToString()
 if ((Assert-Id $identity) -cne $identity) { throw 'Opaque UUID4 validation mismatch' }
 $rejected = $false
 try { Assert-Id '00000000-0000-1000-8000-000000000000' | Out-Null } catch { $rejected = $true }
 if (-not $rejected) { throw 'Non-UUID4 accepted' }
 Assert-Keys ([pscustomobject]@{}) @()
 Assert-Keys ('{}' | ConvertFrom-Json) @()
 Assert-Keys ([pscustomobject]@{alpha=1;beta=2}) @('alpha','beta')
 $rejected = $false
 try { Assert-Keys ([pscustomobject]@{alpha=1;beta=2;extra=3}) @('alpha','beta') } catch { $rejected = $true }
 if (-not $rejected) { throw 'Unexpected operation field accepted' }
 Write-Output 'PASS: 100 Windows atomic journal create/replace/read cycles, temporary cleanup, exact-key and UUID4 checks; not ordinary-user guest/runtime/containment proof'
} finally { Remove-Item -LiteralPath $directory -Recurse -Force }

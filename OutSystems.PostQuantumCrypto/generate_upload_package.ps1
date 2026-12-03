# Builds the ODC upload package PostQuantumCrypto_Asset.zip at the repository root (same path as the README bash commands).
#
# Run from any folder:
#   powershell -ExecutionPolicy Bypass -File .\OutSystems.PostQuantumCrypto\generate_upload_package.ps1
#
# The execution policy change below applies to this PowerShell process only; it does not modify the
# machine or user policy.
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
$ErrorActionPreference = 'Stop'

$projectDir = $PSScriptRoot
$repoRoot   = Split-Path -Parent $projectDir
$testProj   = Join-Path $repoRoot 'OutSystems.PostQuantumCrypto.UnitTests\OutSystems.PostQuantumCrypto.UnitTests.csproj'
$mainProj   = Join-Path $projectDir 'OutSystems.PostQuantumCrypto.csproj'
$publishDir = Join-Path $repoRoot 'publish'
$zipPath    = Join-Path $repoRoot 'PostQuantumCrypto_Asset.zip'

# 1. Tests first: never package a build that fails its tests.
dotnet test $testProj -c Release --nologo
if ($LASTEXITCODE -ne 0) { throw 'Tests failed; package not created.' }

# 2. Publish into a freshly cleaned folder (no stale files from earlier builds).
if (Test-Path $publishDir) { Remove-Item $publishDir -Recurse -Force }
dotnet publish $mainProj -c Release -r linux-x64 --self-contained false -o $publishDir -p:ContinuousIntegrationBuild=true
if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed.' }

# 3. Sanity checks: licence files present, no separate .pdb (debug info is embedded).
foreach ($f in 'LICENSE', 'THIRD-PARTY-NOTICES.txt', 'OutSystems.PostQuantumCrypto.dll') {
    if (-not (Test-Path (Join-Path $publishDir $f))) { throw "Missing $f in publish output." }
}
if (Get-ChildItem $publishDir -Recurse -Filter *.pdb) { throw 'Unexpected .pdb in publish output.' }

# 4. Zip the folder contents (not the folder itself).
if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
Compress-Archive -Path (Join-Path $publishDir '*') -DestinationPath $zipPath

Get-FileHash $zipPath -Algorithm SHA256 | Format-List
Write-Host "Created $zipPath"

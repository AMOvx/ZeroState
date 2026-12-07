# Builds dist\ZeroStateSetup.exe: ONE self-contained file that is the Setup, App, Uninstaller,
# embedded ZeroStateCore.exe (native Rust Service + Boot Guard + Tray Shield), and offline guide!
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

Write-Host "[1/4] Generating ZeroState monochrome logo assets..." -ForegroundColor Cyan
python tools\make_logo.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/4] Building native Rust ZeroStateCore.exe (release)..." -ForegroundColor Cyan
cargo build --release --workspace
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/4] Publishing self-contained single-file ZeroState.exe..." -ForegroundColor Cyan
$localCache = Join-Path $env:USERPROFILE ".nuget\packages"
if (Test-Path (Join-Path $localCache "microsoft.windowsdesktop.app.runtime.win-x64")) {
    dotnet publish src\ZeroState\ZeroState.csproj -c Release -o build\publish --source $localCache
} else {
    dotnet publish src\ZeroState\ZeroState.csproj -c Release -o build\publish
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/4] Staging dist\ZeroStateSetup.exe & SHA256SUMS.txt..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force dist | Out-Null
Copy-Item build\publish\ZeroState.exe dist\ZeroStateSetup.exe -Force
Copy-Item target\release\ZeroStateCore.exe dist\ZeroStateCore.exe -Force

$hSetup = (Get-FileHash dist\ZeroStateSetup.exe -Algorithm SHA256).Hash
$hCore  = (Get-FileHash dist\ZeroStateCore.exe -Algorithm SHA256).Hash
@(
    "$hSetup  ZeroStateSetup.exe"
    "$hCore  ZeroStateCore.exe"
) | Set-Content dist\SHA256SUMS.txt -Encoding ASCII

$mbSetup = [math]::Round((Get-Item dist\ZeroStateSetup.exe).Length / 1MB, 1)
$mbCore  = [math]::Round((Get-Item dist\ZeroStateCore.exe).Length / 1MB, 2)
Write-Host ""
Write-Host "Build complete:" -ForegroundColor Green
Write-Host "  dist\ZeroStateSetup.exe  ($mbSetup MB)  [All-in-one Setup + App + Uninstaller + embedded Core + Guide]" -ForegroundColor Green
Write-Host "  dist\ZeroStateCore.exe   ($mbCore MB)   [Standalone native Rust Service / Guard / Tray / CLI]" -ForegroundColor Green

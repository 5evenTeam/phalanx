# build_driver.ps1 — build phalanx.sys with Visual Studio + WDK.
# Run from an elevated prompt if you plan to install the result.
$ErrorActionPreference = "Stop"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found; install Visual Studio with the C++ workload."
}
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) {
    throw "Visual Studio C++ toolchain not found."
}
$msbuild = Join-Path $vsPath "MSBuild\Current\Bin\MSBuild.exe"
if (-not (Test-Path $msbuild)) {
    throw "MSBuild not found under $vsPath"
}

$wdkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10"
if (-not (Test-Path (Join-Path $wdkRoot "build"))) {
    throw "Windows Driver Kit not installed. Install 'Windows Driver Kit' in the Visual Studio installer."
}
$driverToolset = Get-ChildItem (Join-Path $vsPath "MSBuild\Microsoft\VC") -Directory `
    -ErrorAction SilentlyContinue |
    ForEach-Object {
        Join-Path $_.FullName "Platforms\x64\PlatformToolsets\WindowsKernelModeDriver10.0"
    } |
    Where-Object { Test-Path $_ } |
    Select-Object -First 1
if (-not $driverToolset) {
    throw "WDK Visual Studio integration missing (WindowsKernelModeDriver10.0). Repair the WDK install."
}

$project = Join-Path $PSScriptRoot "phalanx_driver.vcxproj"
& $msbuild $project /m /p:Configuration=Release /p:Platform=x64 /v:minimal
if ($LASTEXITCODE -ne 0) {
    throw "Driver build failed with exit code $LASTEXITCODE"
}

$output = Join-Path $PSScriptRoot "..\bin\driver\x64\Release\phalanx.sys"
if (-not (Test-Path $output)) {
    throw "Build succeeded but phalanx.sys was not produced."
}
Write-Host ""
Write-Host "Built: $output"
Write-Host "Production loading requires an EV/WHQL signature. For a lab VM:"
Write-Host "  bcdedit /set testsigning on"
Write-Host "  bcdedit /set nointegritychecks on"
Write-Host "  (reboot; Secure Boot must be off)"
Write-Host "Then run driver\install.ps1 from an elevated prompt."

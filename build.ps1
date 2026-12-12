# build.ps1 — configure and build the Phalanx agent and test target.
# The kernel component is optional and needs the WDK; pass -Driver to try it.
param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [switch]$Driver,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$buildDir = Join-Path $root "build"

$cmake = (Get-Command cmake -ErrorAction SilentlyContinue).Source
if (-not $cmake) {
    $candidate = "${env:ProgramFiles}\CMake\bin\cmake.exe"
    if (Test-Path $candidate) {
        $cmake = $candidate
    } else {
        throw "cmake.exe not found. Install CMake or add it to PATH."
    }
}

if ($Clean -and (Test-Path $buildDir)) {
    Write-Host "Removing $buildDir"
    Remove-Item -Recurse -Force $buildDir
}

Write-Host "Configuring Phalanx ($Configuration, x64)"
& $cmake -S $root -B $buildDir -G "Visual Studio 18 2026" -A x64
if ($LASTEXITCODE -ne 0) {
    throw "CMake configure failed with exit code $LASTEXITCODE"
}

Write-Host "Building agent and test target"
& $cmake --build $buildDir --config $Configuration --parallel
if ($LASTEXITCODE -ne 0) {
    throw "Build failed with exit code $LASTEXITCODE"
}

$agent = Join-Path $buildDir "$Configuration\phalanx_agent.exe"
$target = Join-Path $buildDir "$Configuration\phalanx_test_target.exe"
Write-Host ""
Write-Host "Agent:       $agent"
Write-Host "Test target: $target"

if ($Driver) {
    Write-Host ""
    Write-Host "Building kernel component"
    & (Join-Path $root "driver\build_driver.ps1")
    if ($LASTEXITCODE -ne 0) {
        throw "Driver build failed with exit code $LASTEXITCODE"
    }
}

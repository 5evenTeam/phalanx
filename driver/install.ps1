# install.ps1 — install and start phalanx.sys as a demand-start kernel service.
# Requires elevation and a signed (or test-signed) driver.
$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell."
}

$sys = Join-Path $PSScriptRoot "..\bin\driver\x64\Release\phalanx.sys"
if (-not (Test-Path $sys)) {
    throw "phalanx.sys not found. Run build_driver.ps1 first."
}

$target = Join-Path $env:SystemRoot "System32\drivers\phalanx.sys"
Copy-Item $sys $target -Force

& sc.exe stop Phalanx 2>$null | Out-Null
& sc.exe delete Phalanx 2>$null | Out-Null
& sc.exe create Phalanx type= kernel start= demand error= normal binPath= "System32\drivers\phalanx.sys"
if ($LASTEXITCODE -ne 0) {
    throw "sc.exe create failed."
}
& sc.exe start Phalanx
if ($LASTEXITCODE -ne 0) {
    throw "Driver failed to start. Check test-signing status and the System event log."
}
Write-Host "Phalanx driver installed and running."

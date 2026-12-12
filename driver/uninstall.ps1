# uninstall.ps1 — stop and remove the Phalanx kernel service.
$ErrorActionPreference = "Stop"
$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell."
}

& sc.exe stop Phalanx 2>$null | Out-Null
& sc.exe delete Phalanx 2>$null | Out-Null
$target = Join-Path $env:SystemRoot "System32\drivers\phalanx.sys"
if (Test-Path $target) {
    Remove-Item $target -Force
}
Write-Host "Phalanx driver removed."

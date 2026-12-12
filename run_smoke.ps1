# run_smoke.ps1 — end-to-end check without the kernel driver.
# Starts a benign target that simulates an RWX cheat page, runs one scan,
# validates the JSONL report, and fails if the expected detections are absent.
param(
    [string]$Configuration = "Release",
    [string]$Report = ""
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$agent = Join-Path $root "build\$Configuration\phalanx_agent.exe"
$targetExe = Join-Path $root "build\$Configuration\phalanx_test_target.exe"
$holderExe = Join-Path $root "build\$Configuration\phalanx_test_handle.exe"

if (-not (Test-Path $agent) -or -not (Test-Path $targetExe)) {
    Write-Host "Build outputs missing; running build.ps1 first"
    & (Join-Path $root "build.ps1") -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) {
        throw "Build failed"
    }
}

if ([string]::IsNullOrWhiteSpace($Report)) {
    $Report = Join-Path $root "build\smoke-report.jsonl"
}
if (Test-Path $Report) {
    Remove-Item $Report -Force
}

$target = $null
$holder = $null
$exitCode = 0
try {
    $target = Start-Process -FilePath $targetExe -ArgumentList "--simulate-cheat" `
        -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 600
    if ($target.HasExited) {
        throw "Test target exited before the scan (code $($target.ExitCode))"
    }

    $holder = Start-Process -FilePath $holderExe `
        -ArgumentList @("$($target.Id)", "60") -WindowStyle Hidden -PassThru
    Start-Sleep -Milliseconds 300
    if ($holder.HasExited) {
        throw "Handle holder exited before the scan (code $($holder.ExitCode))"
    }

    Write-Host "Scanning pid $($target.Id) (handle holder pid $($holder.Id))"
    & $agent --pid $target.Id --no-driver --once --no-kernel `
        --report $Report --player smoke --verbose
    $agentExit = $LASTEXITCODE
    if ($agentExit -ne 0) {
        throw "Agent exited with code $agentExit"
    }
    Write-Host ""

    if (-not (Test-Path $Report)) {
        throw "Agent did not write $Report"
    }
    $events = @(Get-Content $Report | ForEach-Object {
        if ($_.Trim().Length -eq 0) { return }
        try { $_ | ConvertFrom-Json } catch { throw "Invalid JSONL line: $_" }
    })
    if ($events.Count -eq 0) {
        throw "Report is empty"
    }

    $rules = @($events | ForEach-Object {
        if ($_.type -eq "finding") { $_.finding.rule_id }
    })
    $required = @("memory.rwx", "thread.unbacked_start", "handle.injection")
    $missing = @($required | Where-Object { $rules -notcontains $_ })
    if ($missing.Count -gt 0) {
        throw "Missing expected detections: $($missing -join ', ')"
    }

    $handleOwner = @($events | Where-Object {
        $_.type -eq "finding" -and $_.finding.rule_id -eq "handle.injection" -and
        $_.finding.evidence.owner_pid -eq "$($holder.Id)"
    })
    if ($handleOwner.Count -eq 0) {
        throw "Handle scanner did not attribute the write handle to pid $($holder.Id)"
    }

    $new = @($events | Where-Object { $_.type -eq "finding" }).Count
    Write-Host "PASS: $new findings, $($events.Count) events"
    Write-Host "      report: $Report"
    Write-Host "      detected: $($required -join ', ')"
} catch {
    Write-Host "FAIL: $_" -ForegroundColor Red
    $exitCode = 1
} finally {
    if ($null -ne $holder -and -not $holder.HasExited) {
        Stop-Process -Id $holder.Id -Force -ErrorAction SilentlyContinue
    }
    if ($null -ne $target -and -not $target.HasExited) {
        Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue
    }
}
exit $exitCode

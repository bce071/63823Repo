#Requires -Version 5.1
<#
.SYNOPSIS
    Stages Daily-ProfileCleanup.ps1 and registers a daily scheduled task.
.DESCRIPTION
    Copies the cleanup script to C:\ProgramData\MSPCleanup\Scripts\ and
    registers a scheduled task named MSP_DailyProfileCleanup that runs
    daily at 02:00 as SYSTEM with highest privileges.
    Re-runnable: removes any existing task first.
.NOTES
    Run this installer as Administrator (or via RMM/GPO startup script).
    Place this file in the SAME folder as Daily-ProfileCleanup.ps1.
#>

$ErrorActionPreference = "Stop"

# --- Paths ---
$ScriptName = "Daily-ProfileCleanup.ps1"
$SourceDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceFile = Join-Path $SourceDir $ScriptName
$StageDir   = "C:\ProgramData\MSPCleanup\Scripts"
$StageFile  = Join-Path $StageDir $ScriptName
$TaskName   = "MSP_DailyProfileCleanup"

# --- Verify source script exists ---
if (-not (Test-Path $SourceFile)) {
    Write-Error "Cannot find $ScriptName in $SourceDir. Place this installer in the same folder and retry."
    exit 1
}

# --- Stage the script ---
if (-not (Test-Path $StageDir)) {
    New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
}
Copy-Item -Path $SourceFile -Destination $StageFile -Force
Write-Host "Staged: $StageFile"

# --- Remove existing task if present ---
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed existing task: $TaskName"
}

# --- Build the task ---
$Action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$StageFile`""

$Trigger = New-ScheduledTaskTrigger -Daily -At 2:00AM

$Principal = New-ScheduledTaskPrincipal `
    -UserId "NT AUTHORITY\SYSTEM" `
    -LogonType ServiceAccount `
    -RunLevel Highest

$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
    -RestartCount 2 `
    -RestartInterval (New-TimeSpan -Minutes 10)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "MSP daily profile / system cleanup" `
    -Force | Out-Null

Write-Host "Registered task: $TaskName (daily 02:00, SYSTEM)"
Write-Host ""
Write-Host "To test now:  Start-ScheduledTask -TaskName $TaskName"
Write-Host "To view log: Get-Content C:\ProgramData\MSPCleanup\Logs\Cleanup_*.log -Tail 20"

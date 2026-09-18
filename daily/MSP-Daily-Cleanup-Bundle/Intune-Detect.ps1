#Requires -Version 5.1
<#
.SYNOPSIS
    Intune Proactive Remediation - DETECTION script.
.DESCRIPTION
    Checks whether the cleanup script is staged and the scheduled task exists.
    Exit 0 = compliant (do nothing).
    Exit 1 = non-compliant (Intune runs the remediation script).
#>

$StageDir = "C:\ProgramData\MSPCleanup\Scripts"
$StageFile = Join-Path $StageDir "Daily-ProfileCleanup.ps1"
$TaskName = "MSP_DailyProfileCleanup"

$scriptOK = Test-Path $StageFile
$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$taskOK = ($null -ne $task) -and ($task.State -ne 'Disabled')

if ($scriptOK -and $taskOK) {
    Write-Output "Compliant: cleanup script staged and task registered."
    exit 0
} else {
    Write-Output "Non-compliant: script staged=$scriptOK, task registered=$taskOK"
    exit 1
}

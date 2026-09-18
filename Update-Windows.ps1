<#
    Installs Microsoft/Windows updates via PSWindowsUpdate, logs the run,
    and emails a summary.
#>

param(
    [string]$LogDir     = 'C:\scripts\logs',
    [string]$SmtpServer = 'smtpproxy01',
    [string]$MailTo     = 'bedwardo@ncfta.net',
    [string]$MailFrom   = "$env:COMPUTERNAME@ncfta.net",
    [switch]$AllowReboot
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $LogDir)) {
    New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
}

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$logFile   = Join-Path $LogDir "WindowsUpdate_$timestamp.log"

function Write-Log {
    param([string]$Message)
    $line = "[{0}] {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -Path $logFile -Value $line
}

try {
    Write-Log "Starting Windows Update on $env:COMPUTERNAME"

    if (-not (Get-Module -ListAvailable -Name PSWindowsUpdate)) {
        Write-Log "PSWindowsUpdate module not found - installing from PSGallery"
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force | Out-Null
        Install-Module -Name PSWindowsUpdate -Force -Confirm:$false
    }
    Import-Module PSWindowsUpdate

    # -IgnoreReboot: install updates now but don't let PSWindowsUpdate force
    # a reboot mid-install. If one turns out to be required, it happens
    # further down (after the summary email) only if -AllowReboot was passed.
    $results = Get-WindowsUpdate -MicrosoftUpdate -AcceptAll -Install -IgnoreReboot -Verbose 4>&1 |
        Tee-Object -Variable rawOutput

    $rawOutput | Out-String | Add-Content -Path $logFile

    $rebootRequired = Get-WURebootStatus -Silent
    Write-Log "Reboot required: $rebootRequired"
    Write-Log "Windows Update run complete"

    $installed = $results | Where-Object { $_.GetType().Name -eq 'PSWindowsUpdate.WindowsUpdate' }
    $count     = ($installed | Measure-Object).Count

    $subject = "Windows Update - $env:COMPUTERNAME - $(if ($count -gt 0) { "$count update(s) installed" } else { 'No updates installed' })"

    $body = @"
Windows Update summary for $env:COMPUTERNAME
Run time: $(Get-Date)
Updates installed: $count
Reboot required: $rebootRequired

Log file: $logFile

$($rawOutput | Out-String)
"@

    Send-MailMessage -SmtpServer $SmtpServer -From $MailFrom -To $MailTo -Subject $subject -Body $body

    if ($rebootRequired -and $AllowReboot) {
        Write-Log "Reboot required and -AllowReboot specified - rebooting now"
        Restart-Computer -Force
    }
}
catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    try {
        Send-MailMessage -SmtpServer $SmtpServer -From $MailFrom -To $MailTo `
            -Subject "Windows Update FAILED - $env:COMPUTERNAME" `
            -Body "Windows Update script failed on $env:COMPUTERNAME`r`n`r`n$($_.Exception.Message)`r`n`r`nLog file: $logFile"
    } catch {}
    throw
}

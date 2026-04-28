<#
.SYNOPSIS
    Retrieves available Microsoft updates, prompts for user confirmation, then installs them.

.DESCRIPTION
    Uses the PSWindowsUpdate module to query all available Microsoft updates and
    displays them to the operator. Requires explicit confirmation before proceeding
    with installation. Logs all activity, reports installation results, and alerts
    the operator if a reboot is required to complete patching.

.NOTES
    Platform    : Standalone (no RMM dependency)
    Environment : Windows Server 2016 / Windows Server 2022
    Version     : 1.0
    Author      : Brian
    Created     : 2026-04-28
#>

#region ErrorHandling
$ErrorActionPreference = 'Stop'
#endregion ErrorHandling

#region WriteLogFunction
Function Write-Log {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Message,

        [Parameter(Mandatory = $False)]
        [ValidateSet('INFO', 'WARN', 'ERROR')]
        [String]$Level = 'INFO'
    )

    $LogDirectory = 'C:\ProgramData\NinjaLogs'
    $ScriptName   = [System.IO.Path]::GetFileNameWithoutExtension($MyInvocation.ScriptName)
    $LogFile      = Join-Path -Path $LogDirectory -ChildPath "$ScriptName.log"
    $TimeStamp    = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $LogEntry     = "[$TimeStamp] [$Level] $Message"

    If (-Not (Test-Path -Path $LogDirectory)) {
        New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
    }

    Add-Content -Path $LogFile -Value $LogEntry
    Write-Output $LogEntry
}
#endregion WriteLogFunction

#region Variables
$ModuleName = 'PSWindowsUpdate'
#endregion Variables

#region MainLogic
Try {

    Write-Log -Message '--- Invoke-WindowsPatching started ---' -Level 'INFO'

    #region AdminCheck
    Write-Log -Message 'Checking for administrator privileges.' -Level 'INFO'
    $CurrentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $IsAdmin          = $CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    If (-Not $IsAdmin) {
        Write-Log -Message 'Script is not running as Administrator. Exiting.' -Level 'ERROR'
        Exit 1
    }
    Write-Log -Message 'Administrator privileges confirmed.' -Level 'INFO'
    #endregion AdminCheck

    #region TlsEnforcement
    Write-Log -Message 'Enforcing TLS 1.2 for web requests.' -Level 'INFO'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Log -Message 'TLS 1.2 enforced.' -Level 'INFO'
    #endregion TlsEnforcement

    #region ModuleCheck
    Write-Log -Message "Verifying $ModuleName module is available." -Level 'INFO'
    $ModuleAvailable = Get-Module -Name $ModuleName -ListAvailable -ErrorAction SilentlyContinue

    If (-Not $ModuleAvailable) {
        Write-Log -Message "$ModuleName module is not installed. Please run Install-PS7AndPSWindowsUpdate.ps1 first." -Level 'ERROR'
        Exit 1
    }

    Write-Log -Message "$ModuleName module found (Version: $($ModuleAvailable[0].Version)). Importing." -Level 'INFO'
    Import-Module -Name $ModuleName -Force
    Write-Log -Message "$ModuleName module imported successfully." -Level 'INFO'
    #endregion ModuleCheck

    #region GetUpdates
    Write-Log -Message 'Querying available Microsoft updates. This may take a moment...' -Level 'INFO'
    $AvailableUpdates = Get-WindowsUpdate -MicrosoftUpdate -All -ErrorAction Stop

    If (-Not $AvailableUpdates -Or $AvailableUpdates.Count -Eq 0) {
        Write-Log -Message 'No updates are currently available. System is up to date.' -Level 'INFO'
        Write-Log -Message '--- Invoke-WindowsPatching completed. No action taken. ---' -Level 'INFO'
        Exit 0
    }

    Write-Log -Message "$($AvailableUpdates.Count) update(s) found." -Level 'INFO'
    #endregion GetUpdates

    #region DisplayUpdates
    Write-Output ''
    Write-Output '============================================================'
    Write-Output "  AVAILABLE UPDATES: $($AvailableUpdates.Count) found"
    Write-Output '============================================================'
    Write-Output ('{0,-12} {1,-15} {2,-10} {3}' -f 'KB Article', 'Size (MB)', 'Severity', 'Title')
    Write-Output ('{0,-12} {1,-15} {2,-10} {3}' -f '-----------', '---------', '--------', '-----')

    ForEach ($Update in $AvailableUpdates) {
        $KB       = If ($Update.KBArticleIDs) { "KB$($Update.KBArticleIDs[0])" } Else { 'N/A' }
        $SizeMB   = If ($Update.MaxDownloadSize) { [Math]::Round($Update.MaxDownloadSize / 1MB, 1) } Else { 'N/A' }
        $Severity = If ($Update.MsrcSeverity) { $Update.MsrcSeverity } Else { 'Unspecified' }
        $Title    = If ($Update.Title.Length -Gt 70) { "$($Update.Title.Substring(0, 67))..." } Else { $Update.Title }

        Write-Output ('{0,-12} {1,-15} {2,-10} {3}' -f $KB, $SizeMB, $Severity, $Title)

        Write-Log -Message "Pending update: $KB | $Severity | $($Update.Title)" -Level 'INFO'
    }

    Write-Output '============================================================'
    Write-Output ''
    #endregion DisplayUpdates

    #region UserConfirmation
    Write-Output 'Review the updates listed above.'
    Write-Output 'Type YES and press Enter to proceed with installation.'
    Write-Output 'Press Enter without typing YES to cancel.'
    Write-Output ''
    $Confirmation = Read-Host -Prompt 'Proceed with installation?'

    If ($Confirmation -Ne 'YES') {
        Write-Log -Message "User did not confirm. Input received: '$Confirmation'. Installation cancelled." -Level 'WARN'
        Write-Output ''
        Write-Output 'Installation cancelled. No changes were made.'
        Write-Log -Message '--- Invoke-WindowsPatching completed. Installation cancelled by operator. ---' -Level 'INFO'
        Exit 0
    }

    Write-Log -Message 'Operator confirmed. Proceeding with update installation.' -Level 'INFO'
    #endregion UserConfirmation

    #region InstallUpdates
    Write-Output ''
    Write-Log -Message 'Starting update installation. This may take some time...' -Level 'INFO'

    $InstallResults = Install-WindowsUpdate `
        -MicrosoftUpdate `
        -All `
        -AcceptAll `
        -IgnoreReboot `
        -Verbose `
        -ErrorAction Stop

    Write-Log -Message 'Update installation process completed.' -Level 'INFO'
    #endregion InstallUpdates

    #region InstallResults
    Write-Output ''
    Write-Output '============================================================'
    Write-Output '  INSTALLATION RESULTS'
    Write-Output '============================================================'

    $InstalledCount = 0
    $FailedCount    = 0

    ForEach ($Result in $InstallResults) {
        $KB         = If ($Result.KBArticleIDs) { "KB$($Result.KBArticleIDs[0])" } Else { 'N/A' }
        $ResultCode = $Result.Result

        If ($ResultCode -Eq 'Installed' -Or $ResultCode -Eq 2) {
            $InstalledCount++
            Write-Output "  [INSTALLED] $KB - $($Result.Title)"
            Write-Log -Message "Installed: $KB | $($Result.Title)" -Level 'INFO'
        }
        ElseIf ($ResultCode -Eq 'Failed' -Or $ResultCode -Eq 4) {
            $FailedCount++
            Write-Output "  [FAILED]    $KB - $($Result.Title)"
            Write-Log -Message "Failed to install: $KB | $($Result.Title)" -Level 'ERROR'
        }
        Else {
            Write-Output "  [UNKNOWN]   $KB - $($Result.Title) (Result code: $ResultCode)"
            Write-Log -Message "Uncertain result for: $KB | $($Result.Title) | Result: $ResultCode" -Level 'WARN'
        }
    }

    Write-Output '============================================================'
    Write-Output "  Installed : $InstalledCount"
    Write-Output "  Failed    : $FailedCount"
    Write-Output '============================================================'
    Write-Output ''

    Write-Log -Message "Installation summary -- Installed: $InstalledCount | Failed: $FailedCount" -Level 'INFO'
    #endregion InstallResults

    #region RebootCheck
    Write-Log -Message 'Checking if a reboot is required.' -Level 'INFO'
    $RebootRequired = Get-WURebootStatus -Silent -ErrorAction SilentlyContinue

    If ($RebootRequired) {
        Write-Output '============================================================'
        Write-Output '  REBOOT REQUIRED'
        Write-Output '  One or more updates require a reboot to complete.'
        Write-Output '============================================================'
        Write-Output ''
        Write-Log -Message 'A reboot is required to complete patch installation.' -Level 'WARN'

        Write-Output 'Would you like to reboot now?'
        Write-Output 'Type YES and press Enter to reboot immediately.'
        Write-Output 'Press Enter without typing YES to reboot manually later.'
        Write-Output ''
        $RebootConfirmation = Read-Host -Prompt 'Reboot now?'

        If ($RebootConfirmation -Eq 'YES') {
            Write-Log -Message 'Operator confirmed reboot. Initiating restart in 30 seconds.' -Level 'INFO'
            Write-Output 'System will reboot in 30 seconds. Save any open work.'
            Shutdown.exe /r /t 30 /c "Reboot initiated by Invoke-WindowsPatching.ps1 after patch installation."
        }
        Else {
            Write-Log -Message 'Operator declined immediate reboot. Manual reboot required.' -Level 'WARN'
            Write-Output 'Reboot skipped. Please reboot this system manually to complete patching.'
        }
    }
    Else {
        Write-Log -Message 'No reboot required.' -Level 'INFO'
        Write-Output 'No reboot required. Patching complete.'
    }
    #endregion RebootCheck

    Write-Log -Message '--- Invoke-WindowsPatching completed successfully ---' -Level 'INFO'

}
Catch {
    Write-Log -Message "Unhandled exception: $($_.Exception.Message)" -Level 'ERROR'
    Exit 1
}
Finally {
    Write-Log -Message '--- Invoke-WindowsPatching session ended ---' -Level 'INFO'
}
#endregion MainLogic

Exit 0

<#
.SYNOPSIS
    Downloads and installs PowerShell 7 and the PSWindowsUpdate module silently.

.DESCRIPTION
    Enforces TLS 1.2, validates admin rights and system architecture, downloads
    the latest PowerShell 7 x64 MSI from GitHub, installs it silently, bootstraps
    the NuGet provider, trusts PSGallery, and installs the PSWindowsUpdate module
    for all users. Cleans up temp files and verifies both installations on completion.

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
$TempDirectory      = $Env:TEMP
$MsiFileName        = 'PowerShell7-win-x64.msi'
$MsiTempPath        = Join-Path -Path $TempDirectory -ChildPath $MsiFileName
$GitHubApiUrl       = 'https://api.github.com/repos/PowerShell/PowerShell/releases/latest'
$GitHubApiHeaders   = @{ 'User-Agent' = 'PowerShell' }
$PS7InstallArgs     = '/i "{0}" /qn ADD_EXPLORER_CONTEXT_MENU_OPENPOWERSHELL=1 ENABLE_PSREMOTING=1 REGISTER_MANIFEST=1' -f $MsiTempPath
$PSWindowsUpdateMod = 'PSWindowsUpdate'
#endregion Variables

#region MainLogic
Try {

    Write-Log -Message '--- Install-PS7AndPSWindowsUpdate started ---' -Level 'INFO'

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

    #region ArchitectureCheck
    Write-Log -Message 'Checking system architecture.' -Level 'INFO'
    $OSArch = (Get-CimInstance -ClassName Win32_OperatingSystem).OSArchitecture

    If ($OSArch -NotLike '*64*') {
        Write-Log -Message "Unsupported architecture detected: $OSArch. This script requires a 64-bit OS." -Level 'ERROR'
        Exit 1
    }
    Write-Log -Message "Architecture confirmed: $OSArch" -Level 'INFO'
    #endregion ArchitectureCheck

    #region TlsEnforcement
    Write-Log -Message 'Enforcing TLS 1.2 for web requests.' -Level 'INFO'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Log -Message 'TLS 1.2 enforced.' -Level 'INFO'
    #endregion TlsEnforcement

    #region InstallPowerShell7
    Write-Log -Message 'Checking if PowerShell 7 is already installed.' -Level 'INFO'
    $PS7Installed = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -Like 'PowerShell 7*' }

    If ($PS7Installed) {
        Write-Log -Message "PowerShell 7 is already installed: $($PS7Installed.DisplayName) $($PS7Installed.DisplayVersion). Skipping install." -Level 'WARN'
    }
    Else {
        Write-Log -Message 'PowerShell 7 not found. Fetching latest release info from GitHub.' -Level 'INFO'

        $LatestRelease = Invoke-RestMethod -Uri $GitHubApiUrl -Headers $GitHubApiHeaders
        $MsiAsset      = $LatestRelease.assets | Where-Object { $_.name -Like '*win-x64.msi' } | Select-Object -First 1

        If (-Not $MsiAsset) {
            Write-Log -Message 'Could not locate a win-x64 MSI asset in the latest GitHub release.' -Level 'ERROR'
            Exit 1
        }

        $DownloadUrl = $MsiAsset.browser_download_url
        Write-Log -Message "Latest PS7 MSI found: $($MsiAsset.name)" -Level 'INFO'
        Write-Log -Message "Download URL: $DownloadUrl" -Level 'INFO'

        Write-Log -Message "Downloading MSI to $MsiTempPath" -Level 'INFO'
        Invoke-WebRequest -Uri $DownloadUrl -OutFile $MsiTempPath -UseBasicParsing
        Write-Log -Message 'Download complete.' -Level 'INFO'

        Write-Log -Message 'Starting silent MSI installation of PowerShell 7.' -Level 'INFO'
        $InstallProcess = Start-Process -FilePath 'msiexec.exe' -ArgumentList $PS7InstallArgs -Wait -PassThru

        If ($InstallProcess.ExitCode -Ne 0 -And $InstallProcess.ExitCode -Ne 3010) {
            Write-Log -Message "MSI installation failed with exit code: $($InstallProcess.ExitCode)" -Level 'ERROR'
            Exit 1
        }

        If ($InstallProcess.ExitCode -Eq 3010) {
            Write-Log -Message 'PowerShell 7 installed successfully. A reboot is required to complete the installation.' -Level 'WARN'
        }
        Else {
            Write-Log -Message 'PowerShell 7 installed successfully. No reboot required.' -Level 'INFO'
        }

        Write-Log -Message "Removing temp MSI file: $MsiTempPath" -Level 'INFO'
        If (Test-Path -Path $MsiTempPath) {
            Remove-Item -Path $MsiTempPath -Force
            Write-Log -Message 'Temp MSI file removed.' -Level 'INFO'
        }
    }
    #endregion InstallPowerShell7

    #region BootstrapNuGet
    Write-Log -Message 'Checking NuGet package provider.' -Level 'INFO'
    $NuGetProvider = Get-PackageProvider -ListAvailable -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -Eq 'NuGet' -And $_.Version -Ge [Version]'2.8.5.201' }

    If (-Not $NuGetProvider) {
        Write-Log -Message 'NuGet provider not found or outdated. Installing NuGet provider.' -Level 'INFO'
        Install-PackageProvider -Name 'NuGet' -MinimumVersion '2.8.5.201' -Force -Scope AllUsers | Out-Null
        Write-Log -Message 'NuGet provider installed.' -Level 'INFO'
    }
    Else {
        Write-Log -Message 'NuGet provider is already present and up to date.' -Level 'INFO'
    }
    #endregion BootstrapNuGet

    #region TrustPSGallery
    Write-Log -Message 'Checking PSGallery trust level.' -Level 'INFO'
    $PSGallery = Get-PSRepository -Name 'PSGallery' -ErrorAction SilentlyContinue

    If ($PSGallery -And $PSGallery.InstallationPolicy -Ne 'Trusted') {
        Write-Log -Message 'PSGallery is not trusted. Setting InstallationPolicy to Trusted.' -Level 'INFO'
        Set-PSRepository -Name 'PSGallery' -InstallationPolicy Trusted
        Write-Log -Message 'PSGallery is now set to Trusted.' -Level 'INFO'
    }
    ElseIf ($PSGallery -And $PSGallery.InstallationPolicy -Eq 'Trusted') {
        Write-Log -Message 'PSGallery is already trusted.' -Level 'INFO'
    }
    Else {
        Write-Log -Message 'PSGallery repository was not found. Registering PSGallery.' -Level 'WARN'
        Register-PSRepository -Default
        Set-PSRepository -Name 'PSGallery' -InstallationPolicy Trusted
        Write-Log -Message 'PSGallery registered and set to Trusted.' -Level 'INFO'
    }
    #endregion TrustPSGallery

    #region InstallPSWindowsUpdate
    Write-Log -Message "Checking if $PSWindowsUpdateMod module is already installed." -Level 'INFO'
    $ModuleInstalled = Get-Module -Name $PSWindowsUpdateMod -ListAvailable -ErrorAction SilentlyContinue

    If ($ModuleInstalled) {
        Write-Log -Message "$PSWindowsUpdateMod is already installed (Version: $($ModuleInstalled[0].Version)). Skipping install." -Level 'WARN'
    }
    Else {
        Write-Log -Message "$PSWindowsUpdateMod not found. Installing from PSGallery." -Level 'INFO'
        Install-Module -Name $PSWindowsUpdateMod -Scope AllUsers -Force -AllowClobber
        Write-Log -Message "$PSWindowsUpdateMod installed successfully." -Level 'INFO'
    }
    #endregion InstallPSWindowsUpdate

    #region VerifyInstallations
    Write-Log -Message 'Verifying installations.' -Level 'INFO'

    $PS7Verify = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -Like 'PowerShell 7*' }

    If ($PS7Verify) {
        Write-Log -Message "PowerShell 7 verified: $($PS7Verify.DisplayName) $($PS7Verify.DisplayVersion)" -Level 'INFO'
    }
    Else {
        Write-Log -Message 'PowerShell 7 verification FAILED. It does not appear in the registry.' -Level 'ERROR'
    }

    $ModVerify = Get-Module -Name $PSWindowsUpdateMod -ListAvailable -ErrorAction SilentlyContinue

    If ($ModVerify) {
        Write-Log -Message "$PSWindowsUpdateMod verified: Version $($ModVerify[0].Version)" -Level 'INFO'
    }
    Else {
        Write-Log -Message "$PSWindowsUpdateMod verification FAILED. Module not found after install." -Level 'ERROR'
    }
    #endregion VerifyInstallations

    Write-Log -Message '--- Install-PS7AndPSWindowsUpdate completed successfully ---' -Level 'INFO'

}
Catch {
    Write-Log -Message "Unhandled exception: $($_.Exception.Message)" -Level 'ERROR'
    Exit 1
}
Finally {
    If (Test-Path -Path $MsiTempPath) {
        Write-Log -Message "Cleaning up leftover temp file: $MsiTempPath" -Level 'WARN'
        Remove-Item -Path $MsiTempPath -Force -ErrorAction SilentlyContinue
    }
}
#endregion MainLogic

Exit 0

#Requires -Version 5.1
<#
.SYNOPSIS
    Daily Windows 11 profile / system cleanup for MSP-managed fleets.
.DESCRIPTION
    Runs as SYSTEM and cleans every user profile on the box:
      - Per-user Temp folders
      - Chrome / Edge / Firefox caches (Cache, Code Cache, GPUCache, Service Worker caches)
      - C:\Windows\Temp
      - Recycle Bin (all drives)
      - Windows Update download cache
      - Weekly (Sundays): DISM component cleanup + stale profile removal (>30 days inactive)
    Does NOT touch cookies, login sessions, history, bookmarks, saved passwords,
    documents, desktop, or OneDrive-synced files.
.NOTES
    Deploy via Install-DailyCleanupTask.ps1 (Task Scheduler) or Intune Proactive Remediation.
    Logs to C:\ProgramData\MSPCleanup\Logs\ with 14-day retention.
#>

# ============================================================
# CONFIG - edit these to tune behavior
# ============================================================
$Config = @{
    ClearDownloadsFolder      = $false   # $true = also wipe Downloads (aggressive)
    StaleProfileDays          = 60      # remove profiles inactive longer than this (weekly only)
    ExcludedProfiles          = @()     # folder names under C:\Users to never remove, e.g. @('svc_backup','jsmith')
    RunDismCleanupWeekly      = $true   # DISM component cleanup on Sundays
    DismResetBase             = $false  # /ResetBase blocks rollback of prior updates - leave off for a daily/weekly script
    LogRetentionDays          = 14
    LogPath                   = "C:\ProgramData\MSPCleanup\Logs"
}

# ============================================================
# SETUP
# ============================================================
$script:DeletedBytes   = 0
$script:DeletedFiles   = 0
$script:Errors         = 0

# Create log folder
if (-not (Test-Path $Config.LogPath)) {
    New-Item -ItemType Directory -Path $Config.LogPath -Force | Out-Null
}

$LogFile = Join-Path $Config.LogPath ("Cleanup_{0:yyyyMMdd}.log" -f (Get-Date))
$LogStamp = "[{0:yyyy-MM-dd HH:mm:ss}]" -f (Get-Date)

function Write-Log {
    param([string]$Message)
    $line = "$LogStamp $Message"
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}

function Get-FolderSize {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return 0 }
    $sum = 0
    Get-ChildItem -Path $Path -Recurse -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { $sum += $_.Length }
    return $sum
}

function Clear-FolderContents {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return }
    $beforeSize = Get-FolderSize -Path $Path
    Get-ChildItem -Path $Path -Force -ErrorAction SilentlyContinue | ForEach-Object {
        Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path $_.FullName)) {
            $script:DeletedFiles++
        } else {
            $script:Errors++
        }
    }
    $script:DeletedBytes += $beforeSize
}

Write-Log "=== Daily Profile Cleanup started ==="
Write-Log "Computer: $env:COMPUTERNAME"
Write-Log "Running as: $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"

# ============================================================
# 1. PER-USER TEMP + BROWSER CACHES (all profiles)
# ============================================================
$profiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch '^(Public|Default|Default User|All Users|WDAGUtilityAccount)$' }

foreach ($p in $profiles) {
    $u = $p.FullName
    $user = $p.Name
    Write-Log "Processing profile: $user"

    # User Temp
    Clear-FolderContents -Path (Join-Path $u "AppData\Local\Temp")

    # Chrome caches (all profiles)
    $chromeBase = Join-Path $u "AppData\Local\Google\Chrome\User Data"
    if (Test-Path $chromeBase) {
        Get-ChildItem $chromeBase -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            Clear-FolderContents -Path (Join-Path $_.FullName "Cache")
            Clear-FolderContents -Path (Join-Path $_.FullName "Code Cache")
            Clear-FolderContents -Path (Join-Path $_.FullName "GPUCache")
            Clear-FolderContents -Path (Join-Path $_.FullName "Service Worker\CacheStorage")
            Clear-FolderContents -Path (Join-Path $_.FullName "Service Worker\ScriptCache")
        }
    }

    # Edge caches (all profiles)
    $edgeBase = Join-Path $u "AppData\Local\Microsoft\Edge\User Data"
    if (Test-Path $edgeBase) {
        Get-ChildItem $edgeBase -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            Clear-FolderContents -Path (Join-Path $_.FullName "Cache")
            Clear-FolderContents -Path (Join-Path $_.FullName "Code Cache")
            Clear-FolderContents -Path (Join-Path $_.FullName "GPUCache")
            Clear-FolderContents -Path (Join-Path $_.FullName "Service Worker\CacheStorage")
            Clear-FolderContents -Path (Join-Path $_.FullName "Service Worker\ScriptCache")
        }
    }

    # Firefox caches
    $ffBase = Join-Path $u "AppData\Local\Mozilla\Firefox\Profiles"
    if (Test-Path $ffBase) {
        Get-ChildItem $ffBase -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            Clear-FolderContents -Path (Join-Path $_.FullName "cache2")
        }
    }

    # Optional: Downloads folder
    if ($Config.ClearDownloadsFolder) {
        Clear-FolderContents -Path (Join-Path $u "Downloads")
    }
}

# ============================================================
# 2. WINDOWS SYSTEM TEMP
# ============================================================
Write-Log "Clearing C:\Windows\Temp"
Clear-FolderContents -Path "C:\Windows\Temp"

# ============================================================
# 3. RECYCLE BIN (all drives)
# ============================================================
Write-Log "Emptying Recycle Bin"
try {
    Clear-RecycleBin -Force -ErrorAction Stop
    Write-Log "Recycle Bin cleared"
} catch {
    Write-Log "Clear-RecycleBin failed ($($_.Exception.Message)); falling back to per-drive removal"
    Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | ForEach-Object {
        $recycleBinPath = Join-Path $_.Root '$Recycle.Bin'
        if (Test-Path $recycleBinPath) {
            Get-ChildItem -Path $recycleBinPath -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
                Clear-FolderContents -Path $_.FullName
            }
        }
    }
}

# ============================================================
# 4. WINDOWS UPDATE DOWNLOAD CACHE
# ============================================================
Write-Log "Clearing Windows Update download cache"
try {
    Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Clear-FolderContents -Path "C:\Windows\SoftwareDistribution\Download"
    Start-Service -Name wuauserv -ErrorAction SilentlyContinue
} catch {
    Write-Log "WU cache clear error: $($_.Exception.Message)"
    Start-Service -Name wuauserv -ErrorAction SilentlyContinue
}

# ============================================================
# 5. WEEKLY TASKS (Sundays only)
# ============================================================
$isSunday = (Get-Date).DayOfWeek -eq 'Sunday'

if ($isSunday -and $Config.RunDismCleanupWeekly) {
    Write-Log "Weekly: DISM component cleanup"
    try {
        $dismArgs = "/Online /Cleanup-Image /StartComponentCleanup"
        if ($Config.DismResetBase) { $dismArgs += " /ResetBase" }
        $dismProc = Start-Process -FilePath "dism.exe" -ArgumentList $dismArgs -NoNewWindow -Wait -PassThru
        Write-Log "DISM exit code: $($dismProc.ExitCode)"
    } catch {
        Write-Log "DISM error: $($_.Exception.Message)"
    }
}

if ($isSunday) {
    Write-Log "Weekly: Stale profile removal (> $($Config.StaleProfileDays) days)"
    try {
        $stale = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Special -eq $false -and
                $_.Loaded -eq $false -and
                (Split-Path $_.LocalPath -Leaf) -notin $Config.ExcludedProfiles -and
                (New-TimeSpan -Start $_.LastUseTime -End (Get-Date)).Days -ge $Config.StaleProfileDays
            }
        foreach ($prof in $stale) {
            Write-Log "Removing stale profile: $($prof.LocalPath) (last used $([Management.ManagementDateTimeConverter]::ToDateTime($prof.LastUseTime)))"
            try {
                Remove-CimInstance -InputObject $prof -ErrorAction Stop
            } catch {
                Write-Log "Failed to remove profile $($prof.LocalPath): $($_.Exception.Message)"
                $script:Errors++
            }
        }
    } catch {
        Write-Log "Stale profile removal error: $($_.Exception.Message)"
    }
}

# ============================================================
# 6. LOG RETENTION
# ============================================================
Get-ChildItem $Config.LogPath -Filter "Cleanup_*.log" -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$Config.LogRetentionDays) } |
    Remove-Item -Force -ErrorAction SilentlyContinue

# ============================================================
# SUMMARY
# ============================================================
$mbFreed = [math]::Round($script:DeletedBytes / 1MB, 2)
Write-Log "=== Cleanup complete ==="
Write-Log "Files removed:    $($script:DeletedFiles)"
Write-Log "Errors/skipped:   $($script:Errors)"
Write-Log "Approx freed:      $mbFreed MB"
Write-Log "Log file:          $LogFile"

# Exit 0 = success (Intune detection sees this as compliant)
exit 0

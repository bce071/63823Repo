#Requires -Version 5.1
<#
.SYNOPSIS
    Intune Proactive Remediation - REMEDIATION script (self-contained).
.DESCRIPTION
    Intune runs this when the detection script exits 1.
    It writes the full cleanup script to disk, registers the daily scheduled
    task, then runs the cleanup once immediately.
    Self-contained: no external file dependencies.
#>

$ErrorActionPreference = "Stop"

# --- Paths ---
$StageDir  = "C:\ProgramData\MSPCleanup\Scripts"
$LogDir    = "C:\ProgramData\MSPCleanup\Logs"
$StageFile = Join-Path $StageDir "Daily-ProfileCleanup.ps1"
$TaskName  = "MSP_DailyProfileCleanup"

# --- Ensure folders exist ---
foreach ($d in @($StageDir, $LogDir)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}

# --- Embedded cleanup script (same content as Daily-ProfileCleanup.ps1) ---
$CleanupScript = @'
#Requires -Version 5.1
$Config = @{
    ClearDownloadsFolder      = $false
    StaleProfileDays          = 30
    RunDismCleanupWeekly      = $true
    DismResetBase             = $true
    LogRetentionDays          = 14
    LogPath                   = "C:\ProgramData\MSPCleanup\Logs"
}
$ErrorActionPreference = "SilentlyContinue"
$script:DeletedBytes = 0; $script:DeletedFiles = 0; $script:Errors = 0
if (-not (Test-Path $Config.LogPath)) { New-Item -ItemType Directory -Path $Config.LogPath -Force | Out-Null }
$LogFile = Join-Path $Config.LogPath ("Cleanup_{0:yyyyMMdd}.log" -f (Get-Date))
$LogStamp = "[{0:yyyy-MM-dd HH:mm:ss}]" -f (Get-Date)
function Write-Log { param([string]$Message); Add-Content -Path $LogFile -Value "$LogStamp $Message" -ErrorAction SilentlyContinue }
function Get-FolderSize { param([string]$Path); if (-not (Test-Path $Path)) { return 0 }; $s=0; Get-ChildItem -Path $Path -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $s += $_.Length }; return $s }
function Clear-FolderContents { param([string]$Path); if (-not (Test-Path $Path)) { return }; $b = Get-FolderSize -Path $Path; Get-ChildItem -Path $Path -Force -ErrorAction SilentlyContinue | ForEach-Object { Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction SilentlyContinue; if (-not (Test-Path $_.FullName)) { $script:DeletedFiles++ } else { $script:Errors++ } }; $script:DeletedBytes += $b }
Write-Log "=== Daily Profile Cleanup started ==="
$profiles = Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(Public|Default|Default User|All Users|WDAGUtilityAccount)$' }
foreach ($p in $profiles) {
    $u = $p.FullName; Write-Log "Profile: $($p.Name)"
    Clear-FolderContents -Path (Join-Path $u "AppData\Local\Temp")
    $chromeBase = Join-Path $u "AppData\Local\Google\Chrome\User Data"
    if (Test-Path $chromeBase) { Get-ChildItem $chromeBase -Directory -ErrorAction SilentlyContinue | ForEach-Object { Clear-FolderContents -Path (Join-Path $_.FullName "Cache"); Clear-FolderContents -Path (Join-Path $_.FullName "Code Cache"); Clear-FolderContents -Path (Join-Path $_.FullName "GPUCache"); Clear-FolderContents -Path (Join-Path $_.FullName "Service Worker\CacheStorage") } }
    $edgeBase = Join-Path $u "AppData\Local\Microsoft\Edge\User Data"
    if (Test-Path $edgeBase) { Get-ChildItem $edgeBase -Directory -ErrorAction SilentlyContinue | ForEach-Object { Clear-FolderContents -Path (Join-Path $_.FullName "Cache"); Clear-FolderContents -Path (Join-Path $_.FullName "Code Cache"); Clear-FolderContents -Path (Join-Path $_.FullName "GPUCache"); Clear-FolderContents -Path (Join-Path $_.FullName "Service Worker\CacheStorage") } }
    $ffBase = Join-Path $u "AppData\Local\Mozilla\Firefox\Profiles"
    if (Test-Path $ffBase) { Get-ChildItem $ffBase -Directory -ErrorAction SilentlyContinue | ForEach-Object { Clear-FolderContents -Path (Join-Path $_.FullName "cache2") } }
    if ($Config.ClearDownloadsFolder) { Clear-FolderContents -Path (Join-Path $u "Downloads") }
}
Write-Log "Clearing C:\Windows\Temp"; Clear-FolderContents -Path "C:\Windows\Temp"
Write-Log "Emptying Recycle Bin"
try { $shell = New-Object -ComObject Shell.Application; $rb = $shell.Namespace(0xA); if ($rb) { foreach ($i in $rb.Items()) { Remove-Item -Path $i.Path -Recurse -Force -ErrorAction SilentlyContinue } } } catch { Write-Log "RB error: $($_.Exception.Message)" }
Write-Log "Clearing WU download cache"
try { Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2; Clear-FolderContents -Path "C:\Windows\SoftwareDistribution\Download"; Start-Service -Name wuauserv -ErrorAction SilentlyContinue } catch { Write-Log "WU error: $($_.Exception.Message)"; Start-Service -Name wuauserv -ErrorAction SilentlyContinue }
$isSunday = (Get-Date).DayOfWeek -eq 'Sunday'
if ($isSunday -and $Config.RunDismCleanupWeekly) { Write-Log "Weekly DISM cleanup"; try { $da = "/Online /Cleanup-Image /StartComponentCleanup"; if ($Config.DismResetBase) { $da += " /ResetBase" }; $dp = Start-Process -FilePath "dism.exe" -ArgumentList $da -NoNewWindow -Wait -PassThru; Write-Log "DISM exit: $($dp.ExitCode)" } catch { Write-Log "DISM error: $($_.Exception.Message)" } }
if ($isSunday) { Write-Log "Weekly stale profile removal"; try { $stale = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.Special -eq $false -and $_.Loaded -eq $false -and (New-TimeSpan -Start $_.LastUseTime -End (Get-Date)).Days -ge $Config.StaleProfileDays }; foreach ($pr in $stale) { Write-Log "Removing: $($pr.LocalPath)"; Remove-CimInstance -InputObject $pr -ErrorAction SilentlyContinue } } catch { Write-Log "Stale error: $($_.Exception.Message)" } }
Get-ChildItem $Config.LogPath -Filter "Cleanup_*.log" -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$Config.LogRetentionDays) } | Remove-Item -Force -ErrorAction SilentlyContinue
$mb = [math]::Round($script:DeletedBytes / 1MB, 2)
Write-Log "=== Complete: files=$($script:DeletedFiles) errors=$($script:Errors) freed=$mb MB ==="
exit 0
'@

Set-Content -Path $StageFile -Value $CleanupScript -Force -Encoding UTF8
Write-Output "Staged cleanup script: $StageFile"

# --- Remove existing task if present ---
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }

# --- Register the daily task ---
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$StageFile`""
$Trigger = New-ScheduledTaskTrigger -Daily -At 2:00AM
$Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1) -RestartCount 2 -RestartInterval (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "MSP daily profile / system cleanup" -Force | Out-Null
Write-Output "Registered task: $TaskName (daily 02:00, SYSTEM)"

# --- Run once immediately so the machine is clean right now ---
Write-Output "Running cleanup once immediately..."
Start-ScheduledTask -TaskName $TaskName
Start-Sleep -Seconds 5
Write-Output "Remediation complete. Log: C:\ProgramData\MSPCleanup\Logs\"
exit 0

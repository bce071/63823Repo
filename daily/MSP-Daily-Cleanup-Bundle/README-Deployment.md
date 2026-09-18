# MSP Daily Profile Cleanup - Deployment Guide

## What is in this package
| File | Purpose |
|---|---|
| `Daily-ProfileCleanup.ps1` | The cleanup script. Runs as SYSTEM, covers all profiles. |
| `Install-DailyCleanupTask.ps1` | Stages the script + registers the daily 02:00 scheduled task. |
| `Intune-Detect.ps1` | Intune Proactive Remediation detection script. |
| `Intune-Remediate.ps1` | Intune Proactive Remediation remediation script (self-contained). |

## Option A - Deploy via RMM / GPO (Task Scheduler method)
1. Copy `Daily-ProfileCleanup.ps1` and `Install-DailyCleanupTask.ps1` into the same folder.
2. Run `Install-DailyCleanupTask.ps1` as administrator on each machine.
   - Via NinjaOne/Automox/Syncro script deployment, or
   - Via GPO Computer Startup script, or
   - Via Intune PowerShell script deployment.
3. The installer stages the cleanup script to `C:\ProgramData\MSPCleanup\Scripts\`
   and registers a task named `MSP_DailyProfileCleanup` (daily 02:00, SYSTEM).
4. To test immediately: `Start-ScheduledTask -TaskName MSP_DailyProfileCleanup`
5. Logs land in `C:\ProgramData\MSPCleanup\Logs\` (14-day retention).

## Option B - Deploy via Intune Proactive Remediation
1. Intune admin center > Devices > Scripts and remediations > Add.
2. Name: "Daily Profile Cleanup".
3. Upload `Intune-Detect.ps1` as the detection script.
4. Upload `Intune-Remediate.ps1` as the remediation script.
5. Schedule: Run daily (or every 12 hours). Runs as SYSTEM automatically.
6. Assign to device groups.

## What it cleans (default config)
- Per-user Temp folders (all profiles)
- Chrome / Edge / Firefox caches (keeps cookies, history, logins, bookmarks)
- C:\Windows\Temp
- Recycle Bin (all drives)
- Windows Update download cache
- Weekly (Sundays): DISM component cleanup + stale profile removal (>30 days)

## What it does NOT touch
- User cookies, login sessions, history, bookmarks, saved passwords
- Downloads folder (off by default - flip $ClearDownloadsFolder to enable)
- User documents, desktop, OneDrive-synced files

## Tuning
Edit the $Config hashtable at the top of `Daily-ProfileCleanup.ps1`:
- `ClearDownloadsFolder = $true`  -> also wipe Downloads (aggressive)
- `StaleProfileDays = 60`         -> keep profiles longer on shared PCs
- `RunDismCleanupWeekly = $false` -> skip DISM if you patch via WSUS/Intune only

## Safety notes
- Runs as SYSTEM so it covers every profile, including ones not logged in.
- All deletes use -ErrorAction SilentlyContinue so locked/in-use files are skipped, not fatal.
- The WU cache clear briefly stops the wuauserv service; it restarts automatically.
- DISM /ResetBase prevents rollback to previous cumulative updates. Comment out
  /ResetBase if you need the ability to uninstall a patch.
- Test on one machine first. Review the log before pushing fleet-wide.

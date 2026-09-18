<#
.SYNOPSIS
    Silently installs ZeroTier One and joins a specified network.
    Built for NinjaOne automation (script result / exit-code aware).

.NOTES
    ProductCode : {92C58C3B-8397-4484-BC62-3E038F546773}
    Version     : 1.16.2
    Join code is a POST-INSTALL step - this MSI has no native join property.

    Exit codes:  0 = installed & joined   1 = install failed   2 = join failed
#>

# ============================ CONFIG ============================
$NetworkId = '8d1c312afa64ed11'          # ZeroTier network to join

# MSI source: latest stable, pulled directly from ZeroTier at runtime.
# NOTE: /dist/ is a "latest" pointer - endpoints always get the current release,
#       not a pinned version. To pin instead, use:
#       https://download.zerotier.com/RELEASES/<version>/dist/ZeroTierOne.msi
$MsiUrl    = 'https://download.zerotier.com/dist/ZeroTierOne.msi'
$MsiName   = 'ZeroTier_One.msi'           # local filename the download is saved as
$MinMsiBytes = 5MB                        # sanity floor; real MSI is ~11.4 MB

$Headless  = $false                       # $true on servers -> skips desktop tray UI (ZTHEADLESS=Yes)
# ===============================================================

$ErrorActionPreference = 'Stop'
$ztDir   = Join-Path $env:ProgramFiles 'ZeroTier\One'
$cliBat  = Join-Path $ztDir 'zerotier-cli.bat'
$confDir = Join-Path $env:ProgramData 'ZeroTier\One\networks.d'
$logDir  = 'C:\Windows\Temp'
$msiLog  = Join-Path $logDir 'ZeroTier_install.log'

function Write-Log { param($m) Write-Output ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) }

# ---- Idempotency: already joined? bail out clean ----
if (Test-Path $cliBat) {
    $existing = & $cliBat listnetworks 2>$null | Select-String $NetworkId
    if ($existing) { Write-Log "Already joined $NetworkId. Nothing to do."; exit 0 }
}

# ---- Download the latest stable MSI ----
$msiPath = Join-Path $logDir $MsiName
Write-Log "Downloading ZeroTier MSI from $MsiUrl"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    Invoke-WebRequest -Uri $MsiUrl -OutFile $msiPath -UseBasicParsing `
        -UserAgent 'NinjaOne-ZeroTier-Deploy' -TimeoutSec 120
} catch {
    Write-Log "Download failed: $($_.Exception.Message)"
    exit 1
}

# Sanity-check the payload: an HTTP error page or truncated pull would be tiny.
if (-not (Test-Path $msiPath)) { Write-Log "Download produced no file."; exit 1 }
$size = (Get-Item $msiPath).Length
if ($size -lt $MinMsiBytes) {
    Write-Log "Downloaded file is only $size bytes (< $MinMsiBytes). Aborting - likely a bad/blocked download."
    exit 1
}
Write-Log ("Downloaded {0:N1} MB." -f ($size / 1MB))

# ---- Silent install ----
$props = @('/i', "`"$msiPath`"", '/qn', '/norestart', '/l*v', "`"$msiLog`"")
if ($Headless) { $props += 'ZTHEADLESS=Yes' }

Write-Log "Installing ZeroTier One (silent)..."
$p = Start-Process msiexec.exe -ArgumentList $props -Wait -PassThru
# 0 = success, 3010 = success but reboot required
if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
    Write-Log "msiexec failed with exit code $($p.ExitCode). See $msiLog"
    exit 1
}
Write-Log "Install returned $($p.ExitCode)."

# ---- Wait for service + local API, then join ----
if (-not (Test-Path $cliBat)) { Write-Log "zerotier-cli not found post-install."; exit 1 }

Write-Log "Waiting for ZeroTierOneService..."
for ($i = 0; $i -lt 12; $i++) {
    $svc = Get-Service ZeroTierOneService -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -ne 'Running') { Start-Service ZeroTierOneService -ErrorAction SilentlyContinue }
    # 'info' succeeds only once the local API is answering
    if ((& $cliBat info 2>$null) -match '\b200\b|online|ONLINE') { break }
    Start-Sleep -Seconds 5
}

Write-Log "Joining network $NetworkId ..."
$joined = $false
for ($i = 0; $i -lt 6; $i++) {
    & $cliBat join $NetworkId 2>&1 | Out-Null
    Start-Sleep -Seconds 3
    if (& $cliBat listnetworks 2>$null | Select-String $NetworkId) { $joined = $true; break }
}

# ---- Fallback: drop the conf so the service auto-joins regardless of timing ----
if (-not $joined) {
    Write-Log "CLI join not confirmed; writing conf fallback."
    New-Item -ItemType Directory -Path $confDir -Force | Out-Null
    New-Item -ItemType File -Path (Join-Path $confDir "$NetworkId.conf") -Force | Out-Null
    Restart-Service ZeroTierOneService -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 8
    if (& $cliBat listnetworks 2>$null | Select-String $NetworkId) { $joined = $true }
}

if ($joined) {
    Write-Log "SUCCESS: joined $NetworkId."
    Write-Log "NOTE: if this is a PRIVATE network, authorize this member in ZeroTier Central."
    exit 0
} else {
    Write-Log "ERROR: could not confirm join for $NetworkId."
    exit 2
}
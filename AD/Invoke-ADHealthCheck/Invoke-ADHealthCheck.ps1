
#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Deep Active Directory Health Check Script
.DESCRIPTION
    Performs a comprehensive health check of an Active Directory domain including:
    DC inventory, DCDiag, replication, DNS records, services, SYSVOL, time sync,
    event logs, disk space, backup status, FSMO roles, trusts, schema version,
    subnet/site associations, and detailed DNS record cross-DC comparison.
.NOTES
    Author      : AD Health Check Script
    Version     : 1.0
    Requirements: Must be run on a Domain Controller as Domain Admin or higher.
                  ActiveDirectory RSAT module must be installed.
                  For remote DC checks, WinRM should be enabled on target DCs.
    Run As      : Domain Admin or Enterprise Admin
    PowerShell  : 5.1
.OUTPUTS
    HTML Report : C:\Scripts\ADHealthReport_<timestamp>.html
    Log File    : C:\Scripts\Logs\ADHealthCheck_<timestamp>.log
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'SilentlyContinue'

# ============================================================
# CONFIGURABLE THRESHOLDS
# ============================================================
$Config = @{
    ReplicationWarningHours   = 1
    ReplicationCriticalHours  = 4
    DiskWarningPercent        = 20
    DiskCriticalPercent       = 10
    TimeSyncWarningSec        = 30
    TimeSyncCriticalSec       = 300
    BackupWarningDays         = 7
    BackupCriticalDays        = 30
    EventLogHoursBack         = 48
    StaleRecordDays           = 30
    ReportPath                = 'C:\Scripts'
    LogPath                   = 'C:\Scripts\Logs'
}

# ============================================================
# INITIALISE PATHS & LOGGING
# ============================================================
$Timestamp      = Get-Date -Format 'yyyyMMdd_HHmmss'
$LogFile        = Join-Path $Config.LogPath  "ADHealthCheck_$Timestamp.log"
$ReportFile     = Join-Path $Config.ReportPath "ADHealthReport_$Timestamp.html"
$ScriptStart    = Get-Date

if (-not (Test-Path $Config.LogPath))  { New-Item -ItemType Directory -Path $Config.LogPath  -Force | Out-Null }
if (-not (Test-Path $Config.ReportPath)) { New-Item -ItemType Directory -Path $Config.ReportPath -Force | Out-Null }

# Global counters for summary banner
$Script:PassCount  = 0
$Script:WarnCount  = 0
$Script:FailCount  = 0

# ============================================================
# LOGGING FUNCTION
# ============================================================
function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO','WARN','ERROR','SUCCESS','DEBUG','SECTION')]
        [string]$Level = 'INFO'
    )
    $ts   = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts] [$Level] $Message"
    Add-Content -Path $LogFile -Value $line -Encoding UTF8

    switch ($Level) {
        'SECTION' { Write-Host "`n=== $Message ===" -ForegroundColor Cyan }
        'SUCCESS' { Write-Host $line -ForegroundColor Green }
        'WARN'    { Write-Host $line -ForegroundColor Yellow }
        'ERROR'   { Write-Host $line -ForegroundColor Red }
        'DEBUG'   { Write-Host $line -ForegroundColor Gray }
        default   { Write-Host $line }
    }
}

function Update-Counters {
    param([string]$Status)
    switch ($Status) {
        'PASS'    { $Script:PassCount++ }
        'WARN'    { $Script:WarnCount++ }
        'FAIL'    { $Script:FailCount++ }
        'CRITICAL'{ $Script:FailCount++ }
    }
}

# ============================================================
# HTML BUILDER HELPERS
# ============================================================
$Script:HtmlSections = [System.Collections.Generic.List[string]]::new()
$Script:TocItems     = [System.Collections.Generic.List[string]]::new()

function Add-HtmlSection {
    param(
        [string]$SectionId,
        [string]$Title,
        [string]$Content,
        [string]$Status = 'INFO',   # PASS / WARN / FAIL / INFO
        [string]$Summary = ''
    )
    $iconMap = @{ PASS='&#10003;'; WARN='&#9888;'; FAIL='&#10007;'; CRITICAL='&#10007;'; INFO='&#9432;' }
    $icon    = if ($iconMap[$Status]) { $iconMap[$Status] } else { '&#9432;' }
    $cls     = $Status.ToLower()

    $Script:TocItems.Add("<li><a href='#$SectionId'><span class='badge $cls'>$icon</span> $Title</a></li>")
    $summaryHtml = if ($Summary) { "<p class='section-summary'>$Summary</p>" } else { '' }

    $Script:HtmlSections.Add(@"
<div class='section' id='$SectionId'>
  <div class='section-header $cls' onclick='toggleSection("$SectionId")'>
    <span class='section-icon'>$icon</span> $Title
    <span class='toggle-arrow' id='arrow_$SectionId'>&#9660;</span>
  </div>
  <div class='section-body' id='body_$SectionId'>
    $summaryHtml
    $Content
  </div>
</div>
"@)
}

function New-HtmlTable {
    param(
        [object[]]$Data,
        [string[]]$Headers,
        [string[]]$Properties,
        [scriptblock]$RowClassScript = $null
    )
    if (-not $Data -or $Data.Count -eq 0) { return "<p class='no-data'>No data returned.</p>" }

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("<div class='table-wrapper'><table>")
    [void]$sb.Append("<tr>")
    foreach ($h in $Headers) { [void]$sb.Append("<th>$h</th>") }
    [void]$sb.Append("</tr>")

    foreach ($row in $Data) {
        $rowClass = ''
        if ($RowClassScript) {
            $rowClass = & $RowClassScript $row
        }
        [void]$sb.Append("<tr class='$rowClass'>")
        foreach ($p in $Properties) {
            $val = $row.$p
            if ($null -eq $val) { $val = '' }
            # Colour status cells
            if ($p -match '(?i)status|result|health|state') {
                $cellClass = switch -Regex ($val.ToString()) {
                    '(?i)pass|ok|running|success|healthy|online|good' { 'cell-pass' }
                    '(?i)warn|warning'                                 { 'cell-warn' }
                    '(?i)fail|error|critical|stopped|offline|bad'     { 'cell-fail' }
                    default                                            { '' }
                }
                [void]$sb.Append("<td class='$cellClass'>$val</td>")
            } else {
                [void]$sb.Append("<td>$val</td>")
            }
        }
        [void]$sb.Append("</tr>")
    }
    [void]$sb.Append("</table></div>")
    return $sb.ToString()
}

function New-StatusBadge {
    param([string]$Status, [string]$Text)
    return "<span class='badge $($Status.ToLower())'>$Text</span>"
}

# ============================================================
# WINRM TEST
# ============================================================
function Test-WinRM {
    param([string]$ComputerName)
    try {
        $result = Test-WSMan -ComputerName $ComputerName -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

# ============================================================
# SECTION 1 — FOREST & DOMAIN OVERVIEW
# ============================================================
function Get-ForestDomainOverview {
    Write-Log "Starting Section 1: Forest & Domain Overview" -Level SECTION

    $html = [System.Text.StringBuilder]::new()
    $overallStatus = 'PASS'

    try {
        $Forest = Get-ADForest -ErrorAction Stop
        $Domain = Get-ADDomain -ErrorAction Stop
        $RootDSE = Get-ADRootDSE -ErrorAction Stop

        Write-Log "Forest: $($Forest.Name) | Domain: $($Domain.DNSRoot)" -Level INFO

        # Schema version
        $SchemaVersion = (Get-ADObject -Identity $RootDSE.schemaNamingContext -Properties objectVersion -ErrorAction SilentlyContinue).objectVersion
        $SchemaMap = @{
            13='Windows 2000'; 30='Windows 2003'; 31='Windows 2003 R2';
            44='Windows 2008'; 47='Windows 2008 R2'; 56='Windows 2012';
            69='Windows 2012 R2'; 81='Windows 2016 (Tech Preview)';
            87='Windows 2016'; 88='Windows 2019/2022'; 91='Windows 2025'
        }
        $SchemaOS = if ($SchemaMap[$SchemaVersion]) { $SchemaMap[$SchemaVersion] } else { "Unknown (v$SchemaVersion)" }

        # Exchange schema
        $ExchangeSchema = $null
        try {
            $ExchObj = Get-ADObject -Identity "CN=ms-Exch-Schema-Version-Pt,$($RootDSE.configurationNamingContext)" -Properties rangeUpper -ErrorAction Stop
            $ExchangeSchema = $ExchObj.rangeUpper
            Write-Log "Exchange schema version: $ExchangeSchema" -Level INFO
        } catch { Write-Log "Exchange schema not present or not accessible." -Level DEBUG }

        # Forest info table
        $ForestData = @(
            [pscustomobject]@{ Property='Forest Name';           Value=$Forest.Name }
            [pscustomobject]@{ Property='Forest Mode';           Value=$Forest.ForestMode }
            [pscustomobject]@{ Property='Domain Name';           Value=$Domain.DNSRoot }
            [pscustomobject]@{ Property='Domain NetBIOS';        Value=$Domain.NetBIOSName }
            [pscustomobject]@{ Property='Domain Mode';           Value=$Domain.DomainMode }
            [pscustomobject]@{ Property='Schema Version';        Value="$SchemaVersion ($SchemaOS)" }
            [pscustomobject]@{ Property='Exchange Schema';       Value=$(if ($ExchangeSchema) { $ExchangeSchema } else { 'Not Present' }) }
            [pscustomobject]@{ Property='Tombstone Lifetime';    Value="$(($Forest.TombstoneLifetime)) days" }
            [pscustomobject]@{ Property='Recycle Bin';           Value=$(if ($Forest.RecycleBinEnabled) { 'Enabled' } else { 'Disabled' }) }
            [pscustomobject]@{ Property='Domains in Forest';     Value=($Forest.Domains -join ', ') }
            [pscustomobject]@{ Property='Global Catalogs';       Value=($Forest.GlobalCatalogs -join ', ') }
            [pscustomobject]@{ Property='Sites';                 Value=($Forest.Sites -join ', ') }
            [pscustomobject]@{ Property='UPN Suffixes';          Value=$(if ($Forest.UPNSuffixes) { $Forest.UPNSuffixes -join ', ' } else { 'None (default only)' }) }
        )
        [void]$html.Append(New-HtmlTable -Data $ForestData -Headers @('Property','Value') -Properties @('Property','Value'))

        # FSMO Roles
        $FSMORoles = @(
            [pscustomobject]@{ Role='Schema Master';          Holder=$Forest.SchemaMaster;         Type='Forest' }
            [pscustomobject]@{ Role='Domain Naming Master';   Holder=$Forest.DomainNamingMaster;    Type='Forest' }
            [pscustomobject]@{ Role='PDC Emulator';           Holder=$Domain.PDCEmulator;            Type='Domain' }
            [pscustomobject]@{ Role='RID Master';             Holder=$Domain.RIDMaster;              Type='Domain' }
            [pscustomobject]@{ Role='Infrastructure Master';  Holder=$Domain.InfrastructureMaster;   Type='Domain' }
        )

        [void]$html.Append("<h3>FSMO Role Holders</h3>")
        $fsmoRows = foreach ($role in $FSMORoles) {
            $reachable = Test-Connection -ComputerName $role.Holder -Count 1 -Quiet -ErrorAction SilentlyContinue
            $status    = if ($reachable) { 'PASS' } else { 'FAIL' }
            Update-Counters $status
            if ($status -eq 'FAIL') { $overallStatus = 'FAIL'; Write-Log "FSMO $($role.Role) holder $($role.Holder) is UNREACHABLE" -Level ERROR }
            else { Write-Log "FSMO $($role.Role): $($role.Holder) - Reachable" -Level SUCCESS }
            [pscustomobject]@{ Role=$role.Role; Holder=$role.Holder; Type=$role.Type; Reachable=$(if ($reachable) {'Yes'} else {'No'}); Status=$status }
        }
        [void]$html.Append(New-HtmlTable -Data $fsmoRows -Headers @('Role','Holder','Type','Reachable','Status') -Properties @('Role','Holder','Type','Reachable','Status'))

        # RID Pool
        try {
            $RIDManager = Get-ADObject -Identity "CN=RID Manager$,$($Domain.SubordinateReferences | Where-Object {$_ -match 'CN=System'})" -Properties rIDAvailablePool -ErrorAction SilentlyContinue
            if (-not $RIDManager) {
                $RIDManager = Get-ADObject -SearchBase "CN=System,$($Domain.DistinguishedName)" -Filter {objectClass -eq 'rIDManager'} -Properties rIDAvailablePool -ErrorAction SilentlyContinue
            }
            if ($RIDManager) {
                $RIDPool      = $RIDManager.rIDAvailablePool
                $RIDAllocated = [int]($RIDPool -shr 32)
                $RIDRemaining = [int]($RIDPool -band 0xFFFFFFFF)
                $RIDUsed      = $RIDRemaining - $RIDAllocated
                $RIDPct       = if ($RIDRemaining -gt 0) { [math]::Round((($RIDRemaining - $RIDAllocated) / $RIDRemaining) * 100, 1) } else { 0 }
                $ridStatus    = if ($RIDPct -lt 10) { 'FAIL' } elseif ($RIDPct -lt 30) { 'WARN' } else { 'PASS' }
                Update-Counters $ridStatus
                [void]$html.Append("<h3>RID Pool Status</h3>")
                [void]$html.Append(New-HtmlTable -Data @(
                    [pscustomobject]@{ Metric='RIDs Available'; Value=$RIDAllocated; Status=$ridStatus }
                    [pscustomobject]@{ Metric='RIDs Remaining in Pool'; Value=$RIDRemaining; Status=$ridStatus }
                    [pscustomobject]@{ Metric='Percentage Remaining'; Value="$RIDPct%"; Status=$ridStatus }
                ) -Headers @('Metric','Value','Status') -Properties @('Metric','Value','Status'))
                Write-Log "RID Pool: $RIDAllocated available, $RIDPct% remaining" -Level INFO
            }
        } catch { Write-Log "Could not retrieve RID pool info: $_" -Level WARN }

    } catch {
        Write-Log "CRITICAL: Could not retrieve Forest/Domain info: $_" -Level ERROR
        $overallStatus = 'FAIL'
        [void]$html.Append("<p class='cell-fail'>ERROR: Could not retrieve Forest/Domain information. Ensure the ActiveDirectory module is installed and you are running as Domain Admin.</p>")
    }

    Add-HtmlSection -SectionId 'sec-overview' -Title 'Forest & Domain Overview' -Content $html.ToString() -Status $overallStatus
}

# ============================================================
# SECTION 2 — DC INVENTORY
# ============================================================
function Get-DCInventory {
    Write-Log "Starting Section 2: Domain Controller Inventory" -Level SECTION
    $html = [System.Text.StringBuilder]::new()
    $overallStatus = 'PASS'

    try {
        $DCs = Get-ADDomainController -Filter * -ErrorAction Stop | Sort-Object Name
        Write-Log "Found $($DCs.Count) Domain Controllers" -Level INFO

        $rows = foreach ($dc in $DCs) {
            $pingOK = Test-Connection -ComputerName $dc.HostName -Count 1 -Quiet -ErrorAction SilentlyContinue
            $online = if ($pingOK) { 'Online' } else { 'OFFLINE' }
            $st     = if ($pingOK) { 'PASS' } else { 'FAIL' }
            Update-Counters $st
            if ($st -eq 'FAIL') { $overallStatus = 'FAIL'; Write-Log "DC $($dc.Name) is OFFLINE (ping failed)" -Level ERROR }
            else { Write-Log "DC $($dc.Name) [$($dc.Site)] - $online" -Level SUCCESS }

            [pscustomobject]@{
                Name        = $dc.Name
                HostName    = $dc.HostName
                Site        = $dc.Site
                IPv4Address = $dc.IPv4Address
                OS          = $dc.OperatingSystem
                OSVersion   = $dc.OperatingSystemVersion
                IsGC        = if ($dc.IsGlobalCatalog) { 'Yes' } else { 'No' }
                IsRODC      = if ($dc.IsReadOnly)       { 'Yes' } else { 'No' }
                Online      = $online
                Status      = $online
            }
        }

        [void]$html.Append(New-HtmlTable -Data $rows -Headers @('Name','Hostname','Site','IPv4','OS','OS Version','GC','RODC','Online','Status') -Properties @('Name','HostName','Site','IPv4Address','OS','OSVersion','IsGC','IsRODC','Online','Status'))

        # Subnet to Site associations
        [void]$html.Append("<h3>AD Sites & Subnets</h3>")
        try {
            $sites   = Get-ADReplicationSite -Filter * -ErrorAction Stop
            $subnets = Get-ADReplicationSubnet -Filter * -Properties Site -ErrorAction Stop
            $slinks  = Get-ADReplicationSiteLink -Filter * -ErrorAction Stop

            $subnetRows = foreach ($subnet in $subnets) {
                $siteAssoc = if ($subnet.Site) { ($subnet.Site -split ',')[0] -replace 'CN=','' } else { 'NO SITE ASSOCIATION' }
                $st2 = if (-not $subnet.Site) { 'FAIL'; $overallStatus = 'FAIL' } else { 'PASS' }
                Update-Counters $st2
                if ($st2 -eq 'FAIL') { Write-Log "Subnet $($subnet.Name) has NO site association" -Level WARN }
                [pscustomobject]@{ Subnet=$subnet.Name; Site=$siteAssoc; Location=$subnet.Location; Status=$st2 }
            }
            if ($subnetRows) {
                [void]$html.Append(New-HtmlTable -Data $subnetRows -Headers @('Subnet','Site','Location','Status') -Properties @('Subnet','Site','Location','Status'))
            } else {
                [void]$html.Append("<p class='cell-warn'>No subnets defined in AD Sites &amp; Services.</p>")
                Write-Log "No subnets defined in AD Sites & Services" -Level WARN
            }

            # Site links
            [void]$html.Append("<h3>Site Links</h3>")
            $slinkRows = $slinks | ForEach-Object {
                [pscustomobject]@{ Name=$_.Name; Cost=$_.Cost; ReplicationFrequency=$_.ReplicationFrequencyInMinutes; Sites=($_.SitesIncluded | ForEach-Object { ($_ -split ',')[0] -replace 'CN=','' }) -join ', ' }
            }
            [void]$html.Append(New-HtmlTable -Data $slinkRows -Headers @('Link Name','Cost','Replication Freq (min)','Sites') -Properties @('Name','Cost','ReplicationFrequency','Sites'))
        } catch {
            Write-Log "Could not retrieve subnet/site info: $_" -Level WARN
            [void]$html.Append("<p class='cell-warn'>Could not retrieve subnet/site information: $_</p>")
        }

    } catch {
        Write-Log "CRITICAL: Could not retrieve DC inventory: $_" -Level ERROR
        $overallStatus = 'FAIL'
        [void]$html.Append("<p class='cell-fail'>ERROR: $($_.ToString())</p>")
    }

    Add-HtmlSection -SectionId 'sec-inventory' -Title 'Domain Controller Inventory' -Content $html.ToString() -Status $overallStatus
}

# ============================================================
# SECTION 3 — DCDIAG COMPREHENSIVE
# ============================================================
function Get-DCDiagResults {
    Write-Log "Starting Section 3: DCDiag Comprehensive (/c /e /v)" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    Write-Log "Running dcdiag /c /e /v - this may take several minutes..." -Level INFO

    try {
        $dcdiagOutput = & dcdiag /c /e /v 2>&1
        if (-not $dcdiagOutput) {
            Write-Log "dcdiag returned no output - ensure dcdiag.exe is available" -Level ERROR
            [void]$html.Append("<p class='cell-fail'>dcdiag.exe returned no output. Ensure it is available in PATH.</p>")
            Add-HtmlSection -SectionId 'sec-dcdiag' -Title 'DCDiag Comprehensive' -Content $html.ToString() -Status 'FAIL'
            return
        }

        # Parse pass/fail/warn lines
        $testResults = [System.Collections.Generic.List[pscustomobject]]::new()
        $fullOutputLines = $dcdiagOutput -join "`n"

        $dcdiagOutput | Select-String -Pattern '\.\s+(.*?)\s+(passed|failed)\s+test\s+(.*)' | ForEach-Object {
            $m = $_.Matches[0]
            $entity = $m.Groups[1].Value.Trim()
            $result = $m.Groups[2].Value.Trim()
            $test   = $m.Groups[3].Value.Trim()
            $status = if ($result -eq 'passed') { 'PASS' } else { 'FAIL' }
            Update-Counters $status
            if ($status -eq 'FAIL') { $overall = 'FAIL'; Write-Log "DCDiag FAIL: $entity - Test: $test" -Level ERROR }
            $testResults.Add([pscustomobject]@{ Entity=$entity; Test=$test; Result=$result.ToUpper(); Status=$status })
        }

        # Also look for warnings
        $dcdiagOutput | Select-String -Pattern '(?i)warning[:\s]+(.*)' | ForEach-Object {
            Write-Log "DCDiag WARNING: $($_.Matches[0].Groups[1].Value.Trim())" -Level WARN
        }

        Write-Log "DCDiag completed. Total tests parsed: $($testResults.Count)" -Level INFO

        # Summary table
        $passed = ($testResults | Where-Object { $_.Status -eq 'PASS' }).Count
        $failed = ($testResults | Where-Object { $_.Status -eq 'FAIL' }).Count
        [void]$html.Append("<p><strong>Total Tests: $($testResults.Count) | Passed: $passed | Failed: $failed</strong></p>")

        # Failed tests first, then all
        if ($failed -gt 0) {
            [void]$html.Append("<h3>Failed Tests</h3>")
            [void]$html.Append(New-HtmlTable -Data ($testResults | Where-Object { $_.Status -eq 'FAIL' }) -Headers @('Entity','Test','Result','Status') -Properties @('Entity','Test','Result','Status'))
        }

        [void]$html.Append("<h3>All DCDiag Test Results</h3>")
        [void]$html.Append(New-HtmlTable -Data $testResults -Headers @('Entity','Test','Result','Status') -Properties @('Entity','Test','Result','Status'))

        # Raw output collapsible
        [void]$html.Append(@"
<div class='raw-output'>
  <div class='raw-header' onclick='toggleRaw("dcdiag-raw")'>&#9654; Show/Hide Full DCDiag Raw Output</div>
  <pre id='dcdiag-raw' style='display:none;'>$([System.Web.HttpUtility]::HtmlEncode($fullOutputLines))</pre>
</div>
"@)

    } catch {
        Write-Log "ERROR running DCDiag: $_" -Level ERROR
        $overall = 'FAIL'
        [void]$html.Append("<p class='cell-fail'>ERROR: $($_.ToString())</p>")
    }

    Add-HtmlSection -SectionId 'sec-dcdiag' -Title 'DCDiag Comprehensive (/c /e /v)' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 4 — REPLICATION HEALTH
# ============================================================
function Get-ReplicationHealth {
    Write-Log "Starting Section 4: Replication Health" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    # AD Replication Failures
    [void]$html.Append("<h3>Replication Failures (Get-ADReplicationFailure)</h3>")
    try {
        $failures = Get-ADReplicationFailure -Scope Forest -Target * -ErrorAction Stop
        if ($failures) {
            $overall = 'FAIL'
            $rows = $failures | ForEach-Object {
                Update-Counters 'FAIL'
                Write-Log "Replication FAILURE: $($_.Server) -> $($_.Partner) | Failures: $($_.FailureCount) | Last: $($_.LastFailureTime)" -Level ERROR
                [pscustomobject]@{
                    Server       = $_.Server
                    Partner      = $_.Partner
                    FailureCount = $_.FailureCount
                    LastFailure  = $_.LastFailureTime
                    FirstFailure = $_.FirstFailureTime
                    FailureType  = $_.FailureType
                    Status       = 'FAIL'
                }
            }
            [void]$html.Append(New-HtmlTable -Data $rows -Headers @('Server','Partner','Failure Count','Last Failure','First Failure','Type','Status') -Properties @('Server','Partner','FailureCount','LastFailure','FirstFailure','FailureType','Status'))
        } else {
            Update-Counters 'PASS'
            Write-Log "No replication failures found" -Level SUCCESS
            [void]$html.Append("<p class='cell-pass'>&#10003; No replication failures detected.</p>")
        }
    } catch {
        Write-Log "Could not run Get-ADReplicationFailure: $_" -Level WARN
        [void]$html.Append("<p class='cell-warn'>Could not retrieve replication failures: $_</p>")
    }

    # Partner Metadata & Sync Age
    [void]$html.Append("<h3>Replication Partner Metadata & Last Sync Age</h3>")
    try {
        $partners = Get-ADReplicationPartnerMetadata -Target * -Scope Server -ErrorAction Stop
        $warnH    = $Config.ReplicationWarningHours
        $critH    = $Config.ReplicationCriticalHours
        $now      = Get-Date

        $rows = $partners | ForEach-Object {
            $lastSync  = $_.LastReplicationSuccess
            $ageHours  = if ($lastSync) { [math]::Round(($now - $lastSync).TotalHours, 2) } else { 9999 }
            $st = if ($ageHours -ge $critH) { 'FAIL' } elseif ($ageHours -ge $warnH) { 'WARN' } else { 'PASS' }
            if ($overall -ne 'FAIL') { if ($st -eq 'FAIL') { $overall = 'FAIL' } elseif ($st -eq 'WARN' -and $overall -eq 'PASS') { $overall = 'WARN' } }
            Update-Counters $st
            Write-Log "Replication: $($_.Server) <- $($_.Partner) | LastSync: $lastSync | Age: $ageHours hrs | $st" -Level INFO

            $partnerShort = try { ($_.Partner -split '\.')[0] } catch { $_.Partner }
            [pscustomobject]@{
                Server      = $_.Server
                Partner     = $partnerShort
                Partition   = $_.Partition
                LastSuccess = $lastSync
                AgeHours    = $ageHours
                Consecutive = $_.ConsecutiveReplicationFailures
                LastResult  = $_.LastReplicationResult
                Status      = $st
            }
        }
        [void]$html.Append(New-HtmlTable -Data $rows -Headers @('Server','Partner','Partition','Last Success','Age (hrs)','Consec Failures','Last Result','Status') -Properties @('Server','Partner','Partition','LastSuccess','AgeHours','Consecutive','LastResult','Status'))
    } catch {
        Write-Log "Could not retrieve replication partner metadata: $_" -Level WARN
        [void]$html.Append("<p class='cell-warn'>Could not retrieve partner metadata: $_</p>")
    }

    # Repadmin replsum
    [void]$html.Append("<h3>Repadmin /replsum Summary</h3>")
    try {
        $replsumRaw = & repadmin /replsum 2>&1
        $replsumText = $replsumRaw -join "`n"
        Write-Log "Repadmin /replsum completed" -Level INFO
        [void]$html.Append("<div class='raw-output'><div class='raw-header' onclick='toggleRaw(\"replsum-raw\")'>&#9654; Show/Hide Repadmin /replsum Output</div><pre id='replsum-raw' style='display:none;'>$([System.Web.HttpUtility]::HtmlEncode($replsumText))</pre></div>")
    } catch {
        Write-Log "Could not run repadmin /replsum: $_" -Level WARN
        [void]$html.Append("<p class='cell-warn'>repadmin /replsum failed: $_</p>")
    }

    Add-HtmlSection -SectionId 'sec-replication' -Title 'Replication Health' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 5 — DNS HEALTH (DCDiag + SRV + Cross-DC Comparison)
# ============================================================
function Get-DNSHealth {
    Write-Log "Starting Section 5: DNS Health" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    try {
        $DCs    = Get-ADDomainController -Filter * -ErrorAction Stop | Sort-Object Name
        $Domain = (Get-ADDomain -ErrorAction Stop).DNSRoot

        # ---- DCDiag DNS Test ----
        [void]$html.Append("<h3>DCDiag /test:DNS /e</h3>")
        Write-Log "Running dcdiag /test:DNS /e..." -Level INFO
        try {
            $dnsdiag = & dcdiag /test:DNS /e /v 2>&1
            $dnsText = $dnsdiag -join "`n"

            $dnsResults = $dnsdiag | Select-String -Pattern '\.\s+(.*?)\s+(passed|failed)\s+test\s+(.*)' | ForEach-Object {
                $m = $_.Matches[0]
                $result = $m.Groups[2].Value
                $st = if ($result -eq 'passed') { 'PASS' } else { 'FAIL' }
                Update-Counters $st
                if ($st -eq 'FAIL') { $overall = 'FAIL'; Write-Log "DCDiag DNS FAIL: $($m.Groups[1].Value) - $($m.Groups[3].Value)" -Level ERROR }
                [pscustomobject]@{ Entity=$m.Groups[1].Value.Trim(); Test=$m.Groups[3].Value.Trim(); Result=$result.ToUpper(); Status=$st }
            }
            if ($dnsResults) {
                [void]$html.Append(New-HtmlTable -Data $dnsResults -Headers @('Entity','Test','Result','Status') -Properties @('Entity','Test','Result','Status'))
            }
            [void]$html.Append("<div class='raw-output'><div class='raw-header' onclick='toggleRaw(\"dnsdiag-raw\")'>&#9654; Show/Hide DCDiag DNS Raw Output</div><pre id='dnsdiag-raw' style='display:none;'>$([System.Web.HttpUtility]::HtmlEncode($dnsText))</pre></div>")
        } catch {
            Write-Log "DCDiag DNS test failed: $_" -Level WARN
            [void]$html.Append("<p class='cell-warn'>DCDiag DNS test failed: $_</p>")
        }

        # ---- SRV Record Verification per DC ----
        [void]$html.Append("<h3>SRV Record Verification (queried against each DC's DNS)</h3>")

        $srvRecords = @(
            "_ldap._tcp.$Domain"
            "_ldap._tcp.dc._msdcs.$Domain"
            "_kerberos._tcp.$Domain"
            "_kerberos._tcp.dc._msdcs.$Domain"
            "_kpasswd._tcp.$Domain"
            "_ldap._tcp.pdc._msdcs.$Domain"
            "_ldap._tcp.gc._msdcs.$Domain"
            "_gc._tcp.$Domain"
            "_kerberos._udp.$Domain"
        )

        $srvTable = [System.Collections.Generic.List[pscustomobject]]::new()
        foreach ($dc in $DCs) {
            $dcIP = $dc.IPv4Address
            if (-not $dcIP) { Write-Log "No IPv4 for $($dc.Name), skipping DNS SRV query" -Level WARN; continue }
            foreach ($srv in $srvRecords) {
                try {
                    $result = Resolve-DnsName -Name $srv -Type SRV -Server $dcIP -ErrorAction Stop
                    $targets = ($result | Where-Object { $_.Type -eq 'SRV' } | ForEach-Object { $_.NameTarget }) -join ', '
                    $st = if ($targets) { 'PASS' } else { 'WARN' }
                    Update-Counters $st
                    $srvTable.Add([pscustomobject]@{ DC=$dc.Name; Record=$srv; Resolved='Yes'; Targets=$targets; Status=$st })
                    Write-Log "SRV $srv via $($dc.Name): RESOLVED -> $targets" -Level DEBUG
                } catch {
                    Update-Counters 'FAIL'
                    if ($overall -eq 'PASS') { $overall = 'WARN' }
                    $srvTable.Add([pscustomobject]@{ DC=$dc.Name; Record=$srv; Resolved='NO'; Targets='FAILED'; Status='FAIL' })
                    Write-Log "SRV MISSING: $srv via $($dc.Name): $($_.Exception.Message)" -Level WARN
                }
            }
        }
        [void]$html.Append(New-HtmlTable -Data $srvTable -Headers @('DC','SRV Record','Resolved','Targets','Status') -Properties @('DC','Record','Resolved','Targets','Status'))

        # ---- A Record Verification per DC ----
        [void]$html.Append("<h3>A Record Verification (each DC resolves itself + all peers)</h3>")
        $aTable = [System.Collections.Generic.List[pscustomobject]]::new()
        foreach ($queryDC in $DCs) {
            $qIP = $queryDC.IPv4Address
            if (-not $qIP) { continue }
            foreach ($targetDC in $DCs) {
                $hostname = $targetDC.HostName
                try {
                    $result    = Resolve-DnsName -Name $hostname -Type A -Server $qIP -ErrorAction Stop
                    $resolved  = ($result | Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress) -join ', '
                    $expected  = $targetDC.IPv4Address
                    $match     = if ($resolved -like "*$expected*") { 'Yes' } else { 'MISMATCH' }
                    $st        = if ($match -eq 'Yes') { 'PASS' } else { 'WARN' }
                    if ($st -eq 'WARN' -and $overall -eq 'PASS') { $overall = 'WARN' }
                    Update-Counters $st
                    $aTable.Add([pscustomobject]@{ QueryDC=$queryDC.Name; TargetHost=$hostname; Resolved=$resolved; Expected=$expected; Match=$match; Status=$st })
                    Write-Log "A Record: $hostname via $($queryDC.Name) -> $resolved (expected $expected) [$match]" -Level DEBUG
                } catch {
                    Update-Counters 'FAIL'
                    if ($overall -ne 'FAIL') { $overall = 'WARN' }
                    $aTable.Add([pscustomobject]@{ QueryDC=$queryDC.Name; TargetHost=$hostname; Resolved='FAILED'; Expected=$targetDC.IPv4Address; Match='NO'; Status='FAIL' })
                    Write-Log "A Record FAIL: $hostname via $($queryDC.Name): $($_.Exception.Message)" -Level WARN
                }
            }
        }
        [void]$html.Append(New-HtmlTable -Data $aTable -Headers @('Query DC','Target Host','Resolved IP','Expected IP','Match','Status') -Properties @('QueryDC','TargetHost','Resolved','Expected','Match','Status'))

        # ---- PTR Record Verification ----
        [void]$html.Append("<h3>PTR (Reverse DNS) Verification</h3>")
        $ptrTable = [System.Collections.Generic.List[pscustomobject]]::new()
        foreach ($queryDC in $DCs) {
            $qIP = $queryDC.IPv4Address
            if (-not $qIP) { continue }
            foreach ($targetDC in $DCs) {
                $targetIP = $targetDC.IPv4Address
                if (-not $targetIP) { continue }
                try {
                    $result    = Resolve-DnsName -Name $targetIP -Type PTR -Server $qIP -ErrorAction Stop
                    $ptrName   = ($result | Where-Object { $_.Type -eq 'PTR' } | Select-Object -ExpandProperty NameHost) -join ', '
                    $match     = if ($ptrName -like "*$($targetDC.HostName.Split('.')[0])*") { 'Yes' } else { 'MISMATCH' }
                    $st        = if ($match -eq 'Yes') { 'PASS' } else { 'WARN' }
                    Update-Counters $st
                    $ptrTable.Add([pscustomobject]@{ QueryDC=$queryDC.Name; TargetIP=$targetIP; PTRResult=$ptrName; Expected=$targetDC.HostName; Match=$match; Status=$st })
                } catch {
                    Update-Counters 'WARN'
                    $ptrTable.Add([pscustomobject]@{ QueryDC=$queryDC.Name; TargetIP=$targetIP; PTRResult='FAILED'; Expected=$targetDC.HostName; Match='NO PTR'; Status='WARN' })
                    Write-Log "PTR WARN: $targetIP via $($queryDC.Name): $($_.Exception.Message)" -Level WARN
                }
            }
        }
        [void]$html.Append(New-HtmlTable -Data $ptrTable -Headers @('Query DC','Target IP','PTR Result','Expected Host','Match','Status') -Properties @('QueryDC','TargetIP','PTRResult','Expected','Match','Status'))

        # ---- Cross-DC DNS Consistency (A records compared between DCs) ----
        [void]$html.Append("<h3>Cross-DC DNS Consistency Check (A Record Comparison)</h3>")
        [void]$html.Append("<p>Compares A record results for each DC hostname across all DNS servers. Inconsistencies indicate zone replication issues.</p>")
        $consistencyTable = [System.Collections.Generic.List[pscustomobject]]::new()
        foreach ($targetDC in $DCs) {
            $hostname  = $targetDC.HostName
            $resultMap = @{}
            foreach ($queryDC in $DCs) {
                $qIP = $queryDC.IPv4Address
                if (-not $qIP) { continue }
                try {
                    $r = Resolve-DnsName -Name $hostname -Type A -Server $qIP -ErrorAction Stop
                    $resultMap[$queryDC.Name] = ($r | Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress | Sort-Object) -join ', '
                } catch {
                    $resultMap[$queryDC.Name] = "ERROR"
                }
            }
            $uniqueResults = $resultMap.Values | Sort-Object -Unique
            $consistent = ($uniqueResults.Count -le 1)
            $st = if ($consistent) { 'PASS' } else { 'FAIL' }
            Update-Counters $st
            if ($st -eq 'FAIL') { $overall = 'FAIL'; Write-Log "DNS INCONSISTENCY: $hostname resolves differently across DCs" -Level ERROR }
            $row = [pscustomobject]@{ Hostname=$hostname; Consistent=$(if ($consistent) {'Yes'} else {'INCONSISTENT'}); Status=$st }
            foreach ($dcName in $resultMap.Keys | Sort-Object) {
                $row | Add-Member -NotePropertyName "Via_$dcName" -NotePropertyValue $resultMap[$dcName] -Force
            }
            $consistencyTable.Add($row)
        }
        # Build dynamic headers
        $dynHeaders = @('Hostname','Consistent','Status') + ($DCs | ForEach-Object { "Via_$($_.Name)" })
        $dynProps   = @('Hostname','Consistent','Status') + ($DCs | ForEach-Object { "Via_$($_.Name)" })
        [void]$html.Append(New-HtmlTable -Data $consistencyTable -Headers $dynHeaders -Properties $dynProps)

        # ---- Stale DNS Records ----
        [void]$html.Append("<h3>Stale DNS Records (older than $($Config.StaleRecordDays) days)</h3>")
        try {
            $staleRows = [System.Collections.Generic.List[pscustomobject]]::new()
            $staleDate = (Get-Date).AddDays(-$Config.StaleRecordDays)
            foreach ($dc in $DCs) {
                $zones = Get-DnsServerZone -ComputerName $dc.Name -ErrorAction SilentlyContinue
                foreach ($zone in ($zones | Where-Object { $_.ZoneType -in 'Primary','Forwarder' -and -not $_.IsAutoCreated })) {
                    $records = Get-DnsServerResourceRecord -ZoneName $zone.ZoneName -ComputerName $dc.Name -ErrorAction SilentlyContinue
                    foreach ($rec in $records) {
                        if ($rec.TimeToLive -and $rec.Timestamp -and $rec.Timestamp -lt $staleDate -and $rec.Timestamp -ne [datetime]::MinValue) {
                            $staleRows.Add([pscustomobject]@{ DC=$dc.Name; Zone=$zone.ZoneName; Record=$rec.HostName; Type=$rec.RecordType; Timestamp=$rec.Timestamp; DaysOld=[math]::Round(((Get-Date) - $rec.Timestamp).TotalDays) })
                        }
                    }
                }
            }
            if ($staleRows.Count -gt 0) {
                if ($overall -eq 'PASS') { $overall = 'WARN' }
                Write-Log "Found $($staleRows.Count) stale DNS records" -Level WARN
                [void]$html.Append("<p class='cell-warn'>Found $($staleRows.Count) stale record(s). Review and clean up.</p>")
                [void]$html.Append(New-HtmlTable -Data $staleRows -Headers @('DC','Zone','Record','Type','Timestamp','Days Old') -Properties @('DC','Zone','Record','Type','Timestamp','DaysOld'))
            } else {
                Write-Log "No stale DNS records found" -Level SUCCESS
                [void]$html.Append("<p class='cell-pass'>&#10003; No stale DNS records found.</p>")
            }
        } catch {
            Write-Log "Could not check stale DNS records: $_" -Level WARN
            [void]$html.Append("<p class='cell-warn'>Could not check stale records: $_</p>")
        }

        # ---- DNS Scavenging Configuration ----
        [void]$html.Append("<h3>DNS Scavenging Configuration</h3>")
        $scavRows = [System.Collections.Generic.List[pscustomobject]]::new()
        foreach ($dc in $DCs) {
            try {
                $scav = Get-DnsServerScavenging -ComputerName $dc.Name -ErrorAction Stop
                $st = if ($scav.ScavengingState) { 'PASS' } else { 'WARN' }
                Update-Counters $st
                $scavRows.Add([pscustomobject]@{
                    DC=$dc.Name; Enabled=$(if ($scav.ScavengingState) {'Yes'} else {'No'})
                    NoRefreshInterval=$scav.NoRefreshInterval; RefreshInterval=$scav.RefreshInterval
                    LastScavengeTime=$scav.LastScavengeTime; Status=$st
                })
            } catch {
                $scavRows.Add([pscustomobject]@{ DC=$dc.Name; Enabled='ERROR'; NoRefreshInterval='N/A'; RefreshInterval='N/A'; LastScavengeTime='N/A'; Status='WARN' })
            }
        }
        [void]$html.Append(New-HtmlTable -Data $scavRows -Headers @('DC','Scavenging Enabled','No-Refresh Interval','Refresh Interval','Last Scavenge','Status') -Properties @('DC','Enabled','NoRefreshInterval','RefreshInterval','LastScavengeTime','Status'))

    } catch {
        Write-Log "DNS Health check error: $_" -Level ERROR
        $overall = 'FAIL'
        [void]$html.Append("<p class='cell-fail'>ERROR: $($_.ToString())</p>")
    }

    Add-HtmlSection -SectionId 'sec-dns' -Title 'DNS Health & Record Verification' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 6 — CRITICAL SERVICES
# ============================================================
function Get-ServiceHealth {
    Write-Log "Starting Section 6: Critical Services" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    $criticalServices = @(
        @{ Name='NTDS';          DisplayName='Active Directory Domain Services' }
        @{ Name='DNS';           DisplayName='DNS Server' }
        @{ Name='KDC';           DisplayName='Kerberos Key Distribution Center' }
        @{ Name='Netlogon';      DisplayName='Net Logon' }
        @{ Name='DFSR';          DisplayName='DFS Replication' }
        @{ Name='W32Time';       DisplayName='Windows Time' }
        @{ Name='ADWS';          DisplayName='Active Directory Web Services' }
        @{ Name='IsmServ';       DisplayName='Intersite Messaging' }
        @{ Name='RpcSs';         DisplayName='Remote Procedure Call (RPC)' }
        @{ Name='LanmanServer';  DisplayName='Server' }
        @{ Name='LanmanWorkstation'; DisplayName='Workstation' }
    )

    $DCs = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue | Sort-Object Name
    $allRows = [System.Collections.Generic.List[pscustomobject]]::new()

    foreach ($dc in $DCs) {
        $dcName = $dc.Name
        $winrmOK = Test-WinRM -ComputerName $dcName

        if (-not $winrmOK) {
            Write-Log "WinRM not available on $dcName - cannot check services remotely" -Level WARN
            $allRows.Add([pscustomobject]@{ DC=$dcName; Service='ALL'; Status='WARN'; State='WinRM Unavailable'; StartType='N/A' })
            continue
        }

        foreach ($svc in $criticalServices) {
            try {
                $s = Get-Service -Name $svc.Name -ComputerName $dcName -ErrorAction Stop
                $st = if ($s.Status -eq 'Running') { 'PASS' } else { 'FAIL' }
                Update-Counters $st
                if ($st -eq 'FAIL') { $overall = 'FAIL'; Write-Log "SERVICE FAIL: $($svc.Name) on $dcName is $($s.Status)" -Level ERROR }
                $allRows.Add([pscustomobject]@{ DC=$dcName; Service=$svc.DisplayName; Status=$st; State=$s.Status.ToString(); StartType=$s.StartType.ToString() })
            } catch {
                Update-Counters 'WARN'
                $allRows.Add([pscustomobject]@{ DC=$dcName; Service=$svc.DisplayName; Status='WARN'; State='Not Found / Error'; StartType='N/A' })
                Write-Log "Could not check $($svc.Name) on $dcName : $_" -Level WARN
            }
        }
    }

    [void]$html.Append(New-HtmlTable -Data $allRows -Headers @('DC','Service','State','Start Type','Status') -Properties @('DC','Service','State','StartType','Status'))
    Add-HtmlSection -SectionId 'sec-services' -Title 'Critical Services' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 7 — SYSVOL & NETLOGON SHARES / DFSR
# ============================================================
function Get-SysvolHealth {
    Write-Log "Starting Section 7: SYSVOL & NETLOGON / DFSR" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    $DCs = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue | Sort-Object Name
    $shareRows = [System.Collections.Generic.List[pscustomobject]]::new()

    # Share availability
    [void]$html.Append("<h3>SYSVOL & NETLOGON Share Availability</h3>")
    foreach ($dc in $DCs) {
        foreach ($share in @('SYSVOL','NETLOGON')) {
            $unc = "\\$($dc.HostName)\$share"
            try {
                $test = Test-Path -Path $unc -ErrorAction Stop
                $st   = if ($test) { 'PASS' } else { 'FAIL' }
                Update-Counters $st
                if ($st -eq 'FAIL') { $overall = 'FAIL'; Write-Log "SHARE FAIL: $unc not accessible" -Level ERROR }
                else { Write-Log "Share OK: $unc" -Level SUCCESS }
                $shareRows.Add([pscustomobject]@{ DC=$dc.Name; Share=$share; UNC=$unc; Accessible=$(if ($test) {'Yes'} else {'No'}); Status=$st })
            } catch {
                Update-Counters 'FAIL'
                $overall = 'FAIL'
                $shareRows.Add([pscustomobject]@{ DC=$dc.Name; Share=$share; UNC=$unc; Accessible='ERROR'; Status='FAIL' })
                Write-Log "SHARE ERROR: $unc - $_" -Level ERROR
            }
        }
    }
    [void]$html.Append(New-HtmlTable -Data $shareRows -Headers @('DC','Share','UNC Path','Accessible','Status') -Properties @('DC','Share','UNC','Accessible','Status'))

    # DFSR State
    [void]$html.Append("<h3>DFSR Replication State</h3>")
    $dfsrRows = [System.Collections.Generic.List[pscustomobject]]::new()
    foreach ($dc in $DCs) {
        try {
            $winrmOK = Test-WinRM -ComputerName $dc.Name
            if (-not $winrmOK) {
                $dfsrRows.Add([pscustomobject]@{ DC=$dc.Name; Group='N/A'; Folder='N/A'; State='WinRM Unavailable'; Backlog='N/A'; Status='WARN' })
                continue
            }
            $dfsrState = Invoke-Command -ComputerName $dc.Name -ScriptBlock {
                try {
                    $groups = Get-DfsReplicationGroup -ErrorAction SilentlyContinue
                    if (-not $groups) { return @([pscustomobject]@{ Group='N/A'; Folder='N/A'; State='No DFSR Groups'; Backlog='N/A' }) }
                    foreach ($grp in $groups) {
                        $folders = Get-DfsReplicatedFolder -GroupName $grp.GroupName -ErrorAction SilentlyContinue
                        foreach ($folder in $folders) {
                            $membership = Get-DfsrMembership -GroupName $grp.GroupName -FolderName $folder.FolderName -ComputerName $env:COMPUTERNAME -ErrorAction SilentlyContinue
                            [pscustomobject]@{
                                Group     = $grp.GroupName
                                Folder    = $folder.FolderName
                                State     = if ($membership) { $membership.State } else { 'Unknown' }
                                Backlog   = 'N/A'
                            }
                        }
                    }
                } catch { @([pscustomobject]@{ Group='ERROR'; Folder='ERROR'; State=$_.Exception.Message; Backlog='N/A' }) }
            } -ErrorAction SilentlyContinue

            foreach ($s in $dfsrState) {
                $st = if ($s.State -match '(?i)normal|synchronized') { 'PASS' } elseif ($s.State -match '(?i)error|fail') { 'FAIL' } else { 'WARN' }
                Update-Counters $st
                $dfsrRows.Add([pscustomobject]@{ DC=$dc.Name; Group=$s.Group; Folder=$s.Folder; State=$s.State; Backlog=$s.Backlog; Status=$st })
                Write-Log "DFSR $($dc.Name): Group=$($s.Group) Folder=$($s.Folder) State=$($s.State)" -Level INFO
            }
        } catch {
            $dfsrRows.Add([pscustomobject]@{ DC=$dc.Name; Group='ERROR'; Folder='N/A'; State=$_.Exception.Message; Backlog='N/A'; Status='WARN' })
            Write-Log "DFSR check error on $($dc.Name): $_" -Level WARN
        }
    }
    [void]$html.Append(New-HtmlTable -Data $dfsrRows -Headers @('DC','Replication Group','Folder','State','Backlog','Status') -Properties @('DC','Group','Folder','State','Backlog','Status'))

    Add-HtmlSection -SectionId 'sec-sysvol' -Title 'SYSVOL, NETLOGON & DFSR' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 8 — TIME SYNC
# ============================================================
function Get-TimeSyncHealth {
    Write-Log "Starting Section 8: Time Synchronization" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    $DCs = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue | Sort-Object Name
    $rows = [System.Collections.Generic.List[pscustomobject]]::new()

    foreach ($dc in $DCs) {
        Write-Log "Checking time sync on $($dc.Name)..." -Level INFO
        $winrmOK = Test-WinRM -ComputerName $dc.Name
        if (-not $winrmOK) {
            $rows.Add([pscustomobject]@{ DC=$dc.Name; Source='N/A'; LastSync='N/A'; OffsetSec='N/A'; Stratum='N/A'; Status='WARN' })
            Write-Log "WinRM unavailable on $($dc.Name) for time check" -Level WARN
            continue
        }

        try {
            $timeInfo = Invoke-Command -ComputerName $dc.Name -ScriptBlock {
                $raw = & w32tm /query /status 2>&1
                $result = @{ Source='Unknown'; LastSync='Unknown'; Offset='0'; Stratum='0'; Raw=$raw -join "`n" }
                foreach ($line in $raw) {
                    if ($line -match '^Source:\s+(.+)$')         { $result.Source   = $Matches[1].Trim() }
                    if ($line -match '^Last Successful.*:\s+(.+)$') { $result.LastSync = $Matches[1].Trim() }
                    if ($line -match '^Last Sync Error Time:\s+(.+)$') { $result.LastSyncErr = $Matches[1].Trim() }
                    if ($line -match '^Stratum:\s+(\d+)')          { $result.Stratum  = $Matches[1] }
                    if ($line -match '(?i)offset.*?([+-]?\d+\.?\d*)\s*s') { $result.Offset = $Matches[1] }
                }
                $result
            } -ErrorAction Stop

            $offsetSec = [math]::Abs([double]$timeInfo.Offset)
            $st = if ($offsetSec -ge $Config.TimeSyncCriticalSec)  { 'FAIL' }
                  elseif ($offsetSec -ge $Config.TimeSyncWarningSec) { 'WARN' }
                  else { 'PASS' }
            Update-Counters $st
            if ($st -ne 'PASS') { if ($overall -eq 'PASS') { $overall = $st }; Write-Log "TIME $st: $($dc.Name) offset=${offsetSec}s source=$($timeInfo.Source)" -Level WARN }
            else { Write-Log "Time OK: $($dc.Name) offset=${offsetSec}s source=$($timeInfo.Source)" -Level SUCCESS }

            $rows.Add([pscustomobject]@{ DC=$dc.Name; Source=$timeInfo.Source; LastSync=$timeInfo.LastSync; OffsetSec=$offsetSec; Stratum=$timeInfo.Stratum; Status=$st })
        } catch {
            $rows.Add([pscustomobject]@{ DC=$dc.Name; Source='ERROR'; LastSync='ERROR'; OffsetSec='N/A'; Stratum='N/A'; Status='WARN' })
            Write-Log "Time check error on $($dc.Name): $_" -Level WARN
        }
    }

    [void]$html.Append("<p>Warning threshold: $($Config.TimeSyncWarningSec)s | Critical threshold: $($Config.TimeSyncCriticalSec)s</p>")
    [void]$html.Append(New-HtmlTable -Data $rows -Headers @('DC','Time Source','Last Sync','Offset (sec)','Stratum','Status') -Properties @('DC','Source','LastSync','OffsetSec','Stratum','Status'))
    Add-HtmlSection -SectionId 'sec-timesync' -Title 'Time Synchronization' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 9 — EVENT LOG SCAN
# ============================================================
function Get-EventLogHealth {
    Write-Log "Starting Section 9: Event Log Scan (last $($Config.EventLogHoursBack) hours)" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    # Known-bad Event IDs
    $criticalEventIDs = @{
        'Directory Service' = @{
            1864 = 'Replication: DC has not replicated in too long'
            1311 = 'Replication: KCC unable to form spanning tree'
            2042 = 'Replication: Too long since last replication (tombstone)'
            1203 = 'Replication: Policy failure'
            1000 = 'AD general error'
            1084 = 'Schema mismatch'
        }
        'DFS Replication' = @{
            2104 = 'DFSR: Service stopped replication due to error'
            2213 = 'DFSR: Service paused (journal wrap / dirty shutdown)'
            5004 = 'DFSR: Error'
            4012 = 'DFSR: Long time since replication - journal wrap warning'
        }
        'System' = @{
            6008 = 'Unexpected shutdown'
            7045 = 'New service installed'
            7034 = 'Service crashed unexpectedly'
            7036 = 'Service state change (used for stopped services)'
        }
    }

    $DCs      = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue | Sort-Object Name
    $cutoff   = (Get-Date).AddHours(-$Config.EventLogHoursBack)
    $logs     = @('Directory Service', 'DFS Replication', 'System', 'DNS Server')

    foreach ($dc in $DCs) {
        $winrmOK = Test-WinRM -ComputerName $dc.Name
        if (-not $winrmOK) {
            Write-Log "WinRM unavailable on $($dc.Name) for event log scan" -Level WARN
            [void]$html.Append("<p class='cell-warn'>WinRM unavailable on $($dc.Name) - event logs not scanned.</p>")
            continue
        }

        [void]$html.Append("<h3>Event Logs: $($dc.Name)</h3>")
        $dcRows = [System.Collections.Generic.List[pscustomobject]]::new()

        foreach ($log in $logs) {
            try {
                $events = Get-EventLog -LogName $log -ComputerName $dc.Name -EntryType Error,Warning -After $cutoff -ErrorAction Stop | Sort-Object TimeGenerated -Descending

                $summary = $events | Group-Object EventID | Select-Object -First 20 | ForEach-Object {
                    $eid     = $_.Name
                    $sample  = $_.Group[0]
                    $knownDesc = ''
                    foreach ($logKey in $criticalEventIDs.Keys) {
                        if ($criticalEventIDs[$logKey].ContainsKey([int]$eid)) {
                            $knownDesc = $criticalEventIDs[$logKey][[int]$eid]
                        }
                    }
                    $isCritical = ($criticalEventIDs.Values | ForEach-Object { $_.Keys }) -contains [int]$eid
                    $st = if ($isCritical -and $sample.EntryType -eq 'Error') { 'FAIL' } elseif ($isCritical) { 'WARN' } elseif ($sample.EntryType -eq 'Error') { 'WARN' } else { 'PASS' }
                    Update-Counters $st
                    if ($st -eq 'FAIL') { $overall = 'FAIL'; Write-Log "EVENT FAIL: $($dc.Name) [$log] EventID=$eid Count=$($_.Count) - $($sample.Message.Substring(0,[Math]::Min(100,$sample.Message.Length)))" -Level ERROR }
                    [pscustomobject]@{
                        Log         = $log
                        EventID     = $eid
                        Count       = $_.Count
                        Level       = $sample.EntryType.ToString()
                        Source      = $sample.Source
                        Description = if ($knownDesc) { $knownDesc } else { $sample.Message.Substring(0,[Math]::Min(80,$sample.Message.Length)) + '...' }
                        LastOccur   = $sample.TimeGenerated
                        Status      = $st
                        KnownIssue  = if ($knownDesc) { 'YES' } else { 'No' }
                    }
                }
                if ($summary) { $dcRows.AddRange($summary) }
                Write-Log "$($dc.Name) [$log]: $($events.Count) errors/warnings in last $($Config.EventLogHoursBack) hrs" -Level INFO
            } catch {
                Write-Log "Could not read $log on $($dc.Name): $_" -Level WARN
                $dcRows.Add([pscustomobject]@{ Log=$log; EventID='N/A'; Count='N/A'; Level='WARN'; Source='N/A'; Description="Could not read log: $_"; LastOccur='N/A'; Status='WARN'; KnownIssue='No' })
            }
        }

        if ($dcRows.Count -gt 0) {
            [void]$html.Append(New-HtmlTable -Data $dcRows -Headers @('Log','Event ID','Count','Level','Source','Description','Last Occurrence','Status','Known Issue') -Properties @('Log','EventID','Count','Level','Source','Description','LastOccur','Status','KnownIssue'))
        } else {
            [void]$html.Append("<p class='cell-pass'>&#10003; No errors or warnings found in the last $($Config.EventLogHoursBack) hours on $($dc.Name).</p>")
        }
    }

    Add-HtmlSection -SectionId 'sec-events' -Title "Event Log Scan (Last $($Config.EventLogHoursBack) Hours)" -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 10 — DISK SPACE & NTDS DATABASE
# ============================================================
function Get-DiskHealth {
    Write-Log "Starting Section 10: Disk Space & NTDS Database" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    $DCs  = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue | Sort-Object Name
    $rows = [System.Collections.Generic.List[pscustomobject]]::new()
    $ntdsRows = [System.Collections.Generic.List[pscustomobject]]::new()

    foreach ($dc in $DCs) {
        $winrmOK = Test-WinRM -ComputerName $dc.Name
        if (-not $winrmOK) {
            Write-Log "WinRM unavailable on $($dc.Name) for disk check" -Level WARN
            $rows.Add([pscustomobject]@{ DC=$dc.Name; Drive='N/A'; TotalGB='N/A'; FreeGB='N/A'; FreePct='N/A'; Status='WARN' })
            continue
        }

        try {
            $disks = Get-CimInstance -ClassName Win32_LogicalDisk -ComputerName $dc.Name -Filter "DriveType=3" -ErrorAction Stop
            foreach ($disk in $disks) {
                $totalGB = [math]::Round($disk.Size / 1GB, 2)
                $freeGB  = [math]::Round($disk.FreeSpace / 1GB, 2)
                $freePct = if ($disk.Size -gt 0) { [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1) } else { 0 }
                $st = if ($freePct -le $Config.DiskCriticalPercent) { 'FAIL' } elseif ($freePct -le $Config.DiskWarningPercent) { 'WARN' } else { 'PASS' }
                Update-Counters $st
                if ($st -ne 'PASS') { Write-Log "DISK $st: $($dc.Name) $($disk.DeviceID) $freeGB GB free ($freePct%)" -Level WARN }
                $rows.Add([pscustomobject]@{ DC=$dc.Name; Drive=$disk.DeviceID; TotalGB=$totalGB; FreeGB=$freeGB; FreePct="$freePct%"; Status=$st })
            }

            # NTDS.dit location and size
            $ntdsInfo = Invoke-Command -ComputerName $dc.Name -ScriptBlock {
                try {
                    $path = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction Stop).'DSA Database File'
                    if (Test-Path $path) {
                        $f = Get-Item $path
                        [pscustomobject]@{ Path=$path; SizeMB=[math]::Round($f.Length/1MB,2); LastWrite=$f.LastWriteTime }
                    } else {
                        [pscustomobject]@{ Path=$path; SizeMB='Not Found'; LastWrite='N/A' }
                    }
                } catch { [pscustomobject]@{ Path='Error'; SizeMB='Error'; LastWrite='Error' } }
            } -ErrorAction SilentlyContinue
            if ($ntdsInfo) {
                $ntdsRows.Add([pscustomobject]@{ DC=$dc.Name; Path=$ntdsInfo.Path; SizeMB=$ntdsInfo.SizeMB; LastWrite=$ntdsInfo.LastWrite })
                Write-Log "NTDS on $($dc.Name): $($ntdsInfo.Path) - $($ntdsInfo.SizeMB) MB" -Level INFO
            }
        } catch {
            $rows.Add([pscustomobject]@{ DC=$dc.Name; Drive='ERROR'; TotalGB='N/A'; FreeGB='N/A'; FreePct='N/A'; Status='WARN' })
            Write-Log "Disk check error on $($dc.Name): $_" -Level WARN
        }
    }

    [void]$html.Append("<p>Warning: &lt;$($Config.DiskWarningPercent)% free | Critical: &lt;$($Config.DiskCriticalPercent)% free</p>")
    [void]$html.Append(New-HtmlTable -Data $rows -Headers @('DC','Drive','Total (GB)','Free (GB)','Free %','Status') -Properties @('DC','Drive','TotalGB','FreeGB','FreePct','Status'))
    [void]$html.Append("<h3>NTDS Database (ntds.dit)</h3>")
    [void]$html.Append(New-HtmlTable -Data $ntdsRows -Headers @('DC','Database Path','Size (MB)','Last Modified') -Properties @('DC','Path','SizeMB','LastWrite'))

    Add-HtmlSection -SectionId 'sec-disk' -Title 'Disk Space & NTDS Database' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 11 — BACKUP STATUS
# ============================================================
function Get-BackupStatus {
    Write-Log "Starting Section 11: Backup Status" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    $DCs  = Get-ADDomainController -Filter * -ErrorAction SilentlyContinue | Sort-Object Name
    $rows = [System.Collections.Generic.List[pscustomobject]]::new()

    foreach ($dc in $DCs) {
        $winrmOK = Test-WinRM -ComputerName $dc.Name
        if (-not $winrmOK) {
            $rows.Add([pscustomobject]@{ DC=$dc.Name; LastBackup='WinRM Unavailable'; DaysAgo='N/A'; Method='N/A'; Status='WARN' })
            continue
        }

        try {
            $backupInfo = Invoke-Command -ComputerName $dc.Name -ScriptBlock {
                $result = @{ LastBackup=$null; Method='Unknown' }

                # Try wbadmin
                $wbOutput = & wbadmin get versions 2>&1
                if ($wbOutput) {
                    $dateLines = $wbOutput | Select-String -Pattern 'Backup time:\s+(.+)'
                    if ($dateLines) {
                        $lastDate = $dateLines | ForEach-Object { [datetime]$_.Matches[0].Groups[1].Value } | Sort-Object -Descending | Select-Object -First 1
                        $result.LastBackup = $lastDate
                        $result.Method     = 'Windows Server Backup'
                    }
                }

                # Try event log (EventID 4 in Microsoft-Windows-Backup or 518 in Application)
                if (-not $result.LastBackup) {
                    $evt = Get-EventLog -LogName Application -Source 'Microsoft-Windows-Backup' -EntryType Information -Newest 10 -ErrorAction SilentlyContinue |
                        Where-Object { $_.EventID -in @(4,1) } | Select-Object -First 1
                    if ($evt) { $result.LastBackup = $evt.TimeGenerated; $result.Method = 'Event Log (Backup)' }
                }

                # Check AD attribute - last backup in NTDS parameters
                if (-not $result.LastBackup) {
                    $lastBackupEvt = Get-EventLog -LogName 'Directory Service' -EntryType Information -Newest 50 -ErrorAction SilentlyContinue |
                        Where-Object { $_.EventID -eq 2089 } | Select-Object -First 1
                    if ($lastBackupEvt) { $result.LastBackup = $lastBackupEvt.TimeGenerated; $result.Method = 'Event 2089 (AD DS Backup)' }
                }

                $result
            } -ErrorAction SilentlyContinue

            if ($backupInfo -and $backupInfo.LastBackup) {
                $daysAgo = [math]::Round(((Get-Date) - $backupInfo.LastBackup).TotalDays, 1)
                $st = if ($daysAgo -ge $Config.BackupCriticalDays) { 'FAIL' } elseif ($daysAgo -ge $Config.BackupWarningDays) { 'WARN' } else { 'PASS' }
                Update-Counters $st
                if ($st -ne 'PASS') { Write-Log "BACKUP $st: $($dc.Name) last backup $daysAgo days ago" -Level WARN }
                $rows.Add([pscustomobject]@{ DC=$dc.Name; LastBackup=$backupInfo.LastBackup; DaysAgo=$daysAgo; Method=$backupInfo.Method; Status=$st })
            } else {
                Update-Counters 'WARN'
                $rows.Add([pscustomobject]@{ DC=$dc.Name; LastBackup='Not Detected'; DaysAgo='Unknown'; Method='None found'; Status='WARN' })
                Write-Log "BACKUP WARN: Could not determine last backup for $($dc.Name)" -Level WARN
            }
        } catch {
            $rows.Add([pscustomobject]@{ DC=$dc.Name; LastBackup='ERROR'; DaysAgo='N/A'; Method='N/A'; Status='WARN' })
            Write-Log "Backup check error on $($dc.Name): $_" -Level WARN
        }
    }

    [void]$html.Append("<p>Warning threshold: $($Config.BackupWarningDays) days | Critical threshold: $($Config.BackupCriticalDays) days</p>")
    [void]$html.Append("<p class='cell-warn'>Note: Backup detection relies on Windows Server Backup (wbadmin) or event log entries. Third-party backup agents (e.g. Veeam, Backup Exec) may not be detected. Verify manually if 'Not Detected'.</p>")
    [void]$html.Append(New-HtmlTable -Data $rows -Headers @('DC','Last Backup','Days Ago','Method','Status') -Properties @('DC','LastBackup','DaysAgo','Method','Status'))
    Add-HtmlSection -SectionId 'sec-backup' -Title 'Backup Status' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 12 — TRUSTS
# ============================================================
function Get-TrustHealth {
    Write-Log "Starting Section 12: Trust Health" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    try {
        $trusts = Get-ADTrust -Filter * -Properties * -ErrorAction Stop
        if (-not $trusts) {
            Write-Log "No AD Trusts found" -Level INFO
            [void]$html.Append("<p class='cell-pass'>&#10003; No AD Trusts configured.</p>")
        } else {
            $rows = foreach ($trust in $trusts) {
                $trustType = switch ($trust.TrustType) {
                    1 { 'Windows NT (Downlevel)' }
                    2 { 'Active Directory (Uplevel)' }
                    3 { 'Kerberos (MIT/Non-Windows)' }
                    4 { 'DCE' }
                    default { "Type $($trust.TrustType)" }
                }
                $direction = switch ($trust.Direction) {
                    0 { 'Disabled' }
                    1 { 'Inbound' }
                    2 { 'Outbound' }
                    3 { 'Bidirectional' }
                    default { $trust.Direction }
                }
                Write-Log "Trust: $($trust.Name) | Direction: $direction | Type: $trustType | SIDFiltering: $($trust.SIDFilteringQuarantined)" -Level INFO
                [pscustomobject]@{
                    TrustName       = $trust.Name
                    Direction       = $direction
                    Type            = $trustType
                    Transitive      = $trust.IsTransitive
                    SIDFiltering    = $trust.SIDFilteringQuarantined
                    SelectiveAuth   = $trust.SelectiveAuthentication
                    Created         = $trust.Created
                    Modified        = $trust.Modified
                    Status          = 'INFO'
                }
            }
            [void]$html.Append(New-HtmlTable -Data $rows -Headers @('Trust Name','Direction','Type','Transitive','SID Filtering','Selective Auth','Created','Modified','Status') -Properties @('TrustName','Direction','Type','Transitive','SIDFiltering','SelectiveAuth','Created','Modified','Status'))

            # Verify trusts with netdom / nltest
            [void]$html.Append("<h3>Trust Verification (netdom verify)</h3>")
            $verifyRows = [System.Collections.Generic.List[pscustomobject]]::new()
            foreach ($trust in $trusts) {
                try {
                    $domain = (Get-ADDomain -ErrorAction SilentlyContinue).DNSRoot
                    $output = & netdom verify $trust.Name /Domain:$domain 2>&1
                    $success = $output -join '' -match '(?i)successfully|completed successfully'
                    $st = if ($success) { 'PASS' } else { 'WARN' }
                    Update-Counters $st
                    $verifyRows.Add([pscustomobject]@{ Trust=$trust.Name; Result=($output -join ' ').Trim(); Status=$st })
                    Write-Log "Trust verify $($trust.Name): $st" -Level INFO
                } catch {
                    $verifyRows.Add([pscustomobject]@{ Trust=$trust.Name; Result="Error: $_"; Status='WARN' })
                    Write-Log "Trust verify error for $($trust.Name): $_" -Level WARN
                }
            }
            [void]$html.Append(New-HtmlTable -Data $verifyRows -Headers @('Trust','netdom Verify Result','Status') -Properties @('Trust','Result','Status'))
        }
    } catch {
        Write-Log "Trust health check error: $_" -Level WARN
        [void]$html.Append("<p class='cell-warn'>Could not retrieve trust information: $_</p>")
    }

    Add-HtmlSection -SectionId 'sec-trusts' -Title 'Trust Health' -Content $html.ToString() -Status $overall
}

# ============================================================
# SECTION 13 — SCHEMA VERSION
# ============================================================
function Get-SchemaVersionDetail {
    Write-Log "Starting Section 13: Schema Version Detail" -Level SECTION
    $html    = [System.Text.StringBuilder]::new()
    $overall = 'PASS'

    try {
        $RootDSE = Get-ADRootDSE -ErrorAction Stop
        $Forest  = Get-ADForest -ErrorAction Stop
        $Domain  = Get-ADDomain -ErrorAction Stop

        $SchemaMap = @{
            13='Windows 2000'; 30='Windows 2003'; 31='Windows 2003 R2'
            44='Windows 2008'; 47='Windows 2008 R2'; 56='Windows 2012'
            69='Windows 2012 R2'; 81='Windows 2016 (TP)'; 87='Windows 2016/2019'
            88='Windows 2019/2022'; 91='Windows 2025'
        }

        $schemaObj = Get-ADObject -Identity $RootDSE.schemaNamingContext -Properties objectVersion, whenChanged, whenCreated -ErrorAction Stop
        $sVer      = $schemaObj.objectVersion
        $sOS       = if ($SchemaMap[$sVer]) { $SchemaMap[$sVer] } else { "Unknown ($sVer)" }

        # Domain/Forest functional level expected schema mapping
        $expectedMin = @{
            'Windows2016Forest'=87; 'Windows2012R2Forest'=69; 'Windows2012Forest'=56
            'Windows2008R2Forest'=47; 'Windows2008Forest'=44; 'Windows2003Forest'=30
        }
        $forestMode  = $Forest.ForestMode.ToString()
        $expectedVer = if ($expectedMin[$forestMode]) { $expectedMin[$forestMode] } else { 0 }
        $schemaOK    = ($sVer -ge $expectedVer)
        $st          = if ($schemaOK) { 'PASS' } else { 'FAIL' }
        Update-Counters $st
        if ($st -eq 'FAIL') { $overall = 'FAIL'; Write-Log "SCHEMA MISMATCH: Version $sVer but forest mode $forestMode expects >=$expectedVer" -Level ERROR }
        Write-Log "Schema version: $sVer ($sOS) | Forest mode: $forestMode | Expected min: $expectedVer | Status: $st" -Level INFO

        $overview = @(
            [pscustomobject]@{ Property='Schema Version';               Value="$sVer ($sOS)";       Status=$st }
            [pscustomobject]@{ Property='Forest Functional Level';      Value=$forestMode;            Status='INFO' }
            [pscustomobject]@{ Property='Domain Functional Level';      Value=$Domain.DomainMode;     Status='INFO' }
            [pscustomobject]@{ Property='Expected Min Schema Version';  Value=$expectedVer;           Status='INFO' }
            [pscustomobject]@{ Property='Schema Match Forest Level';    Value=$(if ($schemaOK) {'Yes'} else {'MISMATCH - INVESTIGATE'}); Status=$st }
            [pscustomobject]@{ Property='Schema Partition';             Value=$RootDSE.schemaNamingContext; Status='INFO' }
            [pscustomobject]@{ Property='Schema Last Modified';         Value=$schemaObj.whenChanged; Status='INFO' }
            [pscustomobject]@{ Property='Schema Created';               Value=$schemaObj.whenCreated; Status='INFO' }
        )
        [void]$html.Append(New-HtmlTable -Data $overview -Headers @('Property','Value','Status') -Properties @('Property','Value','Status'))

        # Optional: Exchange schema
        try {
            $exchObj = Get-ADObject -Identity "CN=ms-Exch-Schema-Version-Pt,$($RootDSE.configurationNamingContext)" -Properties rangeUpper -ErrorAction Stop
            if ($exchObj) {
                [void]$html.Append("<h3>Exchange Schema</h3>")
                [void]$html.Append(New-HtmlTable -Data @([pscustomobject]@{ Property='Exchange Schema Version (rangeUpper)'; Value=$exchObj.rangeUpper; Status='INFO' }) -Headers @('Property','Value','Status') -Properties @('Property','Value','Status'))
                Write-Log "Exchange schema rangeUpper: $($exchObj.rangeUpper)" -Level INFO
            }
        } catch { Write-Log "No Exchange schema found" -Level DEBUG }

        # Optional: Lync/Skype schema
        try {
            $lyncObj = Get-ADObject -Identity "CN=ms-RTC-SIP-SchemaVersion,$($RootDSE.schemaNamingContext)" -Properties rangeUpper -ErrorAction Stop
            if ($lyncObj) {
                [void]$html.Append("<h3>Lync/Skype for Business Schema</h3>")
                [void]$html.Append(New-HtmlTable -Data @([pscustomobject]@{ Property='Lync/S4B Schema Version (rangeUpper)'; Value=$lyncObj.rangeUpper; Status='INFO' }) -Headers @('Property','Value','Status') -Properties @('Property','Value','Status'))
                Write-Log "Lync/S4B schema rangeUpper: $($lyncObj.rangeUpper)" -Level INFO
            }
        } catch { Write-Log "No Lync/S4B schema found" -Level DEBUG }

    } catch {
        Write-Log "Schema version check error: $_" -Level ERROR
        $overall = 'FAIL'
        [void]$html.Append("<p class='cell-fail'>ERROR: $($_.ToString())</p>")
    }

    Add-HtmlSection -SectionId 'sec-schema' -Title 'Schema Version & Functional Levels' -Content $html.ToString() -Status $overall
}

# ============================================================
# HTML REPORT ASSEMBLY
# ============================================================
function Build-HtmlReport {
    $elapsed  = [math]::Round(((Get-Date) - $ScriptStart).TotalMinutes, 1)
    $runHost  = $env:COMPUTERNAME
    $runUser  = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $domain   = try { (Get-ADDomain -ErrorAction SilentlyContinue).DNSRoot } catch { 'Unknown' }

    $totalChecks = $Script:PassCount + $Script:WarnCount + $Script:FailCount
    $overallBannerClass = if ($Script:FailCount -gt 0) { 'fail' } elseif ($Script:WarnCount -gt 0) { 'warn' } else { 'pass' }
    $overallLabel = if ($Script:FailCount -gt 0) { 'ISSUES FOUND' } elseif ($Script:WarnCount -gt 0) { 'WARNINGS PRESENT' } else { 'ALL CHECKS PASSED' }

    $css = @"
    <style>
      :root { --pass:#27ae60; --warn:#f39c12; --fail:#e74c3c; --info:#2980b9; --bg:#f4f6f9; --card:#fff; --border:#dde1e7; --text:#2c3e50; --muted:#7f8c8d; }
      * { box-sizing:border-box; margin:0; padding:0; }
      body { font-family:'Segoe UI',Arial,sans-serif; background:var(--bg); color:var(--text); font-size:14px; }
      a { color:var(--info); text-decoration:none; } a:hover { text-decoration:underline; }
      h1 { font-size:1.8em; font-weight:700; } h2 { font-size:1.3em; } h3 { margin:16px 0 8px; color:var(--text); border-bottom:1px solid var(--border); padding-bottom:4px; }
      /* Banner */
      .banner { background:linear-gradient(135deg,#1a237e,#283593); color:#fff; padding:24px 32px; }
      .banner h1 { margin-bottom:6px; } .banner .meta { opacity:.8; font-size:.9em; margin-top:6px; }
      .summary-bar { display:flex; gap:16px; margin-top:16px; flex-wrap:wrap; }
      .summary-card { background:rgba(255,255,255,.15); border-radius:8px; padding:12px 20px; min-width:120px; text-align:center; }
      .summary-card .count { font-size:2em; font-weight:700; }
      .summary-card.pass-card .count { color:#a5d6a7; } .summary-card.warn-card .count { color:#ffe082; } .summary-card.fail-card .count { color:#ef9a9a; }
      .overall-badge { display:inline-block; padding:8px 20px; border-radius:20px; font-weight:700; font-size:1em; margin-top:12px; }
      .overall-badge.pass { background:var(--pass); } .overall-badge.warn { background:var(--warn); } .overall-badge.fail { background:var(--fail); }
      /* TOC */
      .toc { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:16px 24px; margin:20px 32px; }
      .toc h2 { margin-bottom:12px; } .toc ul { list-style:none; columns:2; column-gap:32px; }
      .toc li { padding:4px 0; } .toc a { display:flex; align-items:center; gap:8px; }
      /* Sections */
      .sections { padding:0 32px 32px; }
      .section { margin-bottom:16px; border:1px solid var(--border); border-radius:8px; overflow:hidden; background:var(--card); }
      .section-header { display:flex; align-items:center; gap:10px; padding:14px 20px; cursor:pointer; user-select:none; font-weight:600; font-size:1.05em; }
      .section-header.pass { background:#e8f5e9; border-left:4px solid var(--pass); }
      .section-header.warn { background:#fff8e1; border-left:4px solid var(--warn); }
      .section-header.fail { background:#ffebee; border-left:4px solid var(--fail); }
      .section-header.info { background:#e3f2fd; border-left:4px solid var(--info); }
      .section-header:hover { filter:brightness(.97); }
      .section-icon { font-size:1.1em; } .toggle-arrow { margin-left:auto; transition:transform .2s; }
      .section-body { padding:16px 20px; display:none; }
      .section-body.open { display:block; }
      .section-summary { margin-bottom:12px; padding:10px; background:#f9f9f9; border-radius:4px; border-left:3px solid var(--info); }
      /* Tables */
      .table-wrapper { overflow-x:auto; margin:8px 0; }
      table { width:100%; border-collapse:collapse; font-size:.9em; }
      th { background:#37474f; color:#fff; padding:10px 12px; text-align:left; white-space:nowrap; }
      td { padding:8px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
      tr:hover td { background:#f5f7fa; }
      .cell-pass { background:#e8f5e9; color:#1b5e20; font-weight:600; }
      .cell-warn { background:#fff8e1; color:#e65100; font-weight:600; }
      .cell-fail { background:#ffebee; color:#b71c1c; font-weight:600; }
      /* Badges */
      .badge { display:inline-block; padding:2px 10px; border-radius:12px; font-size:.85em; font-weight:600; }
      .badge.pass { background:var(--pass); color:#fff; } .badge.warn { background:var(--warn); color:#fff; }
      .badge.fail,.badge.critical { background:var(--fail); color:#fff; } .badge.info { background:var(--info); color:#fff; }
      /* Raw output */
      .raw-output { margin:12px 0; } .raw-header { cursor:pointer; color:var(--info); padding:6px 0; font-size:.9em; user-select:none; }
      .raw-header:hover { text-decoration:underline; }
      pre { background:#1e1e1e; color:#d4d4d4; padding:16px; border-radius:6px; overflow-x:auto; font-size:.82em; line-height:1.5; white-space:pre-wrap; word-break:break-all; }
      .no-data { color:var(--muted); font-style:italic; padding:8px 0; }
      /* Footer */
      .footer { text-align:center; padding:20px; color:var(--muted); font-size:.85em; border-top:1px solid var(--border); margin-top:32px; }
      @media(max-width:768px) { .toc ul { columns:1; } .summary-bar { gap:8px; } .sections,.toc { padding-left:16px; padding-right:16px; } }
    </style>
"@

    $js = @"
    <script>
      function toggleSection(id) {
        var body  = document.getElementById('body_' + id);
        var arrow = document.getElementById('arrow_' + id);
        if (body.classList.contains('open')) {
          body.classList.remove('open');
          arrow.style.transform = '';
        } else {
          body.classList.add('open');
          arrow.style.transform = 'rotate(180deg)';
        }
      }
      function toggleRaw(id) {
        var el = document.getElementById(id);
        el.style.display = (el.style.display === 'none' || el.style.display === '') ? 'block' : 'none';
      }
      function expandAll() { document.querySelectorAll('.section-body').forEach(function(b){ b.classList.add('open'); }); document.querySelectorAll('.toggle-arrow').forEach(function(a){ a.style.transform='rotate(180deg)'; }); }
      function collapseAll() { document.querySelectorAll('.section-body').forEach(function(b){ b.classList.remove('open'); }); document.querySelectorAll('.toggle-arrow').forEach(function(a){ a.style.transform=''; }); }
      // Auto-expand any section with failures
      document.addEventListener('DOMContentLoaded', function() {
        document.querySelectorAll('.section-header.fail, .section-header.warn').forEach(function(h) {
          var id = h.parentElement.id;
          if (id) { toggleSection(id); }
        });
      });
    </script>
"@

    $tocHtml      = "<ul>" + ($Script:TocItems -join "`n") + "</ul>"
    $sectionsHtml = $Script:HtmlSections -join "`n"

    $html = @"
<!DOCTYPE html>
<html lang='en'>
<head>
  <meta charset='UTF-8'>
  <meta name='viewport' content='width=device-width, initial-scale=1.0'>
  <title>AD Health Check Report - $domain - $(Get-Date -Format 'yyyy-MM-dd HH:mm')</title>
  $css
</head>
<body>

<div class='banner'>
  <h1>&#128737; Active Directory Health Check Report</h1>
  <div class='meta'>
    Domain: <strong>$domain</strong> &nbsp;|&nbsp;
    Run On: <strong>$runHost</strong> &nbsp;|&nbsp;
    Run By: <strong>$runUser</strong> &nbsp;|&nbsp;
    Date: <strong>$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') (UTC$(([System.TimeZoneInfo]::Local.GetUtcOffset([datetime]::Now)).Hours.ToString('+0;-0')))</strong> &nbsp;|&nbsp;
    Duration: <strong>${elapsed} min</strong>
  </div>
  <div class='summary-bar'>
    <div class='summary-card pass-card'><div class='count'>$($Script:PassCount)</div><div>Passed</div></div>
    <div class='summary-card warn-card'><div class='count'>$($Script:WarnCount)</div><div>Warnings</div></div>
    <div class='summary-card fail-card'><div class='count'>$($Script:FailCount)</div><div>Failed</div></div>
    <div class='summary-card'><div class='count'>$totalChecks</div><div>Total Checks</div></div>
  </div>
  <div><span class='overall-badge $overallBannerClass'>$overallLabel</span></div>
</div>

<div class='toc'>
  <h2>Contents &nbsp; <button onclick='expandAll()' style='font-size:.8em;padding:4px 10px;cursor:pointer;'>Expand All</button> <button onclick='collapseAll()' style='font-size:.8em;padding:4px 10px;cursor:pointer;margin-left:6px;'>Collapse All</button></h2>
  $tocHtml
</div>

<div class='sections'>
  $sectionsHtml
</div>

<div class='footer'>
  AD Health Check Report &bull; Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') &bull; $runHost &bull; Log: $LogFile
</div>

$js
</body>
</html>
"@

    $html | Out-File -FilePath $ReportFile -Encoding UTF8 -Force
    Write-Log "HTML report written to: $ReportFile" -Level SUCCESS
}

# ============================================================
# MAIN EXECUTION
# ============================================================
Write-Log "=====================================================" -Level INFO
Write-Log "AD Deep Health Check Starting" -Level INFO
Write-Log "Log file: $LogFile" -Level INFO
Write-Log "Report will be saved to: $ReportFile" -Level INFO
Write-Log "=====================================================" -Level INFO

# Verify AD Module
if (-not (Get-Module -Name ActiveDirectory -ErrorAction SilentlyContinue)) {
    Import-Module ActiveDirectory -ErrorAction Stop
}

# WinRM enablement hint (logged, not acted upon)
Write-Log "TIP: To enable WinRM on remote DCs run (as admin on each DC or via GPO): Enable-PSRemoting -Force" -Level INFO

# Run all sections
Get-ForestDomainOverview
Get-DCInventory
Get-DCDiagResults
Get-ReplicationHealth
Get-DNSHealth
Get-ServiceHealth
Get-SysvolHealth
Get-TimeSyncHealth
Get-EventLogHealth
Get-DiskHealth
Get-BackupStatus
Get-TrustHealth
Get-SchemaVersionDetail

# Build report
Build-HtmlReport

$elapsed = [math]::Round(((Get-Date) - $ScriptStart).TotalMinutes, 1)
Write-Log "=====================================================" -Level INFO
Write-Log "AD Health Check Complete in ${elapsed} minutes" -Level INFO
Write-Log "PASS: $($Script:PassCount)  WARN: $($Script:WarnCount)  FAIL: $($Script:FailCount)" -Level INFO
Write-Log "Report: $ReportFile" -Level INFO
Write-Log "Log:    $LogFile" -Level INFO
Write-Log "=====================================================" -Level INFO

# Open report in default browser (optional - comment out if running headless/scheduled)
# Start-Process $ReportFile

<#
.SYNOPSIS
    Pre-Domain Controller Promotion DNS & Name Resolution Test Script
    For use on Windows Server 2022 joining a Windows Server 2016 AD environment.

.PARAMETER DomainName
    The fully qualified domain name of the target AD domain (e.g., corp.contoso.com)

.PARAMETER DomainController
    Optional: A specific DC to test against. If omitted, the script discovers one via DNS.

.EXAMPLE
    .\Pre-DC-Promotion-DNS-Test.ps1 -DomainName "corp.contoso.com"
    .\Pre-DC-Promotion-DNS-Test.ps1 -DomainName "corp.contoso.com" -DomainController "dc01.corp.contoso.com"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$DomainName,

    [Parameter(Mandatory = $false)]
    [string]$DomainController = ""
)

# ---------------------------------------------------------------
# Globals
# ---------------------------------------------------------------
$Results   = [System.Collections.Generic.List[PSCustomObject]]::new()
$PassCount = 0
$FailCount = 0
$WarnCount = 0

function Write-Header {
    param([string]$Title)
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
}

function Log-Result {
    param(
        [string]$Test,
        [string]$Status,   # PASS | FAIL | WARN | INFO
        [string]$Detail
    )
    $color = switch ($Status) {
        "PASS" { "Green"  }
        "FAIL" { "Red"    }
        "WARN" { "Yellow" }
        default{ "Gray"   }
    }
    $icon = switch ($Status) {
        "PASS" { "[PASS]" }
        "FAIL" { "[FAIL]" }
        "WARN" { "[WARN]" }
        default{ "[INFO]" }
    }
    Write-Host "$icon  $Test : $Detail" -ForegroundColor $color

    $obj = [PSCustomObject]@{
        Test   = $Test
        Status = $Status
        Detail = $Detail
        Time   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    }
    $Results.Add($obj)

    switch ($Status) {
        "PASS" { $script:PassCount++ }
        "FAIL" { $script:FailCount++ }
        "WARN" { $script:WarnCount++ }
    }
}

# ---------------------------------------------------------------
# SECTION 1 — System & Network Basics
# ---------------------------------------------------------------
Write-Header "SECTION 1 — System & Network Basics"

$hostname = $env:COMPUTERNAME
$fqdn     = [System.Net.Dns]::GetHostEntry("").HostName
Log-Result "Hostname"           "INFO" $hostname
Log-Result "Detected FQDN"      "INFO" $fqdn

$osVer = (Get-CimInstance Win32_OperatingSystem).Caption
Log-Result "OS Version"         "INFO" $osVer

# NIC DNS config
$adapters = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null }
if (-not $adapters) {
    $adapters = Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq "Up" }
}

foreach ($nic in $adapters) {
    $dnsServers = $nic.DNSServer | Where-Object { $_.AddressFamily -eq 2 } |
                  Select-Object -ExpandProperty ServerAddresses
    Log-Result "NIC: $($nic.InterfaceAlias) — DNS Servers" "INFO" ($dnsServers -join ", ")

    if ($dnsServers -contains "127.0.0.1") {
        Log-Result "Loopback DNS Warning" "WARN" `
            "127.0.0.1 found in DNS — remove this before promotion; use actual DC IPs"
    }

    if ($dnsServers -contains "8.8.8.8" -or $dnsServers -contains "8.8.4.4") {
        Log-Result "Public DNS Warning" "WARN" `
            "Public DNS (Google) detected — AD SRV records may not resolve correctly"
    }

    $gw = $nic.IPv4DefaultGateway.NextHop
    if ($gw) {
        $ping = Test-Connection -ComputerName $gw -Count 1 -Quiet
        $status = if ($ping) { "PASS" } else { "FAIL" }
        Log-Result "Gateway Reachable ($gw)" $status ($if ($ping) { "Reachable" } else { "UNREACHABLE" })
    }
}

# ---------------------------------------------------------------
# SECTION 2 — DNS Server Reachability
# ---------------------------------------------------------------
Write-Header "SECTION 2 — DNS Server Reachability"

$allDnsServers = @()
foreach ($nic in $adapters) {
    $dns = $nic.DNSServer | Where-Object { $_.AddressFamily -eq 2 } |
           Select-Object -ExpandProperty ServerAddresses
    $allDnsServers += $dns
}
$allDnsServers = $allDnsServers | Sort-Object -Unique

foreach ($dns in $allDnsServers) {
    # Ping
    $ping = Test-Connection -ComputerName $dns -Count 2 -Quiet
    $s1   = if ($ping) { "PASS" } else { "FAIL" }
    Log-Result "DNS Server Ping ($dns)" $s1 ($if ($ping) { "Reachable" } else { "No response" })

    # Port 53 TCP
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $ar  = $tcp.BeginConnect($dns, 53, $null, $null)
        $ok  = $ar.AsyncWaitHandle.WaitOne(2000)
        if ($ok -and $tcp.Connected) {
            Log-Result "DNS Port 53/TCP ($dns)" "PASS" "Open"
        } else {
            Log-Result "DNS Port 53/TCP ($dns)" "WARN" "Closed or filtered (UDP may still work)"
        }
        $tcp.Close()
    } catch {
        Log-Result "DNS Port 53/TCP ($dns)" "WARN" "Could not connect: $_"
    }

    # Basic resolution test
    try {
        $res = Resolve-DnsName -Name $DomainName -Server $dns -Type A -ErrorAction Stop
        Log-Result "DNS Resolves Domain via $dns" "PASS" ($res | Select-Object -First 1 -ExpandProperty IPAddress)
    } catch {
        Log-Result "DNS Resolves Domain via $dns" "FAIL" "Could not resolve $DomainName — $_"
    }
}

# ---------------------------------------------------------------
# SECTION 3 — Critical AD SRV Records
# ---------------------------------------------------------------
Write-Header "SECTION 3 — Critical AD SRV Records"

$srvRecords = @(
    "_ldap._tcp.$DomainName",
    "_ldap._tcp.dc._msdcs.$DomainName",
    "_kerberos._tcp.$DomainName",
    "_kerberos._udp.$DomainName",
    "_kpasswd._tcp.$DomainName",
    "_kpasswd._udp.$DomainName",
    "_gc._tcp.$DomainName",
    "_ldap._tcp.pdc._msdcs.$DomainName"
)

foreach ($srv in $srvRecords) {
    try {
        $res = Resolve-DnsName -Name $srv -Type SRV -ErrorAction Stop
        $targets = ($res | Where-Object { $_.Type -eq "SRV" } |
                    ForEach-Object { "$($_.NameTarget):$($_.Port)" }) -join ", "
        Log-Result "SRV: $srv" "PASS" $targets
    } catch {
        Log-Result "SRV: $srv" "FAIL" "NOT FOUND — AD discovery will fail without this record"
    }
}

# ---------------------------------------------------------------
# SECTION 4 — DC Discovery
# ---------------------------------------------------------------
Write-Header "SECTION 4 — Domain Controller Discovery"

$discoveredDCs = @()

if ($DomainController) {
    $discoveredDCs += $DomainController
    Log-Result "Using specified DC" "INFO" $DomainController
} else {
    # Discover via SRV
    try {
        $srvRes = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$DomainName" -Type SRV -ErrorAction Stop
        $discoveredDCs = $srvRes | Where-Object { $_.Type -eq "SRV" } |
                         Select-Object -ExpandProperty NameTarget | Sort-Object -Unique
        Log-Result "DC Discovery via SRV" "PASS" ($discoveredDCs -join ", ")
    } catch {
        Log-Result "DC Discovery via SRV" "FAIL" "No DCs discovered — $_"
    }
}

if ($discoveredDCs.Count -eq 0) {
    Log-Result "DC List" "FAIL" "No domain controllers found — cannot continue DC-specific tests"
} else {
    Log-Result "DCs Found" "INFO" "$($discoveredDCs.Count) DC(s): $($discoveredDCs -join ', ')"
}

# ---------------------------------------------------------------
# SECTION 5 — Port Connectivity to DCs
# ---------------------------------------------------------------
Write-Header "SECTION 5 — Port Connectivity to DCs"

$ports = @(
    @{ Port = 53;  Label = "DNS"       },
    @{ Port = 88;  Label = "Kerberos"  },
    @{ Port = 135; Label = "RPC"       },
    @{ Port = 389; Label = "LDAP"      },
    @{ Port = 445; Label = "SMB"       },
    @{ Port = 636; Label = "LDAPS"     },
    @{ Port = 3268; Label = "GC-LDAP" },
    @{ Port = 3269; Label = "GC-LDAPS"}
)

foreach ($dc in $discoveredDCs) {
    Write-Host ""
    Write-Host "  Testing DC: $dc" -ForegroundColor White

    foreach ($p in $ports) {
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $ar  = $tcp.BeginConnect($dc, $p.Port, $null, $null)
            $ok  = $ar.AsyncWaitHandle.WaitOne(2000)
            if ($ok -and $tcp.Connected) {
                Log-Result "$dc Port $($p.Port)/$($p.Label)" "PASS" "Open"
            } else {
                $sev = if ($p.Port -in @(389, 88, 53, 445)) { "FAIL" } else { "WARN" }
                Log-Result "$dc Port $($p.Port)/$($p.Label)" $sev "Closed or filtered"
            }
            $tcp.Close()
        } catch {
            Log-Result "$dc Port $($p.Port)/$($p.Label)" "FAIL" "Error: $_"
        }
    }
}

# ---------------------------------------------------------------
# SECTION 6 — LDAP Connectivity Test
# ---------------------------------------------------------------
Write-Header "SECTION 6 — LDAP Connectivity Test"

foreach ($dc in $discoveredDCs) {
    try {
        $ldap = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc")
        $name = $ldap.distinguishedName
        if ($name) {
            Log-Result "LDAP Bind to $dc" "PASS" "DN: $name"
        } else {
            Log-Result "LDAP Bind to $dc" "WARN" "Connected but no DN returned"
        }
    } catch {
        Log-Result "LDAP Bind to $dc" "FAIL" "Could not bind — $_"
    }
}

# ---------------------------------------------------------------
# SECTION 7 — Time Synchronization (Kerberos critical)
# ---------------------------------------------------------------
Write-Header "SECTION 7 — Time Synchronization (Kerberos Critical)"

$localTime = Get-Date
Log-Result "Local System Time" "INFO" $localTime.ToString("yyyy-MM-dd HH:mm:ss")

foreach ($dc in $discoveredDCs) {
    try {
        $dcTime = ([System.Net.NetworkInformation.Ping]::new()).Send($dc) | Out-Null
        # Use WMI to get remote time
        $wmi = Get-CimInstance -ClassName Win32_UTCTime -ComputerName $dc -ErrorAction Stop
        $remoteTime = [datetime]::new(
            $wmi.Year, $wmi.Month, $wmi.Day,
            $wmi.Hour, $wmi.Minute, $wmi.Second
        )
        $diff = [Math]::Abs(($localTime.ToUniversalTime() - $remoteTime).TotalMinutes)
        $status = if ($diff -le 5) { "PASS" } else { "FAIL" }
        Log-Result "Time Skew vs $dc" $status "$([Math]::Round($diff,2)) minutes (max 5 for Kerberos)"
    } catch {
        Log-Result "Time Skew vs $dc" "WARN" "Could not query remote time via WMI — check manually"
    }
}

# W32tm local check
try {
    $w32 = w32tm /query /status 2>&1
    $sourceLine = $w32 | Where-Object { $_ -match "Source" }
    Log-Result "W32TM Source" "INFO" ($sourceLine -join "; ")
} catch {
    Log-Result "W32TM Check" "WARN" "Could not query w32tm"
}

# ---------------------------------------------------------------
# SECTION 8 — Forward & Reverse DNS for This Server
# ---------------------------------------------------------------
Write-Header "SECTION 8 — Forward & Reverse DNS for This Server"

$localIPs = (Get-NetIPAddress -AddressFamily IPv4 |
             Where-Object { $_.InterfaceAlias -notmatch "Loopback" }).IPAddress

foreach ($ip in $localIPs) {
    # Forward lookup
    try {
        $fwd = Resolve-DnsName -Name $hostname -Type A -ErrorAction Stop
        $resolved = ($fwd | Select-Object -ExpandProperty IPAddress) -join ", "
        $status = if ($resolved -match [regex]::Escape($ip)) { "PASS" } else { "WARN" }
        Log-Result "Forward DNS ($hostname)" $status "Resolves to: $resolved"
    } catch {
        Log-Result "Forward DNS ($hostname)" "FAIL" "No A record found for $hostname"
    }

    # Reverse lookup
    try {
        $rev = Resolve-DnsName -Name $ip -Type PTR -ErrorAction Stop
        $ptr = ($rev | Select-Object -ExpandProperty NameHost) -join ", "
        Log-Result "Reverse DNS PTR ($ip)" "PASS" "-> $ptr"
    } catch {
        Log-Result "Reverse DNS PTR ($ip)" "WARN" "No PTR record for $ip — create one before promotion"
    }
}

# ---------------------------------------------------------------
# SECTION 9 — AD DS Windows Features
# ---------------------------------------------------------------
Write-Header "SECTION 9 — AD DS Windows Features"

$features = @("AD-Domain-Services", "DNS", "RSAT-AD-Tools", "RSAT-ADDS")
foreach ($f in $features) {
    try {
        $feat = Get-WindowsFeature -Name $f -ErrorAction Stop
        $status = if ($feat.InstallState -eq "Installed") { "PASS" } else { "INFO" }
        Log-Result "Feature: $f" $status $feat.InstallState
    } catch {
        Log-Result "Feature: $f" "WARN" "Could not query feature state"
    }
}

# ---------------------------------------------------------------
# SECTION 10 — Domain Join & netlogon Status
# ---------------------------------------------------------------
Write-Header "SECTION 10 — Domain Membership & Netlogon"

$compSys = Get-CimInstance -ClassName Win32_ComputerSystem
Log-Result "Domain Membership" "INFO" "Domain: $($compSys.Domain) | PartOfDomain: $($compSys.PartOfDomain)"

$netlogon = Get-Service -Name Netlogon -ErrorAction SilentlyContinue
if ($netlogon) {
    $status = if ($netlogon.Status -eq "Running") { "PASS" } else { "WARN" }
    Log-Result "Netlogon Service" $status $netlogon.Status
} else {
    Log-Result "Netlogon Service" "INFO" "Not running (expected on non-DC)"
}

# nltest DC list
try {
    $nl = nltest /dclist:$DomainName 2>&1
    $dcLines = $nl | Where-Object { $_ -match "\[PDC\]|\[DS\]|\\\\"}
    if ($dcLines) {
        Log-Result "nltest DC List" "PASS" ($dcLines -join " | ")
    } else {
        Log-Result "nltest DC List" "WARN" "No DCs returned by nltest"
    }
} catch {
    Log-Result "nltest DC List" "WARN" "nltest failed: $_"
}

# ---------------------------------------------------------------
# SUMMARY
# ---------------------------------------------------------------
Write-Header "SUMMARY"

Write-Host ""
Write-Host "  Total Tests : $($Results.Count)" -ForegroundColor White
Write-Host "  PASS        : $PassCount"         -ForegroundColor Green
Write-Host "  FAIL        : $FailCount"         -ForegroundColor Red
Write-Host "  WARN        : $WarnCount"         -ForegroundColor Yellow
Write-Host ""

if ($FailCount -gt 0) {
    Write-Host "  *** ACTION REQUIRED: $FailCount critical failure(s) detected." -ForegroundColor Red
    Write-Host "      Resolve all FAIL items before promoting this server." -ForegroundColor Red
} elseif ($WarnCount -gt 0) {
    Write-Host "  *** REVIEW WARNINGS: $WarnCount warning(s) found." -ForegroundColor Yellow
    Write-Host "      Review all WARN items — some may block promotion." -ForegroundColor Yellow
} else {
    Write-Host "  All tests passed. System appears ready for DC promotion." -ForegroundColor Green
}

Write-Host ""

# Export CSV
$csvPath = "$env:USERPROFILE\Desktop\DC-PreCheck-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
try {
    $Results | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host "  Results exported to: $csvPath" -ForegroundColor Cyan
} catch {
    Write-Host "  Could not export CSV: $_" -ForegroundColor Yellow
}

Write-Host ""
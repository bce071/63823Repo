<#
.SYNOPSIS
    Performs a comprehensive external exposure analysis for a given domain:
    email authentication (MX/SPF/DKIM/DMARC/BIMI), DNSSEC, mail-server
    blacklist status, WHOIS/RDAP, TLS posture, HTTP security headers,
    certificate-transparency subdomain exposure, internet-facing service
    exposure via Shodan, and a typosquat/lookalike-domain sweep.

.DESCRIPTION
    Prompts for a domain name, then:
      - Queries DNS for MX, SPF, DMARC, DKIM, and BIMI records.
      - Checks whether the domain's DNS zone is signed with DNSSEC.
      - Checks the domain's mail server IPs against public real-time
        blacklists (Spamhaus, SpamCop, Barracuda, SORBS).
      - Queries RDAP for domain registration/expiry/registrar data.
      - Queries Qualys SSL Labs for TLS/certificate posture.
      - Fetches the site's HTTP response and checks security headers.
      - Queries crt.sh (certificate transparency) for exposed subdomains.
      - Queries Shodan for internet-facing services/ports on the domain's
        resolved IP(s) (requires a Shodan API key - see Config section).
      - Sweeps common typo/lookalike variants of the domain (character
        swaps, omissions, duplications, look-alike substitutions, alternate
        TLDs) to see if any are registered and resolving.

    All checks are passive / read-only against public third-party indexes
    and DNS - this script never scans, probes, or connects to the target
    organization's own infrastructure directly (other than a normal HTTPS
    GET of their public website and standard DNS queries, same as any
    browser or mail server would do).

    Evaluates findings with severity ratings, calculates an Email Security
    Grade and a separate External Exposure Grade, outputs colored results to
    the console, and saves a self-contained HTML report plus a machine-
    readable JSON report to C:\Scripts\Reports\.

    HTML report can be opened in any browser and printed to PDF via Ctrl+P.
    Falls back from Microsoft Edge to Google Chrome for the browser open action.
    The JSON report is intended to be consumed by a downstream research/
    write-up step (e.g. an LLM-driven business-background summary) so that
    a single combined client-facing report can be assembled from both.

.NOTES
    Platform    : Windows Desktop (local execution)
    Environment : Windows 10 / Windows 11
    Version     : 3.0
    Author      : Brian
    Created     : 2026-06-11
    Updated     : 2026-09-15 - added BIMI, DNSSEC, mail-server blacklist
                  (RBL) checks, and a typosquat/lookalike-domain sweep.
                  Also fixed Email Security Grade to score only email-
                  relevant categories (previously scored all findings).
#>

#Requires -Version 5.1

$ErrorActionPreference = 'Stop'

#region -- Write-Log --

Function Write-Log {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Message,

        [Parameter(Mandatory = $False)]
        [ValidateSet('INFO','WARN','ERROR')]
        [String]$Level = 'INFO'
    )

    $LogDirectory = 'C:\ProgramData\NinjaLogs'
    $ScriptName   = [System.IO.Path]::GetFileNameWithoutExtension($MyInvocation.ScriptName)
    If (-Not $ScriptName) { $ScriptName = 'Invoke-DmarcAnalyzer' }
    $LogFile      = Join-Path -Path $LogDirectory -ChildPath "$ScriptName.log"
    $TimeStamp    = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $LogEntry     = "[$TimeStamp] [$Level] $Message"

    If (-Not (Test-Path -Path $LogDirectory)) {
        New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
    }

    Add-Content -Path $LogFile -Value $LogEntry
}

#endregion

#region -- Configuration --

$ReportDirectory = 'C:\Scripts\Reports'
$ConfigDirectory = 'C:\Scripts\Config'
$ConfigFile      = Join-Path -Path $ConfigDirectory -ChildPath 'ExternalExposureConfig.json'
$DnsServer       = '8.8.8.8'

$CommonSelectors = @(
    'default', 'google', 'mail', 'email', 'dkim', 'k1', 'k2',
    's1', 's2', 'selector1', 'selector2',
    'mandrill', 'mailchimp', 'sendgrid', 'amazonses',
    'smtp', 'mta', 'mx', 'postfix',
    'protonmail', 'zoho', 'fastmail'
)

# Subdomain name fragments worth flagging when found via certificate transparency -
# these often indicate forgotten dev/test infrastructure or admin-facing panels
# that are still publicly resolvable.
$RiskySubdomainPatterns = @(
    'dev', 'test', 'uat', 'stage', 'staging', 'old', 'backup', 'bak',
    'admin', 'vpn', 'remote', 'rdp', 'ftp', 'sftp', 'cpanel', 'webmail',
    'internal', 'intranet', 'legacy', 'demo', 'temp', 'sandbox'
)

# Ports Shodan may show as open that are worth calling out specifically on a
# client-facing report, with a plain-English label for each.
$RiskyPorts = [Ordered]@{
    21    = 'FTP (unencrypted file transfer)'
    23    = 'Telnet (unencrypted remote admin)'
    445   = 'SMB (Windows file sharing)'
    1433  = 'Microsoft SQL Server (direct DB exposure)'
    3306  = 'MySQL (direct DB exposure)'
    3389  = 'RDP (Remote Desktop)'
    5432  = 'PostgreSQL (direct DB exposure)'
    5900  = 'VNC (remote desktop)'
    6379  = 'Redis (often unauthenticated by default)'
    27017 = 'MongoDB (direct DB exposure)'
}

# Public DNS-based real-time blacklists to check the domain's mail-sending IPs
# against. Each is queried as <reversed-ip>.<zone> - a listing resolves to a
# 127.0.0.x address; no listing returns NXDOMAIN.
$RblZones = @(
    'zen.spamhaus.org',
    'bl.spamcop.net',
    'b.barracudacentral.org',
    'dnsbl.sorbs.net'
)

# TLD variants checked during the typosquat/lookalike-domain sweep.
$TyposquatTlds = @('.net', '.org', '.co', '.info', '.us', '.biz')

$SeverityColors = @{
    'CRITICAL' = 'Red'
    'HIGH'     = 'Red'
    'MEDIUM'   = 'Yellow'
    'LOW'      = 'Cyan'
    'INFO'     = 'Gray'
    'PASS'     = 'Green'
}

$SeverityHex = @{
    'CRITICAL' = '#ff4444'
    'HIGH'     = '#ff6b35'
    'MEDIUM'   = '#ffa500'
    'LOW'      = '#00bcd4'
    'INFO'     = '#aaaaaa'
    'PASS'     = '#4caf50'
}

$GradeHex = @{
    'A+' = '#4caf50'
    'A'  = '#4caf50'
    'B'  = '#8bc34a'
    'C'  = '#ffa500'
    'D'  = '#ff6b35'
    'F'  = '#ff4444'
}

#endregion

#region -- DNS Helpers --

Function Invoke-DnsTextQuery {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Hostname
    )
    Try {
        $Results = Resolve-DnsName -Name $Hostname -Type TXT -Server $DnsServer -ErrorAction Stop
        $Records = @()
        ForEach ($R in $Results) {
            If ($R.Type -eq 'TXT') {
                If ($R.PSObject.Properties['Strings']) {
                    $Records += ($R.Strings -join '')
                }
                ElseIf ($R.PSObject.Properties['Text']) {
                    $Records += $R.Text
                }
            }
        }
        Return $Records
    }
    Catch {
        Return @()
    }
}

Function Invoke-DnsMxQuery {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain
    )
    Try {
        $Results = Resolve-DnsName -Name $Domain -Type MX -Server $DnsServer -ErrorAction Stop
        $Hosts = @()
        ForEach ($R in $Results) {
            If ($R.Type -eq 'MX') {
                $Hosts += $R.NameExchange.TrimEnd('.')
            }
        }
        Return $Hosts
    }
    Catch {
        Return @()
    }
}

Function Invoke-DnsCnameQuery {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Hostname
    )
    Try {
        $Results = Resolve-DnsName -Name $Hostname -Type CNAME -Server $DnsServer -ErrorAction Stop
        ForEach ($R in $Results) {
            If ($R.Type -eq 'CNAME') {
                Return $R.NameHost.TrimEnd('.')
            }
        }
    }
    Catch { }
    Return $Null
}

#endregion

#region -- Finding Builder --

Function New-Finding {
    Param(
        [String]$Category,
        [String]$Severity,
        [String]$Title,
        [String]$Detail,
        [String]$Recommendation = ''
    )
    Return [PSCustomObject]@{
        Category       = $Category
        Severity       = $Severity
        Title          = $Title
        Detail         = $Detail
        Recommendation = $Recommendation
    }
}

#endregion

#region -- Config / API Key --

Function Get-ShodanApiKey {
    # Loads a previously-saved Shodan API key from $ConfigFile, or prompts for
    # one and saves it for next time. The key is required - this script does
    # not run the Shodan section without one.
    If (Test-Path -Path $ConfigFile) {
        Try {
            $Config = Get-Content -Path $ConfigFile -Raw | ConvertFrom-Json
            If ($Config.ShodanApiKey) {
                Return [String]$Config.ShodanApiKey
            }
        }
        Catch {
            Write-Log -Message "Failed to read existing config file: $($_.Exception.Message)" -Level 'WARN'
        }
    }

    Write-Host ''
    Write-Host '  A Shodan API key is required for the internet-exposure check.' -ForegroundColor Yellow
    Write-Host '  Get a free key at https://account.shodan.io/register' -ForegroundColor Yellow
    $KeyInput = Read-Host '  Enter your Shodan API key'
    $KeyInput = $KeyInput.Trim()

    If (-Not $KeyInput) {
        Write-Host '  No API key entered. Exiting.' -ForegroundColor Red
        Write-Log -Message 'No Shodan API key provided at prompt' -Level 'ERROR'
        Exit 1
    }

    If (-Not (Test-Path -Path $ConfigDirectory)) {
        New-Item -ItemType Directory -Path $ConfigDirectory -Force | Out-Null
    }

    $NewConfig = @{ ShodanApiKey = $KeyInput }
    ($NewConfig | ConvertTo-Json) | Set-Content -Path $ConfigFile -Encoding UTF8
    Write-Host "  Saved key to $ConfigFile for future runs." -ForegroundColor Gray
    Write-Host '  (This file is plain text - restrict access to it like any other credential.)' -ForegroundColor Gray
    Write-Log -Message "Shodan API key saved to $ConfigFile"

    Return $KeyInput
}

#endregion

#region -- MX Analysis --

Function Invoke-MxCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [1/4] Checking MX records...' -ForegroundColor White
    Write-Log -Message "Starting MX check for $Domain"

    $MxHosts = Invoke-DnsMxQuery -Domain $Domain

    If ($MxHosts.Count -eq 0) {
        $Detail = "No MX records were found for $Domain." + [char]10 +
                  "This means the domain cannot receive email." + [char]10 +
                  "Note: Even non-receiving domains should have DMARC to prevent spoofing."
        $Rec    = "If this domain is not meant to receive email, add:" + [char]10 +
                  "  MX record: (empty/null MX - priority 0, target '.')" + [char]10 +
                  "  SPF: v=spf1 -all" + [char]10 +
                  "  DMARC: v=DMARC1; p=reject" + [char]10 +
                  "This explicitly signals the domain sends/receives no mail."
        $Findings.Add((New-Finding -Category 'MX' -Severity 'HIGH' `
            -Title 'No MX records found' -Detail $Detail -Recommendation $Rec))
        Write-Log -Message 'No MX records found' -Level 'WARN'
    }
    Else {
        $MxList = ($MxHosts | ForEach-Object { "  $_" }) -join [char]10
        $Detail = "MX hosts:" + [char]10 + $MxList
        $Findings.Add((New-Finding -Category 'MX' -Severity 'PASS' `
            -Title "MX records found ($($MxHosts.Count) records)" -Detail $Detail))
        Write-Log -Message "Found $($MxHosts.Count) MX record(s)"

        $MxString = ($MxHosts -join ' ').ToLower()
        $Provider = Get-MailProvider -MxString $MxString
        If ($Provider) {
            $Findings.Add((New-Finding -Category 'MX' -Severity 'INFO' `
                -Title "Mail provider detected: $Provider" `
                -Detail "Based on MX records, this domain appears to use $Provider."))
            Write-Log -Message "Detected mail provider: $Provider"
        }
    }
}

Function Get-MailProvider {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$MxString
    )
    $Providers = [Ordered]@{
        'google'             = 'Google Workspace (Gmail)'
        'googlemail'         = 'Google Workspace (Gmail)'
        'protection.outlook' = 'Microsoft 365 / Exchange Online'
        'outlook'            = 'Microsoft 365 / Exchange Online'
        'pphosted'           = 'Proofpoint'
        'mimecast'           = 'Mimecast'
        'mailgun'            = 'Mailgun'
        'sendgrid'           = 'SendGrid'
        'amazonses'          = 'Amazon SES'
        'secureserver'       = 'GoDaddy'
        'zoho'               = 'Zoho Mail'
        'fastmail'           = 'Fastmail'
        'protonmail'         = 'ProtonMail'
        'yahoodns'           = 'Yahoo Mail / Verizon'
    }
    ForEach ($Key in $Providers.Keys) {
        If ($MxString -like "*$Key*") { Return $Providers[$Key] }
    }
    Return $Null
}

#endregion

#region -- SPF Analysis --

Function Invoke-SpfCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [2/4] Checking SPF record...' -ForegroundColor White
    Write-Log -Message "Starting SPF check for $Domain"

    $TxtRecords = Invoke-DnsTextQuery -Hostname $Domain
    $SpfRecords = $TxtRecords | Where-Object { $_ -match '^v=spf1' }

    If (@($SpfRecords).Count -gt 1) {
        $SpfList = ($SpfRecords | ForEach-Object { "  $_" }) -join [char]10
        $Detail  = "Found $(@($SpfRecords).Count) TXT records starting with v=spf1:" + [char]10 +
                   $SpfList + [char]10 + [char]10 +
                   "RFC 7208 requires exactly ONE SPF record. Having multiple causes" + [char]10 +
                   "a PermError, which means SPF permanently fails for your domain."
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'CRITICAL' `
            -Title 'Multiple SPF records found - SPF is BROKEN' `
            -Detail $Detail `
            -Recommendation 'Merge all SPF records into a single TXT record. Delete the duplicates.'))
        Write-Log -Message "Multiple SPF records found ($(@($SpfRecords).Count))" -Level 'WARN'
        Return
    }

    If (@($SpfRecords).Count -eq 0) {
        $Detail = "No TXT record starting with 'v=spf1' was found at $Domain." + [char]10 +
                  "Without SPF, receiving servers cannot verify which mail servers" + [char]10 +
                  "are authorized to send on behalf of your domain."
        $Rec    = "Add a TXT record at $Domain :" + [char]10 +
                  "  v=spf1 include:_spf.google.com ~all" + [char]10 +
                  "(Adjust the include: to match your actual mail provider.)"
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'CRITICAL' `
            -Title 'No SPF record found' -Detail $Detail -Recommendation $Rec))
        Write-Log -Message 'No SPF record found' -Level 'WARN'
        Return
    }

    $SpfRecord = @($SpfRecords)[0].Trim()
    $ResultData['SpfRaw'] = $SpfRecord
    $Findings.Add((New-Finding -Category 'SPF' -Severity 'INFO' `
        -Title 'SPF record found' -Detail "Raw record: $SpfRecord"))
    Write-Log -Message "SPF record: $SpfRecord"

    # Count DNS-lookup mechanisms (RFC 7208 limit = 10)
    $Mechanisms  = $SpfRecord -split '\s+'
    $LookupMechs = @('include','a','mx','ptr','exists')
    $LookupCount = 0
    ForEach ($Mech in $Mechanisms) {
        ForEach ($Lm in $LookupMechs) {
            If ($Mech.ToLower().StartsWith($Lm)) { $LookupCount++; Break }
        }
    }
    $ResultData['SpfLookupCount'] = $LookupCount

    If ($LookupCount -gt 10) {
        $Detail = "SPF performs $LookupCount DNS lookups but RFC 7208 allows a maximum of 10." + [char]10 +
                  "Exceeding this causes a PermError, which means SPF permanently fails." + [char]10 +
                  "This is a very common problem as organizations add more mail services."
        $Rec    = "Options to fix:" + [char]10 +
                  "1. Remove unused include: mechanisms (old ESPs, services no longer used)" + [char]10 +
                  "2. Flatten redundant includes" + [char]10 +
                  "3. Use a managed SPF service (with caution - introduces vendor lock-in)"
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'CRITICAL' `
            -Title "SPF exceeds 10 DNS lookup limit ($LookupCount lookups)" `
            -Detail $Detail -Recommendation $Rec))
        Write-Log -Message "SPF lookup count $LookupCount exceeds limit" -Level 'WARN'
    }
    ElseIf ($LookupCount -ge 8) {
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'MEDIUM' `
            -Title "SPF is approaching the 10 DNS lookup limit ($LookupCount/10)" `
            -Detail "You are close to the limit. Adding more sending services could break SPF." `
            -Recommendation 'Review and remove any unused include: mechanisms.'))
        Write-Log -Message "SPF lookup count $LookupCount approaching limit" -Level 'WARN'
    }
    Else {
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'PASS' `
            -Title "SPF DNS lookup count is within limits ($LookupCount/10)" `
            -Detail "Current lookup count: $LookupCount. Safe to add more senders if needed."))
        Write-Log -Message "SPF lookup count OK: $LookupCount/10"
    }

    # all mechanism
    $AllMech = $Null
    ForEach ($Mech in $Mechanisms) {
        If ($Mech.ToLower() -in @('+all','-all','~all','?all','all')) {
            $AllMech = $Mech.ToLower()
            Break
        }
    }
    $ResultData['SpfAllMechanism'] = $AllMech

    If (-Not $AllMech) {
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'HIGH' `
            -Title "SPF record has no 'all' mechanism" `
            -Detail "Without an 'all' mechanism, SPF behavior for unlisted senders is undefined." `
            -Recommendation "End your SPF record with -all (hard fail) or ~all (soft fail)."))
    }
    ElseIf ($AllMech -eq '+all') {
        $Detail = "+all means any server on the internet passes SPF for your domain." + [char]10 +
                  "This completely negates the purpose of SPF."
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'CRITICAL' `
            -Title "SPF uses '+all' - allows EVERYONE to send as your domain" `
            -Detail $Detail `
            -Recommendation 'Change +all to -all (hard fail) immediately.'))
    }
    ElseIf ($AllMech -eq '?all') {
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'HIGH' `
            -Title "SPF uses '?all' (neutral) - provides no protection" `
            -Detail "?all means unlisted senders get a neutral result, not a failure." `
            -Recommendation 'Change ?all to ~all (soft fail) or -all (hard fail).'))
    }
    ElseIf ($AllMech -eq '~all') {
        $Detail = "~all marks unauthorized senders as soft fail. Most receivers accept" + [char]10 +
                  "these emails but may mark them as suspicious. Consider -all for stricter enforcement."
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'LOW' `
            -Title "SPF uses '~all' (soft fail)" `
            -Detail $Detail `
            -Recommendation "Consider upgrading to -all once you have confirmed all legitimate senders are listed."))
    }
    ElseIf ($AllMech -eq '-all') {
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'PASS' `
            -Title "SPF uses '-all' (hard fail) - strong protection" `
            -Detail "Unauthorized senders will hard-fail SPF. This is the recommended setting."))
    }

    # ptr mechanism check
    If ($Mechanisms | Where-Object { $_.ToLower().StartsWith('ptr') }) {
        $Detail = "The 'ptr' mechanism is deprecated in RFC 7208. It causes slow DNS lookups" + [char]10 +
                  "and is unreliable. Many receivers ignore it."
        $Findings.Add((New-Finding -Category 'SPF' -Severity 'MEDIUM' `
            -Title "SPF record uses 'ptr' mechanism - deprecated and slow" `
            -Detail $Detail `
            -Recommendation 'Remove the ptr mechanism and replace with ip4: or ip6: directives.'))
    }
}

#endregion

#region -- DKIM Analysis --

Function Invoke-DkimCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [3/4] Checking DKIM selectors...' -ForegroundColor White
    Write-Log -Message "Starting DKIM check for $Domain (probing $($CommonSelectors.Count) selectors)"

    $FoundSelectors = [System.Collections.Generic.List[Hashtable]]::new()

    ForEach ($Selector in $CommonSelectors) {
        $DkimHost   = "$Selector._domainkey.$Domain"
        $TxtRecords = Invoke-DnsTextQuery -Hostname $DkimHost
        ForEach ($Txt in $TxtRecords) {
            If ($Txt -match 'v=dkim1|p=') {
                $Preview = If ($Txt.Length -gt 120) { $Txt.Substring(0,120) + '...' } Else { $Txt }
                $FoundSelectors.Add(@{
                    Selector = $Selector
                    Host     = $DkimHost
                    Record   = $Preview
                    Full     = $Txt
                })
                Break
            }
        }
    }

    $ResultData['DkimSelectors'] = ($FoundSelectors | ForEach-Object { $_['Selector'] })

    If ($FoundSelectors.Count -eq 0) {
        $Detail = "Probed $($CommonSelectors.Count) common DKIM selectors - none returned a valid key." + [char]10 +
                  "This does not guarantee DKIM is absent (custom selectors are not probed)," + [char]10 +
                  "but no common selector was found. Check email headers from sent mail to" + [char]10 +
                  "find the actual selector in use."
        $Rec    = "1. Send a test email and inspect headers for the 'DKIM-Signature: s=' tag." + [char]10 +
                  "2. Use that selector to verify the TXT record at <selector>._domainkey.$Domain" + [char]10 +
                  "3. If DKIM is not configured, set it up with your mail provider."
        $Findings.Add((New-Finding -Category 'DKIM' -Severity 'HIGH' `
            -Title 'No DKIM records found (from common selectors)' `
            -Detail $Detail -Recommendation $Rec))
        Write-Log -Message 'No DKIM records found from common selectors' -Level 'WARN'
    }
    Else {
        ForEach ($Found in $FoundSelectors) {
            $Detail = "Host: $($Found['Host'])" + [char]10 + "Record: $($Found['Record'])"
            $Findings.Add((New-Finding -Category 'DKIM' -Severity 'PASS' `
                -Title "DKIM record found - selector: $($Found['Selector'])" `
                -Detail $Detail))
            Write-Log -Message "DKIM selector found: $($Found['Selector'])"

            # Revoked key check (empty p=)
            If ($Found['Full'] -match 'p=\s*[;">\s]|p=$') {
                $Detail = "An empty p= value means the key has been deliberately revoked." + [char]10 +
                          "All mail signed with this selector will fail DKIM validation."
                $Findings.Add((New-Finding -Category 'DKIM' -Severity 'CRITICAL' `
                    -Title "DKIM key is REVOKED for selector '$($Found['Selector'])'" `
                    -Detail $Detail `
                    -Recommendation 'Generate and publish a new DKIM key pair for this selector.'))
                Write-Log -Message "DKIM key revoked for selector $($Found['Selector'])" -Level 'WARN'
            }
        }
    }
}

#endregion

#region -- DMARC Analysis --

Function Invoke-DmarcCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [4/4] Checking DMARC record...' -ForegroundColor White
    Write-Log -Message "Starting DMARC check for $Domain"

    $DmarcHost = "_dmarc.$Domain"

    # CNAME trap check
    $CnameTarget = Invoke-DnsCnameQuery -Hostname $DmarcHost
    If ($CnameTarget) {
        $ResultData['DmarcCname'] = $CnameTarget
        $Detail = "_dmarc.$Domain resolves as a CNAME pointing to: $CnameTarget" + [char]10 +
                  "A CNAME at this location BLOCKS any DMARC TXT record from being placed here." + [char]10 +
                  "This means DMARC cannot be configured until the CNAME is removed."
        $Rec    = "1. Identify who placed the CNAME (likely a website platform like Turbify, Wix, Squarespace)." + [char]10 +
                  "2. Contact them to determine if the CNAME can be removed or relocated." + [char]10 +
                  "3. Once removed, add a TXT record at _dmarc.$Domain with your DMARC policy."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'CRITICAL' `
            -Title 'DMARC hostname hijacked by CNAME record' `
            -Detail $Detail -Recommendation $Rec))
        Write-Log -Message "DMARC CNAME trap detected - points to $CnameTarget" -Level 'WARN'
    }

    # TXT record lookup
    $TxtRecords   = Invoke-DnsTextQuery -Hostname $DmarcHost
    $DmarcRecords = $TxtRecords | Where-Object { $_ -match '^v=DMARC1' }

    If (@($DmarcRecords).Count -gt 1) {
        $RecList = ($DmarcRecords | ForEach-Object -Begin { $i = 1 } -Process { "  Record ${i}: $_"; $i++ }) -join [char]10
        $Detail  = "Found $(@($DmarcRecords).Count) TXT records starting with 'v=DMARC1' at _dmarc.$Domain :" + [char]10 + [char]10 +
                   $RecList + [char]10 + [char]10 +
                   "RFC 7489 requires exactly ONE DMARC record. When multiple exist," + [char]10 +
                   "receiving mail servers behave inconsistently and your intended" + [char]10 +
                   "enforcement level may be silently ignored."
        $Rec     = "1. Decide which record is correct and delete all others." + [char]10 +
                   "2. Only one TXT record starting with v=DMARC1 should exist at _dmarc.$Domain ." + [char]10 +
                   "3. Common cause: two platforms each published their own DMARC record."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'CRITICAL' `
            -Title "Multiple DMARC records found ($(@($DmarcRecords).Count)) - policy is undefined" `
            -Detail $Detail -Recommendation $Rec))
        Write-Log -Message "Multiple DMARC records found ($(@($DmarcRecords).Count))" -Level 'WARN'
        $DmarcRecord = @($DmarcRecords)[0]
    }
    ElseIf (@($DmarcRecords).Count -eq 0) {
        $Detail = "No TXT record starting with 'v=DMARC1' was found at _dmarc.$Domain ." + [char]10 +
                  "Without DMARC, anyone can send email impersonating @$Domain and receiving" + [char]10 +
                  "mail servers have no policy instruction to block or flag it."
        $Rec    = "Add a TXT record at _dmarc.$Domain :" + [char]10 +
                  "  v=DMARC1; p=none; rua=mailto:dmarc@$Domain" + [char]10 +
                  "Start with p=none to monitor before enforcing."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'CRITICAL' `
            -Title 'No DMARC record found' -Detail $Detail -Recommendation $Rec))
        Write-Log -Message 'No DMARC record found' -Level 'WARN'
        Return
    }
    Else {
        $DmarcRecord = @($DmarcRecords)[0]
    }

    $ResultData['DmarcRaw'] = $DmarcRecord
    $Findings.Add((New-Finding -Category 'DMARC' -Severity 'INFO' `
        -Title 'DMARC record found' -Detail "Raw record: $DmarcRecord"))
    Write-Log -Message "DMARC record: $DmarcRecord"

    $Tags = ConvertFrom-DmarcRecord -Record $DmarcRecord

    # v= validation
    If ($Tags['v'] -ne 'DMARC1') {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'CRITICAL' `
            -Title 'Invalid DMARC version tag' `
            -Detail "The v= tag must be exactly 'DMARC1'. Found: $($Tags['v'])" `
            -Recommendation 'Correct the v= tag to exactly: v=DMARC1'))
    }

    # p= policy
    $Policy = ($Tags['p'] -replace '\s','').ToLower()
    $ResultData['DmarcPolicy'] = $Policy

    If (-Not $Policy) {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'CRITICAL' `
            -Title 'Missing required p= (policy) tag' `
            -Detail 'The p= tag is required in every DMARC record.' `
            -Recommendation 'Add p=none (monitor), p=quarantine, or p=reject to your DMARC record.'))
    }
    ElseIf ($Policy -eq 'none') {
        $Detail = "p=none means failing emails are NOT quarantined or rejected." + [char]10 +
                  "This is acceptable as a starting point but provides no actual protection." + [char]10 +
                  "Spoofed emails will still reach recipients inboxes."
        $Rec    = "Review rua= aggregate reports for 2-4 weeks to identify all legitimate" + [char]10 +
                  "sending sources, then move to p=quarantine and eventually p=reject."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'MEDIUM' `
            -Title 'DMARC policy is p=none (monitor only)' -Detail $Detail -Recommendation $Rec))
    }
    ElseIf ($Policy -eq 'quarantine') {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'LOW' `
            -Title 'DMARC policy is p=quarantine' `
            -Detail 'Failing emails are sent to spam/junk. Good progress - consider moving to p=reject.' `
            -Recommendation 'Once confident all legitimate mail is passing, upgrade to p=reject.'))
    }
    ElseIf ($Policy -eq 'reject') {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'PASS' `
            -Title 'DMARC policy is p=reject (full enforcement)' `
            -Detail 'Failing emails are blocked outright. This is the gold standard.'))
    }
    Else {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'CRITICAL' `
            -Title "Invalid p= policy value: '$Policy'" `
            -Detail 'Valid values are: none, quarantine, reject' `
            -Recommendation 'Correct the p= tag to one of: none, quarantine, reject'))
    }

    # sp= subdomain policy
    $Sp = ($Tags['sp'] -replace '\s','').ToLower()
    $ResultData['DmarcSp'] = If ($Sp) { $Sp } Else { '(inherits p=)' }
    If ((-Not $Sp) -and ($Policy -in @('none','quarantine'))) {
        $Detail = "Subdomains inherit the parent policy (p=$Policy)." + [char]10 +
                  "If subdomains send mail, they are subject to the same weak policy."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'LOW' `
            -Title 'No subdomain policy (sp=) defined' `
            -Detail $Detail `
            -Recommendation 'Add sp=reject to explicitly protect subdomains, or sp=none to monitor them separately.'))
    }

    # pct=
    $PctStr = $Tags['pct']
    If (-Not $PctStr) { $PctStr = '100' }
    Try {
        $Pct = [Int]$PctStr
        $ResultData['DmarcPct'] = $Pct
        If ($Pct -lt 100 -and $Policy -ne 'none') {
            $Detail = "pct=$Pct means the policy is only applied to $Pct% of failing messages." + [char]10 +
                      "The remaining $(100 - $Pct)% are treated as if p=none."
            $Findings.Add((New-Finding -Category 'DMARC' -Severity 'LOW' `
                -Title "DMARC policy applies to only $Pct% of mail" `
                -Detail $Detail `
                -Recommendation "Increase pct to 100 once you are confident your legitimate mail passes."))
        }
        ElseIf ($Pct -eq 100) {
            $Findings.Add((New-Finding -Category 'DMARC' -Severity 'PASS' `
                -Title 'DMARC policy applies to 100% of mail' `
                -Detail 'pct=100 (or default). Full policy enforcement.'))
        }
    }
    Catch {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'MEDIUM' `
            -Title "Invalid pct= value: '$PctStr'" `
            -Detail 'pct= must be an integer between 1 and 100.' `
            -Recommendation 'Fix the pct= tag or remove it to use the default of 100.'))
    }

    # rua=
    $Rua = $Tags['rua']
    $ResultData['DmarcRua'] = $Rua
    If (-Not $Rua) {
        $Detail = "Without rua=, you receive no DMARC aggregate reports." + [char]10 +
                  "You have zero visibility into who is sending mail as your domain," + [char]10 +
                  "what is passing or failing, and whether you are being spoofed."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'HIGH' `
            -Title 'No aggregate reporting address (rua=) configured' `
            -Detail $Detail `
            -Recommendation "Add rua=mailto:dmarc@$Domain or use a DMARC reporting service."))
    }
    Else {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'PASS' `
            -Title 'Aggregate reports (rua=) configured' `
            -Detail "Reports will be sent to: $Rua"))
    }

    # ruf=
    $Ruf = $Tags['ruf']
    $ResultData['DmarcRuf'] = $Ruf
    If (-Not $Ruf) {
        $Detail = "ruf= provides per-failure forensic reports with details about individual" + [char]10 +
                  "failing messages. Not all mail providers send these, but they are useful" + [char]10 +
                  "for diagnosing specific delivery problems."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'LOW' `
            -Title 'No forensic reporting address (ruf=) configured' `
            -Detail $Detail `
            -Recommendation "Optionally add ruf=mailto:dmarc-forensic@$Domain"))
    }

    # adkim= / aspf=
    $Adkim = ($Tags['adkim'] -replace '\s','').ToLower()
    $Aspf  = ($Tags['aspf']  -replace '\s','').ToLower()
    If (-Not $Adkim) { $Adkim = 'r' }
    If (-Not $Aspf)  { $Aspf  = 'r' }
    $ResultData['DmarcAdkim'] = $Adkim
    $ResultData['DmarcAspf']  = $Aspf

    If ($Adkim -notin @('r','s')) {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'MEDIUM' `
            -Title "Invalid adkim= value: '$Adkim'" `
            -Detail "adkim= must be 'r' (relaxed) or 's' (strict)." `
            -Recommendation 'Fix adkim= to either r or s.'))
    }
    If ($Aspf -notin @('r','s')) {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'MEDIUM' `
            -Title "Invalid aspf= value: '$Aspf'" `
            -Detail "aspf= must be 'r' (relaxed) or 's' (strict)." `
            -Recommendation 'Fix aspf= to either r or s.'))
    }

    # fo=
    $Fo = $Tags['fo']
    If (-Not $Fo) { $Fo = '0' }
    $ResultData['DmarcFo'] = $Fo
    If ($Ruf -and $Fo -eq '0') {
        $Detail = "fo=0 (default) only generates forensic reports when ALL checks fail." + [char]10 +
                  "fo=1 generates a report if ANY check fails - more useful for debugging."
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'INFO' `
            -Title 'Forensic reports only sent when both SPF and DKIM fail (fo=0)' `
            -Detail $Detail `
            -Recommendation 'Consider fo=1 to get forensic reports when either SPF or DKIM fails.'))
    }

    # Unknown tags
    $KnownTags   = @('v','p','sp','rua','ruf','pct','adkim','aspf','fo','ri','rf')
    $UnknownTags = $Tags.Keys | Where-Object { $_ -notin $KnownTags }
    If ($UnknownTags) {
        $Findings.Add((New-Finding -Category 'DMARC' -Severity 'LOW' `
            -Title "Unknown DMARC tags found: $($UnknownTags -join ', ')" `
            -Detail 'Unknown tags are ignored by receivers but may indicate a typo.' `
            -Recommendation 'Review and remove or correct any unrecognized tags.'))
    }
}

Function ConvertFrom-DmarcRecord {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Record
    )
    $Tags   = @{}
    $Record = $Record.Trim().Trim('"').Trim("'")
    $Parts  = $Record -split ';' | Where-Object { $_.Trim() -ne '' }
    ForEach ($Part in $Parts) {
        $Part = $Part.Trim()
        If ($Part -match '^([^=]+)=(.*)$') {
            $Key        = $Matches[1].Trim().ToLower()
            $Value      = $Matches[2].Trim()
            $Tags[$Key] = $Value
        }
    }
    Return $Tags
}

#endregion

#region -- BIMI --

Function Invoke-BimiCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [5/13] Checking for a BIMI record (brand logo in inbox)...' -ForegroundColor White
    Write-Log -Message "Starting BIMI check for $Domain"

    Try {
        $Records = Resolve-DnsName -Name "default._bimi.$Domain" -Type TXT -Server $DnsServer -ErrorAction Stop
        $BimiRecord = ($Records | Where-Object { $_.Strings -match '^v=BIMI1' } | Select-Object -First 1)
    }
    Catch {
        $BimiRecord = $Null
    }

    If ($BimiRecord) {
        $ResultData['BimiFound'] = $True
        $Findings.Add((New-Finding -Category 'BIMI' -Severity 'PASS' `
            -Title 'BIMI record found' `
            -Detail "A BIMI record is published - some mail providers (Gmail, Yahoo) will show the organization's logo on inbound mail. This typically requires DMARC to already be at enforcement (p=quarantine or p=reject), so its presence is a sign of a more mature email setup."))
    }
    Else {
        $ResultData['BimiFound'] = $False
        $Findings.Add((New-Finding -Category 'BIMI' -Severity 'INFO' `
            -Title 'No BIMI record found' `
            -Detail 'Not a gap by itself (BIMI adoption is still low, and it depends on DMARC already being enforced) - informational only. Worth revisiting once DMARC is at p=reject.'))
    }
}

#endregion

#region -- DNSSEC --

Function Invoke-DnssecCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [6/13] Checking for DNSSEC...' -ForegroundColor White
    Write-Log -Message "Starting DNSSEC check for $Domain"

    Try {
        $DnsKeyRecords = Resolve-DnsName -Name $Domain -Type DNSKEY -Server $DnsServer -ErrorAction Stop
    }
    Catch {
        $DnsKeyRecords = $Null
    }

    If ($DnsKeyRecords) {
        $ResultData['DnssecEnabled'] = $True
        $Findings.Add((New-Finding -Category 'DNSSEC' -Severity 'PASS' `
            -Title 'DNSSEC appears to be enabled' `
            -Detail 'A DNSKEY record was found for this domain, indicating the DNS zone is signed. This protects against DNS spoofing/cache-poisoning attacks that could otherwise redirect visitors or mail to an attacker-controlled server.'))
    }
    Else {
        $ResultData['DnssecEnabled'] = $False
        $Findings.Add((New-Finding -Category 'DNSSEC' -Severity 'LOW' `
            -Title 'DNSSEC does not appear to be enabled' `
            -Detail 'No DNSKEY record found. This means DNS responses for this domain aren''t cryptographically signed - a fairly common gap (most registrars require a manual step to enable it), and low urgency, but worth knowing about.' `
            -Recommendation 'Enable DNSSEC signing with the domain''s registrar/DNS host if they support it.'))
    }
}

#endregion

#region -- RBL / Blacklist Check --

Function ConvertTo-ReversedIp {
    Param([Parameter(Mandatory = $True)] [String]$IpAddress)
    Return ($IpAddress -split '\.')[3, 2, 1, 0] -join '.'
}

Function Invoke-RblCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [7/13] Checking mail server IPs against public blacklists...' -ForegroundColor White
    Write-Log -Message "Starting RBL check for $Domain"

    Try {
        $MxHosts = (Resolve-DnsName -Name $Domain -Type MX -Server $DnsServer -ErrorAction Stop |
            Where-Object { $_.Type -eq 'MX' } | Select-Object -ExpandProperty NameExchange -Unique)
    }
    Catch {
        $Findings.Add((New-Finding -Category 'RBL' -Severity 'INFO' -Title 'Could not resolve MX hosts for blacklist check' -Detail "Error: $($_.Exception.Message)"))
        Return
    }

    If (-Not $MxHosts) {
        $Findings.Add((New-Finding -Category 'RBL' -Severity 'INFO' -Title 'No MX hosts found - nothing to check against blacklists' -Detail ''))
        Return
    }

    $MailIps = New-Object System.Collections.Generic.HashSet[String]
    ForEach ($MxHost in $MxHosts) {
        Try {
            (Resolve-DnsName -Name $MxHost -Type A -Server $DnsServer -ErrorAction Stop |
                Where-Object { $_.Type -eq 'A' }) | ForEach-Object { [Void]$MailIps.Add($_.IPAddress) }
        }
        Catch { }
    }

    $ListedAny = $False
    ForEach ($Ip in $MailIps) {
        $Reversed = ConvertTo-ReversedIp -IpAddress $Ip
        ForEach ($Zone in $RblZones) {
            Try {
                $Lookup = Resolve-DnsName -Name "$Reversed.$Zone" -Type A -Server $DnsServer -ErrorAction Stop
                If ($Lookup) {
                    $ListedAny = $True
                    $Findings.Add((New-Finding -Category 'RBL' -Severity 'HIGH' `
                        -Title "Mail server $Ip is listed on $Zone" `
                        -Detail "This mail server IP appears on a public real-time blacklist. Receiving mail servers that consult this list may reject or spam-file mail sent from it - a listing usually means the IP has sent spam or was previously compromised (possibly by a prior tenant on a shared IP, not necessarily this organization's own doing)." `
                        -Recommendation "Request delisting from $Zone after confirming/resolving the underlying cause, and check whether this IP is shared hosting."))
                }
            }
            Catch {
                # NXDOMAIN is the expected/normal result (not listed) - no finding needed.
            }
        }
    }

    If (-Not $ListedAny) {
        $Findings.Add((New-Finding -Category 'RBL' -Severity 'PASS' `
            -Title 'No mail server IPs found on checked blacklists' `
            -Detail "Checked $($MailIps.Count) mail server IP(s) against: $($RblZones -join ', ')."))
    }
}

#endregion

#region -- WHOIS / RDAP Analysis --

Function Invoke-WhoisCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [8/13] Checking domain registration (RDAP)...' -ForegroundColor White
    Write-Log -Message "Starting RDAP check for $Domain"

    Try {
        $Rdap = Invoke-RestMethod -Uri "https://rdap.org/domain/$Domain" -ErrorAction Stop -TimeoutSec 15
    }
    Catch {
        $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'INFO' `
            -Title 'RDAP lookup unavailable' `
            -Detail "Could not retrieve registration data for $Domain (registry may not support RDAP, or the domain is not registered as expected)." `
            -Recommendation 'Verify manually via a WHOIS lookup if registration details are needed.'))
        Write-Log -Message "RDAP lookup failed: $($_.Exception.Message)" -Level 'WARN'
        Return
    }

    # Registrar
    $Registrar = $Null
    ForEach ($Entity in $Rdap.entities) {
        If ($Entity.roles -contains 'registrar') {
            $Registrar = $Entity.vcardArray[1] | Where-Object { $_[0] -eq 'fn' } | ForEach-Object { $_[3] }
            If (-Not $Registrar) { $Registrar = $Entity.handle }
            Break
        }
    }
    $ResultData['WhoisRegistrar'] = $Registrar
    If ($Registrar) {
        $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'INFO' `
            -Title "Registrar: $Registrar" -Detail "Domain is registered through $Registrar."))
    }

    # Registration / expiration events
    $CreatedEvent = $Rdap.events | Where-Object { $_.eventAction -eq 'registration' } | Select-Object -First 1
    $ExpiryEvent  = $Rdap.events | Where-Object { $_.eventAction -in @('expiration') } | Select-Object -First 1

    If ($CreatedEvent) {
        Try {
            $CreatedDate = [DateTime]::Parse($CreatedEvent.eventDate)
            $ResultData['WhoisCreated'] = $CreatedDate
            $AgeDays = (Get-Date) - $CreatedDate
            $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'INFO' `
                -Title "Domain created: $($CreatedDate.ToString('yyyy-MM-dd')) ($([Math]::Round($AgeDays.TotalDays)) days ago)" `
                -Detail "Registration date per RDAP."))

            If ($AgeDays.TotalDays -lt 90) {
                $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'MEDIUM' `
                    -Title 'Domain was registered very recently (under 90 days)' `
                    -Detail 'A recently registered domain is worth a quick sanity check - confirm this matches the organization''s known timeline (e.g. rebrand, new entity) rather than an unexpected change.' `
                    -Recommendation 'Confirm the registration date lines up with a known business event.'))
            }
        }
        Catch { }
    }

    If ($ExpiryEvent) {
        Try {
            $ExpiryDate = [DateTime]::Parse($ExpiryEvent.eventDate)
            $ResultData['WhoisExpiry'] = $ExpiryDate
            $DaysLeft = ($ExpiryDate - (Get-Date)).TotalDays

            If ($DaysLeft -lt 0) {
                $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'CRITICAL' `
                    -Title 'Domain registration has EXPIRED' `
                    -Detail "Expiration date: $($ExpiryDate.ToString('yyyy-MM-dd'))" `
                    -Recommendation 'Renew immediately - an expired domain can be lost to another registrant.'))
            }
            ElseIf ($DaysLeft -lt 30) {
                $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'HIGH' `
                    -Title "Domain registration expires soon ($([Math]::Round($DaysLeft)) days)" `
                    -Detail "Expiration date: $($ExpiryDate.ToString('yyyy-MM-dd'))" `
                    -Recommendation 'Confirm auto-renew is enabled, or renew manually before expiry.'))
            }
            Else {
                $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'PASS' `
                    -Title "Domain registration valid through $($ExpiryDate.ToString('yyyy-MM-dd'))" `
                    -Detail "$([Math]::Round($DaysLeft)) days remaining."))
            }
        }
        Catch { }
    }

    # Privacy / redaction
    $RedactedText = ($Rdap | ConvertTo-Json -Depth 6 -Compress)
    If ($RedactedText -match 'REDACTED FOR PRIVACY|Privacy Protect|WhoisGuard|Domains By Proxy') {
        $Findings.Add((New-Finding -Category 'WHOIS' -Severity 'INFO' `
            -Title 'Registrant contact details are privacy-protected' `
            -Detail 'A privacy/proxy service is masking the registrant''s WHOIS contact info. Common and not inherently a concern.'))
    }
}

#endregion

#region -- TLS Analysis --

Function Invoke-TlsCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [9/13] Checking TLS/certificate posture (SSL Labs)...' -ForegroundColor White
    Write-Log -Message "Starting SSL Labs check for $Domain"

    Try {
        # Kick off (or fetch cached) analysis
        $Uri = "https://api.ssllabs.com/api/v3/analyze?host=$Domain&fromCache=on&maxAge=24&all=done"
        $MaxAttempts = 20
        $Attempt     = 0
        $Result      = $Null

        Do {
            $Attempt++
            $Result = Invoke-RestMethod -Uri $Uri -ErrorAction Stop -TimeoutSec 20
            If ($Result.status -in @('READY','ERROR')) { Break }
            Start-Sleep -Seconds 10
        } While ($Attempt -lt $MaxAttempts)

        If ($Result.status -eq 'ERROR') {
            $Findings.Add((New-Finding -Category 'TLS' -Severity 'INFO' `
                -Title 'SSL Labs could not assess this host' `
                -Detail "SSL Labs returned an error status (often means the host isn't reachable on 443 from their scanners, or doesn't do TLS)."))
            Return
        }

        If ($Result.status -ne 'READY') {
            $NotReadyDetail = "The scan did not complete within the wait window. Re-run later, or check https://www.ssllabs.com/ssltest/analyze.html?d=$Domain directly."
            $Findings.Add((New-Finding -Category 'TLS' -Severity 'INFO' `
                -Title 'SSL Labs scan still in progress' `
                -Detail $NotReadyDetail))
            Return
        }

        $Endpoint = $Result.endpoints | Select-Object -First 1
        If (-Not $Endpoint) {
            $Findings.Add((New-Finding -Category 'TLS' -Severity 'INFO' -Title 'No SSL Labs endpoint data returned' -Detail 'No further detail available.'))
            Return
        }

        $Grade = $Endpoint.grade
        $ResultData['TlsGrade'] = $Grade
        $GradeSeverity = Switch -Regex ($Grade) {
            '^A'    { 'PASS' }
            '^B'    { 'LOW' }
            '^C'    { 'MEDIUM' }
            Default { 'HIGH' }
        }
        $Findings.Add((New-Finding -Category 'TLS' -Severity $GradeSeverity `
            -Title "SSL Labs grade: $Grade" -Detail "Overall TLS configuration grade for $Domain."))

        $Protocols = $Endpoint.details.protocols | ForEach-Object { "$($_.name) $($_.version)" }
        If ($Protocols -match 'SSL|TLS 1\.0|TLS 1\.1') {
            $Findings.Add((New-Finding -Category 'TLS' -Severity 'HIGH' `
                -Title 'Outdated TLS/SSL protocol versions are enabled' `
                -Detail "Enabled protocols: $($Protocols -join ', ')" `
                -Recommendation 'Disable SSLv3/TLS 1.0/TLS 1.1 - only TLS 1.2 and TLS 1.3 should be enabled.'))
        }

        $CertExpiry = $Endpoint.details.cert.notAfter
        If ($CertExpiry) {
            $ExpiryDate = [DateTimeOffset]::FromUnixTimeMilliseconds($CertExpiry).DateTime
            $DaysLeft   = ($ExpiryDate - (Get-Date)).TotalDays
            $ResultData['TlsCertExpiry'] = $ExpiryDate
            If ($DaysLeft -lt 14) {
                $Findings.Add((New-Finding -Category 'TLS' -Severity 'HIGH' `
                    -Title "TLS certificate expires very soon ($([Math]::Round($DaysLeft)) days)" `
                    -Detail "Expiry: $($ExpiryDate.ToString('yyyy-MM-dd'))" `
                    -Recommendation 'Renew the certificate before it expires to avoid browser warnings/outages.'))
            }
            ElseIf ($DaysLeft -lt 30) {
                $Findings.Add((New-Finding -Category 'TLS' -Severity 'MEDIUM' `
                    -Title "TLS certificate expires within 30 days ($([Math]::Round($DaysLeft)) days)" `
                    -Detail "Expiry: $($ExpiryDate.ToString('yyyy-MM-dd'))"))
            }
        }
    }
    Catch {
        $Findings.Add((New-Finding -Category 'TLS' -Severity 'INFO' `
            -Title 'TLS check could not be completed' `
            -Detail "Error: $($_.Exception.Message)"))
        Write-Log -Message "SSL Labs check failed: $($_.Exception.Message)" -Level 'WARN'
    }
}

#endregion

#region -- HTTP Security Headers --

Function Invoke-HeaderCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [10/13] Checking HTTP security headers...' -ForegroundColor White
    Write-Log -Message "Starting HTTP header check for $Domain"

    Try {
        $Response = Invoke-WebRequest -Uri "https://$Domain" -Method Get -TimeoutSec 15 -MaximumRedirection 3 -ErrorAction Stop
        $Headers  = $Response.Headers
        $ResultData['HttpStatusCode'] = $Response.StatusCode
    }
    Catch {
        $Findings.Add((New-Finding -Category 'HEADERS' -Severity 'INFO' `
            -Title 'Could not retrieve the site over HTTPS' `
            -Detail "Error: $($_.Exception.Message)" `
            -Recommendation 'Confirm the site serves HTTPS on port 443.'))
        Write-Log -Message "HTTP header check failed: $($_.Exception.Message)" -Level 'WARN'
        Return
    }

    $ChecksList = @(
        @{ Header = 'Strict-Transport-Security'; Severity = 'MEDIUM'; Note = 'Without HSTS, browsers may connect over plain HTTP first, exposing a downgrade window.' }
        @{ Header = 'X-Frame-Options';            Severity = 'MEDIUM'; Note = 'Missing clickjacking protection (unless enforced via CSP frame-ancestors).' }
        @{ Header = 'X-Content-Type-Options';      Severity = 'LOW';    Note = 'Missing MIME-sniffing protection.' }
        @{ Header = 'Content-Security-Policy';     Severity = 'LOW';    Note = 'No CSP - a defense-in-depth control against XSS/injection is absent.' }
        @{ Header = 'Referrer-Policy';             Severity = 'INFO';  Note = 'No explicit referrer policy set (browser default is used).' }
    )

    ForEach ($Check in $ChecksList) {
        If ($Headers.ContainsKey($Check.Header)) {
            $Findings.Add((New-Finding -Category 'HEADERS' -Severity 'PASS' `
                -Title "$($Check.Header) is set" -Detail "Value: $($Headers[$Check.Header] -join '; ')"))
        }
        Else {
            $Findings.Add((New-Finding -Category 'HEADERS' -Severity $Check.Severity `
                -Title "$($Check.Header) is missing" -Detail $Check.Note `
                -Recommendation "Add the $($Check.Header) header to HTTP responses."))
        }
    }

    # Server / X-Powered-By version disclosure
    ForEach ($DiscloseHeader in @('Server','X-Powered-By')) {
        If ($Headers.ContainsKey($DiscloseHeader) -and $Headers[$DiscloseHeader]) {
            $Value = ($Headers[$DiscloseHeader] -join '; ')
            If ($Value -match '\d') {
                $Findings.Add((New-Finding -Category 'HEADERS' -Severity 'LOW' `
                    -Title "$DiscloseHeader header discloses version info" `
                    -Detail "Value: $Value" `
                    -Recommendation "Suppress or genericize the $DiscloseHeader header to reduce fingerprinting."))
            }
        }
    }
}

#endregion

#region -- Certificate Transparency / Subdomain Exposure --

Function Invoke-SubdomainCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [11/13] Checking certificate-transparency logs for exposed subdomains...' -ForegroundColor White
    Write-Log -Message "Starting crt.sh check for $Domain"

    Try {
        $Uri     = "https://crt.sh/?q=%25.$Domain&output=json"
        $Records = Invoke-RestMethod -Uri $Uri -ErrorAction Stop -TimeoutSec 30
    }
    Catch {
        $Findings.Add((New-Finding -Category 'SUBDOMAINS' -Severity 'INFO' `
            -Title 'Certificate-transparency lookup failed' `
            -Detail "Error: $($_.Exception.Message)"))
        Write-Log -Message "crt.sh check failed: $($_.Exception.Message)" -Level 'WARN'
        Return
    }

    $AllNames = New-Object System.Collections.Generic.HashSet[String]
    ForEach ($Record in $Records) {
        ForEach ($Line in ($Record.name_value -split "`n")) {
            $Clean = $Line.Trim().ToLower().TrimStart('*.')
            If ($Clean -and $Clean.EndsWith($Domain.ToLower())) {
                [Void]$AllNames.Add($Clean)
            }
        }
    }

    $SubdomainList = @($AllNames) | Sort-Object
    $ResultData['SubdomainCount'] = $SubdomainList.Count
    $ResultData['SubdomainList']  = $SubdomainList

    $Findings.Add((New-Finding -Category 'SUBDOMAINS' -Severity 'INFO' `
        -Title "$($SubdomainList.Count) distinct hostnames found in certificate-transparency logs" `
        -Detail "This includes the base domain, active subdomains, and any historical/forgotten hosts that were ever issued a public certificate."))

    $RiskyFound = [System.Collections.Generic.List[String]]::new()
    ForEach ($Name in $SubdomainList) {
        $HostLabel = $Name.Split('.')[0]
        $Tokens    = $HostLabel -split '[-_]'
        $IsRisky   = $False
        ForEach ($Pattern in $RiskySubdomainPatterns) {
            If ($HostLabel -eq $Pattern -or $Tokens -contains $Pattern) {
                $IsRisky = $True
                Break
            }
        }
        If ($IsRisky) { [Void]$RiskyFound.Add($Name) }
    }

    If ($RiskyFound) {
        $ListText = ($RiskyFound | ForEach-Object { "  $_" }) -join [char]10
        $Detail   = "Hostnames matching dev/test/admin/remote-access naming patterns:" + [char]10 + $ListText + [char]10 + [char]10 +
                    "A certificate having been issued does not by itself mean the host is live or reachable - but it's worth confirming these aren't forgotten dev/admin surfaces still resolving."
        $Findings.Add((New-Finding -Category 'SUBDOMAINS' -Severity 'MEDIUM' `
            -Title "$($RiskyFound.Count) potentially sensitive subdomain name(s) found" `
            -Detail $Detail `
            -Recommendation 'Verify each still needs to be publicly resolvable; decommission or restrict access to any that don''t.'))
    }
    Else {
        $Findings.Add((New-Finding -Category 'SUBDOMAINS' -Severity 'PASS' `
            -Title 'No obviously sensitive subdomain naming patterns found' `
            -Detail 'Certificate-transparency logs did not surface any dev/test/admin-style hostnames.'))
    }
}

#endregion

#region -- Shodan Exposure --

Function Invoke-ShodanCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [Parameter(Mandatory = $True)]
        [String]$ApiKey,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [12/13] Checking internet-facing exposure (Shodan)...' -ForegroundColor White
    Write-Log -Message "Starting Shodan check for $Domain"

    Try {
        $ResolvedIps = (Resolve-DnsName -Name $Domain -Type A -Server $DnsServer -ErrorAction Stop |
            Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress -Unique)
    }
    Catch {
        $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'INFO' `
            -Title 'Could not resolve an IP address to check against Shodan' `
            -Detail "Error: $($_.Exception.Message)"))
        Return
    }

    If (-Not $ResolvedIps) {
        $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'INFO' -Title 'No A record found - nothing to check against Shodan' -Detail ''))
        Return
    }

    ForEach ($Ip in $ResolvedIps) {
        Try {
            $HostData = Invoke-RestMethod -Uri "https://api.shodan.io/shodan/host/$Ip`?key=$ApiKey" -ErrorAction Stop -TimeoutSec 20
        }
        Catch {
            $StatusCode = $_.Exception.Response.StatusCode.value__
            If ($StatusCode -eq 404) {
                $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'PASS' `
                    -Title "$Ip has no data indexed by Shodan" `
                    -Detail 'Shodan has not indexed any exposed services for this IP. This does not guarantee nothing is exposed, only that Shodan''s scanners haven''t recorded anything.'))
            }
            ElseIf ($StatusCode -eq 401) {
                $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'INFO' `
                    -Title 'Shodan API key was rejected (401)' `
                    -Detail 'Check that the API key in the config file is valid.' `
                    -Recommendation "Delete $ConfigFile and re-run to enter a new key."))
            }
            Else {
                $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'INFO' `
                    -Title "Shodan lookup for $Ip failed" -Detail "Error: $($_.Exception.Message)"))
            }
            Continue
        }

        $Ports = @($HostData.ports | Sort-Object)
        $ResultData['ShodanPorts'] = $Ports
        $ResultData['ShodanOrg']   = $HostData.org

        If ($Ports.Count -gt 0) {
            $PortsDetail = "Ports: $($Ports -join ', ')" + [char]10 + "Org/ISP on record: $($HostData.org)"
            $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'INFO' `
                -Title "$Ip has $($Ports.Count) port(s) indexed as open by Shodan" `
                -Detail $PortsDetail))
        }

        ForEach ($Port in $Ports) {
            If ($RiskyPorts.Contains([Int]$Port)) {
                $Label = $RiskyPorts[[Int]$Port]
                $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'HIGH' `
                    -Title "Port $Port ($Label) appears exposed to the internet on $Ip" `
                    -Detail "Shodan's index shows this port open and responding on $Ip. If this is not intentionally internet-facing, it's a meaningful exposure." `
                    -Recommendation 'Restrict this service to a VPN/firewall-allowlisted access path, or confirm it is intentionally public and hardened.'))
            }
        }

        If ($HostData.vulns) {
            $VulnList = ($HostData.vulns.PSObject.Properties.Name | Select-Object -First 10) -join ', '
            $Findings.Add((New-Finding -Category 'SHODAN' -Severity 'CRITICAL' `
                -Title "Shodan associates known CVE(s) with $Ip" `
                -Detail "CVEs: $VulnList" `
                -Recommendation 'Cross-reference these CVEs against the actual software/version in use and patch as needed.'))
        }
    }
}

#endregion

#region -- Typosquat / Lookalike Domain Sweep --

Function Get-TyposquatCandidates {
    Param([Parameter(Mandatory = $True)] [String]$Label)

    $Candidates = New-Object System.Collections.Generic.HashSet[String]

    # Single-character omission
    For ($i = 0; $i -lt $Label.Length; $i++) {
        [Void]$Candidates.Add($Label.Remove($i, 1))
    }

    # Adjacent-character transposition
    For ($i = 0; $i -lt ($Label.Length - 1); $i++) {
        $Chars = $Label.ToCharArray()
        $Temp = $Chars[$i]
        $Chars[$i] = $Chars[$i + 1]
        $Chars[$i + 1] = $Temp
        [Void]$Candidates.Add(-join $Chars)
    }

    # Single-character duplication
    For ($i = 0; $i -lt $Label.Length; $i++) {
        [Void]$Candidates.Add($Label.Insert($i, $Label[$i].ToString()))
    }

    # Common look-alike character substitutions
    $SubPairs = @{ 'o' = '0'; '0' = 'o'; 'l' = '1'; 'i' = '1'; 'e' = '3'; 's' = '5' }
    ForEach ($From In $SubPairs.Keys) {
        If ($Label.Contains($From)) {
            $Idx = $Label.IndexOf($From)
            [Void]$Candidates.Add($Label.Remove($Idx, 1).Insert($Idx, $SubPairs[$From]))
        }
    }

    [Void]$Candidates.Remove($Label)
    Return @($Candidates) | Select-Object -First 45
}

Function Invoke-TyposquatCheck {
    Param(
        [Parameter(Mandatory = $True)]
        [String]$Domain,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    Write-Host '  [13/13] Sweeping for registered lookalike/typosquat domains...' -ForegroundColor White
    Write-Log -Message "Starting typosquat sweep for $Domain"

    $Parts = $Domain.Split('.')
    If ($Parts.Count -lt 2) {
        $Findings.Add((New-Finding -Category 'TYPOSQUAT' -Severity 'INFO' -Title 'Skipped typosquat sweep - unexpected domain format' -Detail ''))
        Return
    }
    $Label = $Parts[0]
    $BaseTld = '.' + ($Parts[1..($Parts.Count - 1)] -join '.')

    $Candidates = New-Object System.Collections.Generic.List[String]
    ForEach ($Alt In (Get-TyposquatCandidates -Label $Label)) {
        $Candidates.Add("$Alt$BaseTld")
    }
    ForEach ($Tld In $TyposquatTlds) {
        If ($Tld -ne $BaseTld) { $Candidates.Add("$Label$Tld") }
    }

    $Found = New-Object System.Collections.Generic.List[String]
    ForEach ($Candidate In $Candidates) {
        Try {
            $Resolved = Resolve-DnsName -Name $Candidate -Type A -Server $DnsServer -ErrorAction Stop
            If ($Resolved) { [Void]$Found.Add($Candidate) }
        }
        Catch {
            # NXDOMAIN / no resolution is the expected, normal result - not a finding.
        }
    }

    $ResultData['TyposquatChecked'] = $Candidates.Count
    $ResultData['TyposquatFound']   = @($Found)

    If ($Found.Count -gt 0) {
        $ListText = ($Found | ForEach-Object { "  $_" }) -join [char]10
        $Detail = "The following lookalike domain(s) resolve to a live host:" + [char]10 + $ListText + [char]10 + [char]10 +
                  "A registered, resolving lookalike domain doesn't prove malicious intent - it could be defensively registered by the organization itself, or an unrelated party - but it's worth a quick look at what each one actually hosts."
        $Findings.Add((New-Finding -Category 'TYPOSQUAT' -Severity 'MEDIUM' `
            -Title "$($Found.Count) lookalike domain(s) found registered and resolving" `
            -Detail $Detail `
            -Recommendation 'Visit each lookalike domain to check what it hosts; consider defensive registration of the most likely ones if none are already owned by the organization.'))
    }
    Else {
        $Findings.Add((New-Finding -Category 'TYPOSQUAT' -Severity 'PASS' `
            -Title 'No obvious lookalike domains found resolving' `
            -Detail "Checked $($Candidates.Count) common typo/lookalike variants of $Domain. This covers common patterns (character swaps, omissions, duplications, look-alike substitutions, alternate TLDs) - not an exhaustive brand-protection sweep."))
    }
}

#endregion

#region -- Grading --

Function Get-EmailSecurityGrade {
    # Scoped to email-relevant categories only (MX/SPF/DKIM/DMARC/RBL) so that
    # unrelated findings (e.g. a missing HSTS header) don't affect this grade.
    Param(
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    $EmailCategories = @('MX', 'SPF', 'DKIM', 'DMARC', 'RBL')
    $Scoped = $Findings | Where-Object { $_.Category -in $EmailCategories }

    # A mail server already on a public blacklist is a live, active problem -
    # it overrides everything else regardless of how well DMARC/SPF are set up.
    If (($Scoped | Where-Object { $_.Category -eq 'RBL' -and $_.Severity -eq 'HIGH' })) { Return 'F' }

    $CriticalCount = ($Scoped | Where-Object { $_.Severity -eq 'CRITICAL' }).Count
    $HighCount     = ($Scoped | Where-Object { $_.Severity -eq 'HIGH'     }).Count
    $MediumCount   = ($Scoped | Where-Object { $_.Severity -eq 'MEDIUM'   }).Count

    If ($CriticalCount -ge 1) { Return 'F' }
    If ($HighCount     -ge 2) { Return 'D' }
    If ($HighCount     -eq 1 -or $MediumCount -ge 3) { Return 'C' }
    If ($MediumCount   -ge 1) { Return 'B' }

    $HasReject  = $ResultData['DmarcPolicy']    -eq 'reject'
    $HasRua     = [Bool]$ResultData['DmarcRua']
    $HasDkim    = ($ResultData['DkimSelectors'] | Measure-Object).Count -gt 0
    $HasSpfHard = $ResultData['SpfAllMechanism'] -eq '-all'

    If ($HasReject -and $HasRua -and $HasDkim -and $HasSpfHard) { Return 'A+' }
    If ($HasReject -and $HasRua)                                 { Return 'A'  }
    Return 'B'
}

Function Get-ExposureGrade {
    # Same letter-grade logic as Get-EmailSecurityGrade, but scoped to the
    # non-email categories (WHOIS/TLS/HEADERS/SUBDOMAINS/SHODAN/DNSSEC) so email
    # authentication issues don't muddy the external-exposure score, and
    # vice versa.
    Param(
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings
    )

    $ExposureCategories = @('WHOIS','TLS','HEADERS','SUBDOMAINS','SHODAN','DNSSEC')
    $Scoped = $Findings | Where-Object { $_.Category -in $ExposureCategories }

    $CriticalCount = ($Scoped | Where-Object { $_.Severity -eq 'CRITICAL' }).Count
    $HighCount     = ($Scoped | Where-Object { $_.Severity -eq 'HIGH'     }).Count
    $MediumCount   = ($Scoped | Where-Object { $_.Severity -eq 'MEDIUM'   }).Count

    If ($CriticalCount -ge 1) { Return 'F' }
    If ($HighCount     -ge 2) { Return 'D' }
    If ($HighCount     -eq 1 -or $MediumCount -ge 3) { Return 'C' }
    If ($MediumCount   -ge 1) { Return 'B' }
    Return 'A'
}

#endregion

#region -- Console Report --

Function Write-ConsoleReport {
    Param(
        [Parameter(Mandatory = $True)] [String]$Domain,
        [Parameter(Mandatory = $True)] [String]$ScanTime,
        [Parameter(Mandatory = $True)] [String]$Grade,
        [Parameter(Mandatory = $True)] [String]$ExposureGrade,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings
    )

    Function Get-GradeConsoleColor {
        Param([String]$G)
        Switch ($G) {
            'A+' { Return 'Green'  }
            'A'  { Return 'Green'  }
            'B'  { Return 'Green'  }
            'C'  { Return 'Yellow' }
            'D'  { Return 'Red'    }
            'F'  { Return 'Red'    }
            Default { Return 'White' }
        }
    }

    Write-Host ''
    Write-Host ('=' * 56) -ForegroundColor Cyan
    Write-Host '  External Exposure Analyzer' -ForegroundColor Cyan
    Write-Host '  Email Security + Public Attack-Surface Assessment' -ForegroundColor Cyan
    Write-Host ('=' * 56) -ForegroundColor Cyan
    Write-Host '  Domain           : ' -NoNewline -ForegroundColor Gray
    Write-Host $Domain -ForegroundColor White
    Write-Host '  Scanned          : ' -NoNewline -ForegroundColor Gray
    Write-Host $ScanTime -ForegroundColor White
    Write-Host '  Email Sec. Grade : ' -NoNewline -ForegroundColor Gray
    Write-Host $Grade -ForegroundColor (Get-GradeConsoleColor -G $Grade)
    Write-Host '  Exposure Grade   : ' -NoNewline -ForegroundColor Gray
    Write-Host $ExposureGrade -ForegroundColor (Get-GradeConsoleColor -G $ExposureGrade)
    Write-Host ''

    ForEach ($Category in @('MX','SPF','DKIM','DMARC','BIMI','DNSSEC','RBL','WHOIS','TLS','HEADERS','SUBDOMAINS','SHODAN','TYPOSQUAT')) {
        $CatFindings = $Findings | Where-Object { $_.Category -eq $Category }
        If (-Not $CatFindings) { Continue }

        Write-Host ('-' * 56) -ForegroundColor Cyan
        Write-Host "  $Category Analysis" -ForegroundColor Cyan
        Write-Host ('-' * 56) -ForegroundColor Cyan

        ForEach ($F in $CatFindings) {
            $Color = $SeverityColors[$F.Severity]
            Write-Host ''
            Write-Host ("  [{0,-8}] {1}" -f $F.Severity, $F.Title) -ForegroundColor $Color
            ForEach ($Line in ($F.Detail -split [char]10)) {
                Write-Host "             $Line" -ForegroundColor DarkGray
            }
            If ($F.Recommendation) {
                Write-Host '  Fix:  ' -NoNewline -ForegroundColor Yellow
                $RecLines = $F.Recommendation -split [char]10
                Write-Host $RecLines[0] -ForegroundColor White
                For ($i = 1; $i -lt $RecLines.Count; $i++) {
                    Write-Host "             $($RecLines[$i])" -ForegroundColor White
                }
            }
        }
        Write-Host ''
    }

    Write-Host ('-' * 56) -ForegroundColor Cyan
    Write-Host '  Summary' -ForegroundColor Cyan
    Write-Host ('-' * 56) -ForegroundColor Cyan
    Write-Host ''
    ForEach ($Sev in @('CRITICAL','HIGH','MEDIUM','LOW','PASS')) {
        $Count = ($Findings | Where-Object { $_.Severity -eq $Sev }).Count
        If ($Count -gt 0) {
            $Color = $SeverityColors[$Sev]
            Write-Host ("  {0,-10}: {1}" -f $Sev, $Count) -ForegroundColor $Color
        }
    }
    Write-Host ''
}

#endregion

#region -- HTML Report --

Function ConvertTo-HtmlReport {
    Param(
        [Parameter(Mandatory = $True)] [String]$Domain,
        [Parameter(Mandatory = $True)] [String]$ScanTime,
        [Parameter(Mandatory = $True)] [String]$Grade,
        [Parameter(Mandatory = $True)] [String]$ExposureGrade,

        [AllowEmptyCollection()]
        [System.Collections.Generic.List[Object]]$Findings,

        [Hashtable]$ResultData
    )

    $GradeColor         = If ($GradeHex.ContainsKey($Grade))         { $GradeHex[$Grade] }         Else { '#aaaaaa' }
    $ExposureGradeColor = If ($GradeHex.ContainsKey($ExposureGrade)) { $GradeHex[$ExposureGrade] } Else { '#aaaaaa' }

    # Summary rows
    $SummaryHtml = ''
    ForEach ($Sev in @('CRITICAL','HIGH','MEDIUM','LOW','PASS')) {
        $Count = ($Findings | Where-Object { $_.Severity -eq $Sev }).Count
        If ($Count -gt 0) {
            $HexColor     = $SeverityHex[$Sev]
            $SummaryHtml += @"
<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid #2a2a3e">
  <span style="background:$HexColor;color:#000;font-weight:bold;padding:2px 10px;border-radius:4px;font-size:0.8em;font-family:monospace;min-width:80px;display:inline-block;text-align:center">$Sev</span>
  <span style="color:$HexColor;font-weight:bold;font-size:1.1em">$Count</span>
</div>
"@
        }
    }

    # Raw records block
    $RawHtml  = ''
    $RawItems = @(
        @{ Label = 'DMARC Record';          Value = $ResultData['DmarcRaw']   },
        @{ Label = 'SPF Record';            Value = $ResultData['SpfRaw']     },
        @{ Label = 'DMARC CNAME (problem)'; Value = $ResultData['DmarcCname'] },
        @{ Label = 'DKIM Selectors Found';  Value = If ($ResultData['DkimSelectors']) { $ResultData['DkimSelectors'] -join ', ' } Else { $Null } },
        @{ Label = 'Registrar';             Value = $ResultData['WhoisRegistrar'] },
        @{ Label = 'Domain Expires';        Value = If ($ResultData['WhoisExpiry']) { $ResultData['WhoisExpiry'].ToString('yyyy-MM-dd') } Else { $Null } },
        @{ Label = 'SSL Labs Grade';        Value = $ResultData['TlsGrade'] },
        @{ Label = 'Subdomains Found (CT logs)'; Value = If ($ResultData['SubdomainCount']) { "$($ResultData['SubdomainCount'])" } Else { $Null } },
        @{ Label = 'Shodan-Indexed Ports';  Value = If ($ResultData['ShodanPorts']) { $ResultData['ShodanPorts'] -join ', ' } Else { $Null } },
        @{ Label = 'BIMI Record';           Value = If ($ResultData.ContainsKey('BimiFound')) { If ($ResultData['BimiFound']) { 'Found' } Else { 'Not found' } } Else { $Null } },
        @{ Label = 'DNSSEC';                Value = If ($ResultData.ContainsKey('DnssecEnabled')) { If ($ResultData['DnssecEnabled']) { 'Enabled' } Else { 'Not enabled' } } Else { $Null } },
        @{ Label = 'Lookalike Domains Found'; Value = If ($ResultData['TyposquatFound'] -and $ResultData['TyposquatFound'].Count -gt 0) { $ResultData['TyposquatFound'] -join ', ' } Else { $Null } }
    )
    ForEach ($Item in $RawItems) {
        If ($Item.Value) {
            $SafeValue = [System.Web.HttpUtility]::HtmlEncode($Item.Value)
            $RawHtml  += @"
<div style="margin-bottom:10px">
  <span style="color:#888;font-size:0.85em">$($Item.Label)</span><br>
  <code style="color:#a8ff78;font-size:0.9em;word-break:break-all">$SafeValue</code>
</div>
"@
        }
    }
    If (-Not $RawHtml) { $RawHtml = '<span style="color:#666">No records found</span>' }

    # Category sections
    $CategoriesHtml = ''
    ForEach ($Category in @('MX','SPF','DKIM','DMARC','BIMI','DNSSEC','RBL','WHOIS','TLS','HEADERS','SUBDOMAINS','SHODAN','TYPOSQUAT')) {
        $CatFindings = $Findings | Where-Object { $_.Category -eq $Category }
        If (-Not $CatFindings) { Continue }

        $FindingsHtml = ''
        ForEach ($F in $CatFindings) {
            $HexColor   = $SeverityHex[$F.Severity]
            $SafeTitle  = [System.Web.HttpUtility]::HtmlEncode($F.Title)
            $SafeDetail = ([System.Web.HttpUtility]::HtmlEncode($F.Detail)) -replace [char]10,'<br>'
            $RecBlock   = ''
            If ($F.Recommendation) {
                $SafeRec  = ([System.Web.HttpUtility]::HtmlEncode($F.Recommendation)) -replace [char]10,'<br>'
                $RecBlock = @"
<div style="margin-top:8px;padding:8px 12px;background:#1a2a1a;border-left:3px solid #ffa500;border-radius:0 4px 4px 0">
  <span style="color:#ffa500;font-weight:bold">&#9658; Fix: </span>
  <span style="color:#e0e0e0">$SafeRec</span>
</div>
"@
            }
            $FindingsHtml += @"
<div style="margin-bottom:16px;padding:12px 16px;background:#1e1e2e;border-radius:6px;border-left:4px solid $HexColor">
  <div style="margin-bottom:6px">
    <span style="background:$HexColor;color:#000;font-weight:bold;padding:2px 10px;border-radius:4px;font-size:0.8em;font-family:monospace;min-width:80px;display:inline-block;text-align:center">$($F.Severity)</span>&nbsp;
    <span style="color:#fff;font-weight:bold">$SafeTitle</span>
  </div>
  <div style="color:#b0b0b0;font-family:monospace;font-size:0.9em;margin-left:4px">$SafeDetail</div>
  $RecBlock
</div>
"@
        }

        $CategoriesHtml += @"
<div style="margin-bottom:32px">
  <div style="border-bottom:2px solid #00bcd4;margin-bottom:16px;padding-bottom:6px">
    <h2 style="color:#00bcd4;margin:0;font-size:1.2em;letter-spacing:1px">$Category Analysis</h2>
  </div>
  $FindingsHtml
</div>
"@
    }

    $Html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>External Exposure Report - $Domain</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: #0d0d1a;
    color: #e0e0e0;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
    padding: 32px 16px;
    line-height: 1.6;
  }
  .container { max-width: 900px; margin: 0 auto; }
  .header {
    border: 2px solid #00bcd4;
    border-radius: 8px;
    padding: 24px 32px;
    margin-bottom: 32px;
    background: #0a0a1a;
  }
  .header h1 { color: #00bcd4; font-size: 1.6em; letter-spacing: 2px; margin-bottom: 16px; }
  .meta-grid { display: grid; grid-template-columns: auto 1fr; gap: 6px 24px; }
  .meta-label { color: #888; }
  .meta-value { color: #fff; font-weight: bold; }
  .grade { font-size: 3em; font-weight: bold; color: $GradeColor; line-height: 1; }
  .card {
    background: #12122a;
    border-radius: 8px;
    padding: 20px 24px;
    margin-bottom: 24px;
  }
  .card h3 { color: #00bcd4; margin-bottom: 14px; font-size: 1em; letter-spacing: 1px; }
  .footer {
    text-align: center;
    color: #444;
    font-size: 0.8em;
    margin-top: 40px;
    padding-top: 16px;
    border-top: 1px solid #1e1e2e;
  }
  @media print {
    body { background: #0d0d1a !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  }
</style>
</head>
<body>
<div class="container">

  <div class="header">
    <h1>&#128272; External Exposure Report</h1>
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:16px">
      <div class="meta-grid">
        <span class="meta-label">Domain</span>
        <span class="meta-value">$Domain</span>
        <span class="meta-label">Scanned</span>
        <span class="meta-value">$ScanTime</span>
        <span class="meta-label">Generated by</span>
        <span class="meta-value">External Exposure Analyzer (PowerShell)</span>
        <span class="meta-label">Scope</span>
        <span class="meta-value">Passive/public sources only - no scanning of client infrastructure</span>
      </div>
      <div style="display:flex;gap:24px">
        <div style="text-align:center">
          <div style="color:#888;font-size:0.8em;margin-bottom:4px">EMAIL SECURITY GRADE</div>
          <div class="grade" style="color:$GradeColor">$Grade</div>
        </div>
        <div style="text-align:center">
          <div style="color:#888;font-size:0.8em;margin-bottom:4px">EXPOSURE GRADE</div>
          <div class="grade" style="color:$ExposureGradeColor">$ExposureGrade</div>
        </div>
      </div>
    </div>
  </div>

  <div style="display:grid;grid-template-columns:1fr 1fr;gap:24px;margin-bottom:32px">
    <div class="card">
      <h3>FINDING SUMMARY</h3>
      $SummaryHtml
    </div>
    <div class="card">
      <h3>RAW RECORDS</h3>
      $RawHtml
    </div>
  </div>

  $CategoriesHtml

  <div class="footer">
    External Exposure Analyzer | $Domain | $ScanTime<br>
    All checks are passive/public-source only - no scanning was performed against the target's own infrastructure.<br>
    To save as PDF: press Ctrl+P and choose Save as PDF or Microsoft Print to PDF
  </div>

</div>
</body>
</html>
"@

    Return $Html
}

#endregion

#region -- Main --

Try {
    Write-Host ''
    Write-Host '  External Exposure Analyzer' -ForegroundColor Cyan
    Write-Host '  (Email Security + Public Attack-Surface Assessment)' -ForegroundColor Cyan
    Write-Host '  ---------------------------------------------' -ForegroundColor Cyan
    Write-Host ''
    $RawInput = Read-Host '  Enter domain to analyze (e.g. example.com)'
    $RawInput = $RawInput.Trim().ToLower()
    $RawInput = $RawInput -replace '^https?://',''
    $Domain   = ($RawInput -split '/')[0]

    If (-Not $Domain) {
        Write-Host '  No domain entered. Exiting.' -ForegroundColor Red
        Exit 1
    }

    # Shodan requires an API key - load a saved one or prompt now, before we
    # start burning time on the other checks.
    $ShodanKey = Get-ShodanApiKey

    Write-Host ''
    Write-Host "  Analyzing $Domain ..." -ForegroundColor Cyan
    Write-Log -Message "Analysis started for $Domain"

    $ScanTime   = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $Findings   = [System.Collections.Generic.List[Object]]::new()
    $ResultData = @{
        DmarcRaw        = $Null
        DmarcCname      = $Null
        DmarcPolicy     = $Null
        DmarcSp         = $Null
        DmarcPct        = 100
        DmarcRua        = $Null
        DmarcRuf        = $Null
        DmarcAdkim      = 'r'
        DmarcAspf       = 'r'
        DmarcFo         = '0'
        SpfRaw          = $Null
        SpfLookupCount  = 0
        SpfAllMechanism = $Null
        DkimSelectors   = @()
        BimiFound       = $False
        DnssecEnabled   = $False
        TyposquatChecked = 0
        TyposquatFound  = @()
        WhoisRegistrar  = $Null
        WhoisCreated    = $Null
        WhoisExpiry     = $Null
        TlsGrade        = $Null
        TlsCertExpiry   = $Null
        HttpStatusCode  = $Null
        SubdomainCount  = 0
        SubdomainList   = @()
        ShodanPorts     = @()
        ShodanOrg       = $Null
    }

    Invoke-MxCheck        -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-SpfCheck       -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-DkimCheck      -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-DmarcCheck     -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-BimiCheck      -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-DnssecCheck    -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-RblCheck       -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-WhoisCheck     -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-TlsCheck       -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-HeaderCheck    -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-SubdomainCheck -Domain $Domain -Findings $Findings -ResultData $ResultData
    Invoke-ShodanCheck    -Domain $Domain -ApiKey $ShodanKey -Findings $Findings -ResultData $ResultData
    Invoke-TyposquatCheck -Domain $Domain -Findings $Findings -ResultData $ResultData

    $Grade         = Get-EmailSecurityGrade -Findings $Findings -ResultData $ResultData
    $ExposureGrade = Get-ExposureGrade -Findings $Findings
    Write-Log -Message "Analysis complete. Email Grade: $Grade | Exposure Grade: $ExposureGrade"

    Write-ConsoleReport -Domain $Domain -ScanTime $ScanTime -Grade $Grade -ExposureGrade $ExposureGrade -Findings $Findings

    # Ensure report directory exists
    If (-Not (Test-Path -Path $ReportDirectory)) {
        New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
        Write-Log -Message "Created report directory: $ReportDirectory"
    }

    # Build output filenames
    $Stamp      = Get-Date -Format 'yyyyMMdd_HHmmss'
    $SafeDomain = $Domain -replace '\.','_'
    $HtmlFile   = Join-Path -Path $ReportDirectory -ChildPath "exposure_${SafeDomain}_${Stamp}.html"
    $JsonFile   = Join-Path -Path $ReportDirectory -ChildPath "exposure_${SafeDomain}_${Stamp}.json"

    # Generate and save HTML
    Add-Type -AssemblyName System.Web
    $HtmlContent = ConvertTo-HtmlReport `
        -Domain        $Domain `
        -ScanTime      $ScanTime `
        -Grade         $Grade `
        -ExposureGrade $ExposureGrade `
        -Findings      $Findings `
        -ResultData    $ResultData

    [System.IO.File]::WriteAllText($HtmlFile, $HtmlContent, [System.Text.Encoding]::UTF8)

    Write-Host "  HTML report saved: $HtmlFile" -ForegroundColor Green
    Write-Log  -Message "HTML report saved: $HtmlFile"

    # Generate and save JSON - structured data for a downstream research/
    # write-up step (e.g. an LLM-driven business-background summary) to
    # consume when assembling a combined client-facing report.
    $JsonPayload = [PSCustomObject]@{
        Domain          = $Domain
        ScanTime        = $ScanTime
        EmailGrade      = $Grade
        ExposureGrade   = $ExposureGrade
        ResultData      = $ResultData
        Findings        = $Findings | ForEach-Object {
            [PSCustomObject]@{
                Category       = $_.Category
                Severity       = $_.Severity
                Title          = $_.Title
                Detail         = $_.Detail
                Recommendation = $_.Recommendation
            }
        }
    }
    ($JsonPayload | ConvertTo-Json -Depth 8) | Set-Content -Path $JsonFile -Encoding UTF8

    Write-Host "  JSON report saved: $JsonFile" -ForegroundColor Green
    Write-Log  -Message "JSON report saved: $JsonFile"

    # Open in browser - Edge preferred, Chrome fallback, then system default
    $EdgePath   = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    $ChromePath = 'C:\Program Files\Google\Chrome\Application\chrome.exe'

    If (Test-Path -Path $EdgePath) {
        Start-Process -FilePath $EdgePath -ArgumentList $HtmlFile
        Write-Host '  Opening report in Microsoft Edge...' -ForegroundColor Cyan
        Write-Log  -Message 'Report opened in Microsoft Edge'
    }
    ElseIf (Test-Path -Path $ChromePath) {
        Start-Process -FilePath $ChromePath -ArgumentList $HtmlFile
        Write-Host '  Opening report in Google Chrome...' -ForegroundColor Cyan
        Write-Log  -Message 'Report opened in Google Chrome'
    }
    Else {
        Start-Process -FilePath $HtmlFile
        Write-Host '  Opening report in default browser...' -ForegroundColor Cyan
        Write-Log  -Message 'Report opened in default browser (fallback)'
    }

    Write-Host ''
    Write-Host '  To save as PDF: press Ctrl+P in the browser and choose' -ForegroundColor Gray
    Write-Host '  "Save as PDF" or "Microsoft Print to PDF".' -ForegroundColor Gray
    Write-Host ''

    Exit 0
}
Catch {
    Write-Host "  ERROR: $($_.Exception.Message)" -ForegroundColor Red
    Write-Log -Message $_.Exception.Message -Level 'ERROR'
    Exit 1
}
Finally {
    Write-Log -Message 'Script execution complete'
}

#endregion

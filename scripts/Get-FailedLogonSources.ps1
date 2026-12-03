<#
.SYNOPSIS
    Summarizes failed logons (Event 4625) by source IP, account, and logon type. Read-only.

.DESCRIPTION
    Built for password-spray / brute-force triage on domain controllers and member servers.
    Source address is the key field: an Azure instance-level public IP preserves the attacker's
    source, while VPN pools and auth proxies log their own address instead.

.PARAMETER Hours
    How far back to look (default 24).

.PARAMETER LogPath
    Optional path to an exported .evtx file instead of the live Security log.

.EXAMPLE
    .\Get-FailedLogonSources.ps1 -Hours 12
.EXAMPLE
    .\Get-FailedLogonSources.ps1 -LogPath .\DC01-Security.evtx
#>
[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string]$LogPath
)

$filter = @{ Id = 4625; StartTime = (Get-Date).AddHours(-$Hours) }
if ($LogPath) { $filter.Path = $LogPath } else { $filter.LogName = 'Security' }

try {
    $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop
} catch {
    Write-Warning "No matching events or log not readable: $($_.Exception.Message)"
    return
}

$rows = foreach ($e in $events) {
    $xml  = [xml]$e.ToXml()
    $data = @{}
    foreach ($d in $xml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
    [pscustomobject]@{
        Time      = $e.TimeCreated
        Account   = "$($data.TargetDomainName)\$($data.TargetUserName)"
        SourceIP  = $data.IpAddress
        LogonType = $data.LogonType
        Status    = $data.Status
        SubStatus = $data.SubStatus
    }
}

$first = ($rows | Sort-Object Time | Select-Object -First 1).Time
$last  = ($rows | Sort-Object Time | Select-Object -Last 1).Time
Write-Host ("{0} failed logons between {1} and {2}" -f $rows.Count, $first, $last) -ForegroundColor Cyan

Write-Host "`nBy source IP" -ForegroundColor Yellow
$rows | Group-Object SourceIP | Sort-Object Count -Descending |
    Select-Object Count, @{n='SourceIP';e={$_.Name}},
        @{n='DistinctAccounts';e={($_.Group.Account | Sort-Object -Unique).Count}} |
    Format-Table -AutoSize

Write-Host "By account" -ForegroundColor Yellow
$rows | Group-Object Account | Sort-Object Count -Descending | Select-Object -First 20 Count, Name | Format-Table -AutoSize

Write-Host "By logon type (3 = network, 10 = RDP)" -ForegroundColor Yellow
$rows | Group-Object LogonType | Select-Object Count, Name | Format-Table -AutoSize

Write-Host "Hint: many accounts from one IP = spraying; one account from many tries = brute force." -ForegroundColor DarkGray

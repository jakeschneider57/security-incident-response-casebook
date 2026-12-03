<#
.SYNOPSIS
    Exports event logs to .evtx with SHA-256 hashes so the evidence is preserved before any analysis.

.DESCRIPTION
    Uses wevtutil epl, which copies the log without clearing it. Writes a manifest (hash, size,
    time span, collector, host) next to the exports for chain of custody. Run elevated.

.EXAMPLE
    .\Export-SecurityLogEvidence.ps1 -Destination D:\IR\case-001
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination,
    [string[]]$Logs = @(
        'Security',
        'System',
        'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'
    )
)

New-Item -ItemType Directory -Force -Path $Destination | Out-Null
$stamp    = Get-Date -Format 'yyyyMMdd-HHmmss'
$manifest = @()

foreach ($log in $Logs) {
    $safe = ($log -replace '[\\/:\s]', '_')
    $out  = Join-Path $Destination "$env:COMPUTERNAME`_$safe`_$stamp.evtx"
    wevtutil epl "$log" "$out"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $out)) {
        Write-Warning "Could not export '$log'"
        continue
    }

    $oldest = Get-WinEvent -Path $out -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue
    $newest = Get-WinEvent -Path $out -MaxEvents 1 -ErrorAction SilentlyContinue
    $manifest += [pscustomobject]@{
        Log         = $log
        File        = Split-Path $out -Leaf
        SHA256      = (Get-FileHash $out -Algorithm SHA256).Hash
        SizeKB      = [math]::Round((Get-Item $out).Length / 1KB)
        OldestEvent = $oldest.TimeCreated
        NewestEvent = $newest.TimeCreated
        CollectedBy = "$env:USERDOMAIN\$env:USERNAME"
        CollectedOn = $env:COMPUTERNAME
        CollectedAt = Get-Date
    }
}

$manifest | Export-Csv (Join-Path $Destination "manifest_$stamp.csv") -NoTypeInformation
$manifest | Format-Table Log, OldestEvent, NewestEvent, SizeKB -AutoSize
Write-Host "Check OldestEvent: it is the log's REAL retention, which may be much shorter than expected." -ForegroundColor Yellow

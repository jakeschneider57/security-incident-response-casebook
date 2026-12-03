<#
.SYNOPSIS
    Read-only Microsoft Defender for Endpoint onboarding health check for one device.

.DESCRIPTION
    Answers "did onboarding actually happen?" in one elevated run:
      - onboarding state in the registry
      - SENSE (EDR sensor) service status
      - Defender AV running mode (Normal / Passive / EDR Block)
      - Tamper Protection and ASR rule states
      - recent SENSE event-log errors
      - connectivity to the Defender cloud endpoints
    Makes no changes.

.EXAMPLE
    .\Test-MdeOnboarding.ps1
#>
[CmdletBinding()]
param()

function Write-Check([string]$Name, [bool]$Ok, [string]$Detail) {
    $mark  = if ($Ok) { '[ OK ]' } else { '[FAIL]' }
    $color = if ($Ok) { 'Green' } else { 'Red' }
    Write-Host ("{0} {1,-28} {2}" -f $mark, $Name, $Detail) -ForegroundColor $color
}

# 1. Onboarding state
$statusKey = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'
$state = (Get-ItemProperty -Path $statusKey -Name OnboardingState -ErrorAction SilentlyContinue).OnboardingState
Write-Check 'Onboarding state' ($state -eq 1) ("OnboardingState = {0}" -f $(if ($null -eq $state) { 'missing' } else { $state }))

# 2. SENSE service
$sense = Get-Service -Name Sense -ErrorAction SilentlyContinue
Write-Check 'SENSE service' ($sense -and $sense.Status -eq 'Running') ("{0}" -f $(if ($sense) { $sense.Status } else { 'not installed' }))

# 3. AV mode, tamper protection, ASR
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($mp) {
    Write-Check 'AV running mode' ($mp.AMRunningMode -in 'Normal', 'EDR Block Mode', 'Passive Mode') $mp.AMRunningMode
    Write-Check 'Real-time protection' $mp.RealTimeProtectionEnabled "$($mp.RealTimeProtectionEnabled)"
    Write-Check 'Tamper protection' $mp.IsTamperProtected "$($mp.IsTamperProtected)"
    Write-Check 'Signatures age (days)' ($mp.AntivirusSignatureAge -le 3) "$($mp.AntivirusSignatureAge)"
} else {
    Write-Check 'Defender AV' $false 'Get-MpComputerStatus unavailable (third-party AV or Defender removed?)'
}

$pref = Get-MpPreference -ErrorAction SilentlyContinue
if ($pref -and $pref.AttackSurfaceReductionRules_Ids) {
    $modes = @{ 0 = 'Off'; 1 = 'Block'; 2 = 'Audit'; 6 = 'Warn' }
    Write-Host "`nASR rules:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $pref.AttackSurfaceReductionRules_Ids.Count; $i++) {
        $action = $pref.AttackSurfaceReductionRules_Actions[$i]
        "{0}  {1}" -f $pref.AttackSurfaceReductionRules_Ids[$i], $modes[[int]$action]
    }
} else {
    Write-Host "`nASR rules: none configured locally" -ForegroundColor DarkYellow
}

# 4. Recent SENSE errors
$errs = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-SENSE/Operational'; Level = 2; StartTime = (Get-Date).AddDays(-7) } -ErrorAction SilentlyContinue
Write-Check 'SENSE errors (7 days)' (-not $errs) ("{0} error event(s)" -f @($errs).Count)
$errs | Select-Object -First 5 TimeCreated, Id, Message | Format-List

# 5. Connectivity
foreach ($endpointHost in 'winatp-gw-eus.microsoft.com', 'events.data.microsoft.com') {
    $ok = Test-NetConnection -ComputerName $endpointHost -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue
    Write-Check "TLS 443 $endpointHost" $ok "$ok"
}

Write-Host "`nIf GPO shows applied but OnboardingState is missing: the SYSTEM-context task did not run." -ForegroundColor DarkGray
Write-Host "Check: Domain Computers need Read on the script's share AND NTFS path; application control may block it." -ForegroundColor DarkGray

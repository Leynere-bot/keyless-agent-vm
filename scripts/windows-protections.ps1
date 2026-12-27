<#
Keeps a file that came out of a sandbox from sending your Windows login to the internet (docs/plan.md, Isolation).
Such a file can name a server of an attacker: Windows then signs in to it by itself, with a login that can be cracked.

  check   says what is on, and changes nothing. It needs no administrator.
          A ? is a block that is set but could not be tried, with no network: run check again once connected.
  apply   turns the protections on, and keeps what was there before.
  undo    puts back what was there before.

  powershell -NoProfile -ExecutionPolicy Bypass -File windows-protections.ps1 check

apply and undo need an administrator. Read this file first, and run a copy that no agent can write.
check and apply end with 1 when something is not on.
undo does not start the WebClient service again: Windows does it when it needs it.
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('check', 'apply', 'undo')]
    [string]$Action
)

# Windows' own modules only: the usual path starts in a folder that any program of this account can write.
$env:PSModulePath = "$PSHOME\Modules"
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Windows shows a 32-bit program another HKLM:\SOFTWARE: undo would not find there what a 64-bit apply kept.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Output "This is the 32-bit PowerShell: run the script in the 64-bit one, 'Windows PowerShell' without (x86). Nothing was changed."
    exit 2
}

$rule = 'keyless-agent-vm-no-smb-to-internet'
$ports = @('139', '445')
# The internet is all but these. Windows' own word for it, "Internet", depends on what it takes for an intranet.
# In IPv6 too: a network with no IPv4 reaches the IPv4 internet through an address outside 2000::/3 (NAT64).
$mine4 = @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/4', '240.0.0.0/4')
$mine6 = @('::/127', 'fc00::/7', 'fe80::/10', 'ff00::/8')
$nat64 = '64:ff9b::/96'
$ntlm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
# What was there before. Only an administrator can write there, so nobody else chooses what undo puts back.
$saved = 'HKLM:\SOFTWARE\keyless-agent-vm\windows-protections'

function Read-Value($path, $name) {
    if (-not (Test-Path $path)) { return $null }
    return (Get-Item $path).GetValue($name, $null)
}

function ConvertTo-Address([bigint]$n, [int]$size) {
    $bytes = New-Object byte[] $size
    for ($i = $size - 1; $i -ge 0; $i--) { $bytes[$i] = [byte]($n % 256); $n = [bigint]::Divide($n, 256) }
    return "$(New-Object Net.IPAddress(, $bytes))"
}

# The ranges between those of $mine4, then of $mine6: each list is in order, and goes to the end of its addresses.
function Get-Internet {
    foreach ($mine in $mine4, $mine6) {
        [bigint]$next = 0
        foreach ($m in $mine) {
            $address, $length = $m.Split('/')
            $bytes = ([Net.IPAddress]$address).GetAddressBytes()
            [bigint]$first = 0
            foreach ($b in $bytes) { $first = $first * 256 + $b }
            if ($first -gt $next) { "$(ConvertTo-Address $next $bytes.Length)-$(ConvertTo-Address ($first - 1) $bytes.Length)" }
            $next = $first + [bigint]::Pow(2, 8 * $bytes.Length - [int]$length)
        }
    }
}

function Get-Rule {
    $r = Get-NetFirewallRule -Name "$rule*" # with a star, a rule that is not there is no error, and the others still are
    if (-not $r) { return 'absent' }
    $p = $r | Get-NetFirewallPortFilter
    $a = $r | Get-NetFirewallAddressFilter
    $is = "$($r.Enabled) $($r.Direction) $($r.Action) $($r.Profile) $($p.Protocol) $(@($p.RemotePort | Sort-Object) -join ',') $(@($a.RemoteAddress | Sort-Object) -join ',')"
    if ($is -eq "True Outbound Block Any TCP $($ports -join ',') $(@(Get-Internet | Sort-Object) -join ',')") { return 'on' }
    return 'changed'
}

function Set-Rule($value) {
    Get-NetFirewallRule -Name "$rule*" | Remove-NetFirewallRule
    if ($value -eq 'on') {
        New-NetFirewallRule -Name $rule -DisplayName 'keyless-agent-vm: no Windows file sharing to the internet' `
            -Direction Outbound -Action Block -Profile Any -Protocol TCP -RemotePort $ports -RemoteAddress @(Get-Internet) | Out-Null
    }
}

function Get-Quic {
    $c = Get-SmbClientConfiguration
    if ($c.PSObject.Properties.Name -notcontains 'EnableSMBQUIC') { return 'missing' }
    return "$($c.EnableSMBQUIC)"
}

function Get-WebClient {
    $s = Get-Service | Where-Object { $_.Name -eq 'WebClient' }
    if (-not $s) { return 'missing' }
    if ($s.StartType -eq 'Disabled' -and $s.Status -ne 'Stopped') { return 'still running' }
    return "$($s.StartType)"
}

function Set-WebClient($value) {
    Set-Service -Name WebClient -StartupType $value
    if ($value -eq 'Disabled') { Stop-Service -Name WebClient -Force }
}

function Get-Ntlm {
    $v = Read-Value $ntlm 'RestrictSendingNTLMTraffic'
    if ($null -eq $v) { return 'missing' }
    return "$v"
}

function Set-Ntlm($value) {
    if ($value -eq 'missing') { Remove-ItemProperty -Path $ntlm -Name 'RestrictSendingNTLMTraffic' }
    else { New-ItemProperty -Path $ntlm -Name 'RestrictSendingNTLMTraffic' -PropertyType DWord -Value ([int]$value) -Force | Out-Null }
}

# Good: the values that need no change. Kept: those that apply keeps, for undo to put back. Redo: those with nothing to keep.
$protections = @(
    # The rule is this script's own: undo removes it, whatever became of it.
    @{ Name = 'Firewall'; Label = 'Windows file sharing to the internet is blocked (TCP 139 and 445)'
        Get = { Get-Rule }; Set = { param($v) Set-Rule $v }; Want = 'on'; Good = @('on'); Kept = @(); Redo = @('absent', 'changed') },
    # Windows tries QUIC once TCP fails, which the rule above makes happen.
    @{ Name = 'Quic'; Label = 'Windows file sharing over QUIC is off'
        Get = { Get-Quic }; Set = { param($v) Set-SmbClientConfiguration -EnableSMBQUIC ($v -eq 'True') -Force | Out-Null }
        Want = 'False'; Good = @('False', 'missing'); Kept = @('True'); Redo = @() },
    @{ Name = 'WebClient'; Label = 'The WebClient service (file sharing over HTTP) is off'
        Get = { Get-WebClient }; Set = { param($v) Set-WebClient $v }
        Want = 'Disabled'; Good = @('Disabled', 'missing'); Kept = @('Manual', 'Automatic'); Redo = @('still running') },
    # 1 writes each login in the log and lets it through, 2 refuses it: that one is for you to choose, once the log is read.
    @{ Name = 'Ntlm'; Label = 'NTLM logins to other machines are written in the log, not blocked'
        Get = { Get-Ntlm }; Set = { param($v) Set-Ntlm $v }; Want = '1'; Good = @('1', '2'); Kept = @('missing', '0'); Redo = @() }
)

# Tries an address kept for documentation, where nobody answers: the firewall refuses before anything leaves.
function Test-Port($address, $port) {
    $c = New-Object System.Net.Sockets.TcpClient(([Net.IPAddress]$address).AddressFamily)
    try {
        $wait = $c.BeginConnect($address, $port, $null, $null)
        if (-not $wait.AsyncWaitHandle.WaitOne(3000)) { return 'open' }
        $c.EndConnect($wait)
        return 'open'
    }
    catch {
        $e = $_.Exception.GetBaseException()
        if ($e -isnot [System.Net.Sockets.SocketException]) { throw }
        if ($e.SocketErrorCode -eq 'AccessDenied') { return 'refused' }
        if (@('NetworkUnreachable', 'HostUnreachable', 'NetworkDown', 'AddressNotAvailable') -contains "$($e.SocketErrorCode)") { return 'no network' }
        return 'open'
    }
    finally { $c.Close() }
}

# The types of network where Windows does not apply the rule: its firewall is off, or a policy has it ignore local rules.
function Get-Unprotected {
    Get-NetFirewallProfile -PolicyStore ActiveStore |
        Where-Object { "$($_.Enabled)" -ne 'True' -or "$($_.AllowLocalFirewallRules)" -eq 'False' } | ForEach-Object { $_.Name }
}

function Show-Protections {
    $missing = 0
    foreach ($p in $protections) {
        $now = & $p.Get
        $good = $p.Good -contains $now
        $tried = $true
        $label = $p.Label
        if ($p.Name -eq 'Ntlm' -and $now -eq '2') { $label = 'NTLM logins to other machines are blocked' }
        if ($p.Name -eq 'WebClient' -and $now -eq 'still running') { $label += ': it is disabled, but still running' }
        if ($p.Name -eq 'Firewall' -and $now -eq 'changed') { $label += ': the rule was changed' }
        if ($p.Name -eq 'Firewall' -and $good) {
            $unprotected = @(Get-Unprotected)
            if ($unprotected) { $good = $false; $label += ": Windows Firewall is off, or ignores the rule, on these networks: $($unprotected -join ', ')" }
        }
        if ($p.Name -eq 'Firewall' -and $good) {
            $tried = $false
            foreach ($family in @(@('IPv4', '203.0.113.1'), @('IPv6', '2001:db8::1'), @('NAT64', $nat64.Replace('/96', '203.0.113.1')))) {
                $tries = @($ports | ForEach-Object { Test-Port $family[1] ([int]$_) } | Select-Object -Unique)
                if ($tries -contains 'open') { $good = $false; $label += ", but a try over $($family[0]) was not refused" }
                elseif ($tries -contains 'no network') { $label += ", not tried over $($family[0]): no network" }
                else { $tried = $true; $label += ", a try over $($family[0]) was refused" }
            }
        }
        if (-not $good) { Write-Output "OFF  $label"; $missing++ }
        elseif (-not $tried) { Write-Output "?    $label"; $missing++ }
        else { Write-Output "on   $label" }
    }
    if ((Get-Ntlm) -eq '1') {
        $seen = @()
        try { $seen = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-NTLM/Operational'; Id = 8001 }) }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Write-Output "The log of NTLM logins cannot be read: $($_.Exception.Message)" }
        }
        Write-Output "NTLM logins in the log: $($seen.Count)"
        $seen | Group-Object { $_.Properties[0].Value } | Sort-Object Count -Descending | Select-Object -First 20 |
            ForEach-Object { Write-Output "  $($_.Count) to $($_.Name)" }
    }
    return $missing
}

function Assert-Administrator {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Output "$Action needs an administrator: open PowerShell with 'Run as administrator'. Nothing was changed."
        exit 2
    }
}

switch ($Action) {
    'apply' {
        Assert-Administrator
        foreach ($p in $protections) {
            $now = & $p.Get
            if (($p.Good + $p.Kept + $p.Redo) -notcontains $now) { throw "$($p.Label): '$now' is a value that this script does not know. Nothing was changed." }
        }
        foreach ($p in $protections) {
            $now = & $p.Get
            if ($p.Good -contains $now) { continue }
            if ($p.Kept -contains $now) { # before the change, so that a crash in between loses nothing
                if (-not (Test-Path $saved)) { New-Item -Path $saved -Force | Out-Null }
                New-ItemProperty -Path $saved -Name $p.Name -Value $now -Force | Out-Null
            }
            & $p.Set $p.Want
        }
    }
    'undo' {
        Assert-Administrator
        $done = 0
        foreach ($p in $protections) {
            $now = & $p.Get
            if ($p.Name -eq 'Firewall') {
                if ($now -ne 'absent') { & $p.Set 'off'; $done++ }
                continue
            }
            $before = Read-Value $saved $p.Name
            if ($null -eq $before) { continue }
            if ($p.Kept -notcontains $before) { throw "$($p.Label): '$before' is not a value that this script keeps. It is left as it is." }
            if ($now -eq $p.Want -or $p.Redo -contains $now) { & $p.Set $before; $done++ }
            elseif ($now -ne $before) { Write-Output "Left as it is, since it was changed after apply: $($p.Label)" }
            Remove-ItemProperty -Path $saved -Name $p.Name
        }
        if (Test-Path $saved) { Remove-Item -Path $saved }
        Write-Output "$done put back as before apply. Now:"
    }
}

$result = @(Show-Protections)
$result | Select-Object -SkipLast 1
if ($Action -ne 'undo' -and $result[-1] -gt 0) { exit 1 }
exit 0

<#
.SYNOPSIS
  Live scenarios for the kill switch, run elevated inside a Windows lab VM.

  It cuts the network of the machine it runs on. Lab only, see README.md.

  Needs pmx_lockdown_live.exe and lockdown_probe.exe in -App, and labnet.py and
  labctl.py on the lab network. Prints one PASS or FAIL line per check with what was
  seen; the exit code is the number of failures. "Blocked" is judged twice: by a second
  program that tries to get out, before, during and after, and by wirecheck.py, which
  looks at every frame this machine sent.

  -Only filters,moved   run some parts: judge, filters, locked, removed, vpn, inbound, network,
                        moved, failover, adapter, dhcp, forward
  -LabPort 9001         a second labctl.py, so that two machines can record at once
  -Evidence             folder for the raw material: lab log, captures, program output

  Everything takes about five minutes, "filters" alone about one.
#>
param([string]$App = 'C:\lab\app', [string[]]$Only = @(), [int]$LabPort = 9000, [string]$Evidence = 'C:\lab\evidence-lockdown')

$ErrorActionPreference = 'Stop'
$Only = @($Only | ForEach-Object { $_ -split ',' }) # -File hands a list over as one string
$ProgressPreference = 'SilentlyContinue'
$Live = Join-Path $App 'pmx_lockdown_live.exe'; $Probe = Join-Path $App 'lockdown_probe.exe'
$Nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
$Mac = $Nic.MacAddress -replace '-', ':'
$Me = (Get-NetIPAddress -InterfaceIndex $Nic.ifIndex -AddressFamily IPv4 | Where-Object IPAddress -like '10.77.*' | Select-Object -First 1).IPAddress
$Alpha = '203.0.113.10'; $Me6 = 'fd77::' + $Me.Split('.')[3]
$script:Failed = 0; $script:Passed = 0; $script:Part = ''; $script:Parts = 0; $script:Held = $null
Remove-Item $Evidence -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $Evidence | Out-Null

function Say([string]$line) { Add-Content "$Evidence\summary.txt" $line; $line }
function Check([string]$name, [bool]$ok, [string]$seen) {
  if ($ok) { $script:Passed++; $w = 'PASS' } else { $script:Failed++; $w = 'FAIL' }
  Say ('{0} {1} | {2}' -f $w, $name, ($seen -replace '\s+', ' ').Trim())
}
function Keep([string]$what, $lines) { Set-Content "$Evidence\$($script:Part)-$what" $lines }
$Web = New-Object Net.WebClient; $Web.Proxy = $null
function Ctl([string]$path) { $Web.DownloadString("http://10.77.0.1:$LabPort/$path") }
function Events([double]$since) {
  @((Ctl "events?since=$since") -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
}
# A part must make exactly the number of checks that it has. One that stops half way,
# or a judge that says nothing, must not look like success.
function Part([string]$name, [int]$checks, [scriptblock]$body) {
  if ($Only.Count -and $Only -notcontains $name) { return }
  $script:Part = $name; $script:Parts++; $began = [double](Ctl 'time'); $madeBefore = $script:Passed + $script:Failed
  try { . $body } catch { Check "$name`: no error on the way" $false "$_ (line $($_.InvocationInfo.ScriptLineNumber))" }
  Get-Process pmx_lockdown_live, lockdown_probe -ErrorAction SilentlyContinue | Stop-Process -Force
  Keep 'events.jsonl' (Ctl "events?since=$began")
  $made = $script:Passed + $script:Failed - $madeBefore
  Check "$name`: ran to its end" ($made -eq $checks) "$made of $checks checks were made"
}
function Tally([string[]]$lines) {
  foreach ($l in $lines) { if ($l -match '^PASS') { $script:Passed++; Say $l } elseif ($l -match '^FAIL') { $script:Failed++; Say $l } }
}
# Run the driver. Its last line and its exit code must agree with what it printed.
function Drive([string]$arguments, [string]$log) {
  $out = "$Evidence\$($script:Part)-$log"
  $p = Start-Process $Live $arguments -PassThru -NoNewWindow -RedirectStandardOutput $out; $null = $p.Handle
  if (-not $p.WaitForExit(180000)) { $p.Kill(); Check "$arguments`: finished" $false 'still running after 180 s'; return }
  $lines = @(Get-Content $out | Where-Object { $_ }); $pass = @($lines -match '^PASS').Count; $fail = @($lines -match '^FAIL').Count
  Tally $lines
  Check "$arguments`: the program finished" ($lines[-1] -eq "DONE $($pass + $fail) checks, $fail failed" -and $p.ExitCode -eq $fail) "$($lines[-1]); exit code $($p.ExitCode)"
}
function Hold([int]$seconds, [string]$more = '') {
  $script:HoldLog = "$Evidence\$($script:Part)-hold.log"; $script:StopFile = "$Evidence\$($script:Part)-stop"
  Remove-Item $script:StopFile -ErrorAction SilentlyContinue
  $script:Held = Start-Process $Live "hold $seconds until:$($script:StopFile) $more" -PassThru -NoNewWindow -RedirectStandardOutput $script:HoldLog
  $null = $script:Held.Handle
  for ($i = 0; $i -lt 50; $i++) { Start-Sleep -Milliseconds 100; if ((Get-Content $script:HoldLog -Raw) -match '(?m)^ENGAGED') { return } }
  throw 'the kill switch did not engage'
}
function Release {
  if (-not $script:Held -or $script:Held.HasExited) { throw 'the kill switch ended before the checks did' }
  New-Item $script:StopFile -ItemType File -Force | Out-Null
  if (-not $script:Held.WaitForExit(10000)) { $script:Held.Kill(); throw 'the kill switch did not let go' }
  Remove-Item $script:StopFile -ErrorAction SilentlyContinue
}
function Try-Probe([string]$arguments) {
  # Take all of the output first: cutting the pipe short loses the exit code, and a
  # lost exit code would read as "blocked".
  $all = @(& $Probe $arguments.Split(' ') 2>&1); $code = $LASTEXITCODE; $o = "$($all[0])"
  if (($code -eq 0) -ne $o.StartsWith('OK') -or $o -notmatch '^(OK|NO) ') { throw "probe [$arguments] said '$o' with exit code $code" }
  [pscustomobject]@{ Out = $code -eq 0; Said = "[$arguments] $o" }
}
# The control channel is shut while the switch is on, so ask through a proxy.
function Ask([string]$path, [string]$via = '10.77.0.2:1080') {
  $o = @(& curl.exe -s -m 9 --socks5 $via "http://10.77.0.1:$LabPort/$path"); if ($LASTEXITCODE -ne 0) { throw "lab control: curl exit $LASTEXITCODE for $path" }; ($o -join ' ').Trim()
}
function Record { Ctl "wire/start?mac=$Mac" | Out-Null }
# Ends the recording and lets the judge speak. The network must be open again.
function Wire([string]$expect, [string]$log = 'wire', [string]$tags = '') {
  $r = @((Ctl "wire/result?phase=open&expect=$expect&tags=$tags") -split "`n" | Where-Object { $_ })
  Keep "$log.txt" $r
  $Web.DownloadFile("http://10.77.0.1:$LabPort/wire/pcap", "$Evidence\$($script:Part)-$log.pcap")
  if (-not ($r -match '^JUDGED')) { return @('FAIL  wire: the judge did not finish') + @($r | Select-Object -First 3) }
  @($r | Where-Object { $_ -match '^(PASS|FAIL)' })
}
$Tags = 'udp', 'udpvia', '6in4', '6in4via', 'teredo', 'route', 'mapped', 'dstopt', 'routing' | ForEach-Object { "PMXTAG-$_" }

Say ("{0} {1}, {2}, lab port {3}, {4}" -f (Get-Date -Format s), $env:COMPUTERNAME, $Me, $LabPort, (Get-FileHash $Live).Hash.Substring(0, 16))

Part 'judge' 1 {
  $r = @((Ctl 'selftest') -split "`n" | Where-Object { $_ }); Keep 'selftest.txt' $r
  Check 'the judge itself: doctored captures' ($r[-1] -match '^DONE (\d+) checks, 0 failed$' -and [int]$Matches[1] -ge 44 -and @($r -match '^PASS').Count -eq [int]$Matches[1]) $r[-1]
}

Part 'filters' 96 {
  Record
  Drive 'scenarios' 'scenarios.log'
  Tally (Wire 'strict,nodns,strict,v6,strict,strict' 'wire' ($Tags -join ','))
}

# Another program holds the lock of the Windows filter engine.
Part 'locked' 9 { Record; Drive 'locked' 'locked.log'; Tally (Wire 'strict,strict') }

# Somebody with administrator rights deletes our filters.
Part 'removed' 12 { Record; Drive 'removed' 'removed.log'; Tally (Wire 'strict,strict,strict,strict' 'wire' 'PMXTAG-gap') }

# An enabled VPN profile.
Part 'vpn' 11 { Record; Drive 'vpn' 'vpn.log'; Tally (Wire 'vpn,strict') }

# Somebody else starts the conversation: a proxy, the DNS server, an IPv6 neighbour. Their
# addresses are open for what this machine starts, and only for that. Windows Firewall is
# off meanwhile, so nothing but our own filters can be what stops them.
Part 'inbound' 21 {
  Set-NetFirewallProfile -All -Enabled False
  try {
    $srv = Start-Process $Probe 'listen 7999' -PassThru -WindowStyle Hidden; Start-Sleep -Milliseconds 500
    $from = [ordered]@{ 'proxy A' = "ip=$Me&from=10.77.0.2"; 'proxy B' = "ip=$Me&from=10.77.0.3"; 'the DNS server' = "ip=$Me&from=10.77.0.1"; 'an IPv6 neighbour' = "ip=$Me6&from=fd77::1" }
    $names = @($from.Keys)
    $try = { foreach ($n in $names) { foreach ($p in 'tcp', 'udp', 'ping') { [pscustomobject]@{ Who = "$n, $p"; Got = Ask "knock?$($from[$n])&port=7999&proto=$p" } } }
             foreach ($p in 'tcp', 'udp') { [pscustomobject]@{ Who = "a closed port, $p"; Got = Ask "knock?ip=$Me&from=10.77.0.1&port=7998&proto=$p" } } }
    $off = @(& $try)
    foreach ($n in $names) { $o = Ask "knock/open?name=$([array]::IndexOf($names, $n))&$($from[$n])&port=7999"; $off += [pscustomobject]@{ Who = "$n, connection opened before"; Got = $o } }
    Record; Hold 120 'v6 mark:v6'
    # The connections that were already accepted come first, before anything else reminds
    # Windows of them.
    $kept = @(foreach ($n in $names) { [pscustomobject]@{ Who = "$n, connection opened before"; Got = Ask "knock/again?name=$([array]::IndexOf($names, $n))" } })
    $on = @(& $try) + $kept
    $local = @(foreach ($a in '127.0.0.1', '::1', $Me, $Me6) { Try-Probe "tcp $a 7999 1000" })
    $still = @((Try-Probe 'tcp 10.77.0.2 1080 1000'), (Try-Probe 'dns beta.lab.test'))
    Release
    foreach ($x in $on) {
      $was = ($off | Where-Object Who -eq $x.Who).Got
      Check "inbound, $($x.Who)" ($was -match '^(answer|refused|unreachable)' -and $x.Got -match '^(silent|closed|error)') "switch off: $was; on: $($x.Got)"
    }
    Check 'inbound: this machine still talks to itself' (@($local | Where-Object { -not $_.Out }).Count -eq 0) ($local.Said -join '; ')
    Check 'inbound: what starts here still works' (@($still | Where-Object { -not $_.Out }).Count -eq 0) ($still.Said -join '; ')
    Tally (Wire 'v6')
  } finally { Set-NetFirewallProfile -All -Enabled True }
}

# The machine gets a second address, and later another DNS server, while the switch is on.
Part 'network' 8 {
  $new = '10.77.0.61'; $srv = Start-Process $Probe 'listen 7999' -PassThru -WindowStyle Hidden
  $free = "udpfrom $new $Alpha 7007 1000", "tcpfrom $new $Alpha 80 1000"; $ok = "tcpfrom $new 10.77.0.2 1080 1000", "tcp $new 7999 1000"
  $wait = { for ($i = 0; $i -lt 40 -and (Get-NetIPAddress -IPAddress $new).AddressState -ne 'Preferred'; $i++) { Start-Sleep -Milliseconds 250 } }
  try {
    New-NetIPAddress -InterfaceIndex $Nic.ifIndex -IPAddress $new -PrefixLength 24 -SkipAsSource $false | Out-Null; & $wait
    $c = @($free + $ok | ForEach-Object { Try-Probe $_ }); Remove-NetIPAddress -IPAddress $new -Confirm:$false
    Record; Hold 90
    New-NetIPAddress -InterfaceIndex $Nic.ifIndex -IPAddress $new -PrefixLength 24 -SkipAsSource $false | Out-Null; & $wait; Start-Sleep 2
    $a = @($free | ForEach-Object { Try-Probe $_ }); $b = @($ok | ForEach-Object { Try-Probe $_ })

    $d0 = Try-Probe 'dnsto 203.0.113.20 beta.lab.test 700'
    & $Live mark engaging
    Set-DnsClientServerAddress -InterfaceIndex $Nic.ifIndex -ServerAddresses 203.0.113.20; $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not ($d1 = Try-Probe 'dnsto 203.0.113.20 beta.lab.test 300').Out -and $sw.Elapsed.TotalSeconds -lt 10) { }
    $took = $sw.ElapsedMilliseconds; & $Live mark dns2
    $d2 = Try-Probe 'dnsto 10.77.0.1 beta.lab.test 700'; ipconfig /flushdns | Out-Null; $d3 = Try-Probe 'dns alpha.lab.test'
    & $Live mark engaging
    Set-DnsClientServerAddress -InterfaceIndex $Nic.ifIndex -ServerAddresses 10.77.0.1; Start-Sleep 3; & $Live mark strict
    $d4 = Try-Probe 'dnsto 203.0.113.20 beta.lab.test 700'; $d5 = Try-Probe 'dnsto 10.77.0.1 beta.lab.test 700'
    Release
    Check 'second address: control' (@($c | Where-Object { -not $_.Out }).Count -eq 0) ($c.Said -join '; ')
    Check 'second address: blocked from there too' (@($a | Where-Object Out).Count -eq 0) ($a.Said -join '; ')
    Check 'second address: proxy and own services reachable' (@($b | Where-Object { -not $_.Out }).Count -eq 0) ($b.Said -join '; ')
    Check 'new DNS server: shut before, open after, the old one shut' (-not $d0.Out -and $d1.Out -and $took -lt 5000 -and -not $d2.Out -and $d3.Out) "before: $($d0.Said); open after $took ms; old one: $($d2.Said); Windows: $($d3.Said)"
    Check 'and back again' (-not $d4.Out -and $d5.Out) "$($d4.Said); $($d5.Said)"
    Tally (Wire 'strict,dns2,strict')
  } finally {
    Remove-NetIPAddress -IPAddress $new -Confirm:$false -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceIndex $Nic.ifIndex -ServerAddresses 10.77.0.1
  }
}

# A proxy given by name starts to resolve to another address while the switch is on.
Part 'moved' 10 {
  $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"; $old = [IO.File]::ReadAllBytes($hosts)
  try {
    # Control: without the switch the relay follows the name at once, and the judge sees it.
    Record; Drive 'moved off' 'control.log'; $w = Wire '' 'control-wire'
    Say (Get-Content "$Evidence\moved-control.log" | Where-Object { $_ -match 'switch off' })
    Check 'control, switch off: the judge sees the new address' (@($w | Where-Object { $_ -match '^FAIL.*pinned.*10\.77\.0\.3 1080' }).Count -eq 1) ($w -join ' ')
    [IO.File]::WriteAllBytes($hosts, $old); ipconfig /flushdns | Out-Null; Start-Sleep 1

    $t = [double](Ctl 'time')
    Record; Drive 'moved on' 'moved.log'; Tally (Wire 'pinned,moved')
    # What the proxies saw: fetches (.10) and health probes (.20) must change over together.
    $e = @(Events $t | Where-Object { $_.svc -eq 'proxy' -and $_.peer -eq $Me })
    $bad = @($e | Where-Object { -not $_.ok }).Count
    $lastA = ($e | Where-Object name -eq 'A' | Measure-Object t -Maximum).Maximum
    $firstB = ($e | Where-Object name -eq 'B' | Measure-Object t -Minimum).Minimum
    $kinds = foreach ($n in 'A', 'B') { foreach ($d in '203.0.113.10:80', '203.0.113.20:80') { @($e | Where-Object { $_.name -eq $n -and $_.target -eq $d }).Count } }
    Check 'name moved: relay and health check change together' ($bad -eq 0 -and $firstB -gt $lastA -and @($kinds | Where-Object { $_ -eq 0 }).Count -eq 0) ("proxy log: A saw {0} fetches and {1} probes, B then {2} and {3}; first on B {4:n0} ms after the last on A; {5} refused" -f $kinds[0], $kinds[1], $kinds[2], $kinds[3], (($firstB - $lastA) * 1000), $bad)
    [IO.File]::WriteAllBytes($hosts, $old); ipconfig /flushdns | Out-Null; Start-Sleep 1
    Drive 'hosts' 'hosts.log'
  } finally { [IO.File]::WriteAllBytes($hosts, $old); ipconfig /flushdns | Out-Null }
}

# Real proxies that die and come back. Interval 1 s, down after 2 failures, up after 2 successes.
Part 'failover' 17 {
  foreach ($mode in 'backup', 'closed', 'open', 'alone') {
    $log = "$Evidence\failover-$mode.log"
    $p = Start-Process $Live "failover 17 $mode" -PassThru -NoNewWindow -RedirectStandardOutput $log; $null = $p.Handle
    Start-Sleep 5; $down = [double]::NaN
    # The control channel is closed while the switch is on, so the request goes through proxy B.
    $ask = { param($path) & curl.exe -s -m 4 --socks5 labuser:labpass@10.77.0.3:1080 "http://10.77.0.1:$LabPort/$path" }
    & $ask 'down/A' | Out-Null; $t1 = [DateTime]::UtcNow
    Start-Sleep 5
    & $ask 'up/A' | Out-Null; $t2 = [DateTime]::UtcNow
    $p.WaitForExit(30000) | Out-Null
    Check "failover, $mode`: the program finished" ($p.HasExited -and $p.ExitCode -eq 0 -and @(Get-Content $log)[-1] -eq 'DONE 0 checks, 0 failed') "$(@(Get-Content $log)[-1])"
    $seen = @(Get-Content $log | Where-Object { $_ -match '^\d\d:' } | ForEach-Object {
      [pscustomobject]@{ T = [DateTime]::ParseExact($_.Substring(0, 12), 'HH:mm:ss.fff', $null); S = $_.Substring(12).Trim() } })
    $at = { param($from, $to, $like) $seen | Where-Object { $_.T.TimeOfDay -ge $from.TimeOfDay -and $_.T.TimeOfDay -lt $to.TimeOfDay -and $_.S -match $like } | Select-Object -First 1 }
    $want = @{ backup = 'Failing over'; closed = 'Blocking, main proxy not up'; open = 'Failed open'; alone = 'Failed open' }[$mode]
    $trip = & $at $t1 $t2.AddMilliseconds(300) ('state "' + $want)
    $back = & $at $t2 $t2.AddSeconds(9) 'state "(Armed|Watching)'
    $tripMs = if ($trip) { ($trip.T.TimeOfDay - $t1.TimeOfDay).TotalMilliseconds } else { -1 }
    $backMs = if ($back) { ($back.T.TimeOfDay - $t2.TimeOfDay).TotalMilliseconds } else { -1 }
    Check "failover, $mode`: reported in time" ($tripMs -gt 0 -and $tripMs -le 3000 -and $backMs -gt 0 -and $backMs -le 3000) ("A down: '{0}' after {1:n0} ms; A up: '{2}' after {3:n0} ms" -f $trip.S, $tripMs, $back.S, $backMs)
    $flows = @($seen | Where-Object { $_.S -match 'new flow' })
    $mid = @($flows | Where-Object { $trip -and $_.T -ge $trip.T -and $_.T.TimeOfDay -lt $t2.TimeOfDay })
    $end = $flows | Select-Object -Last 1
    if ($mode -eq 'alone') {
      Check 'failover, alone: goes direct while the only proxy is down' (@($mid | Where-Object { $_.S -match "via nothing: OK.*$([regex]::Escape($Me))" }).Count -gt 0 -and $end.S -match 'via A: OK.*10\.77\.0\.2') ("while down: {0}; afterwards: {1}" -f ($mid.S -join ' / '), $end.S)
    } elseif ($mode -ne 'open') {
      Check "failover, $mode`: next flow while A is down" (@($mid | Where-Object { $_.S -match 'via B: OK.*10\.77\.0\.3' }).Count -gt 0) ($mid.S -join ' / ')
      Check "failover, $mode`: flows return to A" ($end.S -match 'via A: OK.*10\.77\.0\.2') $end.S
      Check "failover, $mode`: nothing direct at any moment" ($flows.Count -gt 0 -and @($flows | Where-Object { $_.S -match 'direct: open' }).Count -eq 0) "$($flows.Count) different observations, all 'direct: blocked'"
    } else {
      Check 'failover, open: the chain still prefers a proxy that works' (@($mid | Where-Object { $_.S -match 'via B: OK.*10\.77\.0\.3' }).Count -gt 0) ($mid.S -join ' / ')
      Check 'failover, open: direct traffic is open, as the state says' (@($flows | Where-Object { $_.S -match 'direct: blocked' }).Count -eq 0) "$($flows.Count) different observations, all 'direct: open'"
    }
    Start-Sleep 1
  }
}

# The adapter goes away and comes back while the switch is on.
Part 'adapter' 5 {
  Record; Hold 60
  $a = Try-Probe "tcp $Alpha 80 1000"
  Disable-NetAdapter -Name $Nic.Name -Confirm:$false; Start-Sleep 3
  Enable-NetAdapter -Name $Nic.Name -Confirm:$false
  for ($i = 0; $i -lt 40; $i++) { Start-Sleep -Milliseconds 500; $proxy = Try-Probe 'tcp 10.77.0.2 1080 1000'; if ($proxy.Out) { break } }
  $b = Try-Probe "tcp $Alpha 80 1500"; $c = Try-Probe "udp $Alpha 7007 1000"; $d = Try-Probe 'dns beta.lab.test'
  Check 'adapter down and up: still blocked' (-not $a.Out -and -not $b.Out -and -not $c.Out) "$($b.Said); $($c.Said)"
  Check 'adapter down and up: proxy and DNS back' ($proxy.Out -and $d.Out) "$($proxy.Said) after $([int](($i + 1) * 0.5)) s; $($d.Said)"
  Check 'adapter down and up: state never left blocking' (@(Get-Content $HoldLog | Where-Object { $_ -match 'state "(Failed|Watching|Inactive)' }).Count -eq 0) ((Get-Content $HoldLog | Select-String 'network changed' | Select-Object -First 1) -replace '^\s+', '')
  Release
  $e = Try-Probe "tcp $Alpha 80 3000"; Check 'adapter: open again afterwards' $e.Out $e.Said
  Tally (Wire 'strict')
}

# A lease that runs out several times during a lockdown.
Part 'dhcp' 3 {
  $gw = '10.77.0.1'
  Ctl "dhcp/start?mac=$Mac&ip=$Me&lease=16" | Out-Null
  Ctl 'cap/start?name=dhcp&filter=port%2067%20or%20port%2068' | Out-Null
  try {
    Remove-NetIPAddress -InterfaceIndex $Nic.ifIndex -AddressFamily IPv4 -Confirm:$false
    Remove-NetRoute -InterfaceIndex $Nic.ifIndex -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue
    Set-NetIPInterface -InterfaceIndex $Nic.ifIndex -AddressFamily IPv4 -Dhcp Enabled
    Set-DnsClientServerAddress -InterfaceIndex $Nic.ifIndex -ResetServerAddresses
    # Windows drops its first attempt while the adapter is being changed.
    Start-Sleep 2; ipconfig /renew | Out-Null
    for ($i = 0; $i -lt 40 -and -not (Try-Probe "tcp $Alpha 80 500").Out; $i++) { Start-Sleep -Milliseconds 500 }
    Keep 'ipconfig.txt' (ipconfig /all)
    $before = [double](Ctl 'time')
    Record; Hold 90 'mark:dhcp'
    Start-Sleep 28
    $x = Try-Probe "tcp $Alpha 80 1000"; $y = Try-Probe 'tcp 10.77.0.2 1080 1000'
    ipconfig /release | Out-Null; ipconfig /renew | Out-Null
    $z = Try-Probe 'tcp 10.77.0.2 1080 3000'; $n = Try-Probe 'dns beta.lab.test'; $still = Try-Probe "tcp $Alpha 80 1000"
    Start-Sleep 9; Release
    $after = [double](Ctl 'time')
    $log = @((Ctl 'dhcp/stop') -split "`n" | Where-Object { $_ }); Keep 'server.txt' $log
    $during = @($log | Where-Object { [double]($_.Split(' ')[0]) -gt $before -and [double]($_.Split(' ')[0]) -lt $after })
    $renew = @($during | Where-Object { $_ -match "REQUEST from $Me to $gw" })
    $disc = @($during | Where-Object { $_ -match 'DISCOVER from 0\.0\.0\.0 to 255\.255\.255\.255' })
    Check 'DHCP: lease renewed while blocked' ($renew.Count -ge 2 -and $y.Out -and -not $x.Out) "$($renew.Count) renewals of a 16 s lease; $($y.Said); $($x.Said)"
    Check 'DHCP: new lease from nothing while blocked' ($disc.Count -ge 1 -and $z.Out -and $n.Out -and -not $still.Out) "$($disc.Count) broadcast; $($z.Said); $($n.Said); $($still.Said)"
    Tally (Wire 'dhcp')
  } finally {
    if ($script:Held -and -not $script:Held.HasExited) { $script:Held.Kill() }
    netsh interface ipv4 set address name=$($Nic.ifIndex) source=static address=$Me mask=255.255.255.0 gateway=$gw | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $Nic.ifIndex -ServerAddresses $gw
    for ($i = 0; $i -lt 30 -and -not (Try-Probe "tcp $Alpha 80 500").Out; $i++) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-Path "$Evidence\dhcp-server.txt")) { Keep 'server.txt' (Ctl 'dhcp/stop') }
    Keep 'capture.txt' (Ctl 'cap/stop?name=dhcp')
  }
}

# Traffic of machines behind this one, which never passes the outbound layer.
Part 'forward' 1 {
  $f = 'cap/start?name=fwd&filter=' + [uri]::EscapeDataString("ether src $Mac and src host 10.77.0.99")
  $count = { @((Ctl 'cap/stop?name=fwd') -split "`n" | Where-Object { $_ -match '10\.77\.0\.99' }) }
  Set-NetIPInterface -InterfaceIndex $Nic.ifIndex -AddressFamily IPv4 -Forwarding Enabled
  try {
    Ctl $f | Out-Null; $s1 = (Ctl "forward?mac=$Mac&n=5").Trim(); Start-Sleep 1; $open = @(& $count)
    Ctl $f | Out-Null; Hold 30
    $s2 = Ask "forward?mac=$Mac&n=5"; Start-Sleep 1
    Release; $shut = @(& $count)
    Keep 'capture.txt' (@("--- switch off: $s1") + $open + @("--- switch on: $s2") + $shut)
    Check 'forwarded traffic is blocked too' ($s1 -eq '5 sent' -and $s2 -eq '5 sent' -and $open.Count -eq 5 -and $shut.Count -eq 0) "handed over: $s1, $s2; forwarded with the switch off $($open.Count), with it on $($shut.Count)"
  } finally { Set-NetIPInterface -InterfaceIndex $Nic.ifIndex -AddressFamily IPv4 -Forwarding Disabled }
}

if ($script:Parts -eq 0) { Check 'at least one part was run' $false "-Only $Only" }
Say "$($script:Parts) parts, $($script:Passed) passed, $($script:Failed) failed"
exit $script:Failed

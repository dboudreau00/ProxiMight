<#
.SYNOPSIS
  Live scenarios for the redirect, run elevated inside a Windows lab VM.

  Needs pmx_live.exe, attack.exe, WinDivert.dll, WinDivert64.sys and the driver kit's passthru.exe
  in -App, and on the lab network labnet.py and labctl.py (see README.md). Prints one PASS or FAIL line per
  check with what was observed; the exit code is the number of failures.

  "Direct" and "through the proxy" are never taken from the program's own word. They
  come from the address the destination saw, from the proxies' log, and from a capture
  on the network side.

  -Only 6,11   run some scenarios
  -Load 200    megabytes for the transfer in scenario 10
  -Turns 100   how often each program of scenario 26 has each port, in each of its parts
  -Parts abcd  which of them
  -Evidence    folder for the raw material behind every line: the lab's log and the
               captures of each scenario, and what the program printed
#>
param([string]$App = 'C:\lab\app', [int[]]$Only = @(), [int]$Load = 200, [int]$Turns = 100, [string]$Parts = 'abcd', [string]$Evidence = 'C:\lab\evidence')

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Me = '10.77.0.50'; $Me6 = 'fd77::50'
$ip4 = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -like '10.77.*' | Select-Object -First 1
if ($ip4) { $Me = $ip4.IPAddress; $Me6 = 'fd77::' + $Me.Split('.')[3] }
$ViaA = '10.77.0.2'; $ViaB = '10.77.0.3'
$Alpha = '203.0.113.10'; $Beta = '203.0.113.20'; $Blocked = '203.0.113.30'; $Alpha6 = '2001:db8:113::10'
$ProxyA = '--proxy A=socks5://10.77.0.2:1080'
$ProxyB = '--proxy B=socks5://labuser:labpass@10.77.0.3:1080'
$Work = Join-Path $env:TEMP 'pmxlive'; New-Item -ItemType Directory -Force $Work | Out-Null
$script:Failed = 0; $script:Passed = 0; $script:Live = $null; $script:Started = 0

function Check([string]$name, [bool]$ok, [string]$seen) {
  if ($ok) { $script:Passed++; $w = 'PASS' } else { $script:Failed++; $w = 'FAIL' }
  Say ('{0} {1} | {2}' -f $w, $name, ($seen -replace '\s+', ' ').Trim())
}
function Note([string]$name, [string]$seen) { Say ('INFO {0} | {1}' -f $name, ($seen -replace '\s+', ' ').Trim()) }
function Say([string]$line) { Add-Content "$Evidence\summary.txt" $line; $line }
$script:Scene = 0
Remove-Item $Evidence -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $Evidence | Out-Null
function Keep([string]$what, $lines) { Add-Content ('{0}\{1:00}-{2}' -f $Evidence, $script:Scene, $what) $lines }
# One scenario: skipped unless wanted, and everything the lab logged meanwhile is kept.
function Scene([int]$number, [scriptblock]$body) {
  if ($Only.Count -and $Only -notcontains $number) { return }
  $script:Scene = $number; $began = Now
  . $body
  Keep 'events.jsonl' (Ctl "events?since=$began")
}

# ---- the network's side of the story ----------------------------------------
# The lab is shared, so requests carry a tag of this run and only those count: after a
# question mark, or after a slash where the server reads a number from the path. The
# proxies' log has no tag but the address a proxy was used from.
$Tag = 'r' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$Web = New-Object Net.WebClient; $Web.Proxy = $null
function Ctl([string]$path) { $Web.DownloadString("http://10.77.0.1:9000/$path") }
function Now { [double](Ctl 'time') }
function Events([double]$since, [string]$svc) {
  @((Ctl "events?since=$since&svc=$svc") -split "`n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $e = $_; switch ($svc) { 'dest' { $e.req -match $Tag } 'proxy' { $e.peer -in $Me, $Me6, $ViaA } default { $e.peer -in $Me, $Me6 } } })
}
function Capture([string]$name, [string]$filter) { Ctl ("cap/start?name=$name&filter=" + [uri]::EscapeDataString($filter)) | Out-Null }
function Captured([string]$name, [switch]$Count) {
  $c = @((Ctl "cap/stop?name=$name") -split "`n" | Where-Object { $_ })
  if ($c.Count -and $c[-1] -match '^LOST') { throw "$($c[-1]), so its recording '$name' proves nothing" }
  if ($Count) { return $c.Count }
  Keep 'capture.txt' (@("--- $name, $($c.Count) packets") + $c); $c
}
$Mac = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).MacAddress -replace '-', ':'
$Lab = 'net 203.0.113.0/24 or net 2001:db8:113::/48 or host 10.77.0.2 or host 10.77.0.3'
# What goes to the real destinations. "and" and "or" weigh the same in a capture filter,
# so without the brackets this would see IPv6 only. Test-Capture proves that it sees both.
$Real = "(host $Me and net 203.0.113.0/24) or (host $Me6 and net 2001:db8:113::/48)"
# What this PC sent of it. A server repeats its last words to a PC that was closed when
# they had to be acknowledged, and that is no leak.
function Mine($lines) { @($lines | Where-Object { $_ -match "IP6? ($([regex]::Escape($Me))|$([regex]::Escape($Me6)))\.\d+ >" }) }
function Test-Capture([string]$name) {
  Capture 'see' $Real; $a = Get-Seen $Other "http://$Alpha/"; $b = Get-Seen $Other "http://[$Alpha6]/"; $c = Captured 'see'
  $four = @($c | Where-Object { $_ -match "$([regex]::Escape($Me))\.\d+ >" }).Count; $six = @($c | Where-Object { $_ -match "$([regex]::Escape($Me6))\.\d+ >" }).Count
  Check "$name control: the same capture sees a direct program" ($a -eq $Me -and $b -eq $Me6 -and $four -gt 2 -and $six -gt 2) "$four packets of it over IPv4 and $six over IPv6"
}
# Every frame this machine sends, judged by wirecheck.py: a frame that is not on the
# list of the phase is a leak. The recording itself is kept.
function Record([string]$filter = '') { Ctl ("wire/start?mac=$Mac&filter=" + [uri]::EscapeDataString($filter)) | Out-Null }
$script:Wires = 0
function Recorded([string]$phase = '') {
  $r = @((Ctl "wire/result?phase=$phase") -split "`n" | Where-Object { $_ }); Keep 'wire.txt' $r
  $script:Wires++; [IO.File]::WriteAllBytes(('{0}\{1:00}-wire{2}.pcap' -f $Evidence, $script:Scene, $script:Wires), $Web.DownloadData('http://10.77.0.1:9000/wire/pcap'))
  $f = @($r | Where-Object { $_ -match '^FAIL' })
  if (-not ($r -match '^JUDGED')) { $f = @('FAIL  the judge did not finish') }
  $said = if ($f.Count) { $f[0] } else { $r[0] }
  [pscustomobject]@{ Clean = $f.Count -eq 0 -and $r[0].StartsWith('PASS'); Said = $said; Frames = @($r | Where-Object { $_ -match '^\d+\.\d+ ' }).Count }
}

# ---- pmx_live ---------------------------------------------------------------
function Start-Live([string]$arguments) {
  $script:Started++
  $l = [pscustomobject]@{ Out = "$Work\live$($script:Started).txt"; Err = "$Work\live$($script:Started).err"; Stop = "$Work\stop$($script:Started)"; Process = $null }
  Remove-Item $l.Out, $l.Err, $l.Stop -ErrorAction SilentlyContinue
  $l.Process = Start-Process "$App\pmx_live.exe" -ArgumentList "$arguments --verbose --seconds 240 --stop-file $($l.Stop)" -RedirectStandardOutput $l.Out -RedirectStandardError $l.Err -PassThru -WindowStyle Hidden
  $null = $l.Process.Handle
  $end = (Get-Date).AddSeconds(10)
  while ((Get-Date) -lt $end) {
    if (Read-Live $l | Where-Object { $_.ev -eq 'started' -or $_.ev -eq 'error' }) { break }
    if ($l.Process.HasExited) { break }
    Start-Sleep -Milliseconds 40
  }
  if (-not (Read-Live $l | Where-Object ev -eq 'started')) { throw "pmx_live did not start: $(Get-Content $l.Out, $l.Err -Raw)" }
  $script:Live = $l; $l
}
function Read-Live($l) {
  if (-not (Test-Path $l.Out)) { return @() }
  $f = [IO.File]::Open($l.Out, 'Open', 'Read', 'ReadWrite'); $r = New-Object IO.StreamReader $f
  try { $t = $r.ReadToEnd() } finally { $r.Close() }
  @($t -split "`r?`n" | Where-Object { $_.StartsWith('{') -and $_.EndsWith('}') } | ForEach-Object { $_ | ConvertFrom-Json })
}
# Ends it, and makes sure that it had been there all the time: a program that died early
# would let everything pass, and some checks would like that.
function Stop-Live($l) {
  $gone = $l.Process.HasExited
  New-Item $l.Stop -ItemType File -Force | Out-Null
  if (-not $l.Process.WaitForExit(9000)) { $l.Process.Kill(); throw 'pmx_live did not stop' }
  Keep 'program.jsonl' (Get-Content $l.Out)
  $script:Live = $null
  $end = @(Read-Live $l | Where-Object ev -eq 'stopped')[-1]
  if ($gone -or $l.Process.ExitCode -ne 0 -or $end.by -ne 'file') { Check "$($script:Scene) the program was there until it was stopped" $false "gone before: $gone, exit $($l.Process.ExitCode), ended by '$($end.by)'" }
}
# Run pmx_live to its end and return what it printed, with .Code as the exit code.
function Invoke-Live([string]$arguments, [string]$exe = "$App\pmx_live.exe") {
  $p = Start-Process $exe -ArgumentList $arguments -RedirectStandardOutput "$Work\run.txt" -RedirectStandardError "$Work\run.err" -PassThru -WindowStyle Hidden
  $null = $p.Handle; $p.WaitForExit()
  Keep 'program.jsonl' (Get-Content "$Work\run.txt")
  [pscustomobject]@{ Code = $p.ExitCode; Lines = @(Get-Content "$Work\run.txt" | Where-Object { $_.StartsWith('{') } | ForEach-Object { $_ | ConvertFrom-Json }) }
}
# The last word on a flow, once it has one.
function Flow($l, [scriptblock]$where) {
  for ($i = 0; $i -lt 25; $i++) {
    $f = @(Read-Live $l | Where-Object ev -eq 'flow' | Where-Object $where)
    if ($f.Count -and $f[-1].outcome -notin '', 'Connecting') { break }
    Start-Sleep -Milliseconds 60
  }
  if ($f.Count) { $f[-1] } else { [pscustomobject]@{ app = ''; host = ''; ip = ''; verdict = 'none'; outcome = 'none'; detail = ''; rule = '' } }
}
function Wait-Blocking($l) {
  for ($i = 0; $i -lt 80; $i++) { $s = @(Read-Live $l | Where-Object ev -eq 'status')[-1]; if ($s.blocking) { return $s }; Start-Sleep -Milliseconds 50 }
  throw 'the kill switch did not engage'
}
function Wait-Event($l, [string]$name) {
  for ($i = 0; $i -lt 160; $i++) { $e = Read-Live $l | Where-Object ev -eq $name | Select-Object -First 1; if ($e) { return $e }; Start-Sleep -Milliseconds 50 }
  throw "pmx_live never said '$name'"
}
# No driver in memory and no entry for it.
function Clear-Driver {
  for ($i = 0; $i -lt 50; $i++) {
    sc.exe stop WinDivert | Out-Null; $null = sc.exe query WinDivert; if ($LASTEXITCODE -eq 1060) { return }
    sc.exe delete WinDivert | Out-Null; Start-Sleep -Milliseconds 100
  }
  throw 'the entry of the driver does not go away'
}
function Relay-Port($l, [string]$on) {
  $t = Read-Live $l | Where-Object { $_.ev -eq 'log' -and $_.text -like "*listening on $on port *" } | Select-Object -First 1
  [int]($t.text -replace '.* port ', '')
}

# ---- programs ---------------------------------------------------------------
$Curl = "$env:SystemRoot\System32\curl.exe"; $Other = "$Work\other.exe"
Copy-Item $Curl $Other -Force
$Attack = "$App\attack.exe"; foreach ($n in 'leak', 'first', 'second', 'prox') { Copy-Item $Attack "$Work\$n.exe" -Force }
function Get-Seen([string]$exe, [string]$url, [string[]]$more = @()) {
  $r = & $exe -s -g -m 8 @more "$url`?$Tag" 2>$null | Out-String
  if ($r -match '"seen_from": "([^"]+)"') { $Matches[1] } else { "nothing (exit $LASTEXITCODE)" }
}
function Start-Program([string]$exe, [string]$arguments, [string]$tag) {
  $p = Start-Process $exe -ArgumentList $arguments -RedirectStandardOutput "$Work\$tag.out" -RedirectStandardError "$Work\$tag.err" -PassThru -WindowStyle Hidden
  $null = $p.Handle; $p
}
function Ask-Udp([string]$ip, [int]$port) {
  $u = New-Object Net.Sockets.UdpClient; $u.Client.ReceiveTimeout = 1500
  $sw = [Diagnostics.Stopwatch]::StartNew()
  try {
    $u.Connect($ip, $port); $b = [Text.Encoding]::ASCII.GetBytes('hello'); $null = $u.Send($b, $b.Length)
    $from = New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 0
    [Text.Encoding]::ASCII.GetString($u.Receive([ref]$from))
  } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; "error $($e.ErrorCode) after $($sw.ElapsedMilliseconds) ms" } finally { $u.Close() }
}
# Connect from a chosen local port and say how it ends.
function Knock([string]$ip, [int]$port, [int]$from = 0) {
  $s = New-Object Net.Sockets.Socket ([Net.IPAddress]::Parse($ip).AddressFamily), 'Stream', 'Tcp'
  $any = if ($ip -eq '::1') { [Net.IPAddress]::IPv6Loopback } else { [Net.IPAddress]::Loopback }
  try {
    if ($from) { $s.Bind((New-Object Net.IPEndPoint $any, $from)) }
    $s.Connect($ip, $port); $s.ReceiveTimeout = 1500
    try { $n = $s.Receive((New-Object byte[] 16)); "connected, then $n bytes" } catch { 'connected, then ' + $_.Exception.InnerException.SocketErrorCode }
  } catch { $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }; "$($e.SocketErrorCode)" } finally { $s.Close() }
}

$clock = [Diagnostics.Stopwatch]::StartNew()
foreach ($n in 'A', 'B', 'A-http', 'A-https') { Ctl "up/$n" | Out-Null }

try {
  # ---------------------------------------------------------------------------
  Scene 1 {
    $before = Get-Seen $Curl "http://$Alpha/"
    $l = Start-Live '--default direct'
    $during = Get-Seen $Curl "http://$Alpha/"
    $f = Flow $l { $_.app -eq 'curl.exe' }
    Check '1a no rule: direct' ($before -eq $Me -and $during -eq $Me -and $f.outcome -eq 'Direct') "without the program seen from $before, with it from $during, reported $($f.verdict)/$($f.outcome)"
    Stop-Live $l
    # Only new connections are judged. One that was open before goes on as it was.
    $t = Now; $old = Start-Program $Curl "-s -m 10 http://$Alpha/slow/4/$Tag" 's1'; Start-Sleep -Milliseconds 700
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"; $new = Get-Seen $Curl "http://$Alpha/"
    $old.WaitForExit(); $ticks = @(Get-Content "$Work\s1.out" | Where-Object { $_ -like 'tick*' }).Count; $from = (Events $t 'dest' | Where-Object req -like '*slow*').peer
    Check '1b a connection that was open before Start goes on direct, a new one follows the rules' ($from -eq $Me -and $ticks -eq 4 -and $old.ExitCode -eq 0 -and $new -eq $ViaA) "the old one seen from $from got $ticks of 4 lines, a new curl seen from $new"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 2 {
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"
    $t = Now
    $slow = Start-Program $Curl "-s -m 10 http://$Alpha/slow/2/$Tag" 's2'
    Start-Sleep -Milliseconds 500
    $o = Get-Seen $Other "http://$Alpha/"; $alive = -not $slow.HasExited
    $slow.WaitForExit(); $d = Events $t 'dest'
    $slowFrom = ($d | Where-Object req -like '*slow*').peer
    Check '2 rule on curl.exe: proxied while another program is direct' ($slowFrom -eq $ViaA -and $o -eq $Me -and $alive) "curl seen from $slowFrom, other.exe from $o while curl was still running"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 3 {
    foreach ($d in 'here', 'there') { New-Item -ItemType Directory -Force "$Work\$d" | Out-Null; Copy-Item $Curl "$Work\$d\tool.exe" -Force }
    $l = Start-Live "$ProxyA --rule `"app=$Work\here\tool.exe|do=A`" --default direct"
    $a = Get-Seen "$Work\here\tool.exe" "http://$Alpha/"; $b = Get-Seen "$Work\there\tool.exe" "http://$Alpha/"
    Check '3 rule on a full path' ($a -eq $ViaA -and $b -eq $Me) "here\tool.exe seen from $a, there\tool.exe from $b"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 4 {
    $l = Start-Live ("$ProxyA $ProxyB --proxy H=http://10.77.0.2:8080 --proxy S=socks4a://10.77.0.2:1080 --proxy W=socks5://labuser:wrong@10.77.0.3:1080 " +
      "--rule `"host=$Alpha|port=80|do=B`" --rule `"host=$Alpha|port=8080|do=H`" --rule `"host=$Beta|port=80|do=S`" --rule `"host=$Beta|port=8080|do=W`" --default direct")
    $t = Now
    $b = Get-Seen $Curl "http://$Alpha/"; $h = Get-Seen $Curl "http://${Alpha}:8080/"; $s = Get-Seen $Curl "http://$Beta/"; $w = Get-Seen $Curl "http://${Beta}:8080/"
    $p = Events $t 'proxy'; $asked = ($p | ForEach-Object { "$($_.name)/$($_.proto)>$($_.target)" }) -join ' '
    Check '4a SOCKS5 with login' ($b -eq $ViaB -and $asked -match 'B/socks5') "seen from $b; proxies were asked: $asked"
    Check '4b HTTP CONNECT' ($h -eq $ViaA -and $asked -match "A-http/http>${Alpha}:8080") "seen from $h"
    Check '4c SOCKS4a' ($s -eq $ViaA -and $asked -match "A/socks4>${Beta}:80") "seen from $s"
    $f = Flow $l { $_.via -eq 'W' }; $d = @(Events $t 'dest' | Where-Object at -eq "${Beta}:8080")
    Check '4d wrong password: fails, says why, nothing arrives' ($w -like 'nothing*' -and $f.outcome -eq 'Failed' -and $f.detail -match 'password' -and $d.Count -eq 0) "$w; $($f.outcome): $($f.detail); $($d.Count) requests at the destination"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 17 {
    # The lab proxy's certificate is self-signed, for proxy-a.lab.test and 10.77.0.2.
    # beta.lab.test:443 presents the same one under a name that is not in it.
    $run = {
      $l = Start-Live ('--proxy IP=https://10.77.0.2:8443 --proxy NAME=https://proxy-a.lab.test:8443 --proxy WRONG=https://beta.lab.test:443 ' +
        "--rule `"host=$Alpha|port=80|do=IP`" --rule `"host=$Alpha|port=8080|do=NAME`" --rule `"host=$Blocked|port=80|do=WRONG`" --default direct")
      $t = Now
      $o = [ordered]@{}
      foreach ($c in @{ via = 'IP'; url = "http://$Alpha/" }, @{ via = 'NAME'; url = "http://${Alpha}:8080/" }, @{ via = 'WRONG'; url = "http://$Blocked/" }) {
        $seen = Get-Seen $Curl $c.url; $via = $c.via; $f = Flow $l { $_.via -eq $via }
        $o[$via] = [pscustomobject]@{ Seen = $seen; Outcome = $f.outcome; Detail = $f.detail }
      }
      # Its log also has a line for every handshake that was broken off.
      $o.Asked = @(Events $t 'proxy' | Where-Object { $_.name -eq 'A-https' -and $_.target -ne 'PROTO-ERROR' }); $o.Arrived = @(Events $t 'dest').Count
      Stop-Live $l; $o
    }
    $cert = "$Work\lab.cer"; [IO.File]::WriteAllText($cert, (Ctl 'cert')); $thumb = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $cert).Thumbprint
    $store = "Cert:\LocalMachine\Root\$thumb"; if (Test-Path $store) { throw "the lab certificate is already trusted here: $store" }
    $u = & $run
    Check '17a HTTPS proxy with an untrusted certificate: refused, nothing arrives' ($u.IP.Seen -like 'nothing*' -and $u.NAME.Seen -like 'nothing*' -and $u.IP.Outcome -eq 'Failed' -and $u.IP.Detail -match 'not trusted' -and $u.Asked.Count -eq 0 -and $u.Arrived -eq 0) "by address: $($u.IP.Detail); by name: $($u.NAME.Detail); the proxy was asked for $($u.Asked.Count) connections, the destination got $($u.Arrived)"
    $null = Import-Certificate -FilePath $cert -CertStoreLocation Cert:\LocalMachine\Root
    try { $r = & $run } finally { Remove-Item $store }
    Check '17b with the certificate trusted, by address and by name' ($r.IP.Seen -eq $ViaA -and $r.NAME.Seen -eq $ViaA -and @($r.Asked | Where-Object proto -eq 'https').Count -eq 2) "seen from $($r.IP.Seen) and $($r.NAME.Seen); the proxy's log: $(($r.Asked | ForEach-Object { "$($_.proto)>$($_.target)" }) -join ' ')"
    Check '17c trusted, but for another name: refused' ($r.WRONG.Seen -like 'nothing*' -and $r.WRONG.Outcome -eq 'Failed' -and $r.WRONG.Detail -match 'another name' -and $r.Arrived -eq 2) "$($r.WRONG.Seen); $($r.WRONG.Detail); $($r.Arrived) requests arrived in all"
    Check '17d the certificate is gone again' (-not (Test-Path $store)) $store
  }
  # ---------------------------------------------------------------------------
  Scene 5 {
    $l = Start-Live "$ProxyA $ProxyB --chain AB=A,B --rule `"app=curl.exe|do=AB`" --default direct"
    $t = Now; $s = Get-Seen $Curl "http://$Alpha/"; $p = Events $t 'proxy'
    $hop1 = ($p | Where-Object name -eq 'A').target; $hop2 = $p | Where-Object name -eq 'B'
    Check '5 chain A then B' ($s -eq $ViaB -and $hop1 -eq '10.77.0.3:1080' -and $hop2.peer -eq $ViaA) "seen from $s; A was asked for $hop1, B was reached from $($hop2.peer) and asked for $($hop2.target)"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 6 {
    $l = Start-Live "--rule `"app=curl.exe|host=$Blocked;$Alpha6|do=block`" --default direct"
    Capture 'c6' "host $Me and host $Blocked"; $t = Now
    $r = & $Curl -s -o NUL -m 8 -w '%{exitcode} after %{time_total}s: %{errormsg}' "http://$Blocked/?$Tag"
    $sec = if ($r -match 'after ([\d.]+)s') { [double]$Matches[1] } else { 99 }
    $d = @(Events $t 'dest' | Where-Object at -like "$Blocked*"); $c = Captured 'c6'
    $f = Flow $l { $_.ip -eq $Blocked -or $_.host -eq $Blocked }
    Check '6a block: fails in under a second, nothing leaves' ($r -notlike '0 *' -and $sec -lt 1 -and $d.Count -eq 0 -and $c.Count -eq 0 -and $f.outcome -eq 'Blocked') "curl exit $r; $($d.Count) requests logged, $($c.Count) packets on the wire, reported $($f.outcome)"
    Capture 'c6' "host $Me and host $Blocked"
    $o = Get-Seen $Other "http://$Blocked/"; $c = Captured 'c6'
    Check '6b control: another program reaches it, and the capture shows it' ($o -eq $Me -and $c.Count -gt 3) "seen from $o, $($c.Count) packets"
    $t = Now; Capture 'c6' "host $Me6 and host $Alpha6"
    $r = & $Curl -s -g -o NUL -m 8 -w '%{exitcode} after %{time_total}s' "http://[$Alpha6]/?$Tag"; $d = @(Events $t 'dest'); $c = Captured 'c6'
    Capture 'c6' "host $Me6 and host $Alpha6"; $o = Get-Seen $Other "http://[$Alpha6]/"; $c2 = Captured 'c6'
    Check '6c block over IPv6: fails, nothing leaves' ($r -notlike '0 *' -and $d.Count -eq 0 -and $c.Count -eq 0) "curl exit $r (Windows repeats a refused IPv6 connection for two seconds); $($d.Count) requests logged, $($c.Count) packets on the wire"
    Check '6d control: another program over IPv6, in the same capture' ($o -eq $Me6 -and $c2.Count -gt 3) "seen from $o, $($c2.Count) packets"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 7 {
    $l = Start-Live "$ProxyA --rule `"host=*.lab.test|do=A`" --default direct"
    $t = Now; $s = Get-Seen $Curl 'http://alpha.lab.test/' @('-4'); $n = Get-Seen $Curl "http://$Blocked/"
    $asked = (Events $t 'proxy').target -join ' '; $f = Flow $l { $_.host -eq 'alpha.lab.test' }
    Check '7a rule on *.lab.test: proxied, and the proxy is asked for the address' ($s -eq $ViaA -and $asked -eq "${Alpha}:80" -and $f.ip -eq $Alpha) "seen from $s; the proxy was asked for $asked; the log shows $($f.host) ($($f.ip))"
    Check '7b control: an address nobody looked up is not matched' ($n -eq $Me) "$Blocked seen from $n"
    # Anyone can send a packet from port 53. It must not be able to choose the name.
    foreach ($src in $Blocked, '10.77.0.1') { foreach ($port in 5353, 50000, 53) { Ctl "forge?to=$Me&port=$port&src=$src&name=evil.lab.test&ip=$Beta" | Out-Null } }
    Start-Sleep -Milliseconds 200
    $forged = Get-Seen $Curl "http://$Beta/"
    # Harder: to a question that was really asked, on its own port, with a wrong id from the
    # real server's address and with the right id from other addresses.
    $u = New-Object Net.Sockets.UdpClient 41053; $u.Connect('10.77.0.1', 53); $id = 0x4242
    $ask = [byte[]](0x42, 0x42, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) + [byte[]](4) + [Text.Encoding]::ASCII.GetBytes('evil') + [byte[]](3) + [Text.Encoding]::ASCII.GetBytes('lab') + [byte[]](4) + [Text.Encoding]::ASCII.GetBytes('test') + [byte[]](0, 0, 1, 0, 1)
    $null = $u.Send($ask, $ask.Length); Start-Sleep -Milliseconds 60
    foreach ($f in @{ src = '10.77.0.1'; id = 0x1111 }, @{ src = $Blocked; id = $id }, @{ src = '10.77.0.2'; id = $id }) { 1..3 | ForEach-Object { Ctl "forge?to=$Me&port=41053&src=$($f.src)&id=$($f.id)&name=evil.lab.test&ip=$Beta" | Out-Null } }
    Start-Sleep -Milliseconds 200; $raced = Get-Seen $Curl "http://$Beta/"
    Ctl "forge?to=$Me&port=41053&src=10.77.0.1&id=$id&name=evil.lab.test&ip=$Beta" | Out-Null; Start-Sleep -Milliseconds 200; $hit = Get-Seen $Curl "http://$Beta/"; $u.Close()
    Check '7i forged answers to a real question: wrong id, or right id from another address' ($raced -eq $Me) "after nine of them $Beta is seen from $raced"
    Check '7j control: right id, port and address together are what a real answer has' ($hit -eq $ViaA) "then seen from $hit"
    Stop-Live $l; $l = Start-Live "$ProxyA --rule `"host=*.lab.test|do=A`" --default direct"
    $null = Get-Seen $Curl 'http://beta.lab.test/' @('-4'); $real = Get-Seen $Curl "http://$Beta/"
    Check '7c forged DNS answers do not change a verdict' ($forged -eq $Me) "after six forged answers for $Beta it is seen from $forged"
    Check '7d control: after a real lookup the same address is matched' ($real -eq $ViaA) "seen from $real"
    Stop-Live $l
    # The network changes while the program runs: names must still be learned from the
    # DNS server that is configured now. labctl.py answers at a second address for this.
    $if = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).ifIndex
    $l = Start-Live "$ProxyA --rule `"host=*.lab.test|do=A`" --default direct"
    try {
      Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses '10.77.0.2'; Clear-DnsClientCache; Start-Sleep -Milliseconds 300
      $t = Now; $s = Get-Seen $Curl 'http://alpha.lab.test/' @('-4'); $f = Flow $l { $_.udp -and $_.port -eq 53 -and $_.host -eq '10.77.0.2' }
    } finally { Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses '10.77.0.1'; Clear-DnsClientCache }
    Check '7e the DNS server changes while running: names are still known' ($s -eq $ViaA -and $f.app -ne '') "asked $($f.host); seen from $s"
    Stop-Live $l
    # Two names for one address, as an attacker makes them: a page has the browser look
    # up mirror.lab.test, which has beta's address. If the proxy were asked for the name
    # looked up last, the owner of mirror would now answer beta's visitors. Every type
    # of proxy that can be asked for a name is tried.
    foreach ($p in @{ n = 'SOCKS5'; url = 'socks5://10.77.0.2:1080' }, @{ n = 'SOCKS4a'; url = 'socks4a://10.77.0.2:1080' }, @{ n = 'HTTP'; url = 'http://10.77.0.2:8080' }) {
      Clear-DnsClientCache
      $l = Start-Live "--proxy P=$($p.url) --rule `"app=curl.exe|do=P`" --default direct"
      $null = Get-Seen $Curl 'http://beta.lab.test/' @('-4'); $null = Get-Seen $Curl 'http://mirror.lab.test/' @('-4')
      $t = Now; $s = Get-Seen $Curl "http://$Beta/"; $asked = (Events $t 'proxy').target -join ' '; $f = Flow $l { $_.ip -eq $Beta -and $_.host -eq 'mirror.lab.test' }
      Check "7f a foreign name for the address, $($p.n): the proxy is asked for the address" ($s -eq $ViaA -and $asked -eq "${Beta}:80" -and $f.outcome -eq 'Tunneled') "the log names it $($f.host); the proxy was asked for $asked"
      Stop-Live $l
    }
    # The same trick against a rule: whichever name was looked up last, Block wins.
    foreach ($order in @('beta', 'mirror'), @('mirror', 'beta')) {
      Clear-DnsClientCache
      $l = Start-Live "--rule `"host=beta.lab.test|do=block`" --default direct"
      foreach ($n in $order) { $null = Resolve-DnsName "$n.lab.test" -Type A -DnsOnly }
      $t = Now; $s = Get-Seen $Curl "http://$Beta/"; $d = @(Events $t 'dest').Count; $f = Flow $l { $_.app -eq 'curl.exe' }
      Check "7g blocked name, looked up $($order -join ' then '): blocked, and the log says by which name" ($s -like 'nothing*' -and $d -eq 0 -and $f.outcome -eq 'Blocked' -and $f.host -eq 'beta.lab.test') "$s; $d requests arrived; reported $($f.host), $($f.outcome)"
      Stop-Live $l
    }
    Clear-DnsClientCache; $l = Start-Live "--rule `"host=beta.lab.test|do=block`" --default direct"
    $null = Resolve-DnsName mirror.lab.test -Type A -DnsOnly; $s = Get-Seen $Curl "http://$Beta/"
    Check '7h control: only the other name was looked up' ($s -eq $Me) "seen from $s"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 8 {
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"
    $t = Now; $s = Get-Seen $Curl "http://[$Alpha6]/"; $o = Get-Seen $Other "http://[$Alpha6]/"; $asked = (Events $t 'proxy').target -join ' '
    Check '8a IPv6 destination through the proxy' ($s -ne $Me6 -and $s -notlike 'nothing*' -and $asked -eq "${Alpha6}:80" -and $o -eq $Me6) "seen from $s after the proxy was asked for $asked; other.exe direct from $o"
    $t = Now; $b6 = Get-Seen $Curl "http://[$Alpha6]/" @('--interface', $Me6); $b4 = Get-Seen $Curl "http://$Alpha/" @('--interface', $Me)
    $asked = (Events $t 'proxy').target -join ' '
    Check '8b programs bound to one local address, IPv6 and IPv4' ($b6 -notin $Me6 -and $b6 -notlike 'nothing*' -and $b4 -eq $ViaA -and $asked -eq "${Alpha6}:80 ${Alpha}:80") "IPv6 seen from $b6, IPv4 from $b4; the proxy was asked for $asked"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 9 {
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"
    Capture 'c9' "host $Me and (host $Alpha or host $Beta)"; Record $Lab; Ctl 'down/A' | Out-Null; $t = Now
    $r = @(1..3 | ForEach-Object { Get-Seen $Curl "http://$Alpha/" }); $d = @(Events $t 'dest'); $c = Captured 'c9'; Ctl 'up/A' | Out-Null
    $f = Flow $l { $_.app -eq 'curl.exe' }
    Check '9a proxy down: fails and not one packet goes direct' (($r -like 'nothing*').Count -eq 3 -and $d.Count -eq 0 -and $c.Count -eq 0 -and $f.outcome -eq 'Failed') "$($r[0]); $($d.Count) requests, $($c.Count) packets from $Me to the destination; reported $($f.outcome): $($f.detail)"
    $w = Recorded 'strict'
    Check '9c wirecheck: only the proxies were spoken to' ($w.Clean -and $w.Frames -gt 3) "$($w.Said); $($w.Frames) frames"
    Capture 'c9' "host $Me and (host $Alpha or host $Beta)"; $o = Get-Seen $Other "http://$Alpha/"; $c = Captured 'c9'
    Check '9b control: the same capture sees a direct program' ($o -eq $Me -and $c.Count -gt 3) "seen from $o, $($c.Count) packets"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 10 {
    $bytes = $Load * 1MB; $speed = @('-s', '-o', 'NUL', '-m', '60', '-w', '%{size_download} %{speed_download}')
    $plain = (& $Curl @speed "http://$Alpha/bytes/$bytes") -split ' '
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --rule `"app=powershell.exe|host=$Blocked|do=A`" --default direct"
    $long = Start-Program $Curl "-s -m 40 http://$Beta/slow/8" 's10'
    $t = Now
    $codes = & $Curl -s -Z --parallel-immediate --parallel-max 100 -m 20 -o NUL -w '%{http_code}\n' "http://$Alpha/?$Tag-[1-100]"
    $ok = @($codes | Where-Object { $_ -eq '200' }).Count; $via = @(Events $t 'dest' | Where-Object { $_.req -match '-\d+ HTTP' -and $_.peer -eq $ViaA }).Count
    Check '10a 100 connections at once' ($ok -eq 100 -and $via -eq 100) "$ok answered, $via of them seen from $ViaA"
    $direct = (& $Other @speed "http://$Alpha/bytes/$bytes") -split ' '
    $proxied = (& $Curl @speed "http://$Alpha/bytes/$bytes") -split ' '
    Check "10b $Load MB download" ([long]$proxied[0] -eq $bytes) ('{0} bytes; {1:n0} MB/s proxied, {2:n0} MB/s direct with the program running, {3:n0} MB/s direct without it' -f $proxied[0], ([double]$proxied[1] / 1MB), ([double]$direct[1] / 1MB), ([double]$plain[1] / 1MB))
    $file = "$Work\up.bin"; $fs = [IO.File]::Create($file); $fs.SetLength($bytes / 2); $fs.Close()
    $u = & $Curl -s -m 60 -T $file -w ' %{speed_upload}' 'http://10.77.0.1:9000/sink'; $u = "$u"
    $ud = & $Other -s -m 60 -T $file -w ' %{speed_upload}' 'http://10.77.0.1:9000/sink'; $ud = "$ud"
    $rate = { param($x) if ($x -match '([\d.]+)\s*$') { [double]$Matches[1] / 1MB } else { 0 } }
    Check "10c $($Load/2) MB upload" ($u -match "`"seen_from`": `"$ViaA`", `"bytes`": $($bytes/2)}") ('{0}; {1:n0} MB/s proxied, {2:n0} MB/s direct' -f ($u -replace '\}.*', '}'), (& $rate $u), (& $rate $ud))
    # The relay sends the program large segments. One with a receive buffer that has no
    # room for two of them must still get all of its data, and not in slow motion.
    $fetch = { param($ip, $size)
      $s = New-Object Net.Sockets.Socket 'InterNetwork', 'Stream', 'Tcp'; $s.ReceiveBufferSize = $size; $sum = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
      try {
        $s.Connect($ip, 80); $null = $s.Send([Text.Encoding]::ASCII.GetBytes("GET /bytes/2000000/$Tag HTTP/1.0`r`n`r`n")); $buf = New-Object byte[] $size; $s.ReceiveTimeout = 5000
        while (($k = $s.Receive($buf)) -gt 0) { $sum += $k }
      } catch { } finally { $s.Close() }
      [pscustomobject]@{ Size = $size; Bytes = $sum; Ms = $sw.ElapsedMilliseconds } }
    $small = @(foreach ($size in 4096, 8192, 32768) { & $fetch $Blocked $size }); $plain4 = & $fetch $Beta 4096
    $f = Flow $l { $_.app -eq 'powershell.exe' -and $_.host -eq $Blocked }
    Check '10e programs with a small receive buffer' (@($small | Where-Object { $_.Bytes -gt 2000000 -and $_.Ms -lt 2000 }).Count -eq 3 -and $f.outcome -eq 'Tunneled') "2 MB through the proxy: $(($small | ForEach-Object { "$($_.Size / 1KB) KB buffer $($_.Ms) ms" }) -join ', '); direct with 4 KB $($plain4.Ms) ms"
    $long.WaitForExit(); $ticks = @(Get-Content "$Work\s10.out" | Where-Object { $_ -like 'tick*' }).Count
    Check '10d a slow stream outlives all of it' ($ticks -eq 8 -and $long.ExitCode -eq 0) "$ticks of 8 lines, exit $($long.ExitCode)"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 11 {
    $file = "$Work\up11.bin"; $fs = [IO.File]::Create($file); $fs.SetLength(4GB); $fs.Close()
    # Quiet downloads over both families, an upload at full speed, and uploads whose
    # receiver has stopped reading: the last three have data that Windows would send
    # again, to the real destination, if the connection outlived the redirect.
    $jobs = { @(
        (Start-Program $Curl "-s -m 30 http://$Alpha/slow/25/$Tag" 'k1'), (Start-Program $Curl "-s -g -m 30 http://[$Alpha6]/slow/25/$Tag" 'k2'),
        (Start-Program $Curl "-s -m 30 -H Expect: -T $file http://${Blocked}:9001/sink" 'k3'),
        (Start-Program $Curl "-s -m 30 -H Expect: -T $file http://${Beta}:8080/slow/25/$Tag" 'k4'), (Start-Program $Curl "-s -g -m 30 -H Expect: -T $file http://[$Alpha6]:8080/slow/25/$Tag" 'k5')) }
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"
    $p = & $jobs; Start-Sleep -Milliseconds 1500; $up = @($p | Where-Object { -not $_.HasExited }).Count
    Capture 'c11' $Real; Record $Lab; Start-Sleep -Milliseconds 300
    Stop-Live $l
    Start-Sleep -Milliseconds 4000; $c = Captured 'c11'; $gone = @($p | Where-Object HasExited)
    $s = Read-Live $l | Where-Object ev -eq 'stopped'
    Check '11a Stop during live transfers: nothing of them goes direct' ($up -eq 5 -and $c.Count -eq 0 -and $gone.Count -eq 5) "$up transfers running, one uploading at full speed; Stop took $($s.took) ms; then $($gone.Count) had ended (curl exits $(($gone.ExitCode) -join ',')) and $($c.Count) packets reached the network in 4 s"
    $w = Recorded 'strict'
    Check '11d wirecheck: from before Stop until after it, only the proxy was spoken to' ($w.Clean -and $w.Frames -gt 3) "$($w.Said); $($w.Frames) frames"
    $p | Where-Object { -not $_.HasExited } | Stop-Process -Force
    # Several times, with the handle numbers in another order each time: Windows closes
    # them in that order, and what it closes first must not be what keeps the PC shut.
    $rounds = @(); $worst = 0; $most = 0; $copied = 0; $all = $true
    foreach ($n in 0, 3000, 3000, 3000, 3000) {
      $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct --scramble-handles $n"
      $p = & $jobs; Start-Sleep -Milliseconds 1500; $up = @($p | Where-Object { -not $_.HasExited }).Count
      Capture 'c11' $Real
      if (@(Read-Live $l | Where-Object { $_.ev -eq 'log' -and $_.text -match 'copies for a handle' }).Count) { $copied++ }
      $weak = @(Read-Live $l | Where-Object { $_.ev -eq 'log' -and $_.text -match 'more than usual' }).Count
      $l.Process.Kill(); $l.Process.WaitForExit(); $script:Live = $null
      Start-Sleep -Milliseconds 4000; $c = Captured 'c11'
      $out = @($c | Where-Object { $_ -match "$([regex]::Escape($Me))\.\d+ >|$([regex]::Escape($Me6))\.\d+ >" }); $data = 0
      foreach ($x in $out) { if ($x -match 'length (\d+)') { $data += [int]$Matches[1] } }
      $worst = [Math]::Max($worst, $data); $most = [Math]::Max($most, $out.Count); $rounds += "$($out.Count) packets, $data bytes"
      $all = $all -and $up -eq 5 -and $weak -eq 0
      $p | Where-Object { -not $_.HasExited } | Stop-Process -Force
    }
    # What a kill lets out cannot be nothing: the programs go on sending until the real
    # destination answers. It must not be more than what is on its way at that moment.
    Check '11b the process is killed instead: a few packets at most' ($all -and $most -le 12 -and $worst -le 64KB) "5 transfers running, 5 times; in 4 s this left the machine for the real destinations: $($rounds -join '; '); the handle was copied in $copied of 5"
    $s = Get-Seen $Curl "http://$Alpha/"
    Check '11c after a kill the network works again at once' ($s -eq $Me) "seen from $s"
    Test-Capture '11e'
    Remove-Item $file -ErrorAction SilentlyContinue
  }
  # ---------------------------------------------------------------------------
  Scene 12 {
    # pmx_live marks in the recording when the switch is on. Until it is off again this
    # script must not call the control service: that would be a leak, and is blocked.
    function Saboteur([int]$seconds) {
      $p = Start-Process "$App\pmx_live.exe" -ArgumentList "--replay-original $Alpha --seconds $seconds" -RedirectStandardOutput "$Work\sab.txt" -RedirectStandardError "$Work\sab.err" -PassThru -WindowStyle Hidden; $null = $p.Handle
      for ($i = 0; $i -lt 60 -and -not (Select-String -Path "$Work\sab.txt" -Pattern 'replaying' -Quiet); $i++) { Start-Sleep -Milliseconds 50 }; $p
    }
    function Sabotaged($p) { $p.WaitForExit(); Keep 'saboteur.jsonl' (Get-Content "$Work\sab.txt"); (Get-Content "$Work\sab.txt" | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object ev -eq 'replayed').sent }

    Record
    $l = Start-Live "$ProxyA $ProxyB --rule `"app=curl.exe|do=A`" --default direct --lockdown closed --verify-first --check alpha.lab.test:80"
    $s = Wait-Blocking $l
    $v4 = Get-Seen $Curl "http://$Alpha/"; $v6 = Get-Seen $Curl "http://[$Alpha6]/"; $name = Get-Seen $Curl 'http://beta.lab.test/' @('-4')
    $r = & $Other -s -o NUL -m 5 -w '%{exitcode} after %{time_total}s' "http://$Alpha/"; $sec = if ($r -match 'after ([\d.]+)s') { [double]$Matches[1] } else { 99 }
    $f = Flow $l { $_.app -eq 'other.exe' }
    $sab = Saboteur 2; $with = @(1..4 | ForEach-Object { Get-Seen $Curl "http://$Alpha/" }); $sent = Sabotaged $sab
    $s = @(Read-Live $l | Where-Object ev -eq 'status')[-1]
    Stop-Live $l; $w = Recorded
    Check '12a kill switch on: the redirect works, IPv4, IPv6 and by name' ($s.blocking -and $v4 -eq $ViaA -and $v6 -notin $Me6 -and $v6 -notlike 'nothing*' -and $name -eq $ViaA) "state '$($s.lockdown)' by $($s.firewall); seen from $v4, $v6, $name"
    Check '12b a direct program is refused at once and reported as such' ($r -notlike '0 *' -and $sec -lt 1 -and $f.outcome -eq 'Blocked' -and $f.detail -match 'Kill switch') "curl exit $r; reported $($f.verdict)/$($f.outcome): $($f.detail)"
    Check '12c packets of a relayed connection that were not readdressed are dropped' ($sent -gt 5 -and @($with | Where-Object { $_ -eq $ViaA }).Count -eq 4 -and $w.Clean) "$sent unchanged copies were put back below the redirect while curl was seen from $($with -join ',')"
    Check '12d wirecheck: every frame this machine sent' ($w.Clean -and $w.Frames -gt 10) "$($w.Said); $($w.Frames) frames"

    # The same sabotage without the kill switch must show up, or 12c proves nothing.
    Record $Lab
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"; $sab = Saboteur 1; $null = Get-Seen $Curl "http://$Alpha/" @('-m', '1'); $sent = Sabotaged $sab; Stop-Live $l; $w = Recorded 'strict'
    Check '12e control: without the kill switch the unchanged copies do arrive' (-not $w.Clean -and $w.Said -match [regex]::Escape($Alpha)) "$sent copies; $($w.Said)"

    # Windows has forgotten its IPv6 router and has to ask for it while IPv6 is blocked.
    # It did not get an answer in 3.0.0, and no program reached its proxy over IPv6 then.
    Record
    $l = Start-Live "$ProxyA $ProxyB --rule `"app=curl.exe|do=A`" --default direct --lockdown closed --verify-first --check alpha.lab.test:80"
    $null = Wait-Blocking $l; netsh interface ipv6 delete neighbors | Out-Null
    $o = Get-Seen $Other "http://[$Alpha6]/" @('-m', '3'); $v6 = @(1..3 | ForEach-Object { Get-Seen $Curl "http://[$Alpha6]/"; Start-Sleep -Milliseconds 700 })
    $left = "$(netsh interface ipv6 show neighbors | Select-String '^fd77::1 ')" -replace '\s+', ' '; Stop-Live $l; $w = Recorded
    Check '12i the IPv6 router is found again although IPv6 is blocked' ($o -like 'nothing*' -and @($v6 | Where-Object { $_ -notin $Me6 -and $_ -notlike 'nothing*' }).Count -eq 3 -and $w.Clean -and $w.Said -match 'icmp6 \S+ 135') "other.exe: $o; curl seen from $($v6 -join ', '); router: $left; $($w.Said)"

    # The main proxy is down: the switch stays on and another proxy still carries.
    Ctl 'down/A' | Out-Null; Record
    $l = Start-Live "$ProxyA $ProxyB --rule `"app=curl.exe|do=B`" --default direct --lockdown closed --verify-first --check alpha.lab.test:80"
    $null = Wait-Blocking $l
    for ($i = 0; $i -lt 60; $i++) { $s = @(Read-Live $l | Where-Object ev -eq 'status')[-1]; if ($s.lockdown -like 'Blocking*') { break }; Start-Sleep -Milliseconds 50 }
    Start-Sleep -Milliseconds 1500; $b = Get-Seen $Curl "http://$Alpha/"; $s = @(Read-Live $l | Where-Object ev -eq 'status')[-1]
    Stop-Live $l; $w = Recorded; Ctl 'up/A' | Out-Null
    Check '12f main proxy down: blocked, and proxy B still works' ($s.blocking -and $b -eq $ViaB -and $w.Clean) "state '$($s.lockdown)'; seen from $b; $($w.Said)"
    $o = Get-Seen $Other "http://$Alpha/"
    Check '12g after Stop the machine is open again' ($o -eq $Me) "other.exe seen from $o"

    # "Block DNS lookups by other programs" and a proxy given by name. When the network
    # changes ProxiMight looks the name up again, and that question goes through the
    # redirect too. The new DNS server is set only while the switch is on, so every
    # question it gets was let out by it.
    $if = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).ifIndex
    Clear-DnsClientCache; Capture 'c12' "host $Me and udp port 53"
    $l = Start-Live "--proxy A=socks5://proxy-a.lab.test:1080 --rule `"app=curl.exe|do=A`" --default direct --lockdown closed --verify-first --block-dns --check ${Alpha}:80"
    $null = Wait-Blocking $l; Start-Sleep -Milliseconds 1200
    try {
      Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses '10.77.0.2'; Start-Sleep -Milliseconds 2500
      $r = try { (Resolve-DnsName beta.lab.test -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Select-Object -First 1).IPAddress } catch { 'no answer' }
      $s = Get-Seen $Curl "http://$Alpha/"
    } finally { Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses '10.77.0.1'; Start-Sleep -Milliseconds 300 }
    Stop-Live $l; Clear-DnsClientCache; $c = @(Captured 'c12' | Where-Object { $_ -match "$([regex]::Escape($Me))\.\d+ > 10\.77\.0\.2\.53:" })
    $own = @($c | Where-Object { $_ -match 'proxy-a\.lab\.test' }).Count
    Check '12h Block DNS: only ProxiMight still looks names up, also through the redirect' ($own -ge 1 -and $c.Count -eq $own -and $r -eq 'no answer' -and $s -eq $ViaA) "after a network change the new DNS server was asked $own times for the proxy and $($c.Count - $own) times for anything else; another program's lookup: $r; curl seen from $s"
  }
  # ---------------------------------------------------------------------------
  Scene 13 {
    $count = { $f = "$Work\wfp.xml"; Remove-Item $f -ErrorAction SilentlyContinue; netsh wfp show filters file=$f verbose=off | Out-Null; @(Select-String -Path $f -Pattern 'WinDivert' -SimpleMatch).Count }
    $w0 = & $count; $sw = [Diagnostics.Stopwatch]::StartNew()
    $o = Invoke-Live "$ProxyA --rule `"app=curl.exe|do=A`" --cycles 20"
    $code = $o.Code; $c = @($o.Lines | Where-Object ev -eq 'cycle'); $w1 = & $count
    Check '13 20 times start and stop' ($code -eq 0 -and $c.Count -eq 2 -and $c[1].handles - $c[0].handles -le 3 -and $c[1].threads -le $c[0].threads + 1 -and $w1 -eq $w0) "exit $code in $([int]$sw.Elapsed.TotalSeconds) s; handles $($c[0].handles) then $($c[1].handles), threads $($c[0].threads) then $($c[1].threads), driver filters in Windows $w0 before and $w1 after"
  }
  # ---------------------------------------------------------------------------
  Scene 14 {
    $l = Start-Live "$ProxyA --rule `"app=powershell.exe|host=$Alpha|port=7007|do=direct`" --rule `"app=powershell.exe|host=$Beta|port=7007|do=block`" --rule `"port=9000|do=direct`" --default A"
    $t = Now; $a = Ask-Udp $Alpha 7007; $b = Ask-Udp $Beta 7007; $d = @(Events $t 'udp-echo')
    Check '14a UDP direct' ($a -match $Me) "answer: $a"
    $f = Flow $l { $_.udp -and $_.host -eq $Beta }
    Check '14b UDP block: nothing arrives' ($b -match '^error' -and @($d).Count -eq 1 -and $d[0].peer -eq $Me -and $f.outcome -eq 'Blocked') "only the direct datagram reached the echo servers; reported $($f.outcome); the program saw: $b (the Windows Firewall keeps every port-unreachable from programs, so they see silence)"
    ipconfig /flushdns | Out-Null
    $r = try { (Resolve-DnsName alpha.lab.test -Type A -DnsOnly -ErrorAction Stop | Select-Object -First 1).IPAddress } catch { "$_" }
    $f = Flow $l { $_.udp -and $_.port -eq 53 }; $s = Get-Seen $Curl 'http://alpha.lab.test/'
    Check '14c everything through the proxy, and names still resolve' ($r -eq $Alpha -and $s -eq $ViaA -and $f.verdict -eq 'Proxy' -and $f.outcome -eq 'Direct' -and $f.detail -match 'DNS') "resolved $r; curl seen from $s; DNS reported $($f.verdict)/$($f.outcome): $($f.detail)"
    Stop-Live $l
    $l = Start-Live "$ProxyA --rule `"port=9000|do=direct`" --rule `"port=53|do=block`" --default A"
    ipconfig /flushdns | Out-Null; $t = Now
    $u = Ask-Udp $Alpha 7007; $f = Flow $l { $_.udp -and $_.port -eq 7007 }
    Check '14d UDP meant for a proxy is refused, not leaked' ($u -match '^error' -and @(Events $t 'udp-echo').Count -eq 0 -and $f.outcome -eq 'Failed') "$u; reported $($f.outcome): $($f.detail)"
    $r = try { (Resolve-DnsName beta.lab.test -Type A -DnsOnly -ErrorAction Stop | Select-Object -First 1).IPAddress } catch { 'no answer' }
    $q = @(Events $t 'dns' | Where-Object { $_.peer -eq $Me -and $_.name -eq 'beta.lab.test' }).Count
    Check '14e a block rule on DNS is honoured' ($r -eq 'no answer' -and $q -eq 0) "lookup: $r; $q questions reached the DNS server"
    Stop-Live $l
    $l = Start-Live "$ProxyA --rule `"port=9000|do=direct`" --default A --lockdown open --check alpha.lab.test:80"
    $u = Ask-Udp $Alpha 7007; $f = Flow $l { $_.udp -and $_.port -eq 7007 }
    Check '14f fail open lets it out and says so' ($u -match $Me -and $f.outcome -eq 'Leaked direct') "$u; reported $($f.outcome): $($f.detail)"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 15 {
    $probe = { param($dir) $o = (Invoke-Live '--probe' "$dir\pmx_live.exe").Lines | Where-Object ev -eq 'probe'; "$($o.state): $($o.detail)" }
    $dirs = @{}; foreach ($n in 'none', 'half', 'wrongdll', 'wrongsys') { $dirs[$n] = "$Work\p-$n"; Remove-Item $dirs[$n] -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $dirs[$n] | Out-Null; Copy-Item "$App\pmx_live.exe" $dirs[$n] }
    Copy-Item "$App\WinDivert.dll" $dirs.half
    foreach ($n in 'wrongdll', 'wrongsys') {
      Copy-Item "$App\WinDivert.dll", "$App\WinDivert64.sys" $dirs[$n]
      $x = "$($dirs[$n])\" + $(if ($n -eq 'wrongdll') { 'WinDivert.dll' } else { 'WinDivert64.sys' }); $by = [IO.File]::ReadAllBytes($x); $by[$by.Length - 1] = $by[$by.Length - 1] -bxor 1; [IO.File]::WriteAllBytes($x, $by)
    }
    $r = & $probe $App; Check '15a files in place' ($r -like 'ready:*') $r
    $r = & $probe $dirs.none; Check '15b no files' ($r -like 'no-driver:*') $r
    $r = & $probe $dirs.half; Check '15c one file missing' ($r -like 'no-driver:*WinDivert64.sys*') $r
    $r = & $probe $dirs.wrongdll; Check '15d library changed by one bit' ($r -like 'bad-driver:*WinDivert.dll*') $r
    $r = & $probe $dirs.wrongsys; Check '15e driver changed by one bit' ($r -like 'bad-driver:*WinDivert64.sys*') $r
    $o = Invoke-Live '--seconds 1' "$($dirs.wrongdll)\pmx_live.exe"; $code = $o.Code
    $loaded = @($o.Lines | Where-Object ev -eq 'started').Count
    Check '15f Start with a changed library is refused' ($code -eq 1 -and $loaded -eq 0) "exit $code; $(($o.Lines | Where-Object { $_.ev -eq 'log' }).text -join '; ')"
    # The same program with the token UAC would give it: the administrators group only
    # denies, the privileges are gone, and what it creates belongs to the user. Without
    # the last it could not open its own objects and would end while it starts.
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using System.Security.AccessControl; using System.Security.Principal; using System.Text;
public static class Plain {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SI { public int cb; public string a, desktop, title; public int x, y, w, h, cx, cy, fill, flags; public short show, r2; public IntPtr r, i, o, e; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr p, t; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] struct SA { public int cb; public IntPtr sd; public int inherit; }
  [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32")] static extern bool GetExitCodeProcess(IntPtr p, out uint code);
  [DllImport("advapi32", SetLastError = true)] static extern bool SetTokenInformation(IntPtr t, int what, IntPtr value, int size);
  [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern IntPtr CreateFileW(string f, uint access, uint share, ref SA sa, uint how, uint flags, IntPtr t);
  [DllImport("advapi32", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr t);
  [DllImport("advapi32", SetLastError = true)] static extern bool CreateRestrictedToken(IntPtr t, uint flags, uint n1, IntPtr a, uint n2, IntPtr b, uint n3, IntPtr c, out IntPtr r);
  [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUserW(IntPtr t, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref SI si, out PI pi);
  public static string Run(string cmd, string output) {
    IntPtr t, r; PI pi; SI si = new SI(); SA sa = new SA(); sa.cb = Marshal.SizeOf(sa); sa.inherit = 1;
    IntPtr file = CreateFileW(output, 0x40000000, 3, ref sa, 2, 0x80, IntPtr.Zero);
    si.cb = Marshal.SizeOf(si); si.flags = 0x101; si.o = file; si.e = file;
    if (!OpenProcessToken(GetCurrentProcess(), 0xF01FF, out t)) return "token " + Marshal.GetLastWin32Error();
    if (!CreateRestrictedToken(t, 4 /* LUA_TOKEN */, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out r)) return "restrict " + Marshal.GetLastWin32Error();
    RawAcl acl = new RawSecurityDescriptor("D:(A;;GA;;;" + WindowsIdentity.GetCurrent().User.Value + ")(A;;GA;;;SY)").DiscretionaryAcl;
    byte[] raw = new byte[acl.BinaryLength]; acl.GetBinaryForm(raw, 0);
    IntPtr mem = Marshal.AllocHGlobal(IntPtr.Size + raw.Length), at = IntPtr.Add(mem, IntPtr.Size); Marshal.WriteIntPtr(mem, at); Marshal.Copy(raw, 0, at, raw.Length);
    if (!SetTokenInformation(r, 6 /* TokenDefaultDacl */, mem, IntPtr.Size + raw.Length)) return "permissions " + Marshal.GetLastWin32Error();
    if (!CreateProcessAsUserW(r, null, new StringBuilder(cmd), IntPtr.Zero, IntPtr.Zero, true, 0x08000000, IntPtr.Zero, null, ref si, out pi)) return "start " + Marshal.GetLastWin32Error();
    uint code; WaitForSingleObject(pi.p, 8000); GetExitCodeProcess(pi.p, out code); CloseHandle(file); return code < 0xC0000000 ? "" : "ended with " + code.ToString("x");
  }
}
'@
    $read = { Get-Content "$Work\plain.txt" -ErrorAction SilentlyContinue | Where-Object { $_.StartsWith('{') } | ForEach-Object { $_ | ConvertFrom-Json } }
    $err = [Plain]::Run("`"$App\pmx_live.exe`" --probe", "$Work\plain.txt"); $o = & $read | Where-Object ev -eq 'probe'
    $err += [Plain]::Run("`"$App\pmx_live.exe`" --seconds 1", "$Work\plain.txt"); $lines = & $read; Keep 'program.jsonl' (Get-Content "$Work\plain.txt")
    $said = ($lines | Where-Object { $_.ev -eq 'log' -and $_.level -eq 'ERROR' }).text -join '; '
    Check '15g without administrator rights: says so, and does not start' ($o.state -eq 'not-admin' -and $said -and @($lines | Where-Object ev -eq 'started').Count -eq 0) "$($o.state): $($o.detail) Start: $said $err"
  }
  # ---------------------------------------------------------------------------
  Scene 16 {
    $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"
    foreach ($v in @{ on = '127.0.0.1'; url = "http://$Alpha" }, @{ on = '::1'; url = "http://[$Alpha6]" }) {
      $port = Relay-Port $l $v.on; $t = Now
      # Relayed connections are numbered from 1024, so these are the source ports the
      # relay knew: one that has just ended, and one that is in use right now.
      $null = Get-Seen $Curl "$($v.url)/"; $live = Start-Program $Curl "-s -g -m 6 $($v.url)/slow/4" 'k16'; Start-Sleep -Milliseconds 400
      $fresh = Knock $v.on $port; $ended = Knock $v.on $port 1024; $busy = Knock $v.on $port 1025
      $live.WaitForExit(); $ticks = @(Get-Content "$Work\k16.out" | Where-Object { $_ -like 'tick*' }).Count
      $asked = @(Events $t 'proxy').Count
      Check "16a another program on the relay port, $($v.on)" ($fresh -eq 'ConnectionRefused' -and $ended -eq 'ConnectionRefused' -and $busy -eq 'ConnectionRefused' -and $ticks -eq 4 -and $asked -eq 2) "own port: $fresh; port of a finished connection: $ended; port of a live one: $busy; the live one got $ticks of 4 lines; the proxy saw $asked connections"
    }
    $listens = @(Get-NetTCPConnection -State Listen -OwningProcess $l.Process.Id | ForEach-Object LocalAddress | Sort-Object -Unique)
    $try = { @(foreach ($a in $Me, $Me6) { foreach ($on in '127.0.0.1', '::1') { (Ctl "reach?ip=$a&port=$(Relay-Port $l $on)").Trim() } }) }
    $r = & $try; $was = Get-NetFirewallProfile
    # The firewall hides open and closed ports alike, so ask once without it.
    Set-NetFirewallProfile -All -Enabled False
    try { $off = & $try; $control = (Ctl "reach?ip=$Me&port=135").Trim() } finally { $was | ForEach-Object { Set-NetFirewallProfile -Name $_.Name -Enabled $_.Enabled } }
    $back = @(Get-NetFirewallProfile | Where-Object Enabled).Count
    Check '16b the relay ports are closed to the network, with and without the firewall' (@($r | Where-Object { $_ -like 'open*' }).Count -eq 0 -and @($off | Where-Object { $_ -like 'refused*' }).Count -eq 4 -and $control -like 'open*' -and ($listens -join ' ') -eq '::1 127.0.0.1') "the program listens on $($listens -join ' and '); from the Linux side: $($r -join ', '); firewall off: $($off -join ', '), while port 135 is $control; firewall profiles on again: $back"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 18 {
    # Interception ends without Stop, in the middle of transfers. From then on nothing may
    # leave this PC, so the control service is out of reach until it is started again.
    $file = "$Work\up18.bin"; $fs = [IO.File]::Create($file); $fs.SetLength(4GB); $fs.Close()
    foreach ($how in 'net-shutdown', 'net-fails', 'pump-killed', 'socket') {
      $break = "$Work\break"; $again = "$Work\again"; Remove-Item $break, $again -ErrorAction SilentlyContinue
      $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct --break $how --break-file $break --again-file $again"
      $p = @((Start-Program $Curl "-s -m 30 http://$Alpha/slow/25/$Tag" 'q1'), (Start-Program $Curl "-s -g -m 30 http://[$Alpha6]/slow/25/$Tag" 'q2'),
        (Start-Program $Curl "-s -m 30 -H Expect: -T $file http://${Blocked}:9001/sink" 'q3'), (Start-Program $Curl "-s -g -m 30 -H Expect: -T $file http://[$Alpha6]:8080/slow/25/$Tag" 'q4'))
      Start-Sleep -Milliseconds 1500; $up = @($p | Where-Object { -not $_.HasExited }).Count
      Capture 'c18' $Real
      New-Item $break -ItemType File | Out-Null
      $lost = Wait-Event $l 'lost'; $took = $lost.ms - (Wait-Event $l 'broken').ms
      $o = Get-Seen $Other "http://$Beta/" @('-m', '2'); $n = Get-Seen $Curl "http://$Alpha/" @('-m', '2')
      Start-Sleep -Milliseconds 500; $gone = @($p | Where-Object HasExited).Count
      New-Item $again -ItemType File | Out-Null; $null = Wait-Event $l 'again'; Start-Sleep -Milliseconds 300
      $c = @(Mine (Captured 'c18')); $ended = @($p | Where-Object HasExited).Count
      $said = (Read-Live $l | Where-Object { $_.ev -eq 'log' -and $_.text -match 'ended by itself|stopped reporting' } | Select-Object -First 1).text
      if ($how -eq 'socket') {
        $curls = @($c | Where-Object { $_ -notmatch [regex]::Escape($Beta) }).Count
        Check "18 $how`: programs are still told apart, and it says so" ($up -eq 4 -and $gone -eq 0 -and $o -eq $Me -and $n -eq $ViaA -and $curls -eq 0 -and $c.Count -gt 3 -and $said) "noticed after $took ms; $up transfers went on; a new curl seen from $n, other.exe from $o; of $($c.Count) packets in the capture $curls are not other.exe's; '$said'"
      } else {
        # Nobody is left to end the transfers when the thread was killed: Start does it.
        Check "18 $how`: nothing leaves, and no proxied transfer goes on direct" ($up -eq 4 -and ($gone -eq 4 -or $how -eq 'pump-killed') -and $ended -eq 4 -and $c.Count -eq 0 -and $o -like 'nothing*' -and $n -like 'nothing*') "noticed after $took ms; $gone of $up transfers had ended then, $ended after the new start; $($c.Count) packets reached the network from the fault until after the new start; a new curl: $n, other.exe: $o; '$said'"
      }
      $n = Get-Seen $Curl "http://$Alpha/"; $o = Get-Seen $Other "http://$Beta/"
      Check "18 $how`: started again, it works" ($n -eq $ViaA -and $o -eq $Me) "curl seen from $n, other.exe from $o"
      $p | Where-Object { -not $_.HasExited } | Stop-Process -Force
      Stop-Live $l
    }
    # Starting again is a moment without the old driver handles and without the new ones.
    # Programs that try all the time must not find it, and a start that fails must not be
    # the way out: here another program holds what WinDivert needs to start.
    foreach ($round in 1..3) {
      $break = "$Work\break"; $again = "$Work\again"; Remove-Item $break, $again -ErrorAction SilentlyContinue
      $l = Start-Live "$ProxyA --rule `"app=prox.exe|do=A`" --default direct --break net-shutdown --break-file $break --again-file $again"
      Capture 'c18' "host $Me and net 203.0.113.0/24"
      New-Item $break -ItemType File | Out-Null; $null = Wait-Event $l 'lost'
      $h = @(1..3 | ForEach-Object { Start-Program $Attack "spawnfor 3000 $Work\prox.exe tcpexit $Alpha 80" "z$_" }); Start-Sleep -Milliseconds 700
      $failed = 'not tried'
      if ($round -eq 3) {
        $m = New-Object Threading.Mutex $false, 'WinDivertDriverInstallMutex'; $null = $m.WaitOne(); New-Item $again -ItemType File | Out-Null
        $failed = (Wait-Event $l 'not-again').ev; $o = Get-Seen $Other "http://$Beta/" @('-m', '2'); $m.ReleaseMutex(); $m.Dispose()
      } else { New-Item $again -ItemType File | Out-Null; $null = Wait-Event $l 'again' }
      $h | ForEach-Object { $_.WaitForExit() }; $tries = 0; 1..3 | ForEach-Object { if ((Get-Content "$Work\z$_.out") -match 'started (\d+)') { $tries += [int]$Matches[1] } }
      if ($round -ne 3) { $o = Get-Seen $Other "http://$Beta/" }
      $c = if ($round -ne 3) { Captured 'c18' } else { $null }
      if ($round -eq 3) { Stop-Live $l; $c = Captured 'c18' }
      $p80 = @($c | Where-Object { $_ -match "> $([regex]::Escape($Alpha))\.80:" }).Count; $p20 = @($c | Where-Object { $_ -match "> $([regex]::Escape($Beta))\.80:" }).Count
      if ($round -eq 3) {
        Check '18 a new start that fails: the PC stays closed until Stop' ($failed -eq 'not-again' -and $tries -gt 50 -and $p80 -eq 0 -and $p20 -eq 0 -and $o -like 'nothing*') "start again: $failed; $tries attempts of a proxied program: $p80 packets direct; other.exe meanwhile: $o"
        $o = Get-Seen $Other "http://$Beta/"; Check '18 and after Stop it is open' ($o -eq $Me) "other.exe seen from $o"
      } else {
        Check "18 starting again under fire, round $round`: no gap" ($tries -gt 50 -and $p80 -eq 0 -and $o -eq $Me -and $p20 -gt 2) "$tries attempts of a proxied program before, during and after it: $p80 packets direct; control: other.exe $p20 packets in the same capture"
        Stop-Live $l
      }
    }
    Test-Capture '18'
    Remove-Item $file -ErrorAction SilentlyContinue
  }
  # ---------------------------------------------------------------------------
  Scene 19 {
    # Which file Windows starts as "WinDivert" is written in its service table, and any
    # program that ever used the driver may have left an entry there.
    function Entry { $k = Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\WinDivert -ErrorAction SilentlyContinue; if ($k) { "$($k.ImagePath -replace '^\\\?\?\\', '') type $($k.Type) start $($k.Start)" } else { 'none' } }
    function Plant([string]$file, [string]$type = 'kernel') { $null = sc.exe create WinDivert type= $type start= demand binPath= $file; if ($LASTEXITCODE) { throw "the entry could not be planted: $LASTEXITCODE" } }
    # The library marks the entry for deletion as soon as the driver runs, which shows as
    # start 4. It is gone when the driver is unloaded.
    $ours = "$App\WinDivert64.sys type 1 start 4"; $kit = "$Work\kit"
    Get-Process passthru -ErrorAction SilentlyContinue | Stop-Process -Force; Clear-Driver
    Remove-Item $kit -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $kit | Out-Null; Copy-Item "$App\passthru.exe", "$App\WinDivert.dll", "$App\WinDivert64.sys" $kit -Force
    Copy-Item "$env:SystemRoot\System32\drivers\beep.sys" "$kit\beep.sys" -Force
    $go = { $l = Start-Live "$ProxyA --rule `"app=curl.exe|do=A`" --default direct"; $s = Get-Seen $Curl "http://$Alpha/"; $e = Entry
      $said = (Read-Live $l | Where-Object { $_.ev -eq 'log' -and $_.text -match "entry for the WinDivert|already running" } | Select-Object -First 1).text; Stop-Live $l
      [pscustomobject]@{ Seen = $s; Entry = $e; Said = $said } }

    Clear-Driver; Plant 'C:\gone\WinDivert64.sys'; $was = Entry
    $k = Start-Process "$kit\passthru.exe" -ArgumentList 'false' -RedirectStandardError "$Work\kit.err" -PassThru -WindowStyle Hidden; $null = $k.Handle; $died = $k.WaitForExit(3000); if (-not $died) { $k.Kill() }
    Check '19a control: with an entry for a missing file the library alone fails' ($died -and $k.ExitCode -ne 0) "passthru.exe: exit $($k.ExitCode), $(Get-Content "$Work\kit.err" -Raw); the entry: $was"
    $p = (Invoke-Live '--probe').Lines | Where-Object ev -eq 'probe'; $still = Entry; $r = & $go
    Check '19b entry for a missing file: corrected at Start, and only there' ($p.state -eq 'ready' -and $still -eq $was -and $r.Seen -eq $ViaA -and $r.Entry -eq $ours -and $r.Said -match 'corrected') "the check said $($p.state) and left $still; Start: '$($r.Said)'; then $($r.Entry), curl seen from $($r.Seen)"
    Clear-Driver; Plant "$kit\beep.sys"; $was = Entry; $r = & $go
    Check '19c entry for another driver: not started, ours is' ($r.Seen -eq $ViaA -and $r.Entry -eq $ours -and $r.Said -match 'corrected') "planted $was; Start: '$($r.Said)'; then $($r.Entry), curl seen from $($r.Seen)"
    Clear-Driver; Plant "$env:SystemRoot\System32\notepad.exe" 'own'; $was = Entry; $r = & $go
    Check '19d entry for an ordinary program: replaced, and the program not started' ($r.Seen -eq $ViaA -and $r.Entry -eq $ours -and $r.Said -match 'corrected' -and -not (Get-Process notepad -ErrorAction SilentlyContinue)) "planted $was; Start: '$($r.Said)'; then $($r.Entry), curl seen from $($r.Seen)"

    Clear-Driver; $k = Start-Process "$kit\passthru.exe" -ArgumentList 'false' -PassThru -WindowStyle Hidden; Start-Sleep -Milliseconds 800; $was = Entry; $r = & $go
    Check '19e the same release is running for another program: shared, nothing changed' ($was -like "$kit*" -and $r.Seen -eq $ViaA -and $r.Entry -eq $was -and $r.Said -match 'already running' -and -not $k.HasExited) "running from $was; '$($r.Said)'; curl seen from $($r.Seen); then $($r.Entry), the other program still there: $(-not $k.HasExited)"
    # Windows lets the file of a running driver be renamed, so the entry can name one
    # that was never loaded. Nobody can say what is running then.
    Rename-Item "$kit\WinDivert64.sys" 'was.sys'; $by = [IO.File]::ReadAllBytes("$App\WinDivert64.sys"); $by[$by.Length - 1] = $by[$by.Length - 1] -bxor 1; [IO.File]::WriteAllBytes("$kit\WinDivert64.sys", $by)
    $p = (Invoke-Live '--probe').Lines | Where-Object ev -eq 'probe'; $o = Invoke-Live '--seconds 1'
    Check '19f another file is running: refused, nothing changed' ($p.state -eq 'other-driver' -and $o.Code -eq 1 -and @($o.Lines | Where-Object ev -eq 'started').Count -eq 0 -and (Entry) -eq $was -and -not $k.HasExited) "the check: $($p.state), $($p.detail) Start: exit $($o.Code), $(($o.Lines | Where-Object { $_.ev -eq 'log' -and $_.level -eq 'ERROR' }).text -join '; ')"
    $k.Kill(); $k.WaitForExit(); Clear-Driver
  }
  # ---------------------------------------------------------------------------
  Scene 20 {
    # Echo and web servers play the VPN servers. A tunnel client is a program like any
    # other, but nothing can use a tunnel that is not allowed to come up.
    $l = Start-Live "$ProxyA --vpn ${Alpha}:7007/udp --vpn ${Beta}:8080/tcp --rule `"port=9000|do=direct`" --default A"
    $a = Ask-Udp $Alpha 7007; $f = Flow $l { $_.udp -and $_.port -eq 7007 -and $_.host -eq $Alpha }; $b = Get-Seen $Curl "http://${Beta}:8080/"
    Check '20a everything through the proxy: the servers of an enabled VPN are reached directly' ($a -match $Me -and $b -eq $Me -and $f.verdict -eq 'Proxy' -and $f.outcome -eq 'Direct' -and $f.detail -eq 'VPN server') "UDP answer: $a; TCP seen from $b; reported $($f.verdict)/$($f.outcome): $($f.detail)"
    $t = Now; $x = Ask-Udp $Beta 7007; $y = Get-Seen $Curl "http://$Beta/"; $z = Get-Seen $Curl "http://${Alpha}:8080/"
    Check '20b control: another address or port of the same servers is not' ($x -match '^error' -and @(Events $t 'udp-echo').Count -eq 0 -and $y -eq $ViaA -and $z -eq $ViaA) "UDP: $x; TCP seen from $y and $z"
    Stop-Live $l
    $l = Start-Live "$ProxyA --vpn alpha.lab.test:7007/udp --rule `"port=9000|do=direct`" --default A"
    Start-Sleep -Milliseconds 700; $a = Ask-Udp $Alpha 7007; $x = Ask-Udp $Beta 7007
    Check '20c a VPN server given by name' ($a -match $Me -and $x -match '^error') "alpha: $a; beta: $x"
    Stop-Live $l
    $t = Now; $l = Start-Live "$ProxyA --vpn ${Alpha}:7007/udp --rule `"port=9000|do=direct`" --rule `"port=7007|do=block`" --default A"
    $a = Ask-Udp $Alpha 7007; $f = Flow $l { $_.udp -and $_.port -eq 7007 }
    Check '20d a block rule wins' ($a -match '^error' -and $f.outcome -eq 'Blocked' -and @(Events $t 'udp-echo').Count -eq 0) "$a; reported $($f.outcome)"
    Stop-Live $l
    Record; $l = Start-Live "$ProxyA --vpn alpha.lab.test:7007/udp --default A --lockdown closed --verify-first --check alpha.lab.test:80 --phase vpn"
    $null = Wait-Blocking $l; Start-Sleep -Milliseconds 1500; $a = Ask-Udp $Alpha 7007; $x = Ask-Udp $Beta 7007; $y = Get-Seen $Curl "http://$Beta/"
    Stop-Live $l; $w = Recorded
    Check '20e the same with the kill switch on' ($a -match $Me -and $x -match '^error' -and $y -eq $ViaA -and $w.Clean) "alpha: $a; beta: $x; curl seen from $y; $($w.Said)"
  }
  # ---------------------------------------------------------------------------
  Scene 21 {
    # Programs that are gone before anybody can ask what they were. The rule is about
    # leak.exe; the same file under another name shows that the network would carry it.
    $net = "host $Me and net 203.0.113.0/24"
    $l = Start-Live "--rule `"app=leak.exe|do=block`" --default direct"
    Capture 'c21' $net; $r = @()
    foreach ($how in 'udpexit', 'tcpexit') { $port = if ($how -eq 'udpexit') { '7777 33' } else { '7780' }; $r += & $Attack spawn 300 "$Work\leak.exe" $how $Alpha $port.Split(' ') }
    $long = & "$Work\leak.exe" get $Alpha 80; $null = & $Attack spawn 20 $Attack udpexit $Alpha 7778 33; Start-Sleep -Milliseconds 1500; $c = Captured 'c21'
    $u = @($c | Where-Object { $_ -match '\.7777:' }).Count; $t = @($c | Where-Object { $_ -match '\.7780:' }).Count; $o = @($c | Where-Object { $_ -match '> \S+\.7778:' }).Count
    $f = @(Read-Live $l | Where-Object { $_.ev -eq 'flow' -and $_.port -in 7777, 7780 }); $un = @($f | Where-Object app -like 'Unidentified*'); $by = ($un | Group-Object { "$($_.verdict) by $($_.rule)" } | ForEach-Object { "$($_.Count) x $($_.Name)" }) -join ', '
    Check '21a 600 programs that send or connect and are gone at once: nothing leaves' ($r[0] -like 'started*' -and $r[1] -like 'started*' -and $f.Count -ge 590 -and $u -eq 0 -and $t -eq 0 -and $long -like 'nothing*') "$u datagrams and $t SYNs on the wire; $($f.Count) attempts in the log, $($un.Count) of them unidentified ($by); leak.exe that stays: $long"
    Check '21b control: the same programs without a rule, in the same capture' ($o -ge 15) "$o of 20 datagrams"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 22 {
    # One program after another on the same UDP port to the same place, and both at once.
    $l = Start-Live "--rule `"app=second.exe|do=block`" --default direct"
    Capture 'c22' "host $Me and udp and port 7781"
    $len = { param($n) @($script:seen | Where-Object { $_ -match "\.7781: UDP, length $n$" }).Count }
    foreach ($i in 1..10) { $p = 40123 + $i % 2; $null = & "$Work\first.exe" udp $Alpha 7781 11 $p 5; $null = & "$Work\second.exe" udp $Alpha 7781 33 $p 5 }
    $hold = Start-Program "$Work\first.exe" "udp $Alpha 7781 12 40125 2500" 'u1'; Start-Sleep -Milliseconds 400
    $null = & "$Work\second.exe" udp $Alpha 7781 34 40125 300; $hold.WaitForExit(); Start-Sleep -Milliseconds 300
    $script:seen = Captured 'c22'
    Check '22a a blocked program on the port and to the place of an allowed one: its own rule counts' ((& $len 11) -eq 10 -and (& $len 33) -eq 0) "of 10 rounds $(& $len 11) datagrams of the first program and $(& $len 33) of the second reached the network"
    Check '22b both have the port at the same time' ((& $len 12) -eq 1 -and (& $len 34) -eq 0) "$(& $len 12) of the first, $(& $len 34) of the second"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 23 {
    # Asking for an address goes direct even when everything goes through a proxy. Any
    # program can use those ports, so where it goes to and who asks has to be right.
    $l = Start-Live "$ProxyA --rule `"port=9000|do=direct`" --default A"
    Capture 'c23' "host $Me and udp and (port 67 or port 547)"
    foreach ($to in $Alpha, '10.77.0.1', '255.255.255.255') { $null = & "$Work\leak.exe" udp $to 67 44 68 50 }
    $f = @(Read-Live $l | Where-Object { $_.ev -eq 'flow' -and $_.port -eq 67 -and $_.app -eq 'leak.exe' } | Group-Object outcome | ForEach-Object { "$($_.Count) x $($_.Name)" }) -join ', '
    Start-Sleep -Milliseconds 300; $c = @(Captured 'c23' | Where-Object { $_ -match 'length 44' })
    Check '23a a program on the DHCP ports is judged like any other' ($c.Count -eq 0) "$($c.Count) of its datagrams on the wire; the log: $f"
    Stop-Live $l
    # And Windows itself still gets and renews its address. The server gives a lease of
    # 16 seconds, so a renewal comes 8 seconds after it. The adapter has no route for a
    # broadcast meanwhile, as when a VPN or a virtual switch is preferred: a request that
    # was taken and put back would leave somewhere else. Everything is put back.
    $nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1; $if = $nic.ifIndex
    $gw = (Get-NetRoute -InterfaceIndex $if -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
    $own = @(Get-NetRoute -InterfaceIndex $if -AddressFamily IPv4 | Where-Object DestinationPrefix -in '255.255.255.255/32', '224.0.0.0/4')
    Ctl "dhcp/start?mac=$Mac&ip=$Me&lease=16" | Out-Null
    $l = Start-Live "$ProxyA --rule `"port=9000|do=direct`" --default A"
    try {
      Remove-NetIPAddress -InterfaceIndex $if -AddressFamily IPv4 -Confirm:$false; Remove-NetRoute -InterfaceIndex $if -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
      Set-NetIPInterface -InterfaceIndex $if -AddressFamily IPv4 -Dhcp Enabled; Start-Sleep 1; ipconfig /renew | Out-Null; Start-Sleep 13
      $got = Get-NetIPAddress -InterfaceIndex $if -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object PrefixOrigin -eq 'Dhcp' | Select-Object -First 1
    } finally {
      Set-NetIPInterface -InterfaceIndex $if -AddressFamily IPv4 -Dhcp Disabled; Remove-NetIPAddress -InterfaceIndex $if -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
      $a = @{ InterfaceIndex = $if; IPAddress = $Me; PrefixLength = 24 }; if ($gw -and $gw -ne '0.0.0.0') { $a.DefaultGateway = $gw }
      Remove-NetRoute -InterfaceIndex $if -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue; New-NetIPAddress @a | Out-Null
      foreach ($r in $own) { New-NetRoute -InterfaceIndex $if -DestinationPrefix $r.DestinationPrefix -RouteMetric $r.RouteMetric -ErrorAction SilentlyContinue | Out-Null }
      Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses '10.77.0.1'
      # Windows first makes sure that nobody else has the address.
      for ($i = 0; $i -lt 60; $i++) { Start-Sleep -Milliseconds 250; try { $null = Now; break } catch { } }
    }
    $log = @((Ctl 'dhcp/stop') -split "`n" | Where-Object { $_ }); Keep 'dhcp.txt' $log
    $f = @(Read-Live $l | Where-Object { $_.ev -eq 'flow' -and $_.port -eq 67 -and $_.outcome -ne 'Connecting' } | Group-Object { "$($_.app) $($_.outcome) $($_.detail)" } | ForEach-Object { "$($_.Count) x $($_.Name)" }) -join ', '
    $ask = @($log | Where-Object { $_ -match 'DISCOVER' }).Count; $renew = @($log | Where-Object { $_ -match "REQUEST from $([regex]::Escape($Me))" }).Count
    Check '23b everything through the proxy: Windows gets an address and renews it' ($got.IPAddress -eq $Me -and $ask -ge 1 -and $renew -ge 1) "address $($got.IPAddress) by DHCP; the server saw $ask DISCOVER and $renew renewals; the log: $f"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 24 {
    # A path of 400 Chinese characters is longer than a flow can carry. The rule is about
    # the name, and it must also hold when only a rule for a folder could tell.
    $l = Start-Live "--rule `"app=leakl.exe|do=block`" --default direct"
    $a = & $Attack long leakl.exe $Alpha 80; $b = & $Attack long other.exe $Alpha 80; $f = Flow $l { $_.app -eq 'leakl.exe' }
    Check '24a a rule for a program with a very long path' ($a -like 'nothing*' -and $f.outcome -eq 'Blocked') "leakl.exe: $a, reported as '$($f.app)' $($f.outcome); another program from the same folder: $b"
    Check '24b control: a program with another name from there is not blocked' ($b -eq $Me) "seen from $b"
    Stop-Live $l
    $l = Start-Live "--rule `"app=C:\pmx\far\*|do=block`" --default direct"; $a = & $Attack long other.exe $Alpha 80; $o = & $Attack get $Alpha 80
    Check '24c a rule for its folder' ($a -like 'nothing*' -and $o -eq $Me) "from the folder: $a; from elsewhere: $o"
    Stop-Live $l
    # An updater renames the program while it runs, and the old one goes on. And a program
    # with a long name can be started by its short one.
    $d = "$Work\names"; Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory $d | Out-Null
    Copy-Item $Attack "$d\updated.exe"; Copy-Item $Attack "$d\a long program name.exe"
    $short = (New-Object -ComObject Scripting.FileSystemObject).GetFile("$d\a long program name.exe").ShortPath
    $l = Start-Live "--rule `"app=updated.exe;a long program name.exe|do=block`" --default direct"
    $p = Start-Program "$d\updated.exe" "later 1500 get $Alpha 80" 'n1'; $q = Start-Program "$d\updated.exe" "later 1500 get $Beta 80" 'n2'
    Rename-Item "$d\updated.exe" 'old_updated.exe'; $p.WaitForExit(); $q.WaitForExit(); $a = (Get-Content "$Work\n1.out" -Raw).Trim(); $f = Flow $l { $_.host -eq $Alpha }
    $b = & $short get $Alpha 8080; $c = & "$d\old_updated.exe" get $Alpha 80
    Check '24d a program whose file is renamed while it runs keeps its rule' ($a -like 'nothing*' -and $f.outcome -eq 'Blocked') "$a, reported as '$($f.app)' $($f.outcome)"
    Check '24e a program started by its short name has the rule for the long one' ($short -match '~' -and $b -like 'nothing*') "$(Split-Path $short -Leaf): $b"
    Check '24f control: the renamed file, started again, is another program' ($c -eq $Me) "seen from $c"
    Stop-Live $l
  }
  # ---------------------------------------------------------------------------
  Scene 25 {
    # It runs with administrator rights, so a library that somebody puts beside it must not
    # be taken for one of Windows'. First run: which libraries are there while it works?
    # Second run: every one of them, and those GLFW and OpenGL ask for by name, is planted
    # beside it, and that folder is the current one as well.
    Add-Type -Name Quiet -Namespace Win -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetErrorMode(uint mode);'
    $null = [Win.Quiet]::SetErrorMode(0x8003) # no message box when a program cannot start
    $byName = 'user32', 'gdi32', 'dinput8', 'xinput1_4', 'xinput1_3', 'xinput1_2', 'xinput1_1', 'xinput9_1_0', 'dwmapi', 'shcore', 'ntdll', 'opengl32', 'glu32', 'vulkan-1', 'dnsapi', 'version', 'uxtheme', 'cryptbase', 'profapi', 'wldp', 'textshaping', 'dxgi', 'd3d9', 'd3d11', 'secur32', 'sspicli', 'iphlpapi', 'fwpuclnt', 'wtsapi32', 'winmm', 'userenv', 'propsys', 'netapi32', 'msimg32', 'dbghelp'
    foreach ($exe in 'pmx_live.exe', 'proximight.exe') {
      Clear-Driver # it may be running from that folder
      $dir = "$Work\plant-$($exe.Split('.')[0])"; Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $dir | Out-Null
      Copy-Item "$App\$exe", "$App\WinDivert.dll", "$App\WinDivert64.sys" $dir
      $run = { $a = if ($exe -eq 'pmx_live.exe') { "$ProxyA --default direct --lockdown closed --verify-first --check alpha.lab.test:80 --seconds 2" } else { "--shot=$dir\shot.bmp" }
        $p = Start-Process "$dir\$exe" -ArgumentList $a -WorkingDirectory $dir -RedirectStandardOutput "$dir\out.txt" -RedirectStandardError "$dir\err.txt" -PassThru -WindowStyle Hidden; $null = $p.Handle; $seen = @{}
        for ($i = 0; $i -lt 150 -and -not $p.HasExited; $i++) { try { (Get-Process -Id $p.Id -ErrorAction Stop).Modules | ForEach-Object { $seen[$_.ModuleName.ToLower()] = $_.FileName } } catch { }; Start-Sleep -Milliseconds 80 }
        if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit(); $code = 'killed' } else { $code = '{0:x}' -f $p.ExitCode }
        [pscustomobject]@{ Code = $code; Seen = $seen } }
      $one = & $run; $names = @($one.Seen.Keys | Where-Object { $_ -like '*.dll' -and $_ -ne 'windivert.dll' }) + @($byName | ForEach-Object { "$_.dll" }) | Sort-Object -Unique
      foreach ($n in $names) { Copy-Item "$App\stub.dll" "$dir\$n" -Force }
      $two = & $run; $ran = @(Get-Content "$dir\planted.txt" -ErrorAction SilentlyContinue | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object -Unique)
      $from = @($two.Seen.GetEnumerator() | Where-Object { $_.Value -like "$dir\*" -and $_.Key -notin $exe, 'windivert.dll' } | ForEach-Object Key)
      Keep 'libraries.txt' (@("--- $exe, first run exit $($one.Code), $($names.Count) planted, second run exit $($two.Code)") + ($names -join ' ') + "loaded from beside it: $($ran -join ' ') $($from -join ' ')")
      Check "25 $exe with $($names.Count) planted libraries beside it" ($one.Code -eq '0' -and $two.Code -eq '0' -and $one.Seen.Count -gt 10 -and $ran.Count -eq 0 -and $from.Count -eq 0) "exit $($one.Code) without them and $($two.Code) with them; loaded from beside it: $(if ($ran.Count + $from.Count) { ($ran + $from | Select-Object -First 8) -join ' ' } else { 'none' })"
    }
    Clear-Driver; Remove-Item "$Work\plant-*" -Recurse -Force -ErrorAction SilentlyContinue
  }
  # ---------------------------------------------------------------------------
  Scene 26 {
    # Whose packet is it? Four programs take turns on the same eight UDP and eight TCP
    # ports, to the same place, each as soon as the one before has closed: one and four go
    # direct, two is blocked and three is for the proxy. The TTL of a packet says who sent
    # it, so a packet on the wire with that of two or three left on somebody else's verdict.
    # Then again with everything that can make it hard: slow lookups, a driver that has to
    # queue its reports, busy processors, a program that opens and closes sockets without a
    # pause, and one that takes the processors away for moments, so that packets and reports
    # overtake each other inside the driver.
    $names = 'one', 'two', 'three', 'four'; foreach ($n in $names) { Copy-Item $Attack "$Work\$n.exe" -Force }
    $Rules = "$ProxyA --rule `"app=two.exe|do=block`" --rule `"app=three.exe|do=A`" --default direct"
    $part = {
      param([string]$letter, [string]$what, [string]$options, [string[]]$beside)
      $l = Start-Live "$Rules $options"
      $extra = @($beside | ForEach-Object { Start-Program $Attack $_ "x$($_.Split(' ')[0])" })
      Capture 'bad' "src host $Me and (ip[8] = 92 or ip[8] = 93) and (tcp or udp)"
      Capture 'udp' "src host $Me and udp and (ip[8] = 91 or ip[8] = 94)"
      Capture 'syn' "src host $Me and tcp[13] = 2 and (ip[8] = 91 or ip[8] = 94)"
      $p = foreach ($proto in 'udp', 'tcp') { for ($i = 0; $i -lt 4; $i++) { Start-Program "$Work\$($names[$i]).exe" "turns $proto $i 4 $Turns $Alpha $(if ($proto -eq 'udp') { 7783 } else { 80 }) $(if ($proto -eq 'udp') { 41000 } else { 42000 }) 8 $(91 + $i)" "t$proto$i" } }
      $sw = [Diagnostics.Stopwatch]::StartNew(); $p | ForEach-Object { $_.WaitForExit() }; $s = [math]::Round($sw.Elapsed.TotalSeconds, 1)
      $extra | Where-Object { -not $_.HasExited } | ForEach-Object { $_.Kill() }; Start-Sleep -Milliseconds 700
      $bad = @(Captured 'bad'); $udp = Captured 'udp' -Count; $syn = Captured 'syn' -Count
      $r = @{}; foreach ($proto in 'udp', 'tcp') { for ($i = 0; $i -lt 4; $i++) { $t = "$(Get-Content "$Work\t$proto$i.out" -Raw)".Trim(); Keep 'turns.txt' "$letter $proto $($names[$i]): $t"; $m = [regex]::Match($t, 'ok (\d+) failed (\d+) stuck (\d+) sent (\d+) slowest (\d+)'); $r["$proto$i"] = 1..5 | ForEach-Object { [int]"0$($m.Groups[$_].Value)" } } }
      Stop-Live $l; $said = @(Read-Live $l | Where-Object { $_.ev -eq 'log' -and $_.text -match 'windivert\] stopped' })[-1].text; $lost = [int]([regex]::Match($said, '(\d+) lost\)').Groups[1].Value)
      # A flood of datagrams that nobody can judge in time is dropped, and counted.
      $each = $Turns * 8; $sent = $r.udp0[3] + $r.udp3[3]; $all = $r.Keys | Where-Object { $r[$_][0] + $r[$_][1] -eq $each }
      Check "26$letter $what" (@($all).Count -eq 8 -and $bad.Count -eq 0 -and $udp -le $sent -and $sent - $udp -le $lost -and $lost * 10 -lt $sent -and $r.tcp0[0] -eq $each -and $r.tcp3[0] -eq $each -and $r.tcp1[0] -eq 0 -and $r.tcp2[0] -eq $each) "$($each * 8) turns in $s s; of two and three on the wire: $($bad.Count) packets; of one and four: $udp of $sent datagrams ($lost dropped for lack of room), $($r.tcp0[0] + $r.tcp3[0]) of $($each * 2) connections ($syn SYNs seen); two connected $($r.tcp1[0]) times, three $($r.tcp2[0]) of $each through the proxy; slowest turn $(($r.Values | ForEach-Object { $_[4] } | Measure-Object -Maximum).Maximum) ms"
    }
    if ($Parts -match 'a') { & $part 'a' 'four programs take turns on the same ports: every packet by its own rules' '' @() }
    if ($Parts -match 'b') { & $part 'b' 'the same with slow lookups and busy processors' '--slow-lookups 15' @('busy 3 200000') }
    if ($Parts -match 'c') { & $part 'c' "the same with the driver's queue always in use, slow lookups and a program that opens and closes sockets without a pause" '--report-reads 2 --slow-lookups 15' @('noise 2 200000') }
    if ($Parts -match 'd') { & $part 'd' 'the same while a program of high priority takes the processors away for moments' '' @('press 4 200000') }
  }
} catch {
  $script:Failed++
  "FAIL the script stopped | $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
} finally {
  if ($script:Live) { try { $script:Live.Process.Kill() } catch { } }
  foreach ($n in 'A', 'B', 'A-http', 'A-https') { try { Ctl "up/$n" | Out-Null } catch { } }
  Get-Process curl, other, passthru -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
''
"$($script:Passed) passed, $($script:Failed) failed in $([int]$clock.Elapsed.TotalSeconds) s on $([Environment]::OSVersion.VersionString), $Me"
exit $script:Failed

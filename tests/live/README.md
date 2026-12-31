# Live lab

Interception and the kill switch cannot be unit tested: they need the driver,
Administrator rights and a network that may be cut off. These checks run in two
virtual machines on a segment with no way out. Do not run them on a PC you use.

"Verified" in this project means: seen in the lab's event log or in a packet
capture, together with a negative control that shows the check can fail.

## The machines

| | Addresses | What it is |
|---|---|---|
| Windows 11 x64 | 10.77.0.50, fd77::50 | the PC under test |
| Linux | 10.77.0.1, fd77::1 | gateway and DNS for the segment |
| | 10.77.0.2 | proxy A |
| | 10.77.0.3 | proxy B |
| | 203.0.113.10, .20, .30 and 2001:db8:113::10 | "internet" servers |

A second Windows machine can use 10.77.0.51 and fd77::51.

| Service | Where |
|---|---|
| SOCKS5, SOCKS4 and SOCKS4a, no login | 10.77.0.2:1080 |
| HTTP CONNECT | 10.77.0.2:8080 |
| HTTPS proxy, self-signed certificate for `proxy-a.lab.test` | 10.77.0.2:8443 |
| SOCKS5 with login `labuser` / `labpass` | 10.77.0.3:1080 |
| HTTP on 80 and 8080, TLS on 443 | every "internet" address |
| UDP echo on 7007 | 203.0.113.10 and .20 |
| DNS | 10.77.0.1 |

Names: `alpha.lab.test` (.10 and the IPv6 address), `beta.lab.test` (.20),
`mirror.lab.test` (.20 as well, for the scenarios where one address has two names),
`blocked.lab.test` (.30), `proxy-a.lab.test`, `proxy-b.lab.test`.

## Build it

1. In the hypervisor, make a private network between guests only: a LAN segment
   in VMware, an internal network in VirtualBox, a private switch in Hyper-V. No
   NAT, no bridge, no host adapter.
2. Install a small Linux VM with systemd, Python 3.9 or later, `openssl` and
   `tcpdump`. Install packages while it still has internet, then move its network
   card to the private network.
3. Copy `labnet.py` and `setup-network.sh` to it and run, as root:

   ```bash
   bash setup-network.sh
   ```

   It prints `active`. Addresses and service come back after a reboot.
4. Install Windows 11 x64 in a second VM, move its network card to the private
   network, and run in an elevated PowerShell:

   ```powershell
   $i = (Get-NetAdapter | Where-Object Status -eq Up | Select-Object -First 1).ifIndex
   New-NetIPAddress -InterfaceIndex $i -IPAddress 10.77.0.50 -PrefixLength 24 -DefaultGateway 10.77.0.1
   New-NetIPAddress -InterfaceIndex $i -IPAddress fd77::50 -PrefixLength 64 -DefaultGateway fd77::1
   Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses 10.77.0.1
   ```
5. Copy `proximight.exe`, `WinDivert.dll` and `WinDivert64.sys` into one folder
   on it. `get-windivert.ps1 -ZipPath` works without internet.
6. Shut both down and take a snapshot. Go back to it before each run.

Check the lab before you trust it. On Windows, without ProxiMight:

```powershell
curl.exe http://alpha.lab.test/                                          # seen_from 10.77.0.50
curl.exe --socks5-hostname 10.77.0.2:1080 http://alpha.lab.test/         # seen_from 10.77.0.2
```

## Read the result

`GET /` on any server answers `{"seen_from": "<address>"}`. The PC's own address
means the connection went out direct. 10.77.0.2 or 10.77.0.3 means it came
through that proxy. `/bytes/<n>` sends n bytes, `/slow/<n>` sends one line a
second.

Over IPv6 a proxied connection comes from the Linux machine's own address
whichever proxy it used, and the `svc=proxy` line tells which one it was.

On Linux, `/var/log/pmxlab/events.jsonl` has one JSON line per connection, name
lookup and datagram, seen from the other side of the wire:

```bash
tail -f /var/log/pmxlab/events.jsonl
grep '"svc": "dest"' /var/log/pmxlab/events.jsonl | grep '10.77.0.50'    # everything that went direct
tcpdump -ni any host 10.77.0.50 and not port 53
```

Take a proxy down, with its open tunnels, and bring it back:

```bash
touch /run/pmxlab/down-A        # also down-B, down-A-http, down-A-https
rm /run/pmxlab/down-A
```

## Scenarios

Run them on the Windows VM in an elevated PowerShell.

### redirect.ps1

Rules, proxies, chains, names, Block, UDP, DNS, VPN servers, load, Stop, the kill
switch together with the redirect, HTTPS proxies, interception that ends by itself,
and what happens when files or rights are missing or another program's driver is in
the way.

On the Linux machine, once, as root. `labctl.py` gives the script the log, captures
and the proxies' switches, so that nobody has to work on two machines. It runs
commands for whoever asks: isolated lab only.

```bash
mkdir -p /opt/pmxlab/ctl && cp labctl.py wirecheck.py test_wirecheck.py /opt/pmxlab/ctl/
systemd-run --unit pmxlabctl python3 -u /opt/pmxlab/ctl/labctl.py
```

On Windows, put these files in one folder:

| File | From |
|---|---|
| `pmx_live.exe`, `attack.exe` | the build, `bin` |
| `proximight.exe` | the build, `bin`, for scenario 25 |
| `stub.dll` | the build, `tests`, for scenario 25 |
| `WinDivert.dll`, `WinDivert64.sys`, `passthru.exe` | the driver's `x64` folder |

Use the `Package` build. Then in an elevated Windows PowerShell:

```powershell
.\redirect.ps1 -App C:\lab\app                    # everything, about five minutes
.\redirect.ps1 -App C:\lab\app -Only 6,11,12     # some of it
.\redirect.ps1 -App C:\lab\app -Only 26 -Turns 5000   # whose packet is it, for longer
```

Scenarios 21 to 25 are attacks: programs that are gone at once, that take over a port,
that use the ports of DHCP, that hide their name, and libraries planted beside the
program. In scenario 26 four programs with different rules take turns on the same ports
as fast as they can, also while everything that identifies them is slow or overloaded.

One line per check, PASS or FAIL with what was observed; the exit code is the number
of failures. `C:\lab\evidence` (`-Evidence`) then holds the raw material for each
scenario: the lab's log lines, the captures, and what the program printed. INFO lines
are measurements, not checks.

It changes the machine for moments and puts it back: the DNS server, the firewall
profiles, one trusted root certificate, and the service entry `WinDivert`. If you stop
it halfway, revert to the snapshot.

### lockdown.ps1

The kill switch. It cuts the network of the machine it runs on,
again and again, so never use it outside the lab.

```powershell
.\lockdown.ps1 -App C:\lab\app            # everything, about five minutes
.\lockdown.ps1 -Only filters,moved        # some parts
```

It needs `pmx_lockdown_live.exe` and `lockdown_probe.exe` from the build in one
folder, and `labctl.py` running as root on Linux beside `wirecheck.py`. Two
Windows machines can test at once if the second one uses its own copy:
`python3 labctl.py 9001` and `-LabPort 9001`.

| Part | What it shows |
|---|---|
| `filters` | a second program tries TCP, UDP, ICMP, IPv6, DNS, multicast, broadcast, raw sockets, source routes, 6in4, Teredo and IPv6 extension headers before, during and after; connections that were already open; the DNS and IPv6 switches; thousands of allowlist changes while a client hammers; filters removed by somebody else; the program killed; the program without Administrator rights |
| `judge` | doctored captures: the judge must catch each of them |
| `locked` | another process holds the lock of the Windows filter engine: while nothing changes, during a change, at Stop and at Start |
| `removed` | an administrator deletes one filter, then all of them, then all of them and keeps the lock: how long the network is open, and what the state says |
| `vpn` | an enabled VPN profile opens its server's port and nothing else |
| `inbound` | the proxies, the DNS server and an IPv6 neighbour connect to a program here, over TCP, UDP and ping, on open and closed ports, and over connections accepted before. Windows Firewall is off meanwhile |
| `network` | the PC gets a second address, then another DNS server, while blocked |
| `moved` | a proxy given by name gets another address: filters, relay and health check move together. The control run has the switch off and must be caught |
| `failover` | proxy A dies and comes back in all three modes that watch it |
| `adapter` | the network card is disabled and enabled |
| `dhcp` | a 16 second lease is renewed, and a new one obtained, while blocked |
| `forward` | packets of a machine behind this one |

"Blocked" is judged twice: by the attempt itself, and by `wirecheck.py`, which
goes through every frame the machine sent and accepts only the ones on the list of
that phase. The evidence folder keeps the capture, the lab's log and the output of
the programs for each part. The exit code is the number of failures.

<div align="center">

<img src="assets/proximight-mark.svg" width="128" alt="ProxiMight logo: two interlocking links, mint and violet">

# ProxiMight

**Send the apps you choose through the proxies you choose.**

A per-application proxifier for Windows, with a kill switch.

[![CI](https://github.com/dboudreau00/ProxiMight/actions/workflows/ci.yml/badge.svg)](https://github.com/dboudreau00/ProxiMight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dboudreau00/ProxiMight?color=ae9bff)](https://github.com/dboudreau00/ProxiMight/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-51dabb)](LICENSE)

[Download](https://github.com/dboudreau00/ProxiMight/releases/latest) ·
[Get started](#get-started) ·
[What was tested](#what-was-tested) ·
[Limits](#limits) ·
[Build](#build)

<img src="docs/screenshots/dashboard.png" width="880" alt="Dashboard: a flow map of rule decisions into Proxy, Direct and Block, above a live list of connections">

</div>

Most programs have no proxy setting, or ignore the one in Windows. ProxiMight works below them: it looks at each
new connection, asks your rules what to do with it, and sends it through a proxy, lets it go direct, or blocks it.
The program does not notice.

- **Rules** by program, destination and port. The first match wins.
- **Proxies:** SOCKS5, SOCKS4 and 4a, HTTP and HTTPS, with logins. Chain several, or let one stand in for another.
- **Kill switch:** nothing leaves the PC except to your proxies.
- **The truth per connection:** what the rules decided, and what really happened to it.

## Get started

1. Download the zip whose name ends in **`with-driver`** from the
   [latest release](https://github.com/dboudreau00/ProxiMight/releases/latest), unpack it into a folder of its own and
   run `proximight.exe`. There is nothing to install.

   It opens in **Simulation**. Rules, chains and the kill switch run on made-up connections and your traffic is not
   touched, so you can look around first.

2. Add your proxy, drop a program on the window, and switch from **Simulation** to **Real traffic**. ProxiMight
   offers to restart as administrator, which the driver needs.

The driver is [WinDivert](https://github.com/basil00/WinDivert), a signed one from another project. Some security
software objects to it. Then take the other zip, which does not have it, and fetch the driver when you want real
traffic. The script checks the official release before it copies anything:

```powershell
powershell -ExecutionPolicy Bypass -File .\get-windivert.ps1
```

The [setup guide](docs/SETUP-WINDIVERT.md) has a first test with one program, and what to do when something is refused.

<img src="docs/screenshots/setup.png" width="720" alt="Choosing between simulation and real traffic, with the missing driver files named">

## The app

### Drop a program, get a rule

Drop one or more programs or shortcuts on the window. The dialog says which rule catches the program today and whether
the new one would ever get a turn. Nothing changes until you press **Create rule**.

<img src="docs/screenshots/new-rule.png" width="720" alt="New app rule: scope, destination, ports, action, proxy and position">

### Rules

Drag to reorder. A rule that can never match is marked. **Try a connection** answers what would happen to a program,
destination and port, with the same code that decides about real connections. Every edit can be undone.

<img src="docs/screenshots/rules.png" width="880" alt="Rules in order with their apps, destinations and actions, an editor, and a tester">

Destinations can be names (`*.example.com`) or addresses (`10.*`). A pattern for addresses never matches a name, so a
site called `10.something.example` cannot slip through your local network rule.

### Connections

Verdict and result are separate columns. A connection can be meant for a proxy and still fail, and then it says so:
*Tunneled*, *Failed*, *Blocked, kill switch*, *Leaked direct*. Filter, copy or export what you see as CSV.

<img src="docs/screenshots/connections.png" width="880" alt="Connections with time, app, destination, verdict and result: tunneled, blocked, and blocked by the kill switch">

### Proxies and chains

<table>
<tr>
<td width="50%"><img src="docs/screenshots/proxies.png" alt="Proxy servers with type, address, login and a test button"></td>
<td width="50%"><img src="docs/screenshots/chains.png" alt="A chain of two proxies in order"></td>
</tr>
</table>

In a **sequential** chain each hop is reached through the one before it. If a hop is missing or off, the connection is
refused instead of taking a shorter way. A **redundancy** chain uses the first proxy that works. For an HTTPS proxy the
certificate is checked, and there is no switch to skip that.

### Kill switch

<img src="docs/screenshots/lockdown.png" width="880" alt="Lockdown: which traffic may leave the PC, options while blocking, and how proxies are checked">

While it is on, the PC reaches your proxies and nothing else, also between two attempts to reconnect. It uses filters
in Windows that end with the process, so a crash never leaves you locked out. If the filters cannot be set, the page
says that nothing is blocked.

DNS lookups by other programs are still allowed unless you block them, and the page says so while it applies.

Before the first real start ProxiMight shows which proxies answer and what the kill switch will do:

<img src="docs/screenshots/review.png" width="720" alt="Review before a real start: a proxy that does not answer, and a warning that the PC will have no connection">

### Checker, VPN, settings

<table>
<tr>
<td width="33%"><img src="docs/screenshots/checker.png" alt="Proxy checker with reachability, handshake time and a network path"></td>
<td width="33%"><img src="docs/screenshots/vpn.png" alt="VPN tunnels imported from configuration files"></td>
<td width="33%"><img src="docs/screenshots/settings.png" alt="Settings in the light theme"></td>
</tr>
</table>

The checker shows where a proxy path fails. VPN tunnels are started through the OpenVPN or WireGuard client you have
installed, and the kill switch keeps their servers reachable. ProxiMight never copies your keys.

There is a dark and a light theme.

<img src="docs/screenshots/dashboard-light.png" width="880" alt="The dashboard in the light theme">

<sub>The pictures show version 3.0.0: connections, lockdown and checker with real traffic in the lab, the others
with sample data.</sub>

## What was tested

Interception and the kill switch were tested in an isolated lab: Windows 11 on one side, proxies and web servers on
the other, which wrote down who connected and recorded the packets.

| | Result |
|---|---|
| Proxy, direct and block per program, IPv4 and IPv6 | Each program went its own way. Not one packet of a blocked one left |
| The proxy dies, or interception ends by itself, during transfers | Not one packet went direct |
| Programs that take over each other's ports, 921,600 times | Not one packet under the wrong rule |
| Kill switch against TCP, UDP, ping, IPv6, DNS, broadcast and tunnels | Only the allowed proxies on the wire |
| ProxiMight is killed in the middle of 5 transfers | 1 to 3 packets went direct, 5 when all of them were uploads. The network works again at once |
| 100 connections at once | All answered, all through the proxy |
| 200 MB download | 184 to 301 MB/s through a proxy, 222 to 334 direct, 413 to 870 without ProxiMight |

All 319 checks passed on the code of 3.0.1. On a second, slower machine one of them failed: under extreme load it lost more
datagrams than allowed, but none went the wrong way. [What exactly, and what not](docs/PRIVACY-SECURITY.md#what-was-tested).

The [lab scripts](tests/live/README.md) are in the repository, so you can repeat it. No outside party has audited
ProxiMight. If a leak would put you in danger, do not rely on it alone.

## Limits

- **It is not a VPN.** It adds no encryption. The proxy sees where you connect.
- **UDP cannot go through a proxy.** A rule that says so refuses it. Browsers then use TCP instead of QUIC.
- **DNS lookups go to your normal DNS server**, not through the proxy.
- **Rules on names** need the DNS of Windows. With DNS over HTTPS inside the browser, use a rule for the program or
  for addresses.
- **Connections that were open before you press Start** are not moved. Restart the program.
- **Security software** may warn about WinDivert, because malware has used it too.
- Windows 10 and 11, 64-bit. Tested on Windows 11 in a virtual machine, not on Windows 10. The macOS files have never
  been compiled.
- `proximight.exe` is not signed, so Windows names the publisher as unknown.

More in [Privacy and security](docs/PRIVACY-SECURITY.md).

## Build

Visual Studio 2022 with *Desktop development with C++*, and Git:

```powershell
git clone https://github.com/dboudreau00/ProxiMight C:\src\ProxiMight
cd C:\src\ProxiMight
tools/build.ps1
tools/test.ps1
tools/run.ps1
```

The engine is C11 without third-party code except cJSON. The window is Dear ImGui on GLFW and OpenGL. The driver is not
needed to build. [Building](docs/BUILD.md) has presets, options and the command line.

| | |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | How a connection travels through the program |
| [Privacy and security](docs/PRIVACY-SECURITY.md) | What it protects, and every known gap |
| [Setup guide](docs/SETUP-WINDIVERT.md) | The driver: getting, checking and removing it |
| [Changelog](CHANGELOG.md) | What changed |
| [Roadmap](docs/ROADMAP.md) | What is missing |
| [Security policy](SECURITY.md) | How to report a problem |

## License

[MIT](LICENSE). WinDivert is a separate work by basil under the LGPLv3 or GPLv2. The download with the driver has its
official files, unchanged, and its source is beside every release.

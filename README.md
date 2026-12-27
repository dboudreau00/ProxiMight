<div align="center">

# ProxiMight

<img src="assets/logo.png" width="380" alt="ProxiMight — control your network">

**A per-application proxifier for Windows.**
Force any app's traffic through the SOCKS/HTTP proxies **you** choose — decided by
rules you write, per profile — behind a kill-switch designed to fail closed.

**Prototype:** proxy redirection and the kill switch are written but have not been verified
on live traffic. Blocking and the proxy clients have. See [What's real, precisely](#whats-real-precisely).

*C11 core. Dear ImGui front-end. Chain-link by design.*

[![version](https://img.shields.io/badge/version-2.1.0-blue)](CHANGELOG.md)
[![audit](https://img.shields.io/badge/external%20audit-none-red)](SECURITY.md)
[![tests](https://img.shields.io/badge/CTest-17%2F17%20Debug%20%26%20Release-brightgreen)](tests)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

<br>

<img src="docs/screenshots/connections.gif" width="820" alt="ProxiMight resolving each application's connection live: Proxy, Direct and Block verdicts appearing per connection">

<sub>Every connection, attributed to its app and resolved live — <b>Proxy</b> (single or via a chain), <b>Direct</b>, or <b>Block</b>.</sub>

</div>

---



## Contents

- [What it is](#what-it-is) · [What's real, precisely](#whats-real-precisely)
- [The interface](#the-interface) — [Dashboard](#dashboard) · [Connections](#connections) · [Rules](#rules) · [Proxies](#proxy-servers) · [Chains](#proxy-chains) · [Checker](#proxy-checker--network-path) · [VPN](#vpn-tunnels) · [Lockdown](#lockdown--the-kill-switch) · [Settings](#settings)
- [Living in it](#living-in-it) · [How it works](#how-it-works) · [Build](#build) · [Real traffic](#seeing-real-traffic)
- [Security posture](#security-posture) · [Layout](#layout) · [Roadmap](#roadmap) · [License](#license)

---

## What it is

An open re-imagining of [Proxifier](https://www.proxifier.com/): a desktop utility
that forces network applications — even ones with no proxy support of their own —
through proxies chosen by **per-profile rules**.

| | |
|---|---|
| **Proxy servers** | HTTP CONNECT, SOCKS4, SOCKS4a, SOCKS5, with per-server auth. *HTTPS-to-proxy is declared but returns `UNSUPPORTED` — it needs a TLS library.* |
| **Rules** | Match on application, target host and port. Ordered, **first match wins**, with a Default rule. Drag to reorder. Act `Proxy` / `Direct` / `Block`. |
| **Chains** | **Sequential** chains tunnel hop by hop, each handshake riding *inside* the tunnel the previous hop established. **Redundancy** chains are a set of alternatives, and now pick the first one the health watcher has not marked down. |
| **Checker** | Reachability, proxy handshake, latency, ICMP ping, optional egress IP, and per-hop checks for every chain. |
| **Network path** | MTR-style traceroute with per-hop loss / best / avg / worst. **No Administrator required.** |
| **VPN tunnels** | Import OpenVPN `.ovpn` and WireGuard `.conf` as the overarching tunnel. ProxiMight reads them to allowlist the endpoint in lockdown — it **never copies your keys**. |
| **Lockdown** | A fail-closed kill switch: if the proxy path dies, everything else is blocked. Per-profile policy, hysteresis, DNS and IPv6 leak guards. |
| **Profiles** | Everything above saves to a `.pmxprofile`, **sealed at rest** with DPAPI on Windows so proxy credentials never touch disk in cleartext. |

> **This tool does not add encryption.** A proxy is not a VPN. ProxiMight steers
> traffic to proxies you configure; the privacy you get is the privacy those
> proxies provide. See [`docs/PRIVACY-SECURITY.md`](docs/PRIVACY-SECURITY.md).

## What's real, precisely

The honest ledger. "Real" means it has been *observed* working, not merely written.

| Capability | State | Notes |
|---|:--:|---|
| Per-app attribution | ✅ **real** | Exact owning PID from WinDivert's socket layer, image name via the TCP table |
| **Blocking** | ✅ **real** | A `Block` rule drops the connect; the app sees it fail |
| Rule / chain / lockdown engine | ✅ **real** | Unit-tested; drives every backend identically |
| Proxy protocol clients | ✅ **real** | SOCKS5 verified end-to-end over a real socket; a two-hop chain proven through two real SOCKS5 servers |
| Ping + MTR | ✅ **real** | Verified against a live 6-hop trace with a 100 %-loss hop flagged |
| VPN config ingestion | ✅ **real** | Both parsers tested, including config-injection resistance |
| Profile sealed at rest | ✅ **real** | DPAPI; legacy plaintext migrates on first load |
| **Proxy redirection** | 🔴 **written, unproven** | The NAT-to-relay rewrite has never been observed on the wire. Fails closed. |
| **Kill-switch enforcement** | 🟠 **written, unverified** | Real WFP filters (default-deny + allowlist, dynamic session). The refusal path is verified — unelevated it reports "traffic is NOT being blocked" — but **no filter has ever been installed**, because that needs Administrator and blocks the machine's egress. |
| Failover | 🟠 **built, not observed** | Redundancy chains route around a proxy the health watcher rates down; `Fail to backup` reports failing-over while a healthy alternative exists and blocks when none does, keeping the firewall engaged throughout. Covered by unit tests, but never watched end-to-end against a genuinely dead proxy — which is what "real" means in this table. |
| HTTPS-to-proxy · IPv6 · UDP | 🔴 **refused** | Returned as `UNSUPPORTED` or failed closed rather than approximated |
| macOS | ⚪ **scaffolding** | Never compiled |

---

## The interface

Nine panels, light and dark, DPI-aware, custom chain-link iconography, and a native
title bar tinted to match. The dark theme is an "ink and cyan" system — a
three-stop background gradient, translucent glass cards with a 1px top highlight,
`#22d3ee` accents with soft glows, live pulse rings, and a dense 10–13px type scale
with real monospace columns for times, hosts and ports. Every shot below is the
current build on the built-in **simulated backend**, so all of it runs with **no
driver installed**.

### Dashboard

Four stat cards with delta chips and per-second sparklines fed by the engine's own
flow tallies, the live connections table, and a `tail -f`-style system log strip
whose subsystem column comes from the engine's own `[tag]` prefixes — plus the
honesty banner that never goes away while redirection is unproven.

<img src="docs/screenshots/dashboard.png" width="880" alt="ProxiMight dashboard: flow counters with sparklines, engine overview, recent activity, and the simulated-backend warning">

<details>
<summary><b>Light theme</b></summary>

<img src="docs/screenshots/dashboard-light.png" width="880" alt="The same dashboard in the light theme">

</details>

### Connections

Every connection as it happens: when, the owning application, where it was going,
and the verdict your rules produced. Filter live by substring or verdict, then
**Copy** or **Export CSV** exactly the rows you are looking at.

<img src="docs/screenshots/connections.png" width="880" alt="Live connections table with time, app, target, colored verdict pills, route and deciding rule">

<details>
<summary><b>Light theme</b></summary>

<img src="docs/screenshots/connections-light.png" width="880" alt="The same connections view in the light theme">

</details>

> Exports are RFC 4180-escaped **and** formula-guarded: a field starting `=`, `+`,
> `-` or `@` gets an apostrophe, because an application can legally be named
> `=WEBSERVICE(…).exe` and a spreadsheet would otherwise evaluate it.
> `--dump-events=<path>` writes the same CSV on exit for scripting.

### Rules

The heart of it. Ordered, first-match-wins, drag the handle to reorder. Match by
application, host pattern and port spec; act `Proxy`, `Direct` or `Block`. A `Proxy`
rule targets either a single proxy or a whole chain, and **Duplicate** clones one in
place — inserted directly after the original, where first-match-wins keeps it inert
until you edit it, so duplicating never silently re-routes anything.

<img src="docs/screenshots/rules.png" width="880" alt="Proxification rules table: ordered rules matching apps, hosts and ports to Proxy, Block and Direct actions">

<details>
<summary><b>Light theme</b></summary>

<img src="docs/screenshots/rules-light.png" width="880" alt="The same rules table in the light theme">

</details>

**Test a connection** answers *"what would actually happen to `chrome.exe` →
`142.250.74.36:443`?"* using the very resolver the engine runs — and it tells you
which way an unresolvable chain would fail, based on the policy the engine has
**actually latched**, not the one sitting in the profile:

<table>
<tr>
<td width="50%"><img src="docs/screenshots/tester-failclosed.png" alt="The rule tester under fail-closed lockdown, reporting that the connection would be blocked"></td>
<td width="50%"><img src="docs/screenshots/tester-failopen.png" alt="The rule tester under fail-open lockdown, warning in red that the connection would go out direct and unproxied"></td>
</tr>
<tr>
<td align="center"><sub>Lockdown <b>fail closed</b> — the flow is blocked.</sub></td>
<td align="center"><sub>Lockdown <b>fail open</b> — it leaks out <b>direct</b>, and says so.</sub></td>
</tr>
</table>

> **Host-*name* patterns cannot match on the WinDivert backend.** The OS hands it a
> numeric address — the application already resolved the name — so `*.example.com`
> never fires. ProxiMight **warns you per rule** instead of failing silently. Use IP
> patterns there.

### Proxy servers

SOCKS4/4a/5 and HTTP CONNECT, per-server credentials, and a one-click Test that
reports reachability, handshake and latency.

<img src="docs/screenshots/proxies.png" width="880" alt="Proxy server editor with type, host, port and authentication">

### Proxy chains

Route through several proxies in sequence — each handshake performed *inside* the
tunnel the previous hop established, which is what makes a chain a chain rather
than a list. Reorder or remove hops freely.

<img src="docs/screenshots/chains.png" width="880" alt="Proxy chain editor showing a two-hop sequential chain and a redundancy set">

> Chain resolution is **all or nothing**. If any hop is missing or disabled the flow
> fails closed rather than going out through fewer hops than you asked for —
> under-proxying misrepresents your protection, which is worse than not proxying.

### Proxy checker & network path

Reachability, handshake cost, latency and ICMP ping side by side — plus an MTR-style
path with per-hop loss, so you can see *where* a route degrades. No admin needed.

<img src="docs/screenshots/checker.png" width="880" alt="Proxy checker results with ping and handshake columns, and an MTR-style network path table">

> ICMP and traceroute leave your machine **directly** — they cannot traverse a
> proxy. A clean hop list is a diagnostic, never proof that your traffic is private.
> The UI says so.

### VPN tunnels

Import an OpenVPN `.ovpn` or WireGuard `.conf` as the overarching tunnel your proxy
rules ride inside. ProxiMight parses endpoints, DNS, MTU and routing to allowlist
the tunnel in lockdown, and can start and stop the **vendor client** for you.

<img src="docs/screenshots/vpn.png" width="880" alt="VPN tunnels panel showing an imported WireGuard configuration, detected clients and the exact bring-up command">

> **Key material is never copied.** The parser records only *that* a `PrivateKey`,
> `PresharedKey` or inline `<key>` block is present, plus the path to your original
> file — which is what gets handed to the vendor client. A test byte-scans the
> parsed struct to prove no secret ever enters it.

### Lockdown — the kill switch

A fail-closed posture: while armed, only the proxy endpoints and loopback may leave
the machine. If the proxy path goes unhealthy, everything else is blocked so nothing
leaks direct. Hysteresis stops it flapping.

<img src="docs/screenshots/lockdown.png" width="880" alt="Lockdown panel with policy modes, DNS and IPv6 leak guards, and hysteresis settings">

> 🟠 **The WFP filters are written but have never been installed.** Lockdown now
> builds a real default-deny posture — a blanket block at
> `ALE_AUTH_CONNECT_V4/V6`, with permits for loopback and each allowlisted
> endpoint — in a **dynamic** WFP session, so every rule disappears the instant
> the process exits, crashes or is killed. What is verified is the *refusal*
> path: unelevated, `FwpmEngineOpen` is denied and lockdown reports
> "Failed open — leaking" instead of claiming protection. Actually engaging
> needs Administrator and cuts the machine's egress, so it is a
> you-drive-it test. macOS still needs `pf` plus root.
>
> The leak policy is **latched when you press Start**. Change the mode while the
> engine runs and the panel tells you it is not in force yet, rather than implying
> protection you do not have.

### Settings

Profile management, demo traffic, start-on-launch, minimize-to-tray, checker
defaults, backend selection, vendor VPN client paths, a shortcut reference, and an
**Open data folder** button.

<img src="docs/screenshots/settings.png" width="880" alt="Settings panel: profile, general options including autostart and tray, and keyboard shortcuts">

---

## Living in it

Small things, because a tool you leave running all day should not fight you.

- **System tray** — Show / Start–Stop / Quit, a tooltip that mirrors the engine, and
  an optional *minimize to tray*. Hidden, it keeps pumping the engine but stops
  drawing. The icon survives an Explorer restart, even elevated.
- **It remembers itself** — theme, panel, window size and position, auto-scroll and
  the tray preference persist in a plain `ui.json` beside the profile. A position on
  a monitor you have since unplugged is discarded rather than restoring off-screen.
- **Keyboard** — `Ctrl+S` save · `Ctrl+1`…`Ctrl+9` sections · `Ctrl+P` start/stop ·
  `Ctrl+Q` quit.
- **The title bar tells the truth** — it reads *"ProxiMight — proxifying"* only while
  the engine is actually running.

`ui.json` is deliberately **not** part of the profile: the profile is portable,
sealed policy, this is machine-local convenience. Keeping them apart means your
window survives a profile swap, and still loads when the profile cannot be read.

---

## How it works

Two layers. The **engine** is portable C with no UI and no platform assumptions; the
**backend** is a swappable implementation of how traffic is actually intercepted.

```mermaid
flowchart LR
    subgraph BE["Backend (swappable)"]
        STUB["stub<br/>demo traffic"]
        WD["WinDivert<br/>real per-app"]
    end
    subgraph CORE["Portable C engine"]
        RULES["Rules<br/>first match wins"]
        CHAIN["Chain resolve<br/>all-or-nothing"]
        LOCK["Lockdown<br/>state machine"]
    end
    RELAY["Local relay<br/>SOCKSifier"]
    PROXY["Your proxy<br/>/ chain"]

    BE -->|flow + owning PID| RULES
    RULES --> CHAIN
    RULES --> LOCK
    CHAIN -->|"PROXY: register src port"| RELAY
    RELAY -->|handshake per hop| PROXY
    LOCK -->|allow / block| BE
```

A proxied connection, end to end:

1. The **socket layer** sees a connect and its owning PID. The engine resolves a
   verdict from a lock-free snapshot of your profile.
2. On `PROXY`, the flow's source port is registered with the **relay** and the **NAT
   table** *before* the SYN is allowed out. If either registration fails, the
   connection is **blocked** — never allowed out unproxied.
3. The **network layer** rewrites the flow so both endpoints are loopback, and
   rewrites replies back so the application still believes it reached the real host.
   Checksums are recomputed.
4. The **relay** accepts, walks the chain — each hop's handshake inside the previous
   hop's tunnel — and splices bytes.

The capture filter is scoped so ProxiMight can never recapture packets it injects,
and the socket layer skips its own process so the relay's upstream connection can't
be recursively proxied into itself.

**Threading** is deliberately simple: backends push flows into a bounded, mutex-guarded
inbox; one pump drains it per frame, so the live profile needs no locks. For verdicts
a backend needs *now*, the engine republishes an immutable snapshot each pump.

More depth: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Build

You need a C / C++17 toolchain, **CMake ≥ 3.24**, and internet on the first configure
so CMake can fetch GLFW, Dear ImGui + cimgui, and cJSON. All three are pinned to an
exact tag or commit, so a clean configure builds the same thing tomorrow.

**Windows** — Visual Studio 2022 with *Desktop development with C++*:

```bash
tools/build.ps1
```

```bash
tools/run.ps1
```

The script finds VS, enters its developer environment, and configures with the
VS-bundled CMake + Ninja. Manual builds work from a *Developer PowerShell for VS 2022*:

```bash
cmake --preset windows-debug && cmake --build --preset windows-debug && ctest --preset windows-debug
```

Before tagging, build with warnings as errors — the tree is clean at `/W4 /WX`:

```bash
cmake -S . -B build/werror -G Ninja -DPMX_WERROR=ON && cmake --build build/werror
```

> **Clone somewhere short.** Windows' 260-character path limit bites during
> dependency fetch — `C:\src\ProxiMight` is always safe. Full details and macOS in
> [`docs/BUILD.md`](docs/BUILD.md).

### Tests

```bash
tools/test.ps1
```

17 CTest suites, passing in **both Debug and Release**. They cover the protocol
codecs byte by byte, a real SOCKS5 round trip over a socket, a genuine two-hop chain
through two live proxy servers, the NAT table's fail-closed semantics, the lockdown
state machine including engage-failure branches, profile sealing and migration,
config-injection resistance in the VPN parsers, CSV escaping and formula-injection
guarding in the connections export, and the UI-state file's refusal to crash on
anything a hand-edit can produce.

---

## Seeing real traffic

Out of the box ProxiMight runs on a **stub backend** — the full rule, chain and
lockdown pipeline against generated traffic, so the whole app is usable and testable
with no driver at all.

For real per-application connections, supply the **WinDivert** SDK yourself —
[github.com/basil00/WinDivert](https://github.com/basil00/WinDivert)
([releases](https://github.com/basil00/WinDivert/releases), grab the **2.2.x x64**
zip). It is deliberately **not bundled**: it is a signed kernel driver under
LGPLv3/GPLv3, and you should download and signature-verify your own copy so the
trust chain stays yours.

Drop it in either layout — both are recognised — then rebuild:

```
third_party/windivert/windivert.h + WinDivert.lib + WinDivert.dll + WinDivert64.sys
third_party/windivert/include/windivert.h + x64/WinDivert.{lib,dll} + x64/WinDivert64.sys
```

Elsewhere is fine too, as long as you point CMake at the **extracted root** (the
folder containing `include/` and `x64/`, not `x64/` itself):

```bash
cmake --preset windows-release -DPMX_WINDIVERT_DIR="C:/path/to/WinDivert-2.2.2-A"
```

Confirm `-- WinDivert SDK found -> real per-app monitoring enabled` in the CMake
output, and remember it **caches a failed search** — after moving files, re-run
with `-U WINDIVERT_INCLUDE_DIR -U WINDIVERT_LIBRARY`. Then run elevated. Full
procedure, verification and a low-risk live test:
[`docs/SETUP-WINDIVERT.md`](docs/SETUP-WINDIVERT.md).

> ⚠️ On a current Windows 11 machine, **Memory Integrity and the vulnerable-driver
> blocklist will refuse to load WinDivert**. The real backend may be unavailable
> without relaxing that — a deliberate security trade-off you should make knowingly.

---

## Security posture

The profile is sealed at rest, and the engine has been through several adversarial
review passes — one of which audited the previous one's diff and caught a regression
it had introduced. Those passes found and fixed real defects: a kill switch that
silently stopped engaging after a mode change; config injection through unrecognized
`.ovpn` inline blocks feeding the kill-switch allowlist; a Winsock refcount race; a
NAT table that dropped a live flow's mapping; UDP allowed out while the log claimed
it was proxied; and several places the UI claimed protection it was not providing.

The v2.0.0 pass was reviewed the same way, and the most valuable finding was about
this README's own subject matter: a new rule tester that promised *fail-closed*
protection by reading the lockdown mode out of the profile, while the engine latches
that policy at Start and could still be leaking. The UI now reports the policy in
force, and flags when your edit needs a restart to take effect.

**None of that is an external audit.** No independent reviewer has looked at this.

Known weaknesses are documented rather than hidden — host-name rules being
unenforceable on WinDivert, OpenVPN's unauthenticated management socket, the stub
firewall, and the one question about the redirect path that reading the source
cannot settle. All of them, with reasoning, are in
[`docs/PRIVACY-SECURITY.md`](docs/PRIVACY-SECURITY.md). Reporting:
[`SECURITY.md`](SECURITY.md).

---

## Layout

```
include/proximight/   Public C headers — the module contracts
src/core/             Portable C engine: rules, chains, proxies, checker,
                      netpath, lockdown, relay, NAT, VPN, profile, sealing,
                      UI-state and CSV export
src/backend/          Swappable interception backends (stub / windows / macos)
src/gui/              Dear ImGui front-end; one thin C++ GLFW/OpenGL shim
tests/                17 CTest suites for the core
docs/                 Architecture, build, roadmap, privacy, setup, releasing
cmake/                Pinned dependency fetching + warning configuration
tools/                build.ps1 / run.ps1 / test.ps1
```

## Roadmap

Next, in order: **confirm the packet rewrite on an elevated run** and flip
`caps.real`; **verify the WFP filters on an elevated run** (they are written but
have never been installed); IPv6 and UDP in the redirect path; TLS for HTTPS
proxies; then macOS via `pf` + `utun`.

Full phase-by-phase state, including everything deliberately *not* done:
[`docs/ROADMAP.md`](docs/ROADMAP.md).

**Non-goals:** bundling any driver or Tor binary, shipping our own kernel driver, and
presenting ProxiMight as a VPN or as production-safe before a real review.

## License

**MIT** for ProxiMight's own code — see [`LICENSE`](LICENSE).

Third-party dependencies keep their own licenses. **WinDivert is LGPLv3/GPLv3** and
is *not* bundled; read [`docs/RELEASING.md`](docs/RELEASING.md) before you ship a
binary that carries a driver alongside it.

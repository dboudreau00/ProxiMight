<div align="center">

# ProxiMight

**A per-application proxifier for Windows.** *(macOS is scaffolding, not yet built.)*
Route any app's traffic through SOCKS/HTTP proxies and proxy chains, decided by
rules you write — with a lockdown kill-switch designed to fail closed.

*Written in C. Dear ImGui front-end. Chain-link by design.*

`unaudited · pre-alpha · redirection unproven on the wire · not for protecting anything you can't afford to lose`

<br>

<img src="docs/screenshots/connections.gif" width="820" alt="ProxiMight routing each app live: Proxy, Direct, and Block verdicts appearing per connection">

<sub>Live on the built-in simulated backend — each app's connection resolved to <b>Proxy</b> (single or via a chain), <b>Direct</b>, or <b>Block</b>, no driver required.</sub>

</div>

---

## What it is

ProxiMight is an open re-imagining of [Proxifier](https://www.proxifier.com/): a
desktop utility that forces network applications — even ones with no proxy
support of their own — through the proxies **you** choose, decided by rules you
write **per profile**.

- **Proxy servers** — HTTP CONNECT, SOCKS4/4a, SOCKS5 (with auth). *HTTPS to the
  proxy is declared but returns `UNSUPPORTED` — it needs a TLS library.*
- **Proxification rules** — match by application, target host, and port; act
  `Proxy` / `Direct` / `Block`. Ordered, first-match-wins, with a Default rule.
- **Proxy chains** — route through several proxies in sequence, each handshake
  riding inside the tunnel the previous one established. A **redundancy chain**
  is a set of alternatives rather than a path; today it uses the first hop only.
  *Automatic failover to the next hop when one dies is not implemented yet.*
- **Proxy checker** — reachability, handshake, latency, ICMP ping, and optional
  egress-IP for every proxy and every hop of a chain.
- **Network path (MTR)** — traceroute with per-hop loss / best / avg / worst, so
  you can see *where* a route degrades. No admin required.
- **VPN tunnels** — import OpenVPN (`.ovpn`) and WireGuard (`.conf`) configs as
  the overarching tunnel your proxy rules ride inside. ProxiMight reads them to
  allowlist the tunnel endpoint in lockdown and to trace the path to it; it
  never copies your tunnel keys.
- **Lockdown (kill-switch)** — a fail-closed firewall posture: if the active
  proxy is unreachable, all other egress is blocked so traffic can't leak
  direct. Policy is per-profile: *fail closed* / *fail to backup* / *fail open*.
  *Enforcement is still the stub firewall — it logs what it would block. And
  since backup promotion isn't built, "fail to backup" currently behaves exactly
  like "fail closed": it blocks rather than switching to another proxy.*
- **Profiles** — everything above is saved per profile (`.pmxprofile`), and the
  file is **sealed at rest** (DPAPI on Windows) so proxy credentials never sit on
  disk in cleartext. Existing plaintext profiles are upgraded automatically on
  first load. See [`docs/PRIVACY-SECURITY.md`](docs/PRIVACY-SECURITY.md).
- **A GUI that isn't an afterthought** — light & dark themes, drag-and-drop rule
  ordering, custom chain-link iconography, and a connections/log view.

## Screenshots

<sub>Dark theme, running on the simulated backend with a demo profile. The "not
redirecting real traffic" honesty is built into the UI, not hidden.</sub>

<table>
  <tr>
    <td width="50%"><b>Dashboard</b> — engine state, live counters, and recent activity at a glance.<br><img src="docs/screenshots/dashboard.png" alt="Dashboard"></td>
    <td width="50%"><b>Rules</b> — match by app / host / port; ordered, first-match-wins, drag to reorder, with a Default rule.<br><img src="docs/screenshots/rules.png" alt="Proxification rules"></td>
  </tr>
  <tr>
    <td><b>Proxy servers</b> — SOCKS4/4a/5 and HTTP CONNECT, per-server auth, one-click Test.<br><img src="docs/screenshots/proxies.png" alt="Proxy servers"></td>
    <td><b>Proxy chains</b> — route through several proxies in sequence; reorder or fail over hops.<br><img src="docs/screenshots/chains.png" alt="Proxy chains"></td>
  </tr>
  <tr>
    <td><b>Proxy checker</b> — reachability, handshake, latency, ICMP ping, plus an MTR-style path with per-hop loss.<br><img src="docs/screenshots/checker.png" alt="Proxy checker and network path"></td>
    <td><b>VPN tunnels</b> — import OpenVPN / WireGuard configs as the overarching tunnel; keys are never copied.<br><img src="docs/screenshots/vpn.png" alt="VPN tunnels"></td>
  </tr>
  <tr>
    <td><b>Lockdown</b> — a fail-closed kill-switch: fail closed / fail to backup / fail open, with hysteresis.<br><img src="docs/screenshots/lockdown.png" alt="Lockdown kill-switch"></td>
    <td><b>Settings</b> — profile, demo traffic, checker defaults, and the vendor VPN client paths.<br><img src="docs/screenshots/settings.png" alt="Settings"></td>
  </tr>
</table>

## Honest status

This is a **scaffold under active construction**, not a finished product. Read
[`docs/ROADMAP.md`](docs/ROADMAP.md) for exactly what works today.

The genuinely hard part of any proxifier is **per-application traffic
redirection**, and it is deeply OS-specific and partly gated behind vendor
approval:

| Platform | Pragmatic path (what we build first) | "Real" path (gated) |
|---|---|---|
| **Windows** | [WinDivert](https://github.com/basil00/WinDivert) / [Wintun](https://www.wintun.net/) in user space, PID attribution via the TCP table | WFP kernel callout driver — needs EV code-signing + Microsoft attestation |
| **macOS** | `pf` + a `utun` device + local SOCKSifier (dev-mode; limited per-app) | NetworkExtension system extension — needs Apple's **special-approval** entitlement + notarization |

ProxiMight ships a **pluggable backend interface** (`pmx_backend`). Out of the
box it runs on a **stub backend** that exercises the full rule/chain/lockdown
engine and reports the decisions it *would* enforce — so the whole app is
runnable and testable today while the real redirection backends land behind the
same contract. See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

**Already real on Windows:** supply the WinDivert SDK and ProxiMight will show
you **actual per-application connections** — the driver reports the owning
process for every connect, and each one is classified by your rules live. A
`Block` rule genuinely drops the connect (`caps.can_block` is true). What is
*not* proven is **proxying**: the redirect path is written end to end but has
never been observed on the wire, so a `Proxy` verdict fails closed by default
rather than leaking out unproxied. Setup:
[`docs/SETUP-WINDIVERT.md`](docs/SETUP-WINDIVERT.md).

> **This tool does not add encryption.** A proxy is not a VPN. ProxiMight only
> steers traffic to proxies you configure; the privacy you get is the privacy
> those proxies provide. See [`docs/PRIVACY-SECURITY.md`](docs/PRIVACY-SECURITY.md).

**Security posture, honestly.** The profile is sealed at rest (DPAPI on Windows),
and the engine has been through two adversarial review passes — the second of
which audited the first and caught a regression it had introduced. Those passes
fixed real defects: a kill switch that silently stopped engaging after a mode
change, config injection through unrecognized `.ovpn` inline blocks (which fed
the kill-switch allowlist), a Winsock refcount race, and several ways the UI
could claim a protection it was not providing. Every fix has a regression test.
**None of that is an external audit**, and the redirect path has still never been
observed on the wire — `caps.real` is `false` and the UI says so. Known
weaknesses that are documented rather than hidden (host-name rules being
unenforceable on WinDivert, OpenVPN's unauthenticated management socket) are in
[`docs/PRIVACY-SECURITY.md`](docs/PRIVACY-SECURITY.md).

## Build

You need a C/C++17 toolchain, CMake ≥ 3.24, and (first configure only) internet
so CMake can fetch GLFW, Dear ImGui, cimgui, and cJSON.

**Windows (Visual Studio 2022 with the "Desktop development with C++" workload):**

```bash
tools/build.ps1
```

That script activates the VS developer environment, configures with the
VS-bundled CMake + Ninja, and builds. Then:

```bash
tools/run.ps1
```

Manual CMake works too, from a *Developer PowerShell for VS 2022*:

```bash
cmake --preset windows-debug
cmake --build --preset windows-debug
```

Full details, including macOS, are in [`docs/BUILD.md`](docs/BUILD.md).

## Layout

```
include/proximight/   Public C headers — the module contracts
src/core/             Portable C engine: proxies, rules, chains, checker, lockdown, JSON
src/backend/          Pluggable redirection + firewall backends (stub / windows / macos)
src/gui/              Dear ImGui (cimgui) front-end; thin C++ GLFW/OpenGL shim
tests/                CTest unit tests for the core
docs/                 Research brief, architecture, build, roadmap, privacy notes
cmake/                Dependency fetching + warning flags
tools/                build.ps1 / run.ps1 convenience scripts
```

## License

MIT for ProxiMight's own code. Third-party dependencies keep their own licenses
(notably **WinDivert is LGPL/GPL** — read [`LICENSE`](LICENSE) before you ship a
binary that bundles a driver).

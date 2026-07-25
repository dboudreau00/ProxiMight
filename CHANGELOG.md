# Changelog

All notable changes to ProxiMight. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions follow
[SemVer](https://semver.org/), with `0.x` meaning the API can still move.

## [0.1.0-alpha] — 2026-07-25

First tagged release. **Pre-alpha, unaudited, source only.** It sees and blocks
real per-application connections today; it does not yet *redirect* them to a
proxy on a verified basis — see "Known limitations".

### Added

- **Engine** — first-match-wins rule resolution with a default rule, connection
  event ring, live counters. Backends resolve inline verdicts against a
  mutex-guarded profile snapshot, so the live profile stays single-threaded.
- **Proxy protocols** — SOCKS4, SOCKS4a, SOCKS5 (+user/pass), HTTP CONNECT
  (+Basic). HTTPS-to-proxy returns `UNSUPPORTED` (needs TLS).
- **Rules** — app / host / port glob matching, ordered, drag-to-reorder.
- **Chains** — sequential (traversed hop by hop, each handshake inside the
  previous tunnel) and redundancy modes.
- **Relay** — a local SOCKSifier that carries redirected connections and drops
  unregistered ones, so it can never act as an open proxy.
- **Per-app attribution** — exact owning PID from WinDivert's socket layer.
- **Real blocking** — a `Block` rule drops the connect.
- **Lockdown / kill-switch** — fail-closed / fail-to-backup / fail-open with
  hysteresis, and a VPN-endpoint allowlist so arming cannot block the tunnel's
  own handshake. Enforcement is still the **stub** firewall.
- **Proxy checker** — reachability, handshake, latency, ICMP ping, optional
  egress IP (off by default), per-hop chain checks.
- **Network path** — MTR-style traceroute with per-hop loss/best/avg/worst.
- **VPN ingestion** — OpenVPN `.ovpn` and WireGuard `.conf` parsing, tunnel
  bring-up/tear-down driving the vendor clients, handshake verification.
- **Profiles** — JSON model, autoload/save, stable ids.
- **GUI** — Dear ImGui, light/dark themes, chain-link iconography, nine panels.
- **Profile encryption at rest** — sealed with DPAPI on Windows; legacy
  plaintext profiles migrate transparently on first load.
- `--log=<level>` runtime flag (the redirect evidence is logged at DEBUG).

### Security fixes

Two adversarial review passes, the second auditing the first's diff. Every fix
below has a regression test.

- **Kill switch could silently stop working.** Changing the mode while armed
  never re-applied enforcement, leaving a state the trip branch could never fire
  from. An unrecognized mode degraded to fail-open while reporting "Armed —
  healthy". A failed `engage()` was reported as "Tripped — blocking".
- **Config injection via `.ovpn` inline blocks.** Only ten tags were skipped, so
  a `remote` hidden in `<auth-user-pass>`, `<crl-verify>` etc. became a real
  tunnel endpoint — and endpoints feed the kill-switch allowlist. Now every
  inline block is skipped by default, matched case-sensitively like OpenVPN.
- **NAT table could bypass the proxy.** It evicted the oldest (often *live*)
  flow when full, whose packets then egressed direct. It now fails closed. The
  first fix for the teardown half introduced a second bypass — deleting the
  mapping while the app's socket was still open — corrected with
  `pmx_nat_mark_closed`.
- **Winsock refcount race** could `WSACleanup()` while sockets were live.
- **Per-`recv` timeout** let a hostile proxy stall the kill switch instead of
  tripping it; connect/read timeouts are now whole-operation deadlines.
- **Use-after-free at shutdown** — the GUI was freed before the worker threads
  that log into it were joined.
- **Saving a profile could destroy it** — `remove()`-then-`rename()` left both
  files gone if the rename failed; now an atomic single-step replace.
- Child-process capture deadlocked above 4 KB of output; new rules defaulted to
  "proxy via nothing"; `8000 - 8080` matched only its endpoints; persisted
  timeouts were unvalidated; the flow inbox was unbounded.

### Known limitations

- **Traffic redirection is unproven on the wire.** `caps.real == false` and the
  UI says so. The rewrite is implemented and unit-tested; no packet has been
  observed. Procedure: `docs/SETUP-WINDIVERT.md`. Note that on a modern Windows
  11 machine, **Memory Integrity / the vulnerable-driver blocklist will refuse
  to load WinDivert at all** — so the backend (and this test) may be unavailable
  without relaxing that. See the troubleshooting section of `SETUP-WINDIVERT.md`.
- **No real firewall enforcement.** Lockdown logs what it *would* block.
- **Host-NAME rules cannot match** on the WinDivert backend, which reports
  numeric addresses only. The app now warns instead of failing silently.
- **OpenVPN's management socket is unauthenticated** — any local process can
  stop your tunnel. Fix known, deferred because it cannot be verified without a
  real endpoint.
- **No external security audit.** Two author-run adversarial passes are not an
  audit.
- **macOS is scaffolding only** — never compiled.
- **IPv6 and UDP** are refused rather than approximated.

### Notes

- **Source-only release.** WinDivert is **not** bundled: it is LGPLv3/GPLv3 and
  a kernel driver whose trust chain you should verify yourself. See
  `docs/SETUP-WINDIVERT.md`.
- 14 CTest suites pass in Debug and Release on MSVC 19.44.

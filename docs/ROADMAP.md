# Roadmap & current state

An honest ledger of what works today and what's ahead. "Works" means it builds,
runs, and is exercised by the app or a test.

## ✅ Works today (Phase 0)

- **Engine**: rule resolution (first-match-wins + default rule), connection
  event ring, live status counters. Unit-tested.
- **Proxy protocols**: SOCKS4, SOCKS4a, SOCKS5 (+ user/pass), HTTP CONNECT
  (+ Basic auth) — real wire encoders/parsers, unit-tested.
- **Proxy checker**: synchronous + threaded async; latency, reachability,
  handshake, optional egress-IP; per-hop chain checks.
- **Profiles**: proxies / rules / chains / lockdown policy / settings, saved as
  `.pmxprofile` JSON; round-trip unit-tested; auto-loaded and saved.
- **Chains**: sequential & redundancy modes; hop add/remove/reorder.
- **Lockdown**: fail-closed / fail-to-backup / fail-open state machine with
  hysteresis; DNS/IPv6 leak-guard flags; stub firewall that logs intended
  blocks. State machine unit-tested.
- **GUI**: dark + light themes, custom chain-link iconography, drag-to-reorder
  rules, master-detail editors for proxies/rules/chains, live connections + log
  view, checker panel, lockdown panel, settings. DPI-aware; native system font.
- **Stub backend**: demo-traffic generator so the full pipeline is live without
  any driver.
- **Build/tests**: CMake + presets + VS dev-shell scripts; 4 CTest suites.

## 🔶 Not yet real (the honest gaps)

- **No actual traffic redirection.** The stub backend simulates flows; nothing
  real is proxied yet. `caps.real == false` and the UI says so.
- **No real firewall enforcement.** Lockdown logs what it *would* block.
- **HTTPS proxy** (CONNECT over TLS to the proxy) returns `UNSUPPORTED` — needs
  a TLS library.
- **Credentials are stored in plaintext** in the profile. See `PRIVACY-SECURITY.md`.

## 🔜 Phase 1 — Windows redirection (WinDivert)

- Open WinDivert at the NETWORK layer; capture outbound TCP SYNs.
- Attribute each flow to a PID via `GetExtendedTcpTable` → image name.
- Relay proxied connections through a local SOCKSifier (small tun2socks-style
  splice); re-inject DIRECT; drop/RST on BLOCK.
- Wire `pmx_backend_windivert_create()` and set `caps.real=true, per_app=true`.

## 🔜 Phase 2 — Windows kill-switch (WFP)

- `fwpuclnt` dynamic filters: block-all-outbound + permit proxy endpoints and
  loopback; optional block `:53` and all IPv6. Auto-clean on handle close.
- Implement the `pmx_firewall` vtable; requires Administrator.

## 🔜 Phase 3 — macOS

- Dev backend: `pf` rdr/route-to into a `utun` transparent SOCKSifier.
- Real backend: a `NEAppProxyProvider` system extension (Swift/ObjC bridged to
  the C core) — pending Apple's NetworkExtension entitlement + notarization.
- `pf`-anchor kill-switch firewall.

## 🔜 Phase 4 — polish & features

- TLS (mbedTLS/BearSSL): HTTPS proxy + encrypted egress checks.
- Profile encryption at rest (AES-GCM + a KDF; unlock on launch).
- SOCKS5 UDP associate; subaddress list; address book; import from Proxifier
  `.ppx`.
- Optional SOCKS5 proxy (`--proxy`) for Tor users; leak-tested. (Do **not**
  bundle Tor.)

## Non-goals

- Bundling or auto-downloading any redirection driver or Tor binary — the user
  supplies and trusts their own.
- Shipping our own EV-signed kernel driver in the near term.
- Presenting ProxiMight as a VPN or as production-safe before a security review.

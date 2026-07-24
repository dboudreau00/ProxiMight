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
- **Build/tests**: CMake + presets + VS dev-shell scripts; 6 CTest suites.

## ✅ Landed in Phase 1

- **Per-app attribution** (`pmx_procinfo`): resolves a TCP connection to its
  owning PID and image name/path via `GetExtendedTcpTable` +
  `QueryFullProcessImageName`. Unit-tested against this process (`test_procinfo`).
- **End-to-end SOCKS5 proof** (`test_socks_e2e`): stands up a minimal SOCKS5
  server and an echo server on loopback and pushes real bytes through
  `pmx_proxy_handshake` — the proxy client is verified on the wire, not just at
  the encoder level.
- **WinDivert monitor backend** (gated on the SDK): opens WinDivert's SOCKET
  layer, which reports each connect with the owning ProcessId, so ProxiMight can
  show **real applications and real destinations** classified by your rules.
  Runs in sniff mode — observation only.
- **CMake SDK auto-detection** (`third_party/windivert` or `PMX_WINDIVERT_DIR`),
  which stages `WinDivert.dll`/`.sys` next to the executable; falls back to the
  stub when absent. See `SETUP-WINDIVERT.md`.
- **Backend switching in Settings** + a `--panel=<name>` startup flag for
  jumping straight to a panel.

## 🔶 Not yet real (the honest gaps)

- **No actual traffic redirection.** With the WinDivert SDK you can now *see*
  real per-app connections, but nothing is proxied or blocked yet — the handle
  runs in sniff mode. `caps.real == false` and the UI still says so.
- **No real firewall enforcement.** Lockdown logs what it *would* block.
- **HTTPS proxy** (CONNECT over TLS to the proxy) returns `UNSUPPORTED` — needs
  a TLS library.
- **Credentials are stored in plaintext** in the profile. See `PRIVACY-SECURITY.md`.

## 🔜 Phase 1b — Windows enforcement (block + proxy)

Observation landed; enforcement is what's left. Two concrete pieces:

1. **A synchronous decision path.** Today the engine resolves flows on its pump
   thread, which is what keeps the profile lock-free. To allow/deny a connect
   inline, the backend must get a verdict from *its own* thread — add a `decide`
   callback to `pmx_backend` that the engine services from a mutex-guarded
   snapshot of the rules (refreshed when the profile changes).
2. **Enforcement itself.**
   - `BLOCK` — open the SOCKET-layer handle without `WINDIVERT_FLAG_SNIFF` and
     simply don't re-send the connect event.
   - `PROXY` — a second handle at `WINDIVERT_LAYER_NETWORK` that NATs matched
     connections to a local relay (rewrite dst → `127.0.0.1:relay_port`, keep a
     map keyed by source port, recompute checksums with
     `WinDivertHelperCalcChecksums`, rewrite the return path). The relay then
     runs `pmx_proxy_handshake()` to the chosen proxy/chain and splices bytes.

Then flip `caps.can_block` / `caps.real` to true and the "simulated" banner goes
away.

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

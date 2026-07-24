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

## ✅ Landed in Phase 1b

- **Thread-safe decision path.** `pmx_engine_decide()` answers from a snapshot
  of the profile republished each pump, so a backend can get an inline verdict
  from its own thread while the live profile stays lock-free. Backends bind it
  via the optional `set_decide_cb`. Semantics tested in
  `test_decide_snapshot.c`.
- **Real blocking on Windows.** The WinDivert handle is no longer sniff-only:
  `DIRECT` connections are re-injected and `BLOCK` connections are dropped, so
  per-app blocking genuinely works. `caps.can_block` is now true.
- **Fail-closed by default when we can't proxy.** A `PROXY` verdict can't be
  honoured until redirection lands, so rather than leak the connection out
  unproxied, it is blocked. `cfg.block_when_cannot_proxy` (derived from the
  lockdown mode) lets you opt into allow-direct instead — leaky, but explicit.
- **The relay** (`pmx_relay`): a local SOCKSifier that takes a registered
  (source port → destination, proxy) mapping, performs the proxy handshake and
  splices bytes. Driver-independent and proven end-to-end in `test_relay.c`,
  including that it drops unregistered connections instead of acting as an open
  proxy.
- New socket primitives (`pmx_tcp_listen/accept/connect_from`, `pmx_wait_two`)
  so the relay and the test harness are portable C.

## ✅ VPN ingestion & path diagnostics

- **OpenVPN (`.ovpn`) and WireGuard (`.conf`) ingestion** (`pmx_vpn`). Parses
  endpoints, DNS, MTU, AllowedIPs/redirect-gateway (so we know if it's a full
  tunnel), cipher/auth, and device. Imported from the UI via a native file
  dialog, persisted in the profile, and shown in a **VPN tunnels** panel.
  - **Secrets policy:** the parser never copies key material. It records only
    that a `PrivateKey` / `PresharedKey` / inline `<key>`/`<tls-auth>` block is
    *present*, and keeps the path to the original file — which is what gets
    handed to the vendor client. `test_vpn` asserts no secret bytes appear
    anywhere in the parsed struct.
  - The parser also refuses to treat directive-looking text inside inline
    `<ca>`/`<key>` blocks as configuration (a certificate body containing
    "remote evil.example.com" must not add an endpoint). Tested.
- **The kill-switch now allowlists VPN endpoints.** Arming lockdown without
  that would block the tunnel's own handshake — a kill switch that bricks the
  link it is supposed to protect.
- **Ping + MTR** (`pmx_netpath`): ICMP round-trip and a traceroute that keeps
  per-hop loss / best / avg / worst, like `mtr`. Uses the Windows IP Helper ICMP
  API, so **no Administrator required**. The proxy checker gained a **Ping**
  column (raw network distance) next to **Handshake** (what the proxy itself
  costs), plus a **Network path** card with an async hop table.

- **Tunnel control** (`pmx_vpn_run` + `pmx_proc`): Connect/Disconnect drives the
  vendor client as a child process —
  `wireguard.exe /installtunnelservice <conf>` (needs Administrator, and says so
  up front rather than failing obscurely) or `openvpn.exe --config <conf>`
  (the OpenVPN interactive service handles the privileged parts). The client is
  auto-detected with a per-profile override path, and the UI prints the exact
  command Connect will run.

**Deliberately still honest:** the state is reported as **"Client running"**, not
"Connected". ProxiMight starts the client and watches the process; it does not
yet read WireGuard's transfer counters or OpenVPN's `--management` socket, so
claiming a verified handshake would be a guess. Reading one of those is the next
increment.

**Not done:** ProxiMight does not implement tunnel crypto and never will — it
drives the vendor clients, the same rule as not bundling WinDivert.

## 🔜 Phase 1c — the packet rewrite (last mile)

Everything for proxying now exists except the NAT itself. What remains is a
second handle at `WINDIVERT_LAYER_NETWORK` that:

1. on the outbound SYN of a flow the engine said to `PROXY`, calls
   `pmx_relay_register(relay, src_port, real_host, real_port, &proxy)`;
2. rewrites the destination to `127.0.0.1:<relay port>` and recomputes checksums
   with `WinDivertHelperCalcChecksums()`;
3. rewrites the reverse path so replies appear to come from the original
   destination, keyed by source port.

That rewrite is the one piece that cannot be verified without the driver and a
live machine, so it is deliberately not written blind. Once it lands,
`caps.real` flips to true and the "not redirecting real traffic" banner goes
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

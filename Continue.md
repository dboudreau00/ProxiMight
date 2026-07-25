# Continue.md — ProxiMight handoff

Everything from the session that created this project, written so a future
session (or a future you) can pick it up cold. It records not just *what* exists
but *why*, what is genuinely verified versus merely written, and the traps that
already cost time once.

**Last updated:** 2026-07-25 · **Branch:** `phase1-windivert` · **HEAD:** `dee944a`

> **Read §11 first if you are picking this up cold.** Everything that could be
> finished *and verified* on a dev machine has been. What remains is gated on
> things a session cannot do for you: an **elevated live-traffic run**, **macOS
> hardware**, a **real VPN endpoint**, and an **external audit**.

---

## 1. What ProxiMight is

An open re-implementation of [Proxifier](https://www.proxifier.com/): a desktop
utility that forces network applications — even ones with no proxy support of
their own — through proxies chosen by per-profile rules.

- **Language:** C11 core, with C++ confined to a thin GUI shim
- **GUI:** Dear ImGui via cimgui (GLFW + OpenGL 3)
- **Platforms:** Windows-first; macOS scaffolded but not implemented
- **Status:** unaudited pre-alpha; real blocking works, proxy redirection is
  written but unproven on the wire

The original mandate: *"a proxifier clone in every way… drag and drop functions
on a per profile basis with proxy checkers, ports and hard wired lockdown
checks/failover… polished icons, light and dark mode. Chain link as inspiration
for the graphics."* Later additions: OpenVPN/WireGuard ingestion, ping latency,
and MTR hop analysis.

### Locked-in decisions (asked and answered at kickoff)
| Decision | Choice | Why |
|---|---|---|
| GUI toolkit | Dear ImGui via cimgui | Total control of the custom chain-link look, drag-drop, light/dark, one self-contained binary |
| Redirect engine | Pragmatic user-space (WinDivert) | Runs without an EV-signed kernel driver or Apple's gated entitlement |
| Platform focus | Windows first | WinDivert is the tractable, non-gated path; macOS follows behind the same interface |

---

## 2. Current state at a glance

- **18 commits**, 112 tracked files, **~16,300 lines** of C/H/CPP
- **14 CTest suites — all passing in both Debug and Release**, now much denser
  (e.g. `test_vpn` 117 checks, `test_protect` 55, `test_chain_failover` 49,
  `test_rules` 46, `test_nat` 44)
- GUI builds and runs; verified by screenshot on Dashboard, Rules, Settings,
  Connections, VPN, and Checker panels
- Release binary: ~1.9 MB, windowed subsystem (no console flash)

### Commit history
```
c355902  Fix: release build did not link (WinMain vs main)
a9c3abd  Multi-hop proxy chains: carried by the relay, no longer refused
074efde  Handshake verification and the WinDivert packet rewrite
54492fc  VPN tunnel control: drive the vendor clients
ba03519  VPN client discovery and install guidance in the UI
2d2cbc8  VPN ingestion, ping/MTR path diagnostics, and WinDivert verified
c957888  Phase 1b: real blocking, thread-safe verdicts, and the SOCKSifier relay
a11451f  Phase 1: real per-app attribution + WinDivert monitor backend
e5045d4  Initial commit: ProxiMight Phase 0 — per-app proxifier scaffold
```
`main` holds only `e5045d4` (the Phase 0 baseline). Everything since lives on
`phase1-windivert`. **Nothing has been pushed to any remote.**

---

## 3. Environment (this machine)

| Thing | Where / version | Notes |
|---|---|---|
| Compiler | MSVC 19.44 (VS 2022 Community) | "Desktop development with C++" workload was installed mid-session |
| CMake / Ninja | bundled inside VS | Not on PATH — the build script activates the VS dev shell |
| Dear ImGui | 1.92 via cimgui `master` | Pinned by cimgui's submodule; several APIs differ from older imgui |
| GLFW | 3.4 | FetchContent |
| cJSON | 1.7.18 | FetchContent |
| WinDivert SDK | `third_party/windivert/` | **User-supplied and gitignored — never committed** |
| WireGuard | 1.1, `C:\Program Files\WireGuard\wireguard.exe` | `wg.exe` beside it |
| OpenVPN | 2.7.5 Community, `C:\Program Files\OpenVPN\bin\openvpn.exe` | `OpenVPNServiceInteractive` running (lets tunnels start unelevated) |

Data lives in `%APPDATA%\ProxiMight\` → `profile.pmxprofile`, `logs\proximight.log`.

---

## 4. Build, run, test

```bash
tools/build.ps1                    # debug; finds VS, enters dev shell, configures + builds
tools/build.ps1 -Preset windows-release
tools/test.ps1                     # ctest in the dev shell (default windows-debug)
tools/test.ps1 -Preset windows-release   # release has no CTest *preset*; test.ps1 runs it anyway
tools/run.ps1
```

Manual, from a *Developer PowerShell for VS 2022*:
```bash
cmake --preset windows-debug && cmake --build --preset windows-debug && ctest --preset windows-debug
```
Note: `CMakePresets.json` only defines a `windows-debug` **test** preset, so
`ctest --preset windows-release` fails ("No such test preset"). Use
`tools/test.ps1 -Preset windows-release` (it runs ctest in the build dir directly).

**Always build BOTH presets before calling anything done** — see §8, bug 9.

### Runtime flags (added for testing; genuinely useful)
```
--panel=<name>        dashboard|proxies|rules|chains|vpn|connections|checker|lockdown|settings
--autostart           start the engine immediately
--backend=platform    switch to the real WinDivert backend (needs Administrator)
--log=<level>         trace|debug|info|warn|error|off (default info). REQUIRED for
                      the wire test: the redirect evidence is at DEBUG
--import-vpn=<path>   import a .ovpn/.conf at startup
--trace=<host>        kick off an MTR path scan
```

---

## 5. Architecture

```
src/gui/     Dear ImGui front-end
  gui_backend.cpp   ONLY C++ TU: GLFW window, GL context, imgui backends, fonts,
                    file dialog, and stable-C drawing wrappers (guix_*)
  gui_app.c         app state, sidebar, top bar, theme, delete-confirm modal
  gui_theme.c       light/dark palettes -> imgui style
  gui_icons.c       vector icons incl. the interlocked chain-link brand mark
  gui_widgets.c     buttons, toggle, badges, cards, notes, form inputs
  panels/*.c        one file per section (9 panels)

src/core/    Portable C engine
  pmx_engine.c      orchestrator: resolve flows, record events, drive lockdown
  pmx_profile.c     data model + JSON persistence (proxies/rules/chains/vpns)
  pmx_rule.c        glob + port-spec matching, rule evaluation
  pmx_chain.c       chain hop management
  pmx_proxy.c       handshake dispatch
  pmx_socks.c       SOCKS4/4a/5 codecs (pure, testable)
  pmx_http_connect.c HTTP CONNECT + base64 (pure, testable)
  pmx_checker.c     sync + threaded async proxy health checks
  pmx_netpath.c     ICMP ping + MTR-style per-hop analysis
  pmx_lockdown.c    kill-switch state machine + stub firewall
  pmx_relay.c       local SOCKSifier that carries redirected connections
  pmx_nat.c         src_port -> original destination, for the packet rewrite
  pmx_procinfo.c    connection -> owning PID -> image name (Windows)
  pmx_vpn.c         OpenVPN/WireGuard config ingestion
  pmx_vpn_run.c     tunnel bring-up/tear-down + handshake verification
  pmx_proc.c        run/spawn external programs
  pmx_net.c / pmx_thread.c / pmx_log.c / pmx_error.c / pmx_json.c

src/backend/ Pluggable redirection + firewall backends
  backend_stub.c              default; demo traffic; platform factory
  windows/backend_windivert.c real monitoring + blocking + the packet rewrite
  windows/firewall_wfp.c      scaffold (gated: PMX_HAVE_WFP)
  macos/backend_pf.c          scaffold (gated: PMX_HAVE_PF_BACKEND)
  macos/firewall_pf.c         scaffold (gated: PMX_HAVE_PF_FIREWALL)
```

### Threading model (deliberately simple)
- Backends run on their own threads and push flows into a mutex-guarded inbox.
- `pmx_engine_pump()` — called once per GUI frame — drains the inbox, resolves,
  records, and enforces. **All profile access happens on this one thread, so the
  live profile needs no locks.**
- For inline verdicts (a backend must allow/deny a connect *now*), the engine
  publishes a **snapshot** of the profile each pump; `pmx_engine_decide()`
  resolves against it from any thread. Cost: rule edits take effect one frame
  later, pinned down by `test_decide_snapshot`.
- The checker, relay, and VPN runner own their own workers with their own queues.

### The redirect pipeline (how a proxied connection actually flows)
1. **SOCKET layer** (WinDivert) sees a connect with the owning PID. Engine
   resolves a verdict from the snapshot.
2. On PROXY: register `(src_port → real destination, proxy chain)` with the
   **relay** and the **NAT table**, then allow the SYN out.
3. **NETWORK layer** rewrites the flow so both endpoints are loopback
   (`127.0.0.1:<sport>` → `127.0.0.1:<relay>`), and rewrites replies back so the
   app still believes it reached the real host. Checksums recomputed.
4. The **relay** accepts, walks the proxy chain (each handshake riding inside the
   previous tunnel), and splices bytes.

The capture filter is scoped so ProxiMight can **never recapture its own injected
packets** — the outbound clause excludes traffic already bound for loopback, the
inbound clause matches only replies from the relay port. Without that it loops
forever.

---

## 6. Feature inventory

| Area | State |
|---|---|
| Proxy protocols | SOCKS4, SOCKS4a, SOCKS5 (+user/pass), HTTP CONNECT (+Basic). HTTPS proxy returns UNSUPPORTED (needs TLS) |
| Rules | app/host/port globs, ordered first-match-wins, default rule, drag-to-reorder |
| Chains | sequential (traversed hop by hop) and redundancy (first hop only) |
| Proxy checker | reachability, handshake, latency, **ICMP ping**, optional egress IP, per-hop chain checks |
| Network path | **MTR-style traceroute** with per-hop loss/best/avg/worst — no admin needed |
| Lockdown | fail-closed / fail-to-backup / fail-open, hysteresis, DNS+IPv6 leak flags. **Stub firewall only — logs intended blocks** |
| Profiles | JSON `.pmxprofile`, autoload/save, all objects carry stable ids |
| VPN | OpenVPN `.ovpn` + WireGuard `.conf` ingestion, tunnel Connect/Disconnect, **verified handshake** |
| Per-app attribution | Exact PID from WinDivert's socket layer; image name via `pmx_procinfo` |
| Blocking | **Real** — a Block rule drops the connect |
| Proxy redirection | Written end to end; **never observed on the wire** |
| Profile at rest | **Sealed** (DPAPI on Windows) via `pmx_protect`; legacy plaintext auto-migrated on load; verified end-to-end in the shipping binary |
| GUI | dark+light themes, chain-link iconography, 9 panels, DPI-aware, native font |

---

## 7. Tests — 14 suites, and what each actually proves

| Suite | Proves |
|---|---|
| `test_socks` | SOCKS4/4a/5 + HTTP CONNECT byte encoding/parsing, base64 |
| `test_protect` | DPAPI seal/unseal round-trip (incl. empty/embedded-NUL/large); tampered + garbage blobs rejected; `wipe` zeros memory; a saved profile is sealed on disk with **no cleartext password**; a legacy plaintext profile is **migrated to sealed** on load |
| `test_profile_json` | Profile round-trips, credentials survive, `next_id` never collides |
| `test_rules` | Glob/port matching, rule precedence, disabled rules skipped, end-to-end resolution |
| `test_chain_failover` | Chain hop add/move/remove; lockdown hysteresis; fail-open never engages the firewall |
| `test_procinfo` | Resolves a live loopback socket back to **this very process** (PID + image name) |
| `test_socks_e2e` | The SOCKS5 client moves real bytes through a real SOCKS5 server to an echo server |
| `test_relay` | The relay carries traffic through a real proxy; **drops unregistered connections** (never an open proxy) |
| `test_relay_chain` | A genuine **two-hop chain**: client → relay → SOCKS #1 → SOCKS #2 → echo |
| `test_decide_snapshot` | Snapshot isolation: edits invisible until the next pump, then applied; agrees with the direct resolver |
| `test_netpath` | ICMP ping to loopback; MTR to loopback is exactly one hop; DNS failure doesn't hang; async job cancel |
| `test_vpn` | Both config parsers; **config-injection defence**; **byte-scan proving no secret enters the struct**; wg/ovpn status parsers |
| `test_proc` | Process capture, exit codes, timeout-kill, missing exe, spawn/kill — all side-effect-free commands |
| `test_nat` | Replacement on port reuse, TTL expiry, oldest-first eviction |

---

## 8. Bugs found and fixed during the session

Worth reading — several are traps that will recur.

1. **`pmx_status` undeclared** in `pmx_log.h`, `pmx_rule.h`, `pmx_chain.h` —
   they used the type but only included `pmx_types.h`.
2. **cJSON include dir didn't propagate** from the FetchContent target; had to
   add `${cjson_SOURCE_DIR}` explicitly.
3. **imgui 1.92 API drift** (all caught at compile time):
   `AddRect`'s last two params **swapped** (`thickness` before `flags`) and the
   old order is `=delete`d; `PushFont` is now 2-arg; `ImGuiChildFlags_Border` →
   `Borders`; `ImGuiCol_NavHighlight` → `NavCursor`.
4. **`gui_card_begin` returned `BeginChild`'s value** while callers used
   `if (begin) { …; end(); }` — a culled card skipped `EndChild`, desyncing the
   child stack so **every card after the first rendered empty**. imgui requires
   `EndChild` unconditionally. *Found by screenshotting the Settings panel.*
5. **`gui_note` used a shared `##note` id** — two notes in one window collided.
6. **Connections card auto-sized to content**, collapsing the scrolling table to
   zero height and clipping every row. *Found by screenshot.*
7. **`SOCKET_CAST` macro used but never defined** in `pmx_net.c`.
8. **CMake referenced `panels/panel_sidebar.c`** which never existed (the sidebar
   lives in `gui_app.c`; the real file is `panel_dashboard.c`).
9. **The release build never linked.** `WIN32_EXECUTABLE` (no console flash)
   makes MSVC demand `WinMain` while we define `main` → `LNK2019`, no exe
   produced. Only the debug preset had ever been built. Fixed with
   `/ENTRY:mainCRTStartup` for release configs.
10. **`pmx_checker.c` missing `pmx_netpath.h`** after ping was added.

**Lesson:** bugs 4 and 6 were invisible to the compiler and the test suite —
only *looking at the running UI* caught them. Screenshot after GUI changes.

---

## 9. Design decisions and deliberate refusals

These are principled, not accidental. Don't "fix" them without thought.

- **Never bundle drivers or clients.** WinDivert is user-supplied, verified by
  them, and **gitignored**. Same posture for OpenVPN/WireGuard: ProxiMight drives
  the vendor binary and never reimplements tunnel crypto.
- **`pmx_vpn` never stores key material.** It records only that a `PrivateKey` /
  `PresharedKey` / inline `<key>` is *present*, keeping the path to the original
  file for the vendor client. `test_vpn` byte-scans the struct to prove it.
  **Never add a field that holds key material** — the profile is plaintext JSON.
- **Config-injection defence:** text inside inline `<ca>`/`<key>` blocks is never
  parsed as configuration. A certificate body containing
  `remote evil.example.com` must not add an endpoint. Tested.
- **Fail closed rather than under-proxy.** If a chain hop is missing/disabled, or
  the target is IPv6, the flow is **blocked**, not sent through fewer hops than
  requested. Proxying through less protection than the user asked for is worse
  than not proxying.
- **The relay drops unregistered connections** — it must never behave as an open
  proxy. Tested.
- **The kill-switch allowlists VPN endpoints.** Arming lockdown without them
  would block the tunnel's own handshake — a kill switch that bricks the link it
  exists to protect.
- **Honest state naming.** Tunnel state was "Client running" until real
  verification landed; only then did it become "Handshake verified — connected".
  The UI still says ICMP/MTR cannot traverse a proxy, so a clean hop list is never
  mistaken for proof of privacy.
- **`caps.real` stays false** until the packet rewrite is observed working. The
  "not redirecting real traffic" banner is load-bearing honesty.

---

## 10. Verified vs unverified — read this before trusting anything

### Genuinely verified
- Builds clean in **Debug and Release**; 13/13 tests pass in both
- GUI renders correctly (multiple screenshots across panels)
- Per-app attribution resolves a live socket to this process
- SOCKS5 client moves bytes over a real socket; relay carries traffic through a
  real proxy; a real **two-hop chain** works
- NAT table semantics; profile JSON round-trip; rule precedence
- ICMP ping and a real **6-hop MTR trace** with a 100 %-loss hop flagged
- WinDivert backend's real code path executes (`WinDivertOpen` → `ACCESS_DENIED`
  unelevated → mapped to `PMX_ERR_PERMISSION`)
- Lockdown genuinely trips to blocking when the configured proxy is unreachable
- Both VPN config parsers; both status parsers; the process helper
- **Profile sealing at rest (Windows/DPAPI).** `test_protect` covers the crypto,
  the file layer, and corrupt-container handling; the release binary was run
  twice against a throwaway `%APPDATA%`: run 1 seeded defaults and saved a
  `PMXSEAL`-magic file with no `proxies`/`alice` cleartext; run 2 logged "Loaded
  profile … (sealed)" and re-sealed on exit.
- **The start-up rule audit**, end to end: launched with `--backend=platform`
  against a hand-written profile, a `*.doubleclick.net` rule logged "will NEVER
  match" and a bad port spec logged "invalid port spec", while a numeric
  `10.*;192.168.*` rule correctly logged neither.
- **Child-process capture over 4 KB** (`test_proc`) — the pipe-deadlock fix.
- **Kill-switch mode transitions**, including a firewall double that fails to
  engage (`test_chain_failover`), which is what real WFP does unelevated.
- **VPN config-injection resistance** across four unrecognized inline tags plus
  a mis-cased closing tag (`test_vpn`, 117 checks).

### NOT verified
- **The packet rewrite on the wire.** Never run elevated against live traffic.
  Whether Windows accepts the rewritten loopback packets is unknown.
- **Real blocking under elevation** (the code path is right; the effect is unseen)
- **Anything on macOS** — scaffolds only, never compiled there
- **The WFP firewall** — lockdown enforcement is still the stub
- **HTTPS proxy** — not implemented
- **No EXTERNAL review exists.** Two adversarial multi-agent passes were run by
  the author (2026-07-24 and 2026-07-25, the second auditing the first's diff),
  and they found real bugs — but that is not an independent audit.
- **The redirect path's teardown behaviour on the wire.** The NAT/close
  semantics are now correct by construction and unit-tested, but no packet has
  ever been observed. Fold this into the elevated run.
- **OpenVPN management-socket auth** — known weakness, fix deliberately deferred
  because it cannot be verified here (§11 #7).

---

## 11. Known gaps / roadmap

**The four things a session cannot do for you** — these are what "not finished"
now means, and none of them is a coding problem:

| Blocked on | What it gates |
|---|---|
| **An elevated live-traffic run** | Confirming the packet rewrite → flipping `caps.real` (#1). Gates system-wide traffic on a real machine, so it must be a human decision. |
| **A real VPN endpoint** | Authenticating OpenVPN's management socket (#7). The fix is known; it changes the one launch path that currently works and cannot be verified without a server. |
| **macOS hardware** | The `pf`/`utun` backend and the NetworkExtension path (#8). Scaffolds have never been compiled. |
| **An external reviewer** | #6. An author-run review — even an adversarial multi-agent one — is not an audit. |

Priority order if you continue:

1. **Confirm the packet rewrite** on an elevated run, then flip `caps.real` and
   retire the banner (a one-line change). Procedure in `docs/SETUP-WINDIVERT.md`,
   safe procedure in §13. Needs Administrator + live traffic + a real proxy, so
   it is a *you-drive-it* test. **Everything it depends on is now built, tested
   and reviewed** — this is the single step between ProxiMight and being a real
   proxifier.
2. ✅ **Encrypt the profile at rest — DONE on Windows (DPAPI).** `pmx_protect`
   (seal/unseal + wipe) is the seam; `pmx_profile_save/load` writes a sealed
   `PMXSEAL` container and migrates legacy plaintext on load; the engine refuses
   to overwrite a profile it couldn't read. *Still open:* (a) a **password-derived
   key** (KDF unlocked at launch) if you want at-rest protection against same-user
   offline access — layer it behind the same `pmx_protect` seam; (b) a
   **Keychain/`libsecret`** provider so macOS/Linux stop writing plaintext
   (`pmx_protect_available()` is false there today and the save path warns loudly).
3. **Real firewall enforcement (WFP)** so lockdown actually blocks rather than
   logging intent. Needs Administrator.
4. **IPv6 and UDP** (SOCKS5 UDP associate) in the redirect path.
5. **HTTPS proxy** — needs a TLS library (mbedTLS/BearSSL via FetchContent).
6. **An independent security review.** 🔶 **A first real pass happened 2026-07-24**
   (fan-out review across lockdown / VPN / checker+net / engine+rules, every
   finding independently re-verified against the source before acting). It found
   and fixed: a kill switch that silently never engaged after a mode change; an
   unrecognized lockdown mode degrading to fail-open; a failed `engage()` being
   reported as "blocking"; **config injection through any unrecognized `.ovpn`
   inline block** (which fed the lockdown allowlist); a Winsock refcount race
   that could `WSACleanup()` live sockets; a per-`recv` timeout that let a
   hostile proxy stall the kill switch; unvalidated persisted timeouts; a
   shutdown use-after-free; a new rule defaulting to "proxy via nothing"; and a
   `8000 - 8080` port spec silently matching only its endpoints.
   **Host-NAME rules (§ PRIVACY-SECURITY #7) are now loud, not silent.** The
   limitation stands — WinDivert reports only numeric addresses, so name patterns
   can't match — but `caps.host_names` + `pmx_host_pattern_needs_names()` now
   drive a rules-editor warning and a `WARN` per offending rule whenever the
   backend changes or the engine starts. Verified end-to-end: with
   `--backend=platform`, a `*.doubleclick.net` rule logs "will NEVER match" while
   a `10.*;192.168.*` rule correctly does not. (Trying to verify it is what
   revealed the audit was originally gated behind a *successful* backend start,
   which never happens unelevated — moved to backend-set time.) **Real name
   capture is still the open feature.** The seeded profile dropped its dead
   `localhost`/`*.local` segments, with a test guarding against regression.

   **A second review pass (2026-07-25) audited this session's own diff** —
   four lenses (regressions, concurrency/lifetime, leaks/fail-open, test quality)
   with every finding put through two independent refuters. It caught a
   **regression introduced by the previous pass**: the relay close callback
   deleted a flow's NAT entry immediately, but the app's socket can still be
   open, and the redirect layer rewrites only on a `pmx_nat_find` hit — so the
   next packet would have egressed DIRECT. Now `pmx_nat_mark_closed` keeps the
   mapping matching while letting the slot be reclaimed. It also found three
   weak tests (a `fw == NULL` lockdown case that could not reach the
   engage-failure branches, missing sealed-container corruption coverage, and a
   non-discriminating `pmx_proc_run` case) — all fixed. *Lesson worth keeping:
   the review of the fixes was more valuable than the original review.*

   **Still open:** OpenVPN's unauthenticated management socket (see the table
   above — needs a real endpoint to verify), invalid port specs still enforcing
   leniently (now warned about at start-up), and real host-name capture. Still
   no *external* review.
7. **Authenticate OpenVPN's management socket.** Any local process can connect
   to `127.0.0.1:2534x` and `signal SIGTERM` your tunnel. The fix — random
   secret in a pwfile, passed to `--management`, sent as the first line on
   connect, deleted on teardown — is small but touches the one launch path known
   to work, and cannot be verified without a real server. Do this when you can
   test it.
8. macOS: `pf`+`utun` dev backend, then the NetworkExtension system extension
   (requires Apple's special-approval entitlement).

---

## 12. Environment traps that already cost time

- **Multi-agent review works now — but keep agents READ-ONLY.** The original
  note here said the Workflow tool always stalled; that is **no longer true**
  (2026-07-25: four review agents plus a refutation phase and a critic all
  returned structured output, and caught a real regression). The one hard rule:
  reviewer agents must not run `tools/build.ps1`/`ctest`, because concurrent
  ninja invocations share `build/<preset>` and corrupt each other. Give them
  read-only instructions and do the building yourself. Findings still need
  independent verification — a couple of confidently-worded ones did not survive
  a look at the actual control flow.
- **Synthetic mouse clicks do not reach GLFW** (Windows foreground lock). To
  verify GUI changes: use `--panel=`/`--autostart` flags, find the window **by
  title**, force it topmost with `SetWindowPos(HWND_TOPMOST)` — `SetForegroundWindow`
  gets stolen by other apps — then screenshot its rect.
- **`find_path`/`find_library` cache NOTFOUND.** After dropping in the WinDivert
  SDK you must `cmake --preset … -U WINDIVERT_INCLUDE_DIR -U WINDIVERT_LIBRARY`
  or it will never be detected.
- **`'vswhere.exe' is not recognized`** printed during dev-shell activation is
  **harmless** — the toolchain still resolves (you'll see cmake/ninja/cl paths).
- **Smart App Control can block a freshly-built test exe.** A ctest run showed
  `test_nat ***Not Run (0.00 sec)` and running it by hand gave *"An Application
  Control policy has blocked this file."* The binary existed and the code was
  fine — Windows Smart App Control / WDAC blocks newly-compiled **unsigned**
  executables it has no reputation for, **by file hash**, so copying it elsewhere
  does not help. Fix: delete that exe and rebuild (a fresh link changes the hash);
  it then ran 37 checks / 0 failures. Don't chase a phantom code bug: `***Not Run`
  with 0.00 sec means *couldn't launch*, not *assertion failed*.
- **Never run `--backend=platform` elevated casually.** With a PROXY rule in the
  profile it fails closed and blocks that traffic machine-wide. Disable the seeded
  "Browsers via Tor" rule first.

---

## 13. Safe procedure for the risky test

The one remaining verification gates **real, system-wide** traffic. Two safety
facts: closing ProxiMight (or the process dying) tears down the WinDivert handles
and traffic returns to normal immediately, and `Stop` does the same. So set
yourself up so a mistake is boring:

1. Scope a rule to one throwaway app (`curl.exe`); leave the default on `Direct`.
2. Disable the seeded "Browsers via Tor" rule (it fails closed with no proxy).
3. Configure a **real, reachable** proxy and confirm it green in the checker.
4. Launch elevated and watch the log:
   ```bash
   Start-Process .\build\windows-debug\bin\proximight.exe -Verb RunAs -ArgumentList "--backend=platform","--panel=connections"
   ```
5. Press **Start** and exercise only the test app. Look for
   `redirecting <app> -> <host>:<port> via '<proxy>'` and whether the relay
   reports a successful handshake.

Recovery: press **Stop**, or close the window. That's the whole procedure.

---

## 14. Documentation map

| File | Contents |
|---|---|
| `README.md` | What it is, honest status, build, layout |
| `docs/RESEARCH.md` | Domain brief: why redirection is hard and what's vendor-gated |
| `docs/ARCHITECTURE.md` | Layers, backend contract, threading, snapshot/decide, relay |
| `docs/BUILD.md` | Toolchain, presets, runtime flags, troubleshooting |
| `docs/ROADMAP.md` | Phase-by-phase state; what landed, what's honestly missing |
| `docs/PRIVACY-SECURITY.md` | Threat model, plaintext-credential wart, VPN secrets policy, ICMP leak note |
| `docs/GUI-DESIGN.md` | Design language, widget system, the `guix_*` shim boundary |
| `docs/SETUP-WINDIVERT.md` | Obtaining/verifying the SDK, enabling it, the safe test procedure |

---

## 15. One-paragraph summary

ProxiMight is a working, honestly-documented per-application proxifier for
Windows with a polished chain-link-themed GUI. Its engine, rule system, proxy
clients, chains, checker (with ping and MTR), kill-switch state machine, relay,
per-app attribution, VPN ingestion and tunnel control are all implemented and
covered by 13 passing test suites in both build configurations. It can **see and
block** real per-application connections today. The one thing standing between it
and being a real proxifier is confirming the WinDivert packet rewrite on a live
elevated run — everything that rewrite depends on is built and tested, but the
packets themselves have never been watched on the wire, which is why `caps.real`
is still `false` and the UI still tells the user it isn't redirecting real
traffic. Credentials remain plaintext at rest, and the code has never had an
independent review. Both are documented, neither is hidden.

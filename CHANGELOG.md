# Changelog

Format after [Keep a Changelog](https://keepachangelog.com/), versions after
[SemVer](https://semver.org/).

## [3.0.1] - 2026-12-31

### Added

- A second download that has the driver in it. Unpack and start, nothing to fetch. The
  small one without the driver stays, for PCs whose security software objects to it.
- The source of WinDivert 2.2.2 beside the downloads, as its licence asks.

### Fixed

- With *Only through proxies* and *Block IPv6 egress*, which is the default, programs
  could no longer reach their proxy for IPv6 addresses after about a minute. The kill
  switch also dropped the messages with which Windows finds its router. Nothing leaked.
- The protection for the moment when ProxiMight is killed was sometimes weaker in the
  window than in the tests: more than the one to three packets could go out direct.
- Times in the list of connections could jump back and forth by a second.

## [3.0.0] - 2026-12-30

3.0.0 is the first version that was run against real traffic, in an isolated lab.
Programs were proxied, sent direct and blocked as their rules say, and the kill switch
let nothing out but what it allows, judged by the packets on the wire. The
[results and their limits](docs/PRIVACY-SECURITY.md#what-was-tested) are written down.

### Added

- Real traffic without a special build. The program loads WinDivert 2.2.2 at run
  time when its two files are beside `proximight.exe`, and refuses any other
  version of them.
- `get-windivert.ps1`, in the download, fetches those files from the official
  release and checks them.
- Redirection of TCP over IPv4 and IPv6 through a proxy or a chain.
- HTTPS proxies. The certificate of the proxy is checked.
- Rules on host names match real traffic, for programs that use the DNS of
  Windows. When several names lead to one address, the strictest rule counts.
- Rules on the full path of a program, and drafts from programs dropped on the
  window.
- A result for every connection: went out direct, blocked, went through the
  proxy, failed, or leaked because you chose *Direct when a proxy fails*.
- A warning when an earlier rule leaves a later one nothing to match.
- Undo and redo for profile edits.
- Continuous integration on Windows and for the core on Linux, a packaging
  script, version information in the program, and Control Flow Guard, CET and
  high-entropy ASLR.

### Changed

- New interface.
- The kill switch blocks for as long as the engine runs, not only after the proxy
  has failed, and says "blocking" only while Windows confirms its filters. With
  *Block from the first moment* off it begins with the first proxy check.
- The kill switch and redirection work together.
- The kill switch has three choices: *Only through proxies*, *Direct when a proxy fails*
  and *Off*. The backup mode of 2.1 blocks the same as the first and is shown as that.
- A change of the kill switch mode applies at once, without a restart.
- *Block DNS lookups by other programs* works. In 2.1 it was on by default and did
  nothing. A profile from 2.1 keeps it on, so with *Only through proxies*
  other programs can no longer look up any name. New profiles have it off. The review
  before the first real start points it out, and the switch is on the Lockdown page.
- A pattern for addresses such as `10.*` no longer matches host names, and a pattern
  for names no longer matches addresses.
- A rule whose ports cannot be read applies to every port when it blocks or proxies,
  and to none when it is direct. Before, it applied to whatever could be made of it.
- A profile with something this version cannot hold, such as a chain of more than
  eight proxies, is not opened and not changed. Before, the rest was cut off.
- Opening a profile no longer rewrites the file. One in plain text is encrypted the
  next time you save.
- The log file stays under 5 MB, with one older file beside it.
- UDP that a rule sends to a proxy is refused. With *Direct when a proxy fails* it
  goes out direct and is marked as leaked.
- The program reads and writes paths as UTF-8 and supports long paths.

### Fixed

- The driver could not be opened.
- The kill switch also refused the connections that a rule sends to a proxy, let
  answers to a connection from outside get out, and left the PC open after a change of
  the proxies. It now checks every packet that leaves.
- The relay took 64 connections and dropped the rest, and a slow reader could stall
  others. It now takes 2048.
- Libraries are loaded from the Windows folder only. One that somebody puts beside
  `proximight.exe` under the name of one of Windows' is not run.
- Long user names and passwords for HTTP proxies were cut off.
- Stopping the relay hung forever on Linux and macOS.
- Any program on the PC could read the state of an OpenVPN tunnel or stop it. The
  control port now has a random password for each start, and ProxiMight checks who
  is behind the port. Tested against a stand-in, not yet a real OpenVPN.
- An `.ovpn` file could change how that control port works. Such files are not
  started any more, nor are files that include another one or that OpenVPN could not
  read. The message names the line.
- An `.ovpn` file with a quoted tag such as `"<ca>"` could open a hole in the kill
  switch for an address hidden in a certificate. Configs are now read exactly as
  OpenVPN reads them.
- Relative file names in an `.ovpn` file were looked up in the folder ProxiMight
  happened to run in, not beside the file.
- VPN clients did not start when a path had letters outside the system's code
  page, and a very long path was cut off instead of refused.
- A WireGuard tunnel that could not be removed was shown as down.

### Removed

- The WinDivert SDK as a build dependency, and with it `PMX_WINDIVERT_DIR` and
  the `third_party` folder.

### Known limits

- No outside party has audited it.
- The macOS files are a sketch that has never been compiled.
- The rest is in [docs/PRIVACY-SECURITY.md](docs/PRIVACY-SECURITY.md).

## [2.1.0] — 2026-09-01

Two of the longest-standing roadmap gaps: the kill switch now has real
enforcement behind it, and failover actually fails over.

### Added — real WFP kill-switch enforcement

`firewall_wfp.c` was a scaffold that returned NULL, so lockdown always fell
back to the stub that merely logged what it *would* block. It now installs a
genuine default-deny posture through the Windows Filtering Platform:

- a blanket BLOCK at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `_V6`,
- PERMIT for loopback (the relay lives there),
- PERMIT per allowlisted endpoint, resolved to addresses **before** the filters
  go in — once default-deny is live, DNS is blocked too, so a name looked up
  afterwards could never resolve,
- all installed inside one transaction, rolled back on any failure.

**The safety property that matters most:** the WFP engine handle is opened with
`FWPM_SESSION_FLAG_DYNAMIC`. Every object belongs to that session, so the rules
vanish the moment the process exits — cleanly, crashed, or killed. A kill
switch whose rules outlive the process that made them is not a safety feature,
it is a way to brick a machine; nothing is ever written persistently and there
is no "clean up last time's leftovers" path because there cannot be leftovers.

`block_ipv6` is honoured by never punching a v6 hole, so the blanket v6 block
stands. `block_dns_leak` deliberately installs **no** extra filter: under
default-deny, DNS to anything not allowlisted is already blocked, and a
higher-weight block on port 53 would also override the endpoint permits and
break a tunnel that deliberately runs on :53. That reasoning is in the source
rather than a silent no-op.

Enabled by default on Windows via `PMX_ENABLE_WFP` (fwpuclnt ships with the
SDK — unlike WinDivert there is nothing to supply and no licence question).

### Added — failover that fails over

- The health watcher now probes **every enabled proxy in rotation**, not just
  the primary. Knowing only that the primary is down tells you to block, not
  where else to go.
- `pmx_health_view` carries the resulting down-list into resolution.
  **REDUNDANCY** chains take the first alternative not marked down — that is
  the failover. **SEQUENTIAL** chains deliberately ignore health: their hops
  are the protection the user asked for, so skipping a sick one would
  under-proxy.
- If *every* alternative is rated down, the flow still routes through the first
  enabled one rather than failing: the checker can be stale, the connection
  attempt is better evidence, and it goes through a proxy either way. Health is
  a preference, never a reason to send traffic direct.
- `PMX_LOCKDOWN_FAIL_BACKUP` stops being a synonym for fail-closed. It reports
  `FAILING_OVER` while a healthy alternative exists and blocks when none does —
  and **keeps the firewall engaged in both cases**. The allowlist already
  contains every enabled proxy, so a backup is reachable without opening egress
  at all; dropping the filters to "allow" a failover would hand every other
  process a window to leak through.

### Verified

- 17/17 CTest suites in both Debug and Release; both presets clean under
  `PMX_WERROR=ON`. New `test_failover` covers redundancy routing around a dead
  alternative, sequential chains refusing to, the FAIL_BACKUP state machine,
  and that failing over never disengages the firewall.
- The WFP **refusal** path was exercised on the running app: unelevated,
  `FwpmEngineOpen` is denied, and lockdown logs "could not engage the firewall
  (insufficient privilege) — traffic is NOT being blocked" and reports
  `Failed open — leaking` rather than claiming protection.

### Fixed — from this pass's own adversarial review

A four-lens read of this diff found problems worth naming, all of them the
kind that only appear once the code is real:

- **No DNS carve-out.** Default-deny blocks port 53 for every process, so once
  the proxy hostname's resolver-cache entry expired the health probe's
  `getaddrinfo` would fail forever, lockdown could never accumulate the
  successes needed to restore, and the machine sat blocked with a healthy
  proxy. It now permits DNS to the system's own configured resolvers — a
  deliberate, narrow hole, without which the kill switch deadlocks itself.
- **Re-engage opened a gap.** Updating the allowlist closed the dynamic
  session first, deleting every filter, then spent seconds inside
  `getaddrinfo` rebuilding — fully unfiltered egress while the UI said
  "blocking". Worse, `pmx_lockdown_set_allowlist` discarded the result, so a
  failed rebuild left lockdown reporting a blocking state with zero filters
  installed. The replacement session is now built and committed before the old
  one is retired, and failures are reported.
- **A total blackout was reported as success.** If none of the allowlisted
  endpoints resolved, engage returned `PMX_OK` having cut the machine off
  completely. It now refuses.
- **Proxies were marked down on their first failed probe** — `calloc` left
  `healthy` false, so hysteresis never applied. New health slots start
  optimistic.
- **`FAILING_OVER` latched.** The trip branch only fires from `ARMED_HEALTHY`,
  so losing the last backup never became blocking. It is re-evaluated now.
- **Unprobed proxies counted as available backups**, letting `FAIL_BACKUP`
  claim a healthy alternative nobody had ever contacted.
- **Health verdicts survived a profile load**, applying one profile's ids to
  another profile's proxies.
- A GUID collision on the provider/sublayer was treated as success, which
  could have hung our filters off a foreign — possibly persistent — session,
  defeating the die-with-the-process guarantee. It now refuses.
- Caught before review: rotating the probe across N proxies divided the kill
  switch's trip time by N. The tick scales so the primary keeps its cadence.

### Still NOT verified

**No WFP filter has ever actually been installed.** That needs Administrator
and cuts the machine's egress, so it stays a you-drive-it test, exactly like
the WinDivert wire test. The README ledger says "written, unverified" for
kill-switch enforcement, not "real".

**A known conflict, documented rather than hidden:** `ALE_AUTH_CONNECT` sees
the ORIGINAL destination, but the WinDivert backend rewrites the destination
later, at the network layer. So with a redirecting backend the default-deny
filters would block a proxied app's connect before the rewrite happens. It
fails closed rather than leaking, and PROXY verdicts already fail closed today
(`caps.real` is false), so the conflict is latent — but the kill switch and a
working redirect cannot both be on until it is resolved, probably with an
`ALE_APP_ID` permit for redirected processes.

## [2.0.2] — 2026-08-31

A packaging release. The engine is unchanged; the shipped binary now matches
what the release notes have always claimed it was.

### Fixed — the release binary was not what it said it was

Checking the imports before cutting a release showed the packaged exe
contradicted `release-package-README.txt` on both counts:

- It needed the **Visual C++ redistributable** (`VCRUNTIME140.dll` plus the
  `api-ms-win-crt-*` UCRT set), while the notes promised "one file, no
  dependencies, no VC++ redistributable".
- It linked **`WinDivert.dll`**, because the release preset had been
  configured on a machine where the SDK happened to be present. That binary
  would not start without a driver DLL beside it, and shipping it would mean
  redistributing an LGPLv3/GPLv3 kernel driver this project explicitly
  refuses to bundle.

### Added

- **`PMX_STATIC_RUNTIME`** CMake option (OFF by default) to link the MSVC
  runtime statically for packaging, leaving dev builds alone.
- **A `windows-package` preset** that sets it and points `PMX_WINDIVERT_DIR`
  at a nonexistent path, so the shipped build is simulated-backend-only *by
  construction* rather than by accident of the build machine. Verified with
  `dumpbin /DEPENDENTS`: Windows system DLLs only.

### Changed

- The README hero animation was recaptured on the redesigned interface; the
  fourteen stills were regenerated for 2.0.1 but the GIF was not.
- Removed the stale `docs/release-package-README.txt` (still describing
  v0.2.0-alpha) in favour of the current root copy.
- `CMakeLists.txt` carries the real project version, which had been left at
  0.2.0 while `PMX_VERSION_STRING` moved on.

## [2.0.1] — 2026-08-31

The interface redesign finished against the original reference rather than an
approximation of it.

### Changed — the interface now matches the reference design

The first pass took the reference's palette but rebuilt the layout by eye. This
one ports the actual design:

- **The brand mark is the real one** — two overlapping *horizontal* links with a
  bar through the joint, sitting in a rounded accent badge with a soft glow,
  over a letter-spaced version line. The window and tray icon rasterizer draws
  the same geometry, so all three stay in step.
- **A proper type scale.** imgui 1.92 sizes fonts dynamically, so the UI now
  uses 10–16px deliberately instead of one 16px face, with a **real monospace**
  (Consolas / SF Mono / DejaVu Sans Mono) for the columns that are meant to
  align: times, hosts, ports and the log.
- **Sidebar** — live count badges per section, a tighter 34px row, the 2px
  accent capsule on the active item, and the two status pills sharing one row.
- **Top bar** — the panel title over a live status line (flows, proxied,
  profile) with a throughput chip beside the Save button.
- **Stat cards** — uppercase tracked labels, a delta chip with a directional
  arrow, a large tabular figure, a caption, and a bottom-right sparkline; the
  first card carries the accent border and a corner bloom.
- **Verdict chips** are bordered rounded-rects with a dot, and Proxy carries the
  soft halo the reference gives it.
- **The dashboard gained the live connections table and a system log strip**,
  the latter parsing the engine's own `[subsystem]` prefixes into a coloured
  column and stamping each line with a wall clock.

### Fixed

- Letter-spaced text was drawn one **byte** at a time, so any multi-byte
  character (the design's `·`) rendered as two missing-glyph boxes. The
  tracking routine is UTF-8 aware now.
- The dashboard's newest-first table was being auto-scrolled to the bottom,
  parking the view on the oldest rows.
- The log strip's last line was clipped: its height reservation ignored the
  `ItemSpacing` imgui inserts after every item — the same accounting mistake
  that once clipped the sidebar's bottom pill.

## [0.3.0-alpha] — 2026-08-30

A quality-of-life pass plus a visual redesign, verified the way this project
verifies things: 16/16 test suites in both presets, `PMX_WERROR=ON` clean in
both, and every user-visible feature exercised against the running binary —
panels screenshotted, the tray driven by real window messages, persistence
round-tripped through actual restarts. Still `-alpha` for the same one reason
as ever: redirection remains unproven on the wire.

### Added — quality of life

- **System tray.** A chain-link tray icon with Show / Start–Stop / Quit, a
  tooltip that mirrors the engine state, and an optional
  *minimize-to-tray* mode (Settings → General, off by default). While hidden
  the app keeps pumping the engine at ~25 Hz but builds no frames. The icon
  survives an Explorer restart, and if it cannot be installed the minimize
  behaviour stays normal rather than stranding the window. The window title
  now says when it is proxifying, so the taskbar tells the truth at a glance.
- **The UI remembers itself.** Theme, last panel, window size/position/
  maximized state, log auto-scroll and the tray preference persist in a plain
  `ui.json` beside the profile — deliberately *not* in the sealed profile,
  because a machine-local convenience must survive a profile swap and load
  even when the profile cannot. A saved position is validated against the
  connected monitors before it is applied, so a window last seen on an
  unplugged display comes back reachable. Garbage in the file degrades to
  defaults, never a crash (`test_uistate`, 43 checks).
- **Connections panel grew up.** Wall-clock Time column, live substring
  filter across app/host/via/rule/port, a verdict dropdown, an "n of m"
  count, **Copy** (clipboard, CSV) and **Export CSV** — both operating on
  exactly the filtered rows. Exports are RFC 4180-escaped so a hostile
  process name cannot smuggle columns into the file (`test_export`). The
  `--dump-events=<path>` flag writes the same CSV on exit for scripting.
- **A rule tester.** Type an application/host/port into Rules → *Test a
  connection* and see the verdict, deciding rule and route — resolved by the
  very `pmx_resolve_with_profile` path the engine uses, not a lookalike. It
  also says when a Proxy verdict would fail closed because its chain cannot
  be fully resolved.
- **Duplicate buttons** for proxies, rules and chains. A duplicated rule is
  inserted directly after the original where first-match-wins makes it a
  behavioural no-op until edited; ids stay unique across save/load
  (covered in `test_profile_json`).
- **Keyboard shortcuts.** `Ctrl+S` save, `Ctrl+1`…`9` sections, `Ctrl+P`
  start/stop, `Ctrl+Q` quit — listed in Settings, quiet while a text field
  has focus.
- **Start on launch** (Settings → General) — the profile can ask for the
  engine immediately, equivalent to `--autostart`. Off by default and off
  for every pre-existing profile.
- **Open data folder** button in Settings — the profile, `ui.json`, logs
  and exports in one Explorer window.

### Changed — the shiny pass

The GUI was redesigned against a Magic Patterns reference ("ink + cyan"):
near-black blue-charcoal under a subtle vertical gradient, translucent
glass cards with hairline borders and a 1px top highlight, a `#22d3ee`
cyan accent with soft glows on the primary button, active nav item and
brand mark, bordered status pills whose live dot breathes with an
expanding pulse ring while the engine runs, animated hover transitions
everywhere (exponential smoothing, frame-rate independent), gliding
toggle knobs, and dashboard stat tiles with real per-second sparklines
fed by the engine's counters. The light theme keeps solid cards and pulls
the same cyan down to `#0891b2` for contrast. Sticky table headers went
near-opaque so scrolled rows no longer ghost through them.

### Fixed

- Configure was broken under CMake 4 (the VS-bundled CMake updated):
  cJSON 1.7.18's ancient `cmake_minimum_required` is now accepted via
  `CMAKE_POLICY_VERSION_MINIMUM` in the base preset.
- The sidebar's bottom control block reserved too little height for the
  taller status pills and clipped the lockdown pill behind a scrollbar.

### Fixed — from this pass's own adversarial review

A read-only multi-agent review of this very diff (four lenses, findings
refuted by independent verifiers) caught the following before it shipped:

- **The rule tester promised unconditional fail-closed** on an unresolvable
  chain — but with lockdown set to *Fail open (leaky)* the engine really
  does let that connection out DIRECT. The tester now states which of the
  two happens under the current lockdown mode instead of giving a false
  assurance in exactly the configuration that leaks.
- **The tray's "Start proxifying" swallowed start failures.** The GUI button
  says "Failed to start."; the tray path ignored the status — likely with
  the window hidden, leaving the user believing they were proxified while
  everything flowed direct. It now logs, reports, and brings the window
  back so the failure is seen.
- **CSV exports neutralize spreadsheet formula injection**: a field starting
  with `=`, `+`, `-`, `@` or a tab (an app really can be named
  `=WEBSERVICE(…).exe`) is prefixed with an apostrophe so Excel/LibreOffice
  display it as text rather than evaluating it. Tested.
- **`guix_open_folder` on POSIX no longer goes through `system()`** — the
  quoted-into-`sh` path was a command-injection primitive (never compiled
  on Windows, but an exported API is a promise). It fork+execs the opener
  with the directory as a plain argv element.
- Several new tests were themselves found wanting — a vacuous
  legacy-profile autostart assertion, a duplicate-rule check that an
  insert-vs-overwrite bug would have passed, missing bare-CR and
  epoch-clamp coverage — and were strengthened to actually discriminate.

## [0.2.0-alpha] — 2026-07-25

A whole-project validation pass: both presets built and tested, the GUI inspected
by screenshot, and a multi-agent read-only audit whose high-severity findings were
each re-verified by hand against the source before anything was changed.

Minor rather than patch because behaviour changed in ways a user can observe (UDP
now fails closed, NAT entries expire on idle rather than age, deleting a proxy
leaves a sequential chain broken-but-visible instead of silently shorter) and the
public surface grew (`pmx_engine_status.backend_can_block`, `gui_button_width`,
`guix_set_window_icon`, `guix_set_titlebar_theme`). Still `-alpha`: redirection
remains unproven on the wire, which is the only thing that lifts the suffix.

### Fixed — proxy-bypass paths in the redirect layer

All three would have sent traffic **direct** while the UI or log claimed it was
being proxied. None had ever run on the wire (`caps.real` is still `false`), so
none of them shipped as a live leak — but each was reachable the moment it did.

- **A live flow lost its NAT mapping after 120 s.** Expiry was measured from the
  CONNECT and nothing refreshed it, so every proxied connection outlasting the
  TTL — a long download, SSH, a websocket — stopped being rewritten mid-stream
  and its next segment left for the real destination from the real source IP.
  That is precisely the bypass the table's no-evict-a-live-entry policy exists to
  prevent, arrived at through the clock instead of through eviction. Expiry now
  tracks **inactivity**, and a lookup counts as activity. Regression test added,
  and confirmed to fail against the old behaviour.
- **UDP with a `Proxy` verdict was allowed out unproxied.** The socket layer
  accepts UDP and registered it with the relay and NAT table, but the network
  filter begins `"tcp and"`, so no datagram was ever diverted — DNS and QUIC left
  in the clear while the log said `redirecting`. UDP now fails closed like IPv6,
  with the reason named in the warning.
- **ProxiMight could proxify itself.** Nothing compared the connecting PID to our
  own, so an ordinary "any application → proxy" rule matched the relay's own
  connection to the upstream proxy, registered it, and the network layer rewrote
  it back into the relay. The capture filter already prevented recapturing
  packets we *inject*; this covers the ones we *originate*.
- **The outbound rewrite matched on source port alone.** Ephemeral ports get
  recycled, so a new connection elsewhere could inherit a still-live entry and be
  dragged into the relay and handed the previous flow's destination. The packet's
  destination must now match the one recorded.

### Fixed — the kill switch could watch nothing and call it healthy

- **The health watcher went silent when its proxy disappeared.** The proxy to
  probe was chosen once, at Start, and never re-derived. Delete or disable it
  while running and `pmx_profile_find_proxy` returned NULL, so no probe was
  submitted, `pmx_lockdown_on_health` was never called, and lockdown sat on its
  last verdict — normally "Armed — healthy" — indefinitely, reporting protection
  for a proxy that no longer existed. It now re-derives each tick and, when there
  is no enabled proxy left, reports the path **down**: a kill switch with nothing
  to watch has failed and must trip.
- **The VPN allowlist was equally frozen.** Same single call site, so a tunnel
  enabled after Start never reached the allowlist — and arming lockdown then
  blocked the very handshake the allowlist exists to protect. Rebuilt on the same
  tick, and only pushed to the firewall when it actually changed, so real WFP
  filters are not re-created every few seconds.
- **The background watcher inherited the opt-in egress probe.** Both checkers
  were handed the same options, so switching on the egress-IP check — documented
  as a deliberate, one-off leak for a manual test — silently became an HTTP GET
  to a third-party IP-echo service every health interval: roughly 900 requests an
  hour at the 4 s default. The watcher now gets reachability and the proxy
  handshake only; egress and ICMP ping are stripped.

### Fixed — deleting a proxy silently shortened a chain

A sequential chain's hops are a path, so their count and order *are* the
protection requested. Deleting a proxy compacted it out of every chain, quietly
turning a 3-hop chain into a 2-hop one and routing traffic through less
protection than asked for — the under-proxying the project refuses everywhere
else. Sequential chains now keep the reference dangling, exactly as a rule
pointing at a deleted proxy already did: the resolver is all-or-nothing on an
unresolvable hop so the flow fails closed, and the editor already rendered such a
hop as "(missing proxy)" with a Remove button, so it is visible and fixable.
Redundancy chains are an unordered *set*, so those still compact. Regression test
added.

### Fixed — build integrity

- **The build was not reproducible.** `cimgui` — which carries Dear ImGui as a
  submodule — was fetched from `master`, so a clean configure on a different day
  got a different imgui and an upstream push could break the build with no local
  change. Pinned to an exact commit (imgui 1.92.8). glfw and cJSON were already
  pinned.
- **`PMX_WERROR=ON` could not build**, despite being the documented way to
  tighten warnings: it failed 16 translation units. Third-party headers now come
  in as `SYSTEM` so their warnings are not attributed to us, and two genuine
  defects of our own are fixed — `pmx_socks.c` called `sscanf` with no
  `<stdio.h>` and `test_netpath.c` called `pmx_sleep_ms` with no `pmx_net.h`.
  Both were implicit declarations: a constraint violation since C99 that MSVC
  only warns about, and in `sscanf`'s case undefined behaviour. clang and gcc
  reject them outright, so `pmx_socks.c` — a *portable-core* file — would not
  have compiled on the macOS path. The whole tree now builds warning-free with
  `/WX`.

### Fixed — GUI

- **Numeric and text inputs collapsed inside multi-column form tables.** Cards
  are auto-resizing children, which makes a table default to fit-to-content
  sizing, and these widgets ask for width `-1` ("fill the column") — which has
  nothing to resolve against. Lockdown rendered "Failures to trip" with a
  zero-width box and clipped the health interval mid-digit; Settings did the same
  to the probe port and host. The affected tables now declare stretch columns.
- **"Save profile" rendered off the right edge** of every panel: the available
  width was measured before the heading was drawn and then used to pad after it,
  overshooting by exactly the heading's width. Right-alignment now measures from
  the real cursor position and takes the button's width from the widget itself.
- The window, taskbar and Alt-Tab now carry the interlocked chain-link mark,
  rasterized from the same geometry the UI draws; `proximight.exe` carries it in
  Explorer via an ICON resource.
- The native title bar follows the theme instead of leaving a light Windows
  caption on top of a dark UI.

### Changed — claims corrected to match the code

No behaviour change; these were places the project promised more than it does.

- README and ROADMAP said the WinDivert backend "does not proxy or block yet".
  **Blocking has worked since Phase 1b**; proxying is the unproven half.
- README, `pmx_chain.h`, `pmx_lockdown.h` and the Lockdown panel described
  **redundancy-chain failover and "fail to backup"** as working. Neither is
  built: a redundancy chain takes hop 0 without consulting health, and
  `FAIL_BACKUP` engages the firewall exactly like `FAIL_CLOSED` while labelling
  the state "Failing over". Both are *safe* — they block rather than leak — but
  they do not deliver continuity, and the mode's UI text now says so plainly.
- README listed **HTTPS** among working proxy types; it returns `UNSUPPORTED`.
- The dashboard banner and the Settings backend card described the WinDivert
  backend as a **simulation showing demo traffic**, keyed off `caps.real`. But
  `caps.real` tracks whether *proxying* has been proven on the wire, and that
  backend sees and blocks real connections for real — so the warning understated
  what was happening on the user's machine. `pmx_engine_status` now carries
  `backend_can_block` so the two can be told apart, and each case gets its own
  wording.
- `pmx.h` claimed to "pull in the whole engine" while omitting `pmx_socks.h` and
  `pmx_http_connect.h`.
- `SECURITY.md` pointed at GitHub private vulnerability reporting with no
  fallback for when it is not switched on.
- The blanket "every fix has a regression test" is now accurate about what the
  unit suite can and cannot reach.

### Known limitations unchanged

Redirection is still unproven on the wire, lockdown still uses the stub firewall,
there is still no external audit, and macOS is still uncompiled scaffolding. One
thing the audit sharpened: the socket layer's byte order is only *self*-consistent
with the packet layer, which reading cannot distinguish from *both* being wrong.
If a wire test ever logs `redirecting` while `n_redirected` stays at 0, that is
the first thing to check — there is now a DEBUG line for exactly this case.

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

Two adversarial review passes, the second auditing the first's diff. Most of the
fixes below carry a regression test; the ones that live inside the WinDivert
backend or the GUI do not, because neither is reachable from the unit suite —
`docs/PRIVACY-SECURITY.md` says which is which rather than implying uniform
coverage.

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

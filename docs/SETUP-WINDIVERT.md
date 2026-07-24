# Enabling real per-app monitoring (WinDivert)

ProxiMight can watch **real outbound connections with the owning application**
on Windows. That needs the **WinDivert** driver, which ProxiMight deliberately
**does not bundle**.

## Why we don't ship it

WinDivert is a kernel driver. Bundling someone else's signed driver inside a
network tool breaks your ability to verify the trust chain yourself — you should
download it from the upstream project, check it, and install it knowingly. It
also carries its own license (**LGPLv3 / GPLv3 dual**), which has redistribution
consequences for anyone shipping a ProxiMight binary. Get your own copy.

## 1. Download

Upstream project: **https://github.com/basil00/WinDivert** (releases), mirrored
at `https://reqrypt.org/windivert.html`. Grab the **WinDivert 2.2.x x64** zip.

## 2. Verify it

- Compare the archive's SHA-256 against the value published on the release page.
- After extracting, confirm the binaries are **digitally signed**:

```bash
Get-AuthenticodeSignature .\WinDivert.dll, .\WinDivert64.sys | Format-List Status, SignerCertificate
```

`Status` must be `Valid`. If it isn't, stop — do not load it.

## 3. Put it where CMake looks

Extract so the tree looks roughly like this (CMake also accepts `include/`,
`lib/`, `lib/x64/` layouts):

```
ProxiMight/
  third_party/
    windivert/
      windivert.h
      WinDivert.lib
      WinDivert.dll
      WinDivert64.sys
```

Prefer a different location? Point CMake at it instead:

```bash
cmake --preset windows-debug -DPMX_WINDIVERT_DIR="C:/path/to/WinDivert-2.2.2-A/x64"
```

## 4. Re-run the build

```bash
tools/build.ps1 -Clean
```

You should see in the configure output:

```
WinDivert SDK found -> real per-app monitoring enabled
  staged WinDivert.dll next to the executable
```

If you instead see *"WinDivert SDK not found"*, the headers/lib weren't where
CMake looked — check step 3.

## 5. Run it as Administrator

The driver only loads with elevation:

```bash
Start-Process .\build\windows-debug\bin\proximight.exe -Verb RunAs
```

Then in **Settings → Redirection backend**, switch to the platform backend and
press **Start**. The **Connections** panel will fill with real applications and
the destinations they're reaching, each classified by your rules.

## What this does — and does not — do

- ✅ **Real per-application monitoring.** The socket layer hands us the owning
  PID directly, so attribution is exact and every connection is evaluated
  against your rules.
- ✅ **Real blocking.** A `Block` rule drops the connect; the app sees it fail.
- 🔶 **Proxy redirection is implemented but unproven on the wire.** The rewrite
  (NAT the flow to the local relay and back) is written and compiles, and its
  moving parts are unit tested — but nobody has yet confirmed Windows accepts
  the rewritten packets on a live machine. Treat this run as the experiment.
- ❌ **Multi-hop chains and IPv6 are refused, not approximated.** A chain is
  never quietly proxied through only its first hop.

## Trying enforcement without breaking your machine

Enforcement gates **real, system-wide** traffic. Two safety facts first: closing
ProxiMight (or the process dying) tears down the WinDivert handles and traffic
returns to normal immediately, and `Stop` does the same. So the blast radius is
bounded — but set yourself up so a mistake is boring:

1. **Scope a rule to one throwaway app**, e.g. `curl.exe`, and leave the default
   rule on `Direct`. Do *not* start with a rule matching your browser.
2. **Disable or point the seeded "Browsers via Tor" rule somewhere real** — it
   is a `Proxy` rule, and with no working proxy it fails closed, which would
   block those apps.
3. Have a **real, reachable proxy** configured, and confirm it green in the
   Proxy checker first.
4. Launch elevated and watch the log:

```bash
Start-Process .\build\windows-debug\bin\proximight.exe -Verb RunAs -ArgumentList "--backend=platform","--panel=connections"
```

5. Press **Start**, then exercise only your test app. The log will show
   `redirecting <app> -> <host>:<port> via '<proxy>'` and the relay will report
   whether the proxy handshake succeeded.

If anything looks wrong, press **Stop** or close the window — that is the whole
recovery procedure.

## Uninstalling

Stop ProxiMight, delete the staged `WinDivert.dll` / `WinDivert64.sys` next to
the executable and the files under `third_party/windivert`, then re-run CMake.
The build reverts to the stub backend. If the driver service was installed, it
can be removed with `sc.exe delete WinDivert` from an elevated prompt.

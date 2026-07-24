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

## What this does — and does not — do yet

- ✅ **Real per-application connection monitoring.** WinDivert's socket layer
  hands us the owning PID directly, so attribution is exact (no TCP-table
  guessing), and every connection is evaluated against your rules.
- ❌ **It does not proxy or block anything yet.** The handle runs in *sniff*
  mode. The UI keeps showing the "not redirecting real traffic" banner, and the
  log records what each connection *would* have done ("would be Proxy via …").

Enforcement (block + proxy redirect) is the next step and needs two things: a
synchronous decision path from the backend thread, and a local relay that the
network layer NATs matched connections into. Both are described at the top of
`src/backend/windows/backend_windivert.c` and in `docs/ROADMAP.md`.

## Uninstalling

Stop ProxiMight, delete the staged `WinDivert.dll` / `WinDivert64.sys` next to
the executable and the files under `third_party/windivert`, then re-run CMake.
The build reverts to the stub backend. If the driver service was installed, it
can be removed with `sc.exe delete WinDivert` from an elevated prompt.

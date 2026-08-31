# ProxiMight v2.0.2

A packaging release on top of the v2.0.x interface work. The engine is
unchanged; what changed is that the shipped binary now actually matches what
the release notes have always claimed it was.

## The headline: the package is finally self-contained

`release-package-README.txt` has said "one file, no dependencies, no VC++
redistributable" since v0.2.0-alpha. Checking the binary's imports before
cutting this release showed **both halves of that were false**:

- It imported `VCRUNTIME140.dll`, `VCRUNTIME140_1.dll` and the whole
  `api-ms-win-crt-*` UCRT set — i.e. it needed the Visual C++ redistributable.
- It imported **`WinDivert.dll`**, because the release preset happened to be
  configured on a machine where the SDK was present. That is worse than a
  broken promise: the binary would not start without a driver DLL beside it,
  and shipping it would mean redistributing an LGPLv3/GPLv3 **kernel driver**
  that this project deliberately refuses to bundle.

Both are fixed by a dedicated packaging configuration rather than by editing
the prose:

- **`PMX_STATIC_RUNTIME`** (new CMake option, OFF by default) links the MSVC
  runtime statically. Dev builds are untouched — `/MT` only slows incremental
  linking there.
- **A `windows-package` preset** that sets it, and deliberately points
  `PMX_WINDIVERT_DIR` at a path that does not exist, so the shipped build is
  simulated-backend-only **by construction** rather than by whoever happened to
  run it. The configure log line `WinDivert SDK not found -> using the stub
  backend` is now part of the expected packaging output.

Verified with `dumpbin /DEPENDENTS`: the shipped `proximight.exe` imports
Windows system DLLs only — no `VCRUNTIME`, no `api-ms-win-crt-*`, no
`WinDivert`. 2.9 MB, one file.

## Also in this release

- The stale `docs/release-package-README.txt` (still describing v0.2.0-alpha)
  was removed; the root `release-package-README.txt` is the single current copy.
- The README hero animation was recaptured on the redesigned interface — the
  fourteen stills had been regenerated for v2.0.1 but the GIF had not, so the
  most prominent image on the page still showed the previous look.
- `CMakeLists.txt` now carries the real project version (it had been left at
  0.2.0 while `PMX_VERSION_STRING` moved on).

## Unchanged, and still true

Per-application traffic **redirection has never been observed on the wire**.
`caps.real` is still `false`, a `Proxy` verdict still **fails closed** rather
than leaking out unproxied, lockdown enforcement is still the stub firewall
that logs what it *would* block, and there has been **no external security
review**. The version number is a release label, not a capability claim.

This build ships the **simulated backend only**. It exercises the complete
rule, chain and lockdown pipeline against generated traffic so the whole
interface is usable with no driver installed — but it does not see, redirect
or block any real connection. Enabling the real backend is a compile-time
decision; see `docs/SETUP-WINDIVERT.md`.

## Verification

- 16/16 CTest suites pass in both Debug and Release.
- Both presets build clean under `PMX_WERROR=ON`.
- The packaged binary was launched from the zip's own layout and confirmed to
  start, seed and seal a profile, run the engine, and render every panel.

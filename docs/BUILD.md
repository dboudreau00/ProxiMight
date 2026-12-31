# Building ProxiMight

## You need

- Windows 10 or 11 x64 and **Visual Studio 2022 or later** with the workload
  *Desktop development with C++*. That includes the compiler, the Windows SDK,
  CMake and Ninja. Nothing has to be on `PATH`.
- Git, and internet for the first configure. CMake downloads GLFW, Dear ImGui
  (through cimgui) and cJSON, each pinned to a commit in
  [`cmake/dependencies.cmake`](../cmake/dependencies.cmake).

The WinDivert driver is not needed to build. The program looks for it when it
runs: [SETUP-WINDIVERT.md](SETUP-WINDIVERT.md).

## Build, test, run

In PowerShell, from a short path such as `C:\src\ProxiMight`:

```powershell
tools/build.ps1
tools/test.ps1
tools/run.ps1
```

Each takes `-Preset`. `build.ps1 -Clean` deletes the build output but keeps the
downloaded sources, `-CleanAll` deletes both. `run.ps1` passes other arguments on
to the program. If PowerShell refuses to run scripts, start them with
`powershell -ExecutionPolicy Bypass -File tools/build.ps1`.

| Preset | What it is |
|---|---|
| `windows-debug` | Default. Debug build with a console window. |
| `windows-werror` | The same with warnings as errors. CI builds this one. |
| `windows-release` | Optimised, no console. Needs the Visual C++ runtime. |
| `windows-package` | What is shipped: optimised, C runtime linked in, warnings as errors. |
| `linux-core` | Engine and tests without the interface. |
| `macos-debug`, `macos-release` | A sketch. Never compiled, expect errors. |

The program is `build/<preset>/bin/proximight.exe`.

In a *Developer PowerShell for VS* the presets work directly:

```powershell
cmake --preset windows-debug
cmake --build --preset windows-debug
ctest --preset windows-debug
```

On Linux you need CMake 3.24 or later, Ninja and a C and C++ compiler. There is
no interception on Linux; this build exists to keep the core portable.

```bash
cmake --preset linux-core && cmake --build --preset linux-core && ctest --preset linux-core
```

## Tests

The tests need no driver, no Administrator and no internet. Their connections stay on
loopback; the only thing that can leave the PC is a DNS question for a name ending in
`.invalid`, which exists nowhere. A test that cannot run on a machine, for example because it does not answer
ICMP, shows as *Skipped*. Interception and the kill switch are checked in virtual
machines: [`tests/live`](../tests/live/README.md).

Before a pull request, build `windows-werror` and run its tests.

## CMake options

| Option | Default | |
|---|---|---|
| `PMX_BUILD_GUI` | ON | Build the desktop program. OFF gives engine and tests. |
| `PMX_STATIC_RUNTIME` | OFF | Link the C runtime in. |
| `PMX_WERROR` | OFF | Warnings are errors. |
| `PMX_HARDEN` | ON | Optimised MSVC builds: Control Flow Guard, CET, high-entropy ASLR, no timestamps. `/Qspectre` too when Visual Studio has the Spectre-mitigated libraries. |
| `PMX_ENABLE_WFP` | ON | The Windows kill switch. |

The version is written once, in `project()` in the top `CMakeLists.txt`. CMake
puts it into `pmx_version.h`, the version block and the manifest, and
`test_version` reads it back out of the finished program.

## Command line

| | |
|---|---|
| `--panel=<name>` | Open a page: `dashboard`, `proxies`, `rules`, `chains`, `vpn`, `connections`, `checker`, `lockdown`, `settings` |
| `--autostart` | Start at once |
| `--backend=platform` | Real traffic: needs the driver files and Administrator |
| `--backend=simulation` | Simulation |
| `--test-conn=<app>,<host>,<port>` | Fill in the rule tester |
| `--dump-events=<file>` | Write the connection log as CSV on exit |
| `--import-vpn=<file>` | Import an `.ovpn` or WireGuard `.conf` |
| `--trace=<host>` | Start a network path scan |
| `--add-app=<file>` | Open the new-rule dialog for a program or shortcut |
| `--theme=dark`, `--theme=light` | Colors for this run |
| `--size=<w>x<h>`, `--scale=<n>` | Window size in logical pixels, display scale |
| `--shot=<file.bmp>` | Save a picture of the window after two seconds and quit |
| `--log=<level>` | `trace`, `debug`, `info`, `warn`, `error`, `off` |

## Files it writes

In `%APPDATA%\ProxiMight`:

| | |
|---|---|
| `profile.pmxprofile` | Proxies, rules and settings, encrypted for your Windows account |
| `profile.pmxprofile.unsaved` | Changes that were not saved when Windows shut down, encrypted too. The next start offers them. |
| `ui.json` | Window, theme and the like, nothing sensitive |
| `proximight.lock` | Hidden, only while the program runs: keeps a second copy from starting |
| `logs\proximight.log`, `logs\proximight.log.old` | The log and the one before it |

## When it fails

- **`Filename longer than 260 characters`**: the folder is too deep. The
  dependency download adds about 130 characters. Clone to `C:\src\ProxiMight`.
- **The first configure cannot download**: it needs GitHub over HTTPS.
- **`Visual Studio has no C++ tools`**: add the workload in the Visual Studio
  Installer.
- **No window**: read `%APPDATA%\ProxiMight\logs\proximight.log`. The program
  needs OpenGL 3.

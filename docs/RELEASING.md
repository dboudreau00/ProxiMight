# Releasing

## Rules

- **WinDivert is in one download only**, the one whose name says so. Its files are the
  official ones, unchanged: a changed driver loses its signature. Its licence text goes
  with it, and its source is attached to the same release. Never commit its files.
- **Claim only what was seen.** "Works" in the README, the changelog or the
  release text means: observed in the [live lab](../tests/live/README.md) with a
  negative control. Anything else is described as untested.

## Before

1. Set the version in `project()` in `CMakeLists.txt`. Nothing else holds it.
2. Write the `CHANGELOG.md` entry. `test_version` fails when the newest entry has
   another version. Replace "unreleased" with the date.
3. Fill in or remove every `TODO(live)`:

   ```powershell
   git grep -n "TODO(live)"
   ```
4. Run the live scenarios against the exact program that will be shipped.
5. Check that [PRIVACY-SECURITY.md](PRIVACY-SECURITY.md) and the README describe
   the same program.
6. Commit, open the pull request, wait for CI, merge.

## Build the files

From a clean checkout of `main`, in any folder:

```powershell
tools/package.ps1
```

It builds `windows-package` from clean and runs the tests. It stops when a
`TODO(live)` is left, when the program needs a DLL that is not part of Windows or
lacks a mitigation, and when any file it wrote, also inside the zips, contains the
account name, the computer name, a `\Users\` path or the path of the checkout.

A PDB holds the full path of everything it was built from, the linker's temporary
files included. So the script maps a free drive letter (`P:` as a rule) to the
checkout for the time of the build and keeps temporary files below it. If it is
killed halfway, `subst P: /D` releases the letter.

It writes to `dist/`:

- `ProxiMight-<version>-windows-x64-with-driver.zip`
- `ProxiMight-<version>-windows-x64.zip`
- `ProxiMight-<version>-windows-x64-symbols.zip`
- `WinDivert-2.2.2-source.zip`
- `SHA256SUMS.txt`

The same commit, drive letter and tools give the same `proximight.exe`. The zip itself
can differ between Windows PowerShell and PowerShell 7, which compress
differently.

Unpack both zips on a Windows that has no Visual Studio, start the program from each, and
start real traffic from the one with the driver.

## Publish

```powershell
git tag -a v<version> -m "ProxiMight <version>"
git push origin v<version>
```

Create the GitHub release from the tag, use the changelog entry as its text, and
attach all the files. The program is not code-signed, so say in the release
text that SmartScreen can warn.

## After

- Download the zip from the release page and compare it with `SHA256SUMS.txt`.
- Private vulnerability reporting must be on (Settings, Security), or
  [SECURITY.md](../SECURITY.md) points nowhere.

# Roadmap

What works is in the [README](../README.md) and the
[changelog](../CHANGELOG.md), what does not is in
[PRIVACY-SECURITY.md](PRIVACY-SECURITY.md). This page is about what comes next,
most useful first. Nothing here has a date.

## Next

- **Test the VPN control against a real OpenVPN and WireGuard.** The OpenVPN part
  has only been run against a stand-in.
- **Code signing** for `proximight.exe`.
- **UDP through SOCKS5 proxies.** Today a rule that sends UDP to a proxy refuses it.
- **Test on more systems:** Windows 10, memory integrity on, other security
  software, Wi-Fi and VPN adapters.
- **Fuzzing** of the parsers that read data from proxies, DNS and imported files.
- **An outside security review.**

## Later

- Interception as a Windows service, so that rules hold before anyone signs in and
  the interface needs no Administrator rights.
- Import of Proxifier profiles.
- A profile password, in addition to the encryption tied to the Windows account.
- Windows on ARM, which needs another driver build.

## macOS

The files in `src/backend/macos` are a sketch and have never been compiled. A real
version needs a network extension, which Apple has to approve. Nobody is working
on it.

## Not planned

- Shipping WinDivert, Tor or a VPN client. Users get those from their source.
- A driver of our own.
- Being a VPN. ProxiMight adds no encryption.

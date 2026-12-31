# Security policy

## Supported versions

Only the latest release gets fixes.

## What counts

ProxiMight promises that a connection goes where your rules say or not at all.
The worst bugs are the ones where it claims a protection it does not give:

- Traffic that goes direct although a rule said *Proxy* or *Block*.
- The kill switch showing "blocking" while something gets out.
- Credentials in a log, an error message or an unencrypted file.
- An imported VPN file, a proxy's answer or a DNS answer that changes where
  traffic goes or corrupts memory.
- A way for another user of the PC to run code through ProxiMight's
  Administrator rights.

Limits that are already known are in
[docs/PRIVACY-SECURITY.md](docs/PRIVACY-SECURITY.md).

## Reporting

Use **Security, Report a vulnerability** on the GitHub page of this repository.
Please do not open a public issue for a leak before it is fixed. If that button is
missing, open an issue that only asks for a private channel.

Helpful, most useful first:

1. The rule, setting or file that triggers it.
2. What happened, and what the program showed.
3. The version, the Windows version, the driver file version, and whether the kill
   switch was on.

This is a personal project. There is no bounty and no promised response time.

## Third-party parts

The download with the driver has the official files of WinDivert 2.2.2, unchanged.
For the other one `get-windivert.ps1` fetches them. Both ways check them against fixed
hashes, and so does ProxiMight before it loads them. Report problems in WinDivert to
[its project](https://github.com/basil00/WinDivert). VPN clients are not included.

# Privacy & security notes

ProxiMight handles proxy credentials and steers network traffic, so its threat
model matters. This is an **unaudited pre-alpha** — read this before trusting it
with anything real.

## What ProxiMight is and isn't

- **It is** a router of connections to proxies you configure. Your privacy is
  exactly the privacy those proxies provide.
- **It is not a VPN.** It adds **no encryption** of its own. A SOCKS/HTTP proxy
  can see and (for plain HTTP) modify your traffic. Only end-to-end TLS between
  your app and the destination protects the payload from the proxy.

## Known issues (current build)

1. **Credentials at rest are plaintext.** `username`/`password` for each proxy
   are written to `profile.pmxprofile` in cleartext. Anyone who can read that
   file reads your proxy passwords. **Fix on the roadmap:** encrypt the profile
   at rest (AES-256-GCM + a KDF, unlocked at launch). Until then, prefer proxies
   that don't require a password you care about, or accept the exposure.

2. **No real kill-switch enforcement yet.** Lockdown currently uses the *stub*
   firewall — it logs what it *would* block but does not actually block. Do not
   rely on it to prevent leaks yet. Real WFP/pf enforcement is Phase 2/3.

3. **Egress-IP measurement is a deliberate leak.** The checker's optional
   "measure egress IP" makes a real request through the proxy to a third-party
   IP-echo service, revealing your use of that proxy to that service. It is
   **off by default**; turn it on only when you accept that.

4. **DNS & IPv6 leaks.** Even with a working redirect backend, name resolution
   and IPv6 are classic leak vectors. The lockdown policy has DNS-leak and
   IPv6-block flags, but they are only meaningful once a real firewall backend
   is wired in.

## Secrets handling in code

- Passwords are **never written to the log**. The logger takes formatted lines;
  callers never pass credentials to `pmx_log*`. Proxy hosts/ports/labels are
  fine to log; credentials are not.
- Proxy handshakes send credentials only to the configured proxy endpoint over
  the socket — they are not echoed into error messages.
- If you add code that could surface a request/response body in an error, mask
  secret fields first (mirror the discipline used elsewhere in the project).

## Privilege

- The stub backend and stub firewall need **no elevation**.
- Real redirection (WinDivert/WFP, pf) will require **Administrator / root**.
  When that lands, elevation should be requested only at arm time, and the
  enforcement must **fail safe** (a crash must not leave the machine in a
  half-blocked or silently-leaking state — WFP dynamic filters and a pf-anchor
  watchdog both auto-clean).

## Reporting

This is early software. If you find a leak path or a credential-handling bug,
treat it as important — in a tool like this, a leak is the whole ballgame.

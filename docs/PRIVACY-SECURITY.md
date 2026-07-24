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

1. **Credentials at rest — now sealed (Windows), with limits.** The profile file
   (`profile.pmxprofile`) is **sealed at rest** before it touches disk. On
   Windows this uses **DPAPI** (`CryptProtectData`, current-user scope) via
   `pmx_protect` / `pmx_profile_save`, so `username`/`password` for each proxy no
   longer sit in cleartext. An existing plaintext profile is **migrated
   automatically** the first time it is loaded. The on-disk format is a small
   binary container (`PMXSEAL\0` magic + the sealed blob); the old plaintext JSON
   is still recognized on load so nothing breaks during the upgrade.

   **What this does and does not protect.** DPAPI binds the ciphertext to your
   Windows user on this machine: another local account can't read it, and the
   file copied to a different machine or user can't be decrypted (it will fail to
   load rather than be silently overwritten — see below). It does **not** protect
   against malware running as *you* while you are logged in — that code can call
   `CryptUnprotectData` too. It is at-rest protection, not a defense against a
   compromised session. There is **no password prompt**; the key is your Windows
   login, so a forgotten password can't lock you out, but the profile is tied to
   this account/machine (back it up by exporting, not by copying the file).

   **Platforms without a provider.** The macOS/Linux scaffolds have no at-rest
   crypto provider wired in yet, so on those builds the profile is written in
   **plaintext** and the save path logs a loud warning. A Keychain/`libsecret`
   provider behind the same `pmx_protect` seam is the follow-up there.

   **Stronger option, not yet built.** A password-derived key (a KDF unlocked at
   launch, AES-GCM) would additionally protect the file against same-user offline
   access while the app is closed, at the cost of an unlock prompt and a
   forgot-password footgun. It can layer on top of the same `pmx_protect` seam.

   **Safety valve.** If a profile exists but can't be read (sealed for another
   user/machine, or corrupt), ProxiMight runs on seeded defaults and **refuses to
   save**, so it never clobbers the file you couldn't open. Remove or fix the
   file to start fresh.

   Correctness of the above is covered by `test_protect` (seal/unseal round-trip,
   tamper rejection, sealed-on-disk with no cleartext password, and legacy
   migration).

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

5. **Redirect-path NAT eviction can bypass the proxy under heavy load.** The
   WinDivert redirect path (still unverified on the wire; `caps.real == false`)
   keeps a per-flow NAT table of 1024 entries. When it fills, `pmx_nat_add`
   currently **evicts the oldest entry** — which for long-lived connections is an
   *active* one. An evicted flow stops being rewritten and egresses **direct to
   the real destination**, unproxied. It takes >1024 concurrent proxied flows in
   a 120 s window (plausible for a torrent client or crawler), and it contradicts
   the "fail closed rather than under-proxy" rule. The socket layer now fails
   closed if relay/NAT registration *reports* failure, but eviction reports
   success — so the real fix is to make the NAT table fail closed when full of
   live entries and to drop a flow's entry when its relay connection ends. Until
   then, treat the redirect path as leaky under high connection churn. Tracked at
   the eviction site in `src/core/pmx_nat.c`.

## VPN configs — a deliberate exception to the plaintext problem

Proxy passwords are stored in the profile in cleartext (issue 1 above). VPN
configs are **not** treated that way, because they carry far more dangerous
material — a WireGuard `PrivateKey` or an OpenVPN inline `<key>` is the whole
identity of the tunnel.

So `pmx_vpn` records only that a secret is **present** (`has_private_key`,
`has_preshared_key`, `has_inline_secrets`) plus non-secret metadata (endpoints,
AllowedIPs, cipher, MTU). The key material is never copied into memory or into
`profile.pmxprofile`; the original config file stays where you put it, and its
path is what gets handed to the OpenVPN/WireGuard client. `test_vpn` scans the
raw bytes of the parsed struct to prove no secret leaked into it.

**If you extend the VPN model, do not add a field that holds key material.**
That would turn a known wart into a serious problem.

A related hazard the parser handles: text inside an inline `<ca>`/`<key>` block
is never interpreted as configuration. A certificate body containing the line
`remote evil.example.com 1234` must not add a tunnel endpoint — that would be
config injection with real consequences (traffic sent somewhere you never
chose). There is a test for exactly that.

## Network path diagnostics leak differently

ICMP ping and the MTR path scan go out **from this machine, unproxied** — they
cannot travel through a SOCKS/HTTP proxy. They reveal your IP to the target and
to every router on the way, exactly like the system `ping`/`tracert`. The UI
says so, so a clean-looking hop list is never mistaken for proof that your
proxied traffic is private.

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

# Privacy and security

No outside party has audited ProxiMight. If a leak would put you in danger, do not
rely on it alone.

## What it protects, and what it does not

ProxiMight decides which way a connection leaves your PC. It is **not a VPN** and
adds **no encryption**. The proxy sees where you connect and can read and change
everything that is not encrypted, such as plain HTTP. The site you visit sees the
proxy's address instead of yours, but still knows you by login, cookies and
browser.

It protects against programs that ignore proxy settings, and, with the kill switch
on, against traffic going direct when a proxy fails. It does not protect against
malware that runs with Administrator rights, which can remove any filter.

## What was tested

Unit tests cover the parts that need no driver. Interception and the kill switch
were tested in an isolated lab, with the far side recording who connected
([how](../tests/live/README.md)).

On Windows 11 (build 22621) in virtual machines, with the code of 3.0.1: 113 checks for
interception, 206 for the kill switch. All of them passed on one machine. On a slower one
a single check for interception failed. It is about datagrams that are lost, not about any
that went out wrongly, see the table. "On the wire" means in a recording of every packet
the PC sent, and each such recording also has a program that is allowed out, to show that
the recording works.

| Tested | Seen |
|---|---|
| Rules by program, IPv4 and IPv6 | proxied, direct and blocked programs side by side, each its own way; 0 packets of the blocked one on the wire |
| SOCKS5 with login, SOCKS4a, HTTP, HTTPS, a chain of two | arrived from the last proxy; a wrong password or certificate is refused and named |
| Rules on names, with forged DNS answers and two names on one address | forged answers change nothing; the strictest name counts |
| The proxy does not answer | the connection fails; 0 packets went direct |
| Interception ends by itself during transfers, in three ways | 0 packets went direct until the new start |
| Stop during 5 transfers | 0 packets of them went direct |
| ProxiMight killed during 5 transfers, 10 times | 2 or 3 packets (1972 bytes at most) of them went direct each time, and with 5 uploads one packet of each (7300 bytes); after that the PC is open, as without ProxiMight |
| Four programs with different rules take turns on the same ports, 25,600 turns, also under load | 0 packets of the blocked or proxied ones. Of the 12,736 datagrams of the allowed ones 24 were dropped, on the slower machine 861, nearly all while another program opened and closed sockets without a pause. The check accepts a tenth |
| The same for 921,600 turns | 0 packets; one of 115,200 proxied connections was refused, because the relay had reached its limit |
| 600 programs that connect and end at once | 0 packets |
| Kill switch: TCP, UDP, ping, IPv6, DNS, broadcast, raw packets and tunnels, before, during and after | only the allowed proxies on the wire; connections that were open go silent |
| Kill switch while the proxy dies and comes back | new connections use the backup; nothing direct at any moment |
| Kill switch: adapter off and on, new address, new DNS server, DHCP | never open |
| Another administrator deletes its filters, 20 times | back after 0.6 to 1.7 ms on average, 4.5 at most; none of the connections made in between got an answer |
| ProxiMight killed while the kill switch blocks | network back after 16 ms |
| 100 connections at once | all answered, all through the proxy |
| Speed of a 200 MB download | 184 to 301 MB/s proxied, 222 to 334 direct, 413 to 870 without ProxiMight |

Not tested: Windows 10, memory integrity, Wi-Fi and other real network hardware, other
security software than Microsoft Defender with old signatures, and a real OpenVPN or
WireGuard.

## Known limits

**Rules on names** need the DNS of Windows. A program that uses DNS over HTTPS, or
looked the name up before you pressed Start, is matched by address only. Use address
patterns or a rule for the whole program where it matters.

**One address can serve many sites.** ProxiMight tries every name that led to the
address in the last minutes, and the strictest rule counts: Block before Proxy before
Direct. So a site can be blocked or sent through the proxy because of another site on
the same address, for ten minutes at most, and a web page can cause that on purpose.
At most eight names are kept for an address.

**The proxy is asked for an address**, never for a name. ProxiMight does not tell it
which name you looked up, but it can usually read the name in the connection itself.

**DNS lookups go to your normal DNS server**, not through the proxy, unless the
kill switch blocks them (*Block DNS lookups by other programs*). That server learns which names you look up.
With the switch on, programs find no names at all; only ProxiMight still asks, and only
for its proxies and VPN endpoints.

**The servers of an enabled VPN are reached directly**, whatever a proxy rule says,
because a tunnel has to come up before anything can go through it. This is limited to
the address, port and protocol in the VPN's file. A Block rule still wins, and the log
says *VPN server*. Switch the VPN off in ProxiMight if you do not want this.

**UDP** cannot go through a proxy. A rule that sends it to one refuses it, and
browsers then fall back from QUIC to TCP. With the kill switch on *Direct when a proxy
fails* it goes out direct instead and is marked as leaked.

**Programs that have the same UDP port** at the same time cannot be told apart. The
strictest of their rules counts for all of them. The common case is port 5353: browsers
and Windows itself look for devices on the local network from it. A rule that blocks a
browser or sends it through a proxy also stops Windows from finding printers and screens
that way, as long as the browser runs.

**A network adapter without an address** may ask for one. This request is not intercepted
and not in the log. It is a broadcast that stays in the local network.

**A program that cannot be identified** gets the strictest of the rules that may be meant
for it: Block before Proxy before Direct. This happens when it ends within a moment of
connecting, or when Windows does not give its name. The log then says *Unidentified
program*. Without rules for programs it makes no difference.

**Rules cover TCP and UDP only.** Ping and other ICMP, and any other protocol, are
not intercepted: they leave directly and are not in the log. The kill switch does
block them.

**TCP connections that were open before Start** go on as they were, directly, until they
end. Restart the program to be sure. UDP is judged from the next datagram on.

**If interception ends by itself**, because the driver fails, nothing leaves the PC
until you press *Start again* or *Stop*. With the kill switch on *Direct when a proxy
fails*, connections go out direct instead.

**If ProxiMight is killed**, connections that went through a proxy are not closed with it.
The programs do not notice. The next thing one of them sends on such a connection goes to
the real server directly, from your own address, until that server ends it. For an upload
that is still running Windows does this by itself: it sends the last packet again. *Stop* closes
them first. Kill ProxiMight only when *Stop* does not work, and close the programs too.

**Before Start and after Stop** nothing is intercepted or blocked. ProxiMight does
not run as a service, so nothing is protected while Windows starts.

**The kill switch is global.** With *Only through proxies* every program is limited to the
proxies, also those your rules send direct. With *Block from the first moment* off,
blocking begins with the first proxy check, not at Start.

**Nobody can connect to this PC while the kill switch blocks**, not even a proxy, the
DNS server or a machine next to it, and connections that were accepted before go silent.
A shared folder, a remote desktop or a game host on this PC cannot be reached then.

**Holes in the kill switch**, on purpose. Every program may use:

- loopback;
- the enabled proxies and VPN endpoints, each on its own port, and ping to their
  addresses. Windows sends pings for a program, so they cannot be limited to one;
- DHCP, so that the PC keeps its address. With no known DHCP server this is a
  broadcast to port 67 that every device on the local network can read;
- port 53 of the DNS servers Windows is set to, unless *Block DNS lookups by other
  programs* is on;
- the two messages with which IPv6 finds its neighbours on the local network, as ARP does
  for IPv4. Without them Windows gives up its router after a minute, and connections over
  IPv6 no longer reach ProxiMight at all;
- with *Block IPv6 egress* off also router requests, multicast listener reports and DHCPv6
  on the local network, without which IPv6 does not work for long.

ProxiMight itself may also use the DNS servers when other programs may not. While
connections are redirected, Windows names the sender of its questions "System", so the
hole is limited to the 4096 source ports they come from, picked anew at each run.

**Another program can hold the Windows filter engine** for a while, as security software
does during an update. Filters that are in force stay in force. A Start or a changed
proxy takes effect when it lets go; until then a Start shows *Lockdown not blocking*.
After two to four seconds without a look at the filters the interface says *Lockdown not
checked*, because nobody can tell then whether they are still there.

**A program with administrator rights can always defeat the kill switch.** It can remove
the filters, stop the Windows service behind them, end ProxiMight or load a driver of its
own. ProxiMight puts removed filters back, but until then everything gets out: one or two
milliseconds in our tests, up to 80 on a very busy PC, and again each time if the other
program keeps doing it. A connection made in that moment is cut off when the filters are
back. If the other program also holds on to the filter engine, the PC stays open until it
lets go. A driver that writes to the network card directly, such as Npcap, is not seen at
all.

**Proxy checks** go to your proxies directly, as they must. Each one asks the proxy
for a connection to example.com:443 (the target is in the settings), so whoever runs
the proxy sees that. The kill switch checks every enabled proxy every few seconds
while the engine runs, in all modes but *Off*. A redundancy chain with two or more
proxies does the same even with the kill switch off.

*Ping* is on by default for checks you start yourself. It leaves your PC directly, as
does the path scan, and shows your address to the target and the routers on the way.
*Find the outside address* is off by default, because it asks a public service
(api.ipify.org) through the proxy, which tells that service that you use it. The
checks in the background do neither.

**OpenVPN's control port** is on 127.0.0.1, where every program on the PC can reach
it. ProxiMight protects it with a new random password for each start. OpenVPN gets
it in a file that only you can open, or only administrators when ProxiMight runs
elevated, and the file is deleted as soon as OpenVPN has read it. ProxiMight talks
to the port only if it belongs to the OpenVPN it started. It refuses to start an
`.ovpn` file that sets the control port itself, includes another file, or has a line
OpenVPN could not read. What remains: a program can occupy the
port without logging in, and ProxiMight then cannot tell whether the tunnel is up.
A program that runs with your rights can read ProxiMight's memory. This follows the
OpenVPN 2.6 manual and source and is tested against a stand-in. It has **not been
run against a real OpenVPN**.

**An `.ovpn` file can run commands.** OpenVPN itself obeys `script-security` and
`up` lines, and ProxiMight does not point them out. Treat a file from a stranger
like a program.

**The driver files** are loaded with Administrator rights from the folder of
`proximight.exe`. ProxiMight checks that they are the supported release. Keep the
folder where other users cannot write.

## Your data

- **Profile:** encrypted with Windows DPAPI for your account on this PC. Other
  accounts cannot read it, and it does not open on another PC. Programs that run
  as you can read it. If a profile cannot be opened, ProxiMight starts with the
  defaults and does not overwrite it. A profile in plain text, from an old version
  or written by hand, is encrypted the next time you save. The Linux and macOS builds
  store it in plain text and log a warning.
- **Log:** contains programs, addresses and proxy names, never user names or
  passwords. It is not encrypted. Neither is an exported CSV. The log file stays
  under 5 MB, and one older file is kept beside it.
- **VPN files:** ProxiMight stores the path, endpoints and other settings, and only
  notes that a key is there. Keys are not copied. OpenVPN runs in the folder of the
  config, so that relative names in it mean the files beside it.
- **Nothing is sent home.** No telemetry, no update check. ProxiMight connects to
  your proxies, to hosts you ask it to test, to your DNS servers, and to the address
  service if you turn that on.

## For contributors

- Never log credentials. Wipe buffers that held them.
- Anything unknown or full refuses the connection.
- Do not add a field for key material to the VPN model.
- Text inside an inline block of an `.ovpn` file is never configuration, except in
  `<connection>`. Read these files exactly as OpenVPN does: the endpoints in them
  become holes in the kill switch.
- A claim in these documents needs an observation behind it.

Reporting: [SECURITY.md](../SECURITY.md).

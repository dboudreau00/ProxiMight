# Architecture

Two parts: `proximight_core`, a C11 library with everything that decides and
carries traffic, and `proximight`, the Dear ImGui program on top of it. The core
knows nothing about the interface, so another front end could use it.

```
include/proximight/   the contracts between modules, one header each
src/core/             rules, chains, proxy clients, relay, checker, lockdown,
                      profile, VPN import, and the engine that connects them
src/backend/          how connections are intercepted
  backend_stub.c        simulation: made-up connections, a pretend firewall
  windows/              WinDivert interception, WFP kill switch
  macos/                a sketch, never compiled
src/gui/              the program; gui_backend.cpp is the only part that talks to
                      GLFW and OpenGL
tests/                unit tests, no driver or Administrator needed
tests/live/           checks on real traffic in virtual machines
```

## The path of a connection

1. The **WinDivert backend** holds the first packet of every new outbound
   connection and finds out which program opened it.
2. It asks the engine: `pmx_engine_decide()`. **Rules** are tried from top to
   bottom, the first match wins, then the default rule. The answer is direct,
   block, or a proxy path with every hop filled in. `pmx_ruleset` prepares the
   rules once per edit, so that the answer takes microseconds.
3. **Direct**: the packet goes on unchanged. **Block**: it is dropped and the
   program is told.
4. **Proxy**: the connection is registered with the **relay**, a listener inside
   ProxiMight, and its packets are rewritten to arrive there. Answers are
   rewritten back, so the program believes it talks to the real server.
5. The relay connects to the first proxy, asks each hop for the next one and the
   last hop for the destination's address, and then copies bytes both ways.
6. What happened is reported to the engine as an **outcome** (allowed, blocked,
   tunneled, failed, leaked) next to the rule's verdict, and shows in the log.

UDP is judged once for each program, port and destination, and again when another
program has the port. It cannot go through a proxy, so a proxy rule refuses it. IPv6
works like IPv4, only the end of a blocked connection takes about two seconds, because
Windows has no call for it.

## Which program is it

The driver reports on one handle which process uses a socket, and delivers the packet
on another. A packet that is looked at before its report could be judged for the program
that had the port before. So the thread that reads the packets also reads the reports,
and always first. `pmx_windivert_reports.h` says why that order can be relied on, and
what happens when it cannot.

A process is looked up as soon as it is reported, because some programs connect and are
gone. The rules for the name it was started with count, and so do those for the name its
file has now, because updaters rename programs that are running. The stricter answer
wins.

A UDP verdict is good until the port changes hands, and what was sent before that still
goes by its own verdict. When several programs have the same port at the same time, each
is judged by its own rules and the strictest answer counts for all of them. A program
that cannot be identified gets the strictest of the rules that may be meant for it.

New connections wait in a limited space. UDP may use half of it, so that a flood of
datagrams from one program does not keep the others from connecting. What does not fit is
dropped and counted in the log.

## Fail closed

Whenever something is missing, unknown or full, the connection is refused:

- A chain with a missing or disabled hop is not used with fewer hops.
- The connection table never drops a live connection to make room. A new one is
  refused.
- A packet of a relayed connection that matches no entry is refused, not passed.
- The relay drops connections that nobody registered, so it is not an open proxy.
- An unknown kill switch mode in a profile counts as *Only through proxies*.
- A rule whose ports cannot be read applies to every port when it blocks or proxies,
  and to none when it lets out direct.

Only the kill switch choice *Direct when a proxy fails* lets a connection go direct when it cannot be
sent to its proxy, UDP included, and such a connection is marked as leaked.

## Host names

Windows hands the backend an address, because the program has already looked the
name up. The backend reads the DNS answers that arrive, and `pmx_dnsmap` remembers
which names led to which address, up to eight for each. Names looked up by other
means (DNS over HTTPS, or before Start) stay unknown, and such a connection is
matched by address only.

A name is evidence for rules and for the log. It never says where to connect: any
web page can make the browser look up a name of its own that has the address of
another site, so the proxy is always asked for the address the program chose
(`pmx_flow_destination`).

When several names led to an address in the last minutes, each is tried and the
strictest answer counts: Block before Proxy before Direct. So a name that somebody
else looked up can get a connection blocked or proxied, for ten minutes at most, but
it does not let one out.

## Kill switch

`pmx_lockdown` decides and reports. A `pmx_firewall` blocks. On Windows that is
WFP: everything outbound is blocked except loopback, the enabled proxies and VPN
endpoints, and the few services without which the network itself stops, such as
DHCP. `pmx_posture.h` has the full list with the reason for each. The filters belong
to a dynamic WFP session, so Windows removes them when the process ends for any reason. One worker thread makes every WFP call, because
another program can hold the WFP lock for seconds and the interface must not wait for it.

With *Only through proxies* the filters are in force from Start to Stop, or from the
first proxy check on when *Block from the first moment* is off. A proxy that fails changes what is reported and where traffic is routed, never what is blocked.
The state says "blocking" only while the firewall confirms its filters.

WFP sees a redirected packet with its new address, so the backend keeps redirected
connections on addresses that the filters permit: the way from a program to the relay
stays on loopback, and the relay talks to the proxies only.

## Threads

- The **pump thread** (the interface) owns the profile. `pmx_engine_pump()` runs
  once per frame: it takes in new connections, updates the log and drives the kill
  switch. The profile needs no locks.
- **Backend and relay threads** never touch the profile. They ask
  `pmx_engine_decide()`, which answers from a copy the pump renews. An edit
  therefore applies from the next frame on.
- The **checker** and name lookups run on threads of their own and hand results
  back through queues.

## Loading the driver

`WinDivert.dll` is loaded at run time from the folder of `proximight.exe`, only
when real traffic is requested, and only if it is the supported release. Nothing
of it is needed to build. `pmx_backend_platform_probe()` tells the interface what
is missing.

The check is a SHA-256 of both files. They are opened first in a way that lets nobody
change or replace them, and stay open as long as the program runs. The library is then
loaded by its real path, without links on the way, and not from a network drive.

Which driver file Windows starts is not up to the library: it starts whatever the
service entry `WinDivert` names, and any program that ever used the driver may have
left one. So the entry is looked at before the first open. One that is stopped and
names anything but the checked file is corrected. One that is running is never
touched: it is shared when its file is the same release, and otherwise Start is
refused. After the open the entry is read again. This is `pmx_windivert_service.c`.

## When interception ends by itself

The PC then stays closed. The backend has three driver handles, one below the other:
the first takes every packet that leaves, the second drops whatever got past the first,
and the third, below both, sends what may go. If the first one is lost, the second is
already there and nothing has to be noticed in time. The backend then ends the proxied
connections, and the interface shows what happened until *Start again* or *Stop*. With
the kill switch on *Direct when a proxy fails*, connections go out direct instead. Details are at the
top of `backend_windivert.c` and at `on_loss()`.

## Adding something

- **A proxy type:** the wire format in its own file, a case in
  `pmx_proxy_handshake()`, tests in `tests/`.
- **A backend:** fill in `pmx_backend` and return it from
  `pmx_backend_platform_create()`.
- **A firewall:** fill in `pmx_firewall` and return it from
  `pmx_firewall_platform_create()`.
- **A page:** a `panels/panel_*.c` and an entry in `gui_app.c`.

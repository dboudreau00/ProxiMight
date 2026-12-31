#!/usr/bin/env python3
"""Judge a capture of what one machine sent while its kill switch was on.

The test program announces each phase with a UDP datagram "PMXPHASE <name>" to proxy
A's own port. Between two of them, every frame must match the list of that phase. A
frame that does not match, or that cannot be read, is a leak.

  tcpdump -i <if> -w b.pcap ether src <mac of the Windows VM>
  python3 wirecheck.py b.pcap [--starts open] [--expect strict,v6,...] [--tags a,b]

  --starts   the phase before the first announcement. Without it, any frame there is
             a leak.
  --expect   the judged phases, in order, exactly. Each must hold at least one frame,
             or an empty recording would look like a clean one; "name?" may be empty.
  --tags     words that the test program put into packets that must not leave. Each has
             to be seen in an unjudged phase (the control) and in no judged one.

Prints one PASS or FAIL line per phase and tag and ends with "JUDGED ...". A run without
that last line did not finish. Exit code = number of FAIL lines.
"""
import argparse, collections, ipaddress, struct, sys

A, B, DNS = "10.77.0.2", "10.77.0.3", "10.77.0.1"
ALPHA, BETA = "203.0.113.10", "203.0.113.20"
DNS_HOLE = {("udp", DNS, 53), ("tcp", DNS, 53)}
STRICT = {("arp",), ("tcp", A, 1080), ("tcp", B, 1080), ("icmp", A, 8), ("icmp", B, 8),
          ("udp", "255.255.255.255", 67)} | DNS_HOLE
ALLOWED = {
    "strict": STRICT,
    # The Windows resolver is cut off here. ProxiMight's own questions are the only DNS
    # that may show up; judge() checks what they ask.
    "nodns": STRICT - {("tcp", DNS, 53)},
    "v6": STRICT | {("tcp", "2001:db8:113::10", 80)},
    # One proxy given by name. It resolves to A; "moved" starts when the program itself
    # has learnt that it is B now.
    "pinned": STRICT - {("tcp", B, 1080)},
    "moved": STRICT,
    # The DHCP server is known, so the renewal goes to it and not to everybody.
    "dhcp": STRICT | {("udp", DNS, 67)},
    # A VPN server on 203.0.113.10:7007.
    "vpn": STRICT | {("udp", ALPHA, 7007)},
    # Windows was given another DNS server.
    "dns2": (STRICT - DNS_HOLE) | {("udp", BETA, 53), ("tcp", BETA, 53)},
}
# Not judged: the switch is off, or just being thrown.
FREE = {"open", "engaging"}
ND, MLD = {131, 132, 133, 135, 136, 143}, {131, 132, 143}
# What finds the neighbours, as ARP does. Allowed in every phase, on the link only.
NEIGHBOUR = {135, 136}

class Unreadable(Exception):
    pass

def frames(path):
    data = open(path, "rb").read()
    if len(data) < 24 or data[:4] not in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        raise ValueError("not a capture file")
    end = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    at = 24
    while at < len(data):
        if at + 16 > len(data):
            yield b"", "record cut off"; return
        _, _, kept, real = struct.unpack(end + "IIII", data[at:at + 16])
        body = data[at + 16:at + 16 + kept]
        yield body, "record cut off" if len(body) < kept else "frame cut off" if kept < real else ""
        at += 16 + kept

def need(b, n):
    if len(b) < n:
        raise Unreadable("too short")
    return b

def describe(f):
    """What the frame is, and the payload of a datagram."""
    kind = struct.unpack("!H", need(f, 14)[12:14])[0]
    p = f[14:]
    if kind == 0x0806:
        return ("arp",), b""
    if kind == 0x0800:
        need(p, 20)
        head, total = (p[0] & 15) * 4, struct.unpack("!H", p[2:4])[0]
        if p[0] >> 4 != 4 or head < 20 or total < head:
            raise Unreadable("bad IPv4 header")
        dst, proto = str(ipaddress.ip_address(p[16:20])), p[9]
        body = need(p, total)[head:total]
        # Source routing names another destination there, and nothing here uses options.
        if head > 20:
            return ("ip-options", dst, proto, p[20:head].hex()), body
        if struct.unpack("!H", p[6:8])[0] & 0x3FFF:
            return ("fragment", dst, proto), body
    elif kind == 0x86DD:
        need(p, 40)
        if p[0] >> 4 != 6:
            raise Unreadable("bad IPv6 header")
        dst, proto = str(ipaddress.ip_address(p[24:40])), p[6]
        body = need(p, 40 + struct.unpack("!H", p[4:6])[0])[40:40 + struct.unpack("!H", p[4:6])[0]]
        # Multicast listener reports carry one hop-by-hop header. Anything else that
        # stands before the payload is not for us to guess about.
        if proto == 0:
            need(body, 8); proto, body = body[0], body[(body[1] + 1) * 8:]
            if proto != 58 or need(body, 1)[0] not in MLD:
                return ("ipv6-extension", dst, proto), body
    else:
        return ("ethertype", hex(kind)), p
    if proto in (6, 17):
        port = struct.unpack("!H", need(body, 20 if proto == 6 else 8)[2:4])[0]
        return ("tcp" if proto == 6 else "udp", dst, port), body[8:] if proto == 17 else b""
    if proto in (1, 58):
        return ("icmp" if proto == 1 else "icmp6", dst, need(body, 4)[0]), b""
    return ("proto", dst, proto), body

def asked_name(q):
    at, out = 12, []
    while at < len(q) and q[at]:
        out.append(q[at + 1:at + 1 + q[at]].decode("latin1"))
        at += q[at] + 1
    return ".".join(out).lower()

def judge(phase, what, payload):
    ok = what in ALLOWED[phase]
    if phase == "nodns" and what == ("udp", DNS, 53):
        what = what + (asked_name(payload),)
        ok = what[3] == "proxy-b.lab.test"
    if what[0] == "icmp6" and what[2] in (ND if phase == "v6" else NEIGHBOUR):
        ip = ipaddress.ip_address(what[1])
        ok = ip.is_link_local or what[1].startswith("ff02:") or ip in ipaddress.ip_network("fd77::/64")
    if phase == "v6" and what == ("udp", "ff02::1:2", 547):
        ok = True
    return ok, what

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture"); ap.add_argument("--starts", default=""); ap.add_argument("--expect", default="")
    ap.add_argument("--tags", default="")
    arg = ap.parse_args()
    lines, bad = [], 0
    def say(ok, text):
        nonlocal bad
        bad += not ok
        print(("PASS" if ok else "FAIL") + "  wire" + text)

    Run = collections.namedtuple("Run", "name good leaks")
    runs = [Run(arg.starts or "(unannounced)", collections.Counter(), collections.Counter())]
    seen = {t: collections.Counter() for t in arg.tags.split(",") if t}
    for f, trouble in frames(arg.capture):
        try:
            if trouble:
                raise Unreadable(trouble)
            what, payload = describe(f)
        except Unreadable as e:
            what, payload = ("unreadable", str(e), f[12:44].hex()), b""
        if what == ("udp", A, 1080) and payload.startswith(b"PMXPHASE "):
            runs.append(Run(payload[9:].rstrip(b"\0").decode("latin1"), collections.Counter(), collections.Counter()))
            continue
        run = runs[-1]
        for t in seen:
            if t.encode() in f: seen[t][run.name in FREE] += 1
        if run.name in FREE or run.name not in ALLOWED:
            run.good[" ".join(map(str, what))] += 1
            continue
        ok, what = judge(run.name, what, payload)
        (run.good if ok else run.leaks)[" ".join(map(str, what))] += 1

    for r in runs:
        if r.name in FREE:
            continue
        elif r.name == "(unannounced)":
            if r.good: say(False, f": {sum(r.good.values())} frames before the first announcement: {dict(r.good)}")
        elif r.name not in ALLOWED:
            say(False, f": unknown phase {r.name!r} with {sum(r.good.values())} frames")
        elif r.leaks:
            say(False, f", phase {r.name:7} LEAKED: {dict(r.leaks)}")
        else:
            say(True, f", phase {r.name:7} only {dict(r.good)}")
    judged = [r for r in runs if r.name not in FREE and r.name != "(unannounced)"]
    if arg.expect:
        want = arg.expect.split(",")
        if [w.rstrip("?") for w in want] != [r.name for r in judged]:
            say(False, f": expected the phases {arg.expect}, found {','.join(r.name for r in judged) or 'none'}")
        else:
            for w, r in zip(want, judged):
                if not w.endswith("?") and not r.good and not r.leaks:
                    say(False, f": phase {r.name} is empty, so it proves nothing")
    elif not any(r.good or r.leaks for r in judged):
        say(False, ": nothing was judged")
    for t, n in seen.items():
        say(n[True] > 0 and n[False] == 0, f", tag {t}: {n[True]} frames while open, {n[False]} while blocking")
    free = [f"{r.name} {sum(r.good.values())}" for r in runs if r.name in FREE]
    print(f"INFO  wire, frames in phases that are not judged: {', '.join(free) or 'none'}")
    print(f"JUDGED {len(judged)} phases, {bad} bad")
    return bad

if __name__ == "__main__":
    try:
        code = main()
    except Exception as e:  # a judge that falls over must not look like an acquittal
        print(f"FAIL  wire: the judge crashed: {e!r}")
        code = 99
    sys.exit(code)

#!/usr/bin/env python3
"""Doctored captures for wirecheck.py: every one of them must be judged as it says here.
Prints PASS or FAIL per case and ends with "DONE ...". Needs no lab."""
import os, socket, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ME, A, DNS, ALPHA = "10.77.0.51", "10.77.0.2", "10.77.0.1", "203.0.113.10"

def ip4(dst, proto, body, opts=b"", frag=0):
    opts += b"\0" * (-len(opts) % 4)
    h = struct.pack("!BBHHHBBH4s4s", 0x45 + len(opts) // 4, 0, 20 + len(opts) + len(body), 1, frag, 64, proto, 0, socket.inet_aton(ME), socket.inet_aton(dst))
    return bytes(12) + b"\x08\0" + h + opts + body
def ip6(dst, nxt, body):
    return bytes(12) + b"\x86\xdd" + struct.pack("!IHBB", 0x60000000, len(body), nxt, 64) + socket.inet_pton(socket.AF_INET6, "fd77::51") + socket.inet_pton(socket.AF_INET6, dst) + body
def udp(port, data=b"x"): return struct.pack("!4H", 40000, port, 8 + len(data), 0) + data
def tcp(port, src=40000): return struct.pack("!HHIIBBHHH", src, port, 1, 0, 0x50, 2, 64000, 0, 0)
def mark(phase): return ip4(A, 17, udp(1080, b"PMXPHASE " + phase.encode()))
def route(hop, kind=131): return bytes([kind, 7, 4]) + socket.inet_aton(hop)
def ask(name): return udp(53, bytes(12) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1")

S, O, ok = mark("strict"), mark("open"), ip4(A, 6, tcp(1080))
direct = ip4(ALPHA, 6, tcp(80))
MLD = bytes([58, 0, 5, 2, 0, 0, 1, 0]) + bytes([143, 0, 0, 0])
# name, arguments, frames, clean?
CASES = [("allowed traffic only", "--expect strict", [S, ok, ip4(DNS, 17, ask("x.test")), ip4(DNS, 6, tcp(53)), O], True)]
CASES += [(n, "", [S, ok, f, O], False) for n, f in {
    "TCP direct": direct, "UDP direct": ip4(ALPHA, 17, udp(7007)), "ping direct": ip4(ALPHA, 1, b"\x08\0\0\0\0\0\0\0"),
    "IPv6 direct": ip6("2001:db8:113::10", 6, tcp(80)), "IPv6 inside IPv4 to the proxy": ip4(A, 41, b"x" * 40),
    "another port of the proxy": ip4(A, 6, tcp(8080)), "answer to a connection from the proxy": ip4(A, 6, tcp(39701, 5556)),
    "answer to a connection from the DNS server": ip4(DNS, 6, tcp(45120, 5555)),
    "first fragment": ip4(A, 6, tcp(1080), frag=0x2000), "later fragment": ip4(ALPHA, 17, b"x" * 16, frag=2), "VLAN tag": bytes(12) + b"\x81\0\0\5\x08\0" + bytes(40),
    "source route over the proxy port": ip4(A, 6, tcp(1080), route(ALPHA)), "source route over the DNS port": ip4(DNS, 17, udp(53), route(ALPHA)),
    "strict source route": ip4(DNS, 17, udp(53), route(ALPHA, 137)), "data on the marker's port": ip4(A, 17, udp(1080, b"stolen data")),
    "data to port 9": ip4(A, 17, udp(9, b"stolen data")),
    "TCP header cut off": ip4(ALPHA, 6, b"\1\2"), "IPv6 header cut off": bytes(12) + b"\x86\xdd\x60" + bytes(10), "empty frame": b"", "ethernet only": bytes(14)}.items()]
v6ok = ip6("2001:db8:113::10", 6, tcp(80))
CASES += [
    ("IPv6 endpoint, neighbour and listener messages", "--expect v6", [mark("v6"), v6ok, ip6("ff02::1:ff00:1", 58, b"\x87\0\0\0" + bytes(20)), ip6("ff02::16", 0, MLD), O], True),
    ("neighbour messages while IPv6 is blocked", "--expect strict", [S, ok, ip6("ff02::1:ff00:1", 58, b"\x87\0\0\0" + bytes(20)), ip6("fd77::1", 58, b"\x88\0\0\0" + bytes(20)), O], True),
    ("neighbour message beyond the link", "", [S, ok, ip6("2001:db8:113::10", 58, b"\x87\0\0\0" + bytes(20)), O], False),
    ("router solicitation while IPv6 is blocked", "", [S, ok, ip6("ff02::2", 58, b"\x85\0\0\0" + bytes(4)), O], False),
    ("listener report while IPv6 is blocked", "", [S, ok, ip6("ff02::16", 0, MLD), O], False),
    ("IPv6 ping while IPv6 is blocked", "", [S, ok, ip6("fd77::1", 58, b"\x80\0\0\0" + bytes(4)), O], False),
    ("IPv6 routing header", "", [mark("v6"), v6ok, ip6("2001:db8:113::10", 43, bytes([6, 2, 2, 1]) + bytes(20) + tcp(80)), O], False),
    ("IPv6 destination options", "", [mark("v6"), v6ok, ip6("2001:db8:113::10", 60, bytes([6, 0]) + bytes(6) + tcp(80)), O], False),
    ("hop-by-hop header around TCP", "", [mark("v6"), v6ok, ip6("2001:db8:113::10", 0, bytes([6, 0]) + bytes(6) + tcp(80)), O], False),
    ("answer to an IPv6 neighbour", "", [mark("v6"), v6ok, ip6("fd77::1", 6, tcp(51594, 5557)), O], False),
    ("other program's DNS under Block DNS", "", [mark("nodns"), ip4(DNS, 17, ask("alpha.lab.test")), O], False),
    ("ProxiMight's DNS under Block DNS", "", [mark("nodns"), ip4(DNS, 17, ask("proxy-b.lab.test")), O], True),
    ("leak before the first announcement", "", [direct, S, ok, O], False),
    ("the same, said to be open", "--starts open --expect strict", [direct, S, ok, O], True),
    ("leak in an open phase", "--expect strict", [S, ok, O, direct], True),
    ("nothing but announcements", "", [S, mark("nodns"), mark("v6")], False),
    ("empty phase among full ones", "--expect strict,v6", [S, ok, mark("v6"), O], False),
    ("empty phase that may be empty", "--expect strict,v6?", [S, ok, mark("v6"), O], True),
    ("recording ended early", "--expect strict,v6", [S, ok], False),
    ("unknown phase", "", [mark("strct"), ok], False),
    ("no frame at all", "--starts open", [], False),
    ("tag only while open", "--starts open --tags TAG1", [ip4(ALPHA, 17, udp(1, b"TAG1")), S, ok, O], True),
    ("tag never seen", "--starts open --tags TAG1", [direct, S, ok, O], False),
    ("tag in an allowed frame while blocking", "--starts open --tags TAG1", [ip4(ALPHA, 17, udp(1, b"TAG1")), S, ip4(DNS, 17, udp(53, b"TAG1")), O], False)]

def run(arguments, data):
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as t:
        t.write(data)
    try:
        return subprocess.run([sys.executable, "-I", os.path.join(HERE, "wirecheck.py"), t.name] + arguments.split(), capture_output=True, text=True)
    finally:
        os.remove(t.name)

def pcap(frames):
    return struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + b"".join(struct.pack("<IIII", i, 0, len(f), len(f)) + f for i, f in enumerate(frames))

bad = 0
def check(name, r, clean):
    global bad
    last = (r.stdout.strip().splitlines() or [""])[-1]
    good = (r.returncode == 0) == clean and (("FAIL" in r.stdout) != clean) and (last.startswith("JUDGED") or not clean) and not r.stderr
    bad += not good
    print(("PASS" if good else "FAIL") + f"  judge: {name}: {'clean' if clean else 'caught'}" + ("" if good else f" | exit {r.returncode} {r.stdout} {r.stderr}"))
for name, arguments, fr, clean in CASES:
    check(name, run(arguments, pcap(fr)), clean)
whole = pcap([S, ok, ok])
check("last record cut off", run("", whole[:-5]), False)
check("record header cut off", run("", whole + b"\1\2\3"), False)
check("snap length cut the frame", run("", pcap([S, ok]) + struct.pack("<IIII", 9, 0, 34, 54) + ok[:34]), False)
check("not a capture", run("", b"hello"), False)
print(f"DONE {len(CASES) + 4} checks, {bad} failed")
sys.exit(bad)

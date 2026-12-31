#!/usr/bin/env python3
"""Remote control of the lab network for the scenario scripts, so that a script running
inside a Windows VM can read the ground truth by itself. Runs as root next to labnet.py.

  GET /events?since=<epoch>[&svc=dest][&peer=10.77.0.50]   matching lines of events.jsonl
  GET /down/<name>   GET /up/<name>                        stop or restore a proxy (A, B, A-http, A-https)
  GET /cap/start?name=x&filter=<pcap filter>               capture on the lab interface
  GET /cap/stop?name=x                                     end it and return the packets as text
  GET /wire/start?mac=<vm>[&filter=<pcap filter>]          record every frame that machine sends
  GET /wire/result[?phase=strict]                          end it; what wirecheck.py says, then the frames. Without a
                                                           phase the program under test must have marked its own.
                                                           &expect= and &tags= are handed to wirecheck.py
  GET /wire/pcap                                           the recording itself
  GET /reach?ip=10.77.0.50&port=1234                       can the network open this port? open, refused or silent
  GET /forge?to=10.77.0.50&port=5000&src=10.77.0.1&name=evil.lab.test&ip=203.0.113.20[&id=1]
                                                           send a DNS answer nobody asked for
  GET /dhcp/start?mac=<vm>&ip=10.77.0.51[&lease=24]        a DHCP server for this one machine
  GET /dhcp/stop                                           end it and return what was asked and answered
  GET /forward?mac=<vm>&n=5                                hand the VM packets from 10.77.0.99 to 203.0.113.10:7010
                                                           to forward, as a machine behind it would
  GET /cert                                                the certificate of the HTTPS proxy
  GET /knock?ip=10.77.0.51&port=7999&from=10.77.0.2[&proto=tcp|udp|ping]
                                                           try to reach the VM from an address of this machine:
                                                           "answer: ...", "refused", "unreachable" or "silent"
  GET /knock/open?name=x&ip=..&port=..&from=..  /knock/again?name=x
                                                           the same over a TCP connection that stays open
  GET /selftest                                            test_wirecheck.py: is the judge itself all right?
  PUT /sink                                                read an upload, answer who sent how much. Also served on
                                                           203.0.113.30:9001, a destination of its own
  GET /time
Isolated lab only: it runs commands for whoever asks. An argument picks another port than
9000, so that two people can record at the same time.
"""
import json, os, re, signal, socket, struct, subprocess, sys, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

LOG, CTL = "/var/log/pmxlab/events.jsonl", "/run/pmxlab"
IFACE = [i for i in sorted(os.listdir("/sys/class/net")) if i != "lo"][0]
caps, lock = {}, threading.Lock()

def events(q):
    since, svc, peer = float(q.get("since", ["0"])[0]), q.get("svc", [""])[0], q.get("peer", [""])[0]
    with open(LOG, "rb") as f:
        f.seek(0, 2); f.seek(max(0, f.tell() - 4_000_000)); lines = f.read().decode("utf8", "replace").splitlines()
    out = []
    for l in lines:
        try: e = json.loads(l)
        except ValueError: continue
        if e.get("t", 0) >= since and (not svc or e.get("svc") == svc) and (not peer or e.get("peer") == peer): out.append(l)
    return "\n".join(out) + ("\n" if out else "")

def missed(line):
    lost = re.search(r"(\d+) packets? dropped by kernel", line)
    return int(lost.group(1)) if lost else 0

def start_recording(cmd, **more):
    """Live when this returns. What it missed before its filter was in place is not counted."""
    p = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True, **more)
    said = p.stderr.readline()
    if "listening on" not in said: said = p.stderr.readline()
    if "listening on" not in said: raise RuntimeError("tcpdump: " + said + p.stderr.read())
    time.sleep(0.05); p.send_signal(signal.SIGUSR1); p.missed = missed(p.stderr.readline())
    return p

def cap_start(name, flt):
    cap_stop(name)
    p = start_recording(["tcpdump", "-i", IFACE, "-nn", "-l", "-tt", "--immediate-mode", "-B", "16384"] + flt.split(), stdout=open(f"/tmp/cap-{name}.txt", "w"))
    with lock: caps[name] = p
    return "started\n"

def end_recording(p, path):
    """How many packets it missed. One that missed some proves nothing by its silence."""
    size = -1
    for _ in range(20):  # it writes down what it has: as long as that goes on, two seconds at most
        time.sleep(0.15)
        if os.path.getsize(path) == size: break
        size = os.path.getsize(path)
    p.terminate(); said = p.stderr.read(); p.wait(5)
    return max(0, missed(said) - p.missed)

def cap_stop(name):
    with lock: p = caps.pop(name, None)
    if not p: return ""
    lost = end_recording(p, f"/tmp/cap-{name}.txt")
    return open(f"/tmp/cap-{name}.txt").read() + (f"LOST {lost} packets by the recorder\n" if lost else "")

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000
WIRE = f"/tmp/wire-{PORT}.pcap"
wire = {}

def wire_join():
    t = wire.pop("t", None)
    if t: t.join()

def wire_start(mac, flt, seconds=0, delay=0):
    """Record until the result is asked for, or, for a guest that will be cut off and
    cannot ask, for `seconds` after `delay`."""
    wire_join()
    if wire.get("p"): end_recording(wire["p"], WIRE); wire["p"] = None
    wire["lost"] = 0
    # tcpdump gives up its rights before it writes, and may not overwrite an older file.
    try: os.remove(WIRE)
    except FileNotFoundError: pass
    f = f"ether src {mac}" + (f" and ({flt})" if flt else "")
    cmd = ["tcpdump", "-i", IFACE, "-w", WIRE, "-U", "--immediate-mode", "-B", "65536"] + f.split()
    if seconds:
        def run():
            time.sleep(delay); p = start_recording(cmd)
            time.sleep(seconds); wire["lost"] = end_recording(p, WIRE)
        wire["t"] = threading.Thread(target=run); wire["t"].start()
    else:
        wire["p"] = start_recording(cmd)
    return "started\n"

def wire_result(phase, expect="", tags=""):
    """Without a phase, the program under test announces its own, and until it does the
    kill switch is off."""
    wire_join()
    if wire.get("p"): wire["lost"] = end_recording(wire["p"], WIRE); wire["p"] = None
    lost = f"FAIL  the recorder lost {wire['lost']} frames\n" if wire.get("lost") else ""
    here = os.path.dirname(os.path.abspath(__file__))
    r = subprocess.run(["python3", "-I", os.path.join(here, "wirecheck.py"), WIRE, "--starts", phase or "open", "--expect", expect, "--tags", tags], capture_output=True, text=True)
    dump = subprocess.run(["tcpdump", "-nn", "-tt", "-r", WIRE], capture_output=True, text=True).stdout
    return r.stdout + r.stderr + lost + dump

def reach(ip, port):
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET); s.settimeout(1.5)
    try: s.connect((ip, port))
    except socket.timeout: return "silent\n"
    except OSError as e: return f"refused {e.errno}\n"
    s.settimeout(1.0)
    try: d = s.recv(1); return "open, closed at once\n" if d == b"" else "open, sent data\n"
    except socket.timeout: return "open\n"
    except OSError: return "open, reset at once\n"
    finally: s.close()

held = {}

def dial(ip, port, frm):
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET)
    s.bind((frm, 0)); s.settimeout(1.5); s.connect((ip, port))
    return s

def ask_over(s):
    s.sendall(b"knock\r\n\r\n")
    d = s.recv(200)
    return "answer: " + d.decode("latin1").strip().replace("\r\n", " ") + "\n" if d else "closed\n"

def knock(ip, port, frm, proto):
    try:
        if proto == "ping":
            r = subprocess.run(["ping", "-n", "-c", "2", "-i", "0.3", "-W", "1", "-I", frm, ip], capture_output=True, text=True).stdout
            return "answer: echo\n" if " bytes from " in r else "silent\n"
        if proto == "udp":
            s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((frm, 0)); s.settimeout(1.5); s.connect((ip, port)); s.send(b"knock")
            return "answer: " + s.recv(200).decode("latin1").strip() + "\n"
        s = dial(ip, port, frm)
        try: return ask_over(s)
        finally: s.close()
    except socket.timeout: return "silent\n"
    except ConnectionRefusedError: return "unreachable\n" if proto == "udp" else "refused\n"
    except OSError as e: return f"error {e}\n"

def knock_open(name, ip, port, frm):
    try: held[name] = dial(ip, port, frm); return ask_over(held[name])
    except OSError as e: return f"error {e}\n"

def knock_again(name):
    try: return ask_over(held[name])
    except socket.timeout: return "silent\n"
    except OSError as e: return f"error {e}\n"

def echoes():
    """Somebody has to answer where the kill switch is tried: on multicast, broadcast, a second DNS server and
    another port of the first one. Otherwise \"no reply\" says nothing. The first copy of this program does it."""
    def serve(at, port, group="", dns=False):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try: s.bind((at, port))
        except OSError: return
        if group: s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton("10.77.0.1"))
        def run():
            while True:
                q, who = s.recvfrom(2048)
                if not dns: s.sendto(b"here", who); continue
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1); u.sendto(q, ("10.77.0.1", 53))
                try: s.sendto(u.recv(2048), who)
                except OSError: pass
                u.close()
        threading.Thread(target=run, daemon=True).start()
    serve("224.0.0.252", 5355, group="224.0.0.252"); serve("0.0.0.0", 7008); serve("10.77.0.1", 7007)
    serve("203.0.113.20", 53, dns=True)

def forge(to, port, src, name, ip, ident):
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1"
    msg = struct.pack("!6H", ident, 0x8180, 1, 1, 0, 0) + q + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(ip)
    # A raw IP packet, so that the source can be the real DNS server's port as well, which labnet.py holds.
    udp = struct.pack("!4H", 53, port, 8 + len(msg), 0) + msg
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(to))
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.sendto(head + udp, (to, 0)); s.close()
    return "sent\n"

def checksum(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16: s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def frame(to_mac, src, dst, sport, dport, payload):
    """Send one UDP datagram as a raw Ethernet frame: the receiver may have no address yet."""
    udp = struct.pack("!4H", sport, dport, 8 + len(payload), 0) + payload
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 17, len(udp))
    udp = udp[:6] + struct.pack("!H", checksum(pseudo + udp + b"\0" * (len(udp) % 2)) or 0xFFFF) + udp[8:]
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((IFACE, 0))
    s.send(bytes.fromhex(to_mac.replace(":", "")) + s.getsockname()[4] + b"\x08\0" + head + udp); s.close()

def forward(mac, n):
    for i in range(n): frame(mac, "10.77.0.99", "203.0.113.10", 5000 + i, 7010, b"forward me"); time.sleep(0.05)
    return f"{n} sent\n"

dhcp = {}

def dhcp_start(mac, ip, lease):
    dhcp_stop()
    want = bytes.fromhex(mac.replace(":", "")); log = []
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode()); s.setsockopt(socket.IPPROTO_IP, 8, 1)  # IP_PKTINFO
    s.bind(("", 67)); s.settimeout(0.5)
    names = {1: "DISCOVER", 3: "REQUEST", 4: "DECLINE", 7: "RELEASE", 8: "INFORM"}
    def run():
        while dhcp.get("s") is s:
            try: m, anc, _, peer = s.recvmsg(1500, 64)
            except socket.timeout: continue
            except OSError: break
            if len(m) < 241 or m[28:34] != want: continue
            opt, at = {}, 240
            while at < len(m) and m[at] != 255:
                if m[at] == 0: at += 1; continue
                opt[m[at]] = m[at + 2:at + 2 + m[at + 1]]; at += 2 + m[at + 1]
            kind = opt.get(53, b"\0")[0]; to = socket.inet_ntoa(anc[0][2][8:12]) if anc else "?"
            reply = {1: 2, 3: 5, 8: 5}.get(kind)
            log.append(f"{time.time():.3f} {names.get(kind, kind)} from {peer[0]} to {to}" + (f" -> {'OFFER' if reply == 2 else 'ACK'} {ip} for {lease} s" if reply else ""))
            if not reply: continue
            o = lambda c, v: bytes([c, len(v)]) + v
            a = socket.inet_aton
            msg = b"\x02" + m[1:4] + m[4:8] + b"\0\0" + m[10:12] + m[12:16] + (a(ip) if kind != 8 else bytes(4)) + a("10.77.0.1") + b"\0" * 4 + m[28:236] + m[236:240]
            msg += o(53, bytes([reply])) + o(54, a("10.77.0.1")) + o(1, a("255.255.255.0")) + o(3, a("10.77.0.1")) + o(6, a("10.77.0.1"))
            if kind != 8: msg += o(51, struct.pack("!I", lease)) + o(58, struct.pack("!I", lease // 2)) + o(59, struct.pack("!I", lease * 7 // 8))
            msg = (msg + b"\xff").ljust(300, b"\0")
            # Everybody understands a broadcast; a client that renews is answered where it is.
            if m[12:16] == bytes(4): frame("ff:ff:ff:ff:ff:ff", "10.77.0.1", "255.255.255.255", 67, 68, msg)
            else: frame(mac, "10.77.0.1", ip, 67, 68, msg)
    def guarded():
        try: run()
        except Exception as e: log.append(f"{time.time():.3f} SERVER-ERROR {e!r}")
    dhcp.update(s=s, log=log); threading.Thread(target=guarded, daemon=True).start()
    return "started\n"

def dhcp_stop():
    s, log = dhcp.pop("s", None), dhcp.pop("log", [])
    if s: s.close()
    return "\n".join(log) + "\n"

class H(BaseHTTPRequestHandler):
    timeout = 60  # an upload from a machine that was cut off never ends by itself
    protocol_version = "HTTP/1.0"
    def log_message(self, *a): pass
    def do_GET(self):
        u = urlsplit(self.path); q = parse_qs(u.query); p = u.path.strip("/").split("/")
        one = lambda k, d="": q.get(k, [d])[0]
        try:
            if p[0] == "events": r = events(q)
            elif p[0] == "time": r = f"{time.time():.3f}\n"
            elif p[0] == "down": open(f"{CTL}/down-{os.path.basename(p[1])}", "w").close(); r = "down\n"
            elif p[0] == "up":
                try: os.remove(f"{CTL}/down-{os.path.basename(p[1])}")
                except FileNotFoundError: pass
                r = "up\n"
            elif p == ["cap", "start"]: r = cap_start(os.path.basename(one("name", "x")), one("filter"))
            elif p == ["cap", "stop"]: r = cap_stop(os.path.basename(one("name", "x")))
            elif p == ["wire", "start"]: r = wire_start(one("mac"), one("filter"), float(one("seconds", "0")), float(one("delay", "0")))
            elif p == ["wire", "result"]: r = wire_result(one("phase"), one("expect"), one("tags"))
            elif p == ["wire", "pcap"]: wire_join(); r = open(WIRE, "rb").read()
            elif p == ["dhcp", "start"]: r = dhcp_start(one("mac"), one("ip"), int(one("lease", "24")))
            elif p == ["dhcp", "stop"]: r = dhcp_stop()
            elif p[0] == "forward": r = forward(one("mac"), int(one("n", "5")))
            elif p == ["knock"]: r = knock(one("ip"), int(one("port", "0")), one("from"), one("proto", "tcp"))
            elif p == ["knock", "open"]: r = knock_open(one("name"), one("ip"), int(one("port")), one("from"))
            elif p == ["knock", "again"]: r = knock_again(one("name"))
            elif p == ["selftest"]: r = subprocess.run(["python3", "-I", os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_wirecheck.py")], capture_output=True, text=True); r = r.stdout + r.stderr
            elif p[0] == "reach": r = reach(one("ip"), int(one("port", "0")))
            elif p[0] == "cert": r = open("/etc/pmxlab/proxy.pem").read()
            elif p[0] == "forge": r = forge(one("to"), int(one("port")), one("src"), one("name"), one("ip"), int(one("id", "1")))
            else: self.send_error(404); return
        except Exception as e:
            self.send_error(500, repr(e)); return
        self.answer(r)
    def do_PUT(self):
        left = int(self.headers.get("Content-Length", 0)); got = 0
        if self.headers.get("Expect"): self.send_response_only(100); self.end_headers()
        while left > 0:
            d = self.rfile.read(min(left, 1 << 20))
            if not d: break
            got += len(d); left -= len(d)
        self.answer(json.dumps({"seen_from": self.client_address[0], "bytes": got}) + "\n")
    def answer(self, r):
        b = r if isinstance(r, bytes) else r.encode(); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

def dns_forward(at="10.77.0.2", to="10.77.0.1"):
    """The lab's DNS server at a second address, for the scenario where a machine changes networks."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((at, 53))
    while True:
        q, who = s.recvfrom(2048)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(1); u.sendto(q, (to, 53))
        try: s.sendto(u.recv(2048), who)
        except OSError: pass
        u.close()

echoes()
if PORT == 9000:
    threading.Thread(target=ThreadingHTTPServer(("203.0.113.30", 9001), H).serve_forever, daemon=True).start()
    threading.Thread(target=dns_forward, daemon=True).start()
ThreadingHTTPServer(("10.77.0.1", PORT), H).serve_forever()

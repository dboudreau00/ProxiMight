#!/usr/bin/env python3
"""The network side of the ProxiMight live lab, on one Linux VM.

It plays two proxies, a DNS server and a few "internet" servers on an isolated
segment. See README.md for the addresses and for how to build the lab.

Every connection and query becomes one JSON line in EVENTS:

  svc=dest      a destination was reached. `peer` is who reached it: a client's
                own address means it went out DIRECT, a proxy's address means it
                came through that proxy.
  svc=proxy     what a proxy was asked to reach, and whether that worked.
  svc=dns       a name was looked up.
  svc=udp-echo  a datagram arrived at a destination.

Touch CONTROL/down-A (or -B, -A-http, -A-https) to take that proxy down: it
drops its tunnels and answers nobody. Remove the file to bring it back.

Needs Python 3.9 or later, root, and the addresses set up by setup-network.sh.
"""
import asyncio
import contextlib
import functools
import ipaddress
import json
import os
import resource
import socket
import ssl
import struct
import time

EVENTS = "/var/log/pmxlab/events.jsonl"
CONTROL = "/run/pmxlab"
CERT, KEY = "/etc/pmxlab/proxy.pem", "/etc/pmxlab/proxy.key"

DNS_IP = "10.77.0.1"
PROXY_A = "10.77.0.2"
PROXY_B = "10.77.0.3"
USER, PASSWORD = b"labuser", b"labpass"  # what proxy B asks for; not a secret

# name: (IPv4, IPv6)
NAMES = {
    "alpha.lab.test": ("203.0.113.10", "2001:db8:113::10"),
    "beta.lab.test": ("203.0.113.20", None),
    "mirror.lab.test": ("203.0.113.20", None),  # somebody else's name for beta's address
    "blocked.lab.test": ("203.0.113.30", None),
    "proxy-a.lab.test": (PROXY_A, None),
    "proxy-b.lab.test": (PROXY_B, None),
}
DESTINATIONS = ("203.0.113.10", "203.0.113.20", "203.0.113.30", "2001:db8:113::10")
UDP_ECHO = (("203.0.113.10", 7007), ("203.0.113.20", 7007))

CONNECT_TIMEOUT = 5
DOWN_POLL = 0.5  # how fast a control file is noticed

_events = None


def log(**fields):
    fields["t"] = round(time.time(), 3)
    _events.write(json.dumps(fields) + "\n")


def is_down(name):
    return os.path.exists(f"{CONTROL}/down-{name}")


def resolve(host):
    return NAMES[host][0] if host in NAMES else host


# ---- moving bytes -----------------------------------------------------------

def mortal(writer):
    """Let a connection end soon when nobody is there any more. The scenarios cut
    machines off in the middle of a transfer, and those never say goodbye."""
    s = writer.get_extra_info("socket")
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 40000)


async def pump(reader, writer, name):
    """Copy one direction until it ends. Raises OSError when it breaks off."""
    while True:
        try:
            data = await asyncio.wait_for(reader.read(65536), DOWN_POLL)
        except asyncio.TimeoutError:
            # A connection whose other end is gone fails with the same class. Without this
            # it went round here for ever, stopped the whole server and used up the memory.
            if reader.exception() is not None:
                raise
            if is_down(name):
                raise ConnectionAbortedError("the proxy is down")
            continue
        if not data:
            break
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def splice(reader, writer, up_reader, up_writer, name):
    """Both directions. When one ends the other goes on, when one breaks off both are
    over. Without that a reset connection kept three sockets here for 15 seconds."""
    both = [asyncio.create_task(pump(reader, up_writer, name)),
            asyncio.create_task(pump(up_reader, writer, name))]
    await asyncio.wait(both, return_when=asyncio.FIRST_EXCEPTION)
    for one in both:
        one.cancel()
    await asyncio.gather(*both, return_exceptions=True)
    up_writer.close()


async def dial(name, bind, host, port, peer, proto):
    """Connect to a destination from the proxy's own address, so that the
    destination's log shows which proxy was used. (IPv6 has one address only.)"""
    ok = False
    try:
        ip = resolve(host)
        local = None if ":" in ip else (bind, 0)
        streams = await asyncio.wait_for(
            asyncio.open_connection(ip, port, local_addr=local), CONNECT_TIMEOUT)
        ok = True
        mortal(streams[1])
        return streams
    finally:
        log(svc="proxy", name=name, proto=proto, peer=peer,
            target=f"{host}:{port}", ok=ok)


def guarded(name, proto, serve):
    """Wrap a proxy's connection handler: refuse while down, log what breaks."""
    async def handler(reader, writer):
        mortal(writer)
        peer = writer.get_extra_info("peername")[0]
        try:
            if not is_down(name):
                await serve(reader, writer, peer)
        except Exception as e:  # whatever a client sends must not stop the lab
            log(svc="proxy", name=name, proto=proto, peer=peer,
                target="PROTO-ERROR", ok=False, err=repr(e))
        finally:
            writer.close()
    return handler


# ---- SOCKS4, SOCKS4a and SOCKS5 ---------------------------------------------

async def read_block(reader):
    """One length byte, then that many bytes."""
    return await reader.readexactly((await reader.readexactly(1))[0])


async def reply(writer, data):
    writer.write(data)
    await writer.drain()


class UdpRelay(asyncio.DatagramProtocol):
    """The datagram half of SOCKS5 UDP ASSOCIATE, for one client."""

    def __init__(self, name, peer):
        self.name, self.peer, self.client = name, peer, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if addr[0] == self.peer and self.client in (None, addr):
            self.client = addr
            self.to_destination(data)
        elif self.client:
            header = b"\0\0\0\1" + socket.inet_aton(addr[0]) + struct.pack("!H", addr[1])
            self.transport.sendto(header + data, self.client)

    def to_destination(self, data):
        if len(data) < 10 or data[2]:  # too short, or a fragment
            return
        if data[3] == 1:
            host, end = socket.inet_ntoa(data[4:8]), 8
        elif data[3] == 3:
            end = 5 + data[4]
            host = data[5:end].decode("ascii", "replace")
        else:
            return
        if len(data) < end + 2:
            return
        port = struct.unpack("!H", data[end:end + 2])[0]
        log(svc="proxy", name=self.name, proto="socks5-udp", peer=self.peer,
            target=f"{host}:{port}", ok=True)
        self.transport.sendto(data[end + 2:], (resolve(host), port))


def socks_proxy(name, bind, auth):
    async def udp_associate(reader, writer, peer):
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: UdpRelay(name, peer), local_addr=(bind, 0))
        try:
            port = transport.get_extra_info("sockname")[1]
            await reply(writer, b"\5\0\0\1" + socket.inet_aton(bind) + struct.pack("!H", port))
            # The association lives as long as the TCP connection.
            while not is_down(name):
                with contextlib.suppress(asyncio.TimeoutError):
                    if not await asyncio.wait_for(reader.read(64), DOWN_POLL):
                        break
        finally:
            transport.close()

    async def socks4(reader, writer, peer):
        _, port, raw = struct.unpack("!BH4s", await reader.readexactly(7))
        await reader.readuntil(b"\0")  # user id
        host = socket.inet_ntoa(raw)
        if raw[:3] == b"\0\0\0" and raw[3]:  # SOCKS4a: a name follows
            host = (await reader.readuntil(b"\0"))[:-1].decode()
        try:
            up = await dial(name, bind, host, port, peer, "socks4")
        except (OSError, asyncio.TimeoutError):
            return await reply(writer, b"\0\x5b" + bytes(6))
        await reply(writer, b"\0\x5a" + bytes(6))
        await splice(reader, writer, *up, name)

    async def socks5(reader, writer, peer):
        methods = await read_block(reader)
        if auth:
            if 2 not in methods:
                return await reply(writer, b"\5\xff")
            await reply(writer, b"\5\2")
            await reader.readexactly(1)
            good = (await read_block(reader), await read_block(reader)) == (USER, PASSWORD)
            await reply(writer, b"\1\0" if good else b"\1\1")
            if not good:
                return log(svc="proxy", name=name, proto="socks5", peer=peer,
                           target="AUTH-FAILED", ok=False)
        else:
            await reply(writer, b"\5\0")

        _, command, _, kind = await reader.readexactly(4)
        if kind == 1:
            host = socket.inet_ntoa(await reader.readexactly(4))
        elif kind == 3:
            host = (await read_block(reader)).decode()
        else:
            host = str(ipaddress.ip_address(await reader.readexactly(16)))
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        if command == 3:
            return await udp_associate(reader, writer, peer)
        try:
            up = await dial(name, bind, host, port, peer, "socks5")
        except (OSError, asyncio.TimeoutError):
            return await reply(writer, b"\5\5\0\1" + bytes(6))
        await reply(writer, b"\5\0\0\1" + bytes(6))
        await splice(reader, writer, *up, name)

    async def serve(reader, writer, peer):
        version = (await reader.readexactly(1))[0]
        await (socks4 if version == 4 else socks5)(reader, writer, peer)

    return guarded(name, "socks", serve)


# ---- HTTP CONNECT -----------------------------------------------------------

def http_proxy(name, bind, proto):
    async def serve(reader, writer, peer):
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin1")
        method, target, _ = head.split("\r\n")[0].split(" ")
        if method != "CONNECT":
            return await reply(writer, b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
        host, port = target.rsplit(":", 1)
        try:
            up = await dial(name, bind, host.strip("[]"), int(port), peer, proto)
        except (OSError, asyncio.TimeoutError):
            return await reply(writer, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        await reply(writer, b"HTTP/1.1 200 OK\r\n\r\n")
        await splice(reader, writer, *up, name)

    return guarded(name, proto, serve)


# ---- destinations -----------------------------------------------------------

def destination(label):
    """GET /          who the server saw, as JSON
       GET /bytes/n   n bytes
       GET /slow/n    one line a second, n times"""
    async def handler(reader, writer):
        mortal(writer)
        peer = writer.get_extra_info("peername")[0]
        here = writer.get_extra_info("sockname")
        try:
            request = (await asyncio.wait_for(reader.readline(), 15)).decode("latin1").strip()
            while (await asyncio.wait_for(reader.readline(), 15)).strip():
                pass
            log(svc="dest", label=label, peer=peer, at=f"{here[0]}:{here[1]}", req=request)
            path = request.split(" ")[1] if " " in request else "/"
            ok = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
            if path.startswith("/bytes/"):
                left = int(path.split("/")[2])
                writer.write(f"{ok}Content-Length: {left}\r\n\r\n".encode())
                chunk = b"x" * 65536
                while left > 0:
                    writer.write(chunk[:left])
                    left -= len(chunk)
                    await writer.drain()
            elif path.startswith("/slow/"):
                writer.write(f"{ok}\r\n".encode())
                for i in range(int(path.split("/")[2])):
                    await reply(writer, f"tick {i}\n".encode())
                    await asyncio.sleep(1)
            else:
                body = json.dumps({"seen_from": peer, "at": here[0], "port": here[1],
                                   "label": label}).encode() + b"\n"
                writer.write(f"{ok}Content-Length: {len(body)}\r\n\r\n".encode() + body)
            await writer.drain()
        except Exception as e:
            log(svc="dest", label=label, peer=peer, req="ERROR", err=repr(e))
        finally:
            writer.close()
    return handler


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        log(svc="udp-echo", peer=addr[0], n=len(data))
        self.transport.sendto(json.dumps({"seen_from": addr[0]}).encode() + b" " + data, addr)


class Dns(asyncio.DatagramProtocol):
    """Answers A and AAAA for NAMES, and "no such name" for everything else."""

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            answer = self.answer(data, addr[0])
        except (IndexError, struct.error, UnicodeDecodeError):
            return  # not a DNS query
        self.transport.sendto(answer, addr)

    @staticmethod
    def answer(data, peer):
        i, labels = 12, []
        while data[i]:
            labels.append(data[i + 1:i + 1 + data[i]].decode())
            i += data[i] + 1
        name = ".".join(labels).lower()
        qtype = struct.unpack("!H", data[i + 1:i + 3])[0]
        question = data[12:i + 5]
        log(svc="dns", peer=peer, name=name, qtype=qtype)

        known = NAMES.get(name)
        v4, v6 = known or (None, None)
        address = b""
        if qtype == 1 and v4:
            address = socket.inet_pton(socket.AF_INET, v4)
        elif qtype == 28 and v6:
            address = socket.inet_pton(socket.AF_INET6, v6)
        flags = 0x8180 if known else 0x8183
        out = data[:2] + struct.pack("!HHHHH", flags, 1, 1 if address else 0, 0, 0) + question
        if address:  # name: pointer to the question; class IN; 30 seconds
            out += struct.pack("!HHHIH", 0xC00C, qtype, 1, 30, len(address)) + address
        return out


# ---- start ------------------------------------------------------------------

async def main():
    global _events
    os.makedirs(CONTROL, exist_ok=True)
    os.makedirs(os.path.dirname(EVENTS), exist_ok=True)
    _events = open(EVENTS, "a", buffering=1)

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(CERT, KEY)
    serve = functools.partial(asyncio.start_server, backlog=1024)
    await serve(socks_proxy("A", PROXY_A, auth=False), PROXY_A, 1080)
    await serve(http_proxy("A-http", PROXY_A, "http"), PROXY_A, 8080)
    await serve(http_proxy("A-https", PROXY_A, "https"), PROXY_A, 8443, ssl=tls)
    await serve(socks_proxy("B", PROXY_B, auth=True), PROXY_B, 1080)
    for ip in DESTINATIONS:
        await serve(destination(ip), ip, 80)
        await serve(destination(ip), ip, 8080)
        await serve(destination(ip + "-tls"), ip, 443, ssl=tls)

    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Dns, local_addr=(DNS_IP, 53))
    for address in UDP_ECHO:
        await loop.create_datagram_endpoint(UdpEcho, local_addr=address)
    log(svc="lab", msg="up")
    await asyncio.Event().wait()


if __name__ == "__main__":
    # The usual 1024 are not enough when programs connect as fast as they can.
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(most, 65536), most))
    asyncio.run(main())

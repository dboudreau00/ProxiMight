/*
 * backend_windivert.c: per-application redirection on Windows.
 *
 * What happens to a connection
 * ----------------------------
 *  1. An application connects. The driver reports who opened what (socket layer),
 *     the lookup thread finds out at once which program that is, and the driver hands
 *     over the first packet (network layer), which the pump thread holds back. The
 *     report always comes first, see pmx_windivert_reports.h.
 *  2. The judge thread finds the host name, asks the engine for the verdict and, for a
 *     proxied connection, tells the relay where it is really going.
 *  3. The pump thread carries the verdict out:
 *       direct  the packet leaves as it came
 *       block   the attempt is ended at once and nothing leaves
 *       proxy   every packet is readdressed to the relay and back
 *
 *         application sees   10.0.0.5:52344   <-> 93.184.216.34:443
 *         relay sees         127.0.0.1:<alias> <-> 127.0.0.1:<relay>
 *
 * Why the relay's side is loopback and not the addresses swapped round, as the
 * driver's streamdump sample has it: swapped packets look like a connection from
 * the Internet. The Windows Firewall blocks those unless it is given a hole, the
 * relay would have to listen where the network can reach it, and if this process
 * is killed the relay's last segments leave for the real destination. On loopback
 * none of that can happen.
 *
 * The rules that keep it from leaking
 * -----------------------------------
 *  - A connection attempt is held until there is a verdict. No room, no relay or no
 *    proxy path means it is refused, unless the user chose to fail open. A program
 *    that cannot be identified gets the strictest of the rules that may be for it.
 *  - A UDP verdict is for one program: see "who has which UDP port" below.
 *  - pmx_nat remembers what was relayed and refuses what it cannot place.
 *  - Stop resets every relayed connection and waits until Windows no longer lists
 *    it before the driver handle is closed. Closing it any earlier would let the
 *    application's next segment go to the real destination.
 *  - What gets past the handle that takes the packets, because that handle is lost, is
 *    dropped by one below it. See "three handles" and "the driver is lost" below.
 *
 * This program's own connections are exempt: the relay's way to the proxy must not
 * be sent back into the relay. Packets injected here are not captured again by the
 * same handle; packets another driver injected keep their "impostor" mark, which
 * makes WinDivert count their TTL down, so two drivers cannot pass one back and
 * forth for ever.
 *
 * Out of reach: connections that were open before Start, traffic inside this
 * machine, ICMP, and what virtual machines forward.
 */
#include "proximight/pmx_backend.h"
#include "proximight/pmx_dnsmap.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_nat.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_procinfo.h"
#include "proximight/pmx_relay.h"
#include "proximight/pmx_thread.h"

#include "pmx_windivert_ask.h"
#include "pmx_windivert_packet.h"
#include "pmx_windivert_reports.h"
#include "pmx_windivert_system.h"

#include <ws2tcpip.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- three handles for the packets --------------------------------------
 *
 * A handle sees only what comes from above it, so with these priorities the machine is
 * closed whenever the first one is not there, without anybody having to notice:
 *
 *   net   100  takes every packet that leaves and hands it to the pump
 *   plug   99  drops every packet that leaves and was not taken: none, normally
 *   out    98  sends what the pump lets go, past the two above
 *
 * All of them are above the usual 0, so that this backend sees an application's packets
 * before any other WinDivert program has changed them. */
#define NET_PRIORITY 100
#define PLUG_PRIORITY 99
#define OUT_PRIORITY 98
#define QUEUE_PACKETS 16384u
#define QUEUE_BYTES (32u * 1024 * 1024)
#define QUEUE_MS 4000u
#define REPORTS_MS 16000u /* they are never too old, and this is the most there is */

#define BATCH 128
#define BATCH_BYTES (1024u * 1024)

#define CONNECTIONS 32768u
#define QUESTIONS 1024u
#define REPORTS 4096u
#define REPORT_MAX_AGE_S 5
#define CANDIDATES 8   /* processes that can share a UDP port and be told apart */
#define CHANGES 4096u  /* of users of UDP ports, until the packets catch up     */
#define PROGRAMS 256
#define LOOKUP_MS 3000 /* how long a connection waits for its program's name    */

#define HOLD_PACKETS 2048u
#define HOLD_BYTES (8u * 1024 * 1024)
#define HOLD_PER_CONNECTION 8u
#define HOLD_MS 10000u

#define STALE_MS 100u /* the shortest time the driver can let a packet wait    */

#define TICK_MS 250u
#define DRAIN_CHECK_MS 15u
#define DRAIN_MS 2000u
#define COMPLAIN_MS 10000u

/* The largest segment size the relay is told to use towards the application. That leg
 * is only memory, so large segments save most of the work: a download runs four times
 * as fast as with the network's 1460 bytes. */
#define RELAY_MSS 32000u

#define DNS_PORT 53
#define RESOLVERS_MS 10000u /* how old the list of DNS servers may get */

typedef struct wd_impl wd_impl;

/* What leaves the machine and is judged: all but a request for an address from an adapter
 * that has none. A packet that was taken goes on where the routes say, whatever adapter
 * it came from, and with a VPN or a virtual switch that is another one: the adapter would
 * not get an address for as long as this program runs. The request is a broadcast and
 * stays in the local network. Once there is an address, see is_dhcp. IPv6 needs a branch
 * of its own, because every test of an IPv4 address is false for it. */
#define JUDGED                                                                    \
    "(tcp or (udp and (ipv6? true: (ip.SrcAddr != 0.0.0.0 or "                    \
    "ip.DstAddr != 255.255.255.255 or udp.SrcPort != 68 or udp.DstPort != 67))))"

/* What differs between IPv4 and IPv6. */
typedef struct wd_family {
    wd_impl *im;
    uint8_t family;
    uint8_t loopback[16];
    pmx_relay *relay; /* NULL when this family has no loopback listener */
    pmx_port port;    /* 0 then; fixed while the threads run            */
    volatile LONG64 *flow_of; /* alias -> flow id, for the relay's callbacks */
} wd_family;

typedef struct wd_verdict {
    uint32_t slot, generation;
    pmx_nat_state state;
    bool by_table; /* Windows was asked who has the socket, which is who has it now */
    uint64_t flow_id;
} wd_verdict;

typedef struct wd_program {
    uint64_t used;
    pmx_proc_info info;
} wd_program;

/* Who sends from a local UDP port. */
typedef struct wd_port {
    uint64_t socket; /* the driver's number for it, 0 = there since before Start */
    uint32_t pid;    /* 0 = nobody known                                         */
    bool shared;     /* more than one socket had it at the same time             */
} wd_port;

typedef struct wd_change {
    int64_t at;
    uint64_t socket;
    uint32_t pid;
    uint16_t lport;
    uint8_t family;
    bool closed;
} wd_change;

typedef struct wd_stats {
    uint64_t direct, relayed, refused, leaked;
    uint64_t packets, rewritten;
    uint64_t lost; /* could not be sent or understood, or there was no room */
} wd_stats;

struct wd_impl {
    const pmx_wd_system *sys;
    const pmx_wd_api *api;
    HANDLE sock;           /* socket layer: who opens what                */
    HANDLE net, plug, out; /* network layer: the packets, see at the top  */
    HANDLE kept;           /* the last `plug`, while a lost start is repeated */

    pmx_mutex *mutex; /* the callbacks and `running` */
    bool running;
    pmx_flow_cb flow_cb;
    void *flow_user;
    pmx_decide_fn decide;
    void *decide_user;
    pmx_outcome_cb outcome_cb;
    void *outcome_user;

    pmx_thread *lookup_thread, *judge_thread, *pump_thread;
    wd_family fam[2];
    pmx_dnsmap *names;
    pmx_ask *ask;
    uint32_t own_pid;

    /* judge -> pump */
    SRWLOCK verdict_lock;
    wd_verdict verdicts[QUESTIONS];
    size_t verdict_len;
    HANDLE wake;
    HANDLE drained;
    volatile LONG stopping;
    volatile LONG let_out; /* the user chose fail open, as of the latest verdict */
    volatile LONG blind;   /* the driver no longer says who uses which socket     */

    /* lookup and judge: the programs behind recent connections */
    SRWLOCK program_lock;
    wd_program programs[PROGRAMS];
    uint64_t program_clock;

    /* the system's DNS servers: written by the judge, read by both */
    SRWLOCK resolver_lock;
    pmx_wd_server resolvers[32];
    size_t resolver_len;
    uint64_t resolver_ms;

    /* judge only */
    struct {
        pmx_wd_server at;
        uint64_t ms;
    } not_dns[8]; /* asked on port 53, and not on that list when last looked up */
    uint64_t next_flow;

    /* pump only, and whoever clears up after it has ended */
    uint8_t *batch;
    pmx_wd_address *batch_addr;
    HANDLE received;
    pmx_nat *nat;
    pmx_hold *hold;
    wd_stats stats;
    uint64_t complained_ms;
    HANDLE reported;
    pmx_reports *reports;
    bool asked, all_reported; /* about the reports for this batch of packets      */
    int64_t reports_since;    /* what was reported before is void                 */
    int64_t ahead;            /* the ports are known as of then, and not before   */
    wd_port *ports[2];        /* local UDP port -> who has it                     */
    wd_change changes[CHANGES];
    size_t change_len;
    uint64_t drain_until_ms;
    size_t survivors;
};

static wd_family *family_of(wd_impl *im, uint8_t family) {
    return &im->fam[family == 6 ? 1 : 0];
}

static void report(wd_impl *im, uint64_t flow_id, pmx_outcome outcome,
                   const char *detail) {
    pmx_mutex_lock(im->mutex);
    pmx_outcome_cb cb = im->outcome_cb;
    void *user = im->outcome_user;
    pmx_mutex_unlock(im->mutex);
    if (cb != NULL && flow_id != 0) {
        cb(user, flow_id, outcome, detail);
    }
}

/* ---- pump: sending ------------------------------------------------------ */

static void complain(wd_impl *im, uint64_t now, const char *what, DWORD error) {
    im->stats.lost++;
    if (im->complained_ms == 0 || now - im->complained_ms > COMPLAIN_MS) {
        im->complained_ms = now;
        PMX_LOGW("[backend:windivert] %s (error %lu)", what, (unsigned long)error);
    }
}

static void send_packets(wd_impl *im, const void *bytes, UINT size,
                         const pmx_wd_address *addr, UINT count) {
    if (count != 0 &&
        !im->api->send_ex(im->out, bytes, size, NULL, 0, addr,
                          count * (UINT)sizeof(*addr), NULL)) {
        complain(im, pmx_now_ms(), "a packet could not be sent", GetLastError());
    }
}

/* Hand the application a packet we made ourselves. */
static void inject(wd_impl *im, const uint8_t *packet, size_t size, uint8_t family,
                   uint32_t if_index, uint32_t sub_if_index) {
    pmx_wd_address a;
    memset(&a, 0, sizeof(a));
    a.layer = PMX_WD_LAYER_NETWORK;
    a.ipv6 = family == 6;
    a.ip_checksum = a.tcp_checksum = a.udp_checksum = 1;
    a.network.if_index = if_index;
    a.network.sub_if_index = sub_if_index;
    send_packets(im, packet, (UINT)size, &a, 1);
}

/* The reset that answers a segment, back to whoever sent it. */
static size_t build_reset(uint8_t *out, const pmx_packet *p) {
    pmx_conn_key k;
    pmx_packet_key(p, &k);
    if (p->tcp.flags & PMX_TCP_ACK) {
        return pmx_packet_build_tcp(out, &k, PMX_TCP_RST, p->tcp.ack, 0, 0);
    }
    uint32_t next = p->tcp.seq + p->tcp.payload +
                    ((p->tcp.flags & PMX_TCP_SYN) ? 1u : 0u) +
                    ((p->tcp.flags & PMX_TCP_FIN) ? 1u : 0u);
    return pmx_packet_build_tcp(out, &k, PMX_TCP_RST | PMX_TCP_ACK, 0, next, 0);
}

/* Tell the application that this packet goes nowhere. For UDP that is a "port
 * unreachable", which works like a genuine one: at once when the Windows Firewall is
 * off, and not at all with its default rules, which keep every such message from
 * programs. They then see silence, as with any closed port. */
static void refuse(wd_impl *im, const pmx_packet *p, const pmx_wd_address *a) {
    uint8_t out[PMX_PACKET_REPLY_MAX];
    size_t n;
    if (p->proto == PMX_PROTO_UDP) {
        n = pmx_packet_build_unreachable(out, p);
    } else {
        pmx_conn_key k;
        pmx_packet_key(p, &k);
        if ((p->tcp.flags & (PMX_TCP_SYN | PMX_TCP_ACK)) == PMX_TCP_SYN &&
            im->sys->end_connection(&k)) {
            return;
        }
        n = build_reset(out, p);
    }
    inject(im, out, n, p->family, a->network.if_index, a->network.sub_if_index);
}

/* Another program on this machine is trying the relay's port. The relay tells
 * connections apart by their source port alone, so one that got through on the
 * right port could take over a tunnel and the proxy login that goes with it. The
 * packets this backend sends to the relay are not captured again, so everything
 * that shows up here is a stranger, whatever port it comes from. */
static void turn_away(wd_impl *im, const pmx_packet *p) {
    if (p->proto != PMX_PROTO_TCP || (p->tcp.flags & PMX_TCP_RST)) {
        return;
    }
    uint8_t out[PMX_PACKET_REPLY_MAX];
    size_t n = build_reset(out, p);
    pmx_wd_address a;
    memset(&a, 0, sizeof(a));
    a.layer = PMX_WD_LAYER_NETWORK;
    a.outbound = 1; /* loopback has no other direction */
    a.loopback = 1;
    a.ipv6 = p->family == 6;
    a.ip_checksum = a.tcp_checksum = 1;
    send_packets(im, out, (UINT)n, &a, 1);
}

/* ---- pump: readdressing -------------------------------------------------
 *
 * What counts in the address of a packet handed back to the driver. Each field was
 * varied on its own on Windows 11 (22621) with WinDivert 2.2.2:
 *
 *   to the relay        outbound = 1. Windows routes the packet by its new
 *                       destination, so any interface index works (0, 1 and 9999
 *                       were tried).
 *   to the application  outbound = 0, with the interface index AND sub-interface
 *                       index of the network the application's packets leave by.
 *                       The relay's packet carries those of the loopback interface
 *                       (1/0); with these, or any other wrong ones, the packet is
 *                       lost without a send error. They are therefore remembered
 *                       from the application's latest packet.
 *   either way          the `loopback` flag is information only.
 *
 * Checksums: the driver marks the header checksum of every IPv4 packet as valid,
 * but that of an outbound one is empty. An answer that keeps both is lost without
 * an error as well, so the header checksum is always computed here. The TCP mark
 * is right: 0 for what the network card would have finished, 1 for the relay's
 * packets. */

static void to_relay(wd_impl *im, pmx_packet *p, pmx_wd_address *a,
                     pmx_nat_entry *e) {
    const wd_family *f = family_of(im, p->family);
    bool checksum_ok = a->tcp_checksum != 0;
    /* Answers go back in where the application's packets come out. */
    e->if_index = a->network.if_index;
    e->sub_if_index = a->network.sub_if_index;
    if (pmx_packet_raise_mss(p, RELAY_MSS) || pmx_packet_not_urgent(p)) {
        checksum_ok = false;
    }
    pmx_packet_readdress(p, f->loopback, e->alias, f->loopback, f->port, checksum_ok);
    a->ip_checksum = a->tcp_checksum = 1;
    im->stats.rewritten++;
}

static void to_application(wd_impl *im, pmx_packet *p, pmx_wd_address *a,
                           const pmx_nat_entry *e) {
    pmx_packet_readdress(p, e->key.raddr, e->key.rport, e->key.laddr, e->key.lport,
                         a->tcp_checksum != 0);
    a->ip_checksum = a->tcp_checksum = 1;
    a->outbound = 0;
    a->loopback = 0;
    a->network.if_index = e->if_index;
    a->network.sub_if_index = e->sub_if_index;
    im->stats.rewritten++;
}

/* ---- pump: DNS ---------------------------------------------------------- */

static bool is_resolver(wd_impl *im, uint8_t family, const uint8_t *ip) {
    bool found = false;
    AcquireSRWLockShared(&im->resolver_lock);
    for (size_t i = 0; i < im->resolver_len && !found; i++) {
        found = im->resolvers[i].family == family &&
                memcmp(im->resolvers[i].ip, ip, 16) == 0;
    }
    ReleaseSRWLockShared(&im->resolver_lock);
    return found;
}

/* Learn names from an answer before the application gets it, so the name is known
 * by the time it connects. A name decides which rule applies, so whoever could make
 * one up could pick the rule: only a DNS server Windows is configured to use is
 * believed, and only when it answers a question that was seen going out. */
static void learn_names(wd_impl *im, const pmx_packet *p, const pmx_wd_address *a,
                        uint64_t now) {
    pmx_conn_key answer, question;
    pmx_packet_key(p, &answer);
    if (p->data_len < 12 || !is_resolver(im, p->family, answer.laddr)) {
        return;
    }
    const uint8_t *msg = p->ip + p->data;
    size_t len = p->data_len;
    if (a->loopback) {
        /* A DNS server on this machine. Questions to it are not captured, so there
         * is nothing to match the answer with. */
        if (p->proto != PMX_PROTO_UDP) {
            return;
        }
    } else {
        question = answer;
        question.lport = answer.rport;
        question.rport = answer.lport;
        memcpy(question.laddr, answer.raddr, 16);
        memcpy(question.raddr, answer.laddr, 16);
        const pmx_nat_entry *e = pmx_nat_find(im->nat, &question);
        if (e == NULL || e->state != PMX_NAT_DIRECT) {
            return;
        }
        if (p->proto == PMX_PROTO_UDP) {
            uint16_t id = (uint16_t)((msg[0] << 8) | msg[1]);
            bool asked = false;
            for (unsigned i = 0; i < PMX_ARRAY_LEN(e->dns_id) && i < e->dns_n; i++) {
                asked = asked || e->dns_id[i] == id;
            }
            if (!asked) {
                return;
            }
        }
    }
    if (p->proto == PMX_PROTO_TCP) {
        /* Good enough for DNS over TCP: a whole message in one segment. */
        if (((size_t)msg[0] << 8 | msg[1]) != len - 2) {
            return;
        }
        msg += 2;
        len -= 2;
    }
    pmx_dnsmap_feed(im->names, msg, len, now);
}

static void note_question(pmx_nat_entry *e, const pmx_packet *p) {
    if (e != NULL && p->dport == DNS_PORT && p->data_len >= 2) {
        const uint8_t *b = p->ip + p->data;
        const unsigned ring = PMX_ARRAY_LEN(e->dns_id);
        /* Counts to twice the ring and back, so "how many" stays right. */
        e->dns_id[e->dns_n % ring] = (uint16_t)((b[0] << 8) | b[1]);
        e->dns_n = (uint8_t)(e->dns_n + 1u < 2 * ring ? e->dns_n + 1u : ring);
    }
}

/* ---- pump: verdicts ----------------------------------------------------- */

static bool stopping(wd_impl *im) {
    return InterlockedCompareExchange(&im->stopping, 0, 0) != 0;
}

/* ---- pump: who has which UDP port ---------------------------------------
 *
 * A UDP verdict is for one program, but the next one on the same port, sending to the
 * same place, looks just the same in a packet. So every change of a port's user voids
 * what was decided before. The driver's reports say when that was, and they are applied
 * in time with the packets, whichever of the two were read first. The sockets that were
 * there before Start are read from Windows.
 *
 * A port that had two sockets at the same time stays marked as shared: which of them
 * is still there only Windows' tables can tell, and then everyone who has it is judged.
 * Those tables know who has a port now, not who had it when a datagram was sent. So such
 * a verdict is not used when the port has changed hands since (has_moved).
 */
static void use_port(wd_impl *im, const wd_change *c) {
    wd_port *p = &im->ports[c->family == 6 ? 1 : 0][c->lport];
    const bool its_own = p->pid != 0 && p->pid == c->pid &&
                         (p->socket == c->socket || p->socket == 0);
    if (c->closed) {
        if (p->pid != 0 && !its_own) {
            return; /* not the one who has it. Every close is reported twice, and by the
                     * second time it can be somebody else's */
        }
        p->pid = 0;
        p->socket = 0;
    } else {
        /* What a driver puts back, this one included, is reported as a socket of the
         * system that never closes. Nobody can tell it from a real one, so only a real
         * one from before Start counts as somebody else. */
        if (c->pid <= PMX_SYSTEM_PID && p->pid != 0) {
            return;
        }
        if (its_own) {
            p->socket = c->socket;
            return;
        }
        p->shared = p->shared || p->pid > PMX_SYSTEM_PID || (p->pid != 0 && p->socket == 0);
        p->pid = c->pid;
        p->socket = c->socket;
    }
    pmx_nat_udp_user(im->nat, c->family, c->lport, c->at);
}

static void apply_changes(wd_impl *im, int64_t until) {
    size_t n = 0;
    while (n < im->change_len && im->changes[n].at <= until) {
        use_port(im, &im->changes[n++]);
    }
    if (n > 0) {
        im->change_len -= n;
        memmove(im->changes, im->changes + n, im->change_len * sizeof(im->changes[0]));
    }
}

static void add_change(wd_impl *im, const wd_change *c) {
    if (im->change_len == CHANGES) { /* sockets come and go, and nobody sends anything */
        im->ahead = im->changes[CHANGES / 2].at;
        apply_changes(im, im->ahead);
    }
    size_t i = im->change_len++;
    for (; i > 0 && im->changes[i - 1].at > c->at; i--) {
        im->changes[i] = im->changes[i - 1];
    }
    im->changes[i] = *c;
}

/* Did somebody else get the port of this entry after its first packet, or did one of
 * those who had it close? */
static bool has_moved(wd_impl *im, const pmx_nat_entry *e) {
    const pmx_conn_key *k = &e->key;
    if (k->proto != PMX_PROTO_UDP) {
        return false; /* the tables have the whole connection, not just the port */
    }
    if (pmx_nat_udp_since(im->nat, k->family, k->lport) > e->born) {
        return true;
    }
    const uint32_t pid = im->ports[k->family == 6 ? 1 : 0][k->lport].pid;
    for (size_t i = 0; i < im->change_len; i++) {
        const wd_change *c = &im->changes[i];
        if (c->at > e->born && c->lport == k->lport && c->family == k->family &&
            c->pid > PMX_SYSTEM_PID && (c->closed || c->pid != pid)) {
            return true;
        }
    }
    return false;
}

static void on_port_in_use(void *user, uint8_t family, uint16_t lport, uint32_t pid) {
    wd_port *p = &((wd_impl *)user)->ports[family == 6 ? 1 : 0][lport];
    p->shared = p->shared || p->pid != 0;
    p->pid = pid;
    p->socket = 0;
}

/* From nothing: at Start, and when the driver may have lost some of its reports. */
static bool learn_ports(wd_impl *im) {
    LARGE_INTEGER now;
    for (int i = 0; i < 2; i++) {
        for (size_t port = 0; port < 65536; port++) {
            im->ports[i][port].pid = 0;
        }
    }
    im->change_len = 0;
    const bool ok = im->sys->udp_ports(on_port_in_use, im);
    QueryPerformanceCounter(&now);
    im->reports_since = im->ahead = now.QuadPart;
    pmx_nat_udp_doubt(im->nat, now.QuadPart);
    return ok;
}

/* The socket layer has addresses as host order words, last word first, with IPv4
 * mapped into IPv6. */
static void put_address(uint8_t out[16], const UINT32 in[4], bool v6) {
    if (!v6) {
        UINT32 a = htonl(in[0]);
        memcpy(out, &a, 4);
        return;
    }
    for (int i = 0; i < 4; i++) {
        UINT32 a = htonl(in[3 - i]);
        memcpy(out + i * 4, &a, 4);
    }
}

/* A socket for both families can report an IPv4 destination as ::ffff:a.b.c.d. The
 * packets are IPv4 then. */
static void unmap(pmx_conn_key *k) {
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    if (k->family == 6 && memcmp(k->raddr, mapped, 12) == 0) {
        memmove(k->raddr, k->raddr + 12, 4);
        memset(k->raddr + 4, 0, 12);
        memmove(k->laddr, k->laddr + 12, 4);
        memset(k->laddr + 4, 0, 12);
        k->family = 4;
    }
}

static void on_report(void *user, const pmx_wd_address *a) {
    wd_impl *im = (wd_impl *)user;
    const pmx_wd_socket *s = &a->socket;
    const bool closed = a->event == PMX_WD_EVENT_SOCKET_CLOSE;
    if (!closed && a->event != PMX_WD_EVENT_SOCKET_CONNECT) {
        return;
    }
    pmx_conn_key k;
    memset(&k, 0, sizeof(k));
    k.family = a->ipv6 ? 6 : 4;
    k.proto = s->proto;
    k.lport = s->lport;
    k.rport = s->rport;
    put_address(k.laddr, s->laddr, a->ipv6 != 0);
    put_address(k.raddr, s->raddr, a->ipv6 != 0);
    unmap(&k);
    if (s->proto == PMX_PROTO_UDP) {
        wd_change c = {a->timestamp, s->endpoint, s->pid, s->lport, k.family, closed};
        add_change(im, &c);
        if (closed) { /* one for both families is reported once, and may have sent as both */
            c.family = k.family == 6 ? 4 : 6;
            add_change(im, &c);
        }
    }
    if (!closed) {
        pmx_ask_report(im->ask, &k, s->pid, a->timestamp);
    }
}

/* Is everything known that the driver had to report before this batch of packets?
 * Asked for the packets that depend on it, so at most once per batch. If the answer is
 * no, no report is relied on: Windows' tables say who has the socket. */
static bool all_reported(wd_impl *im) {
    if (!im->asked) {
        im->asked = true;
        im->all_reported = pmx_reports_complete(im->reports);
        if (pmx_reports_lost(im->reports)) {
            learn_ports(im);
        }
    }
    return im->all_reported;
}

/* ---- pump: new connections ---------------------------------------------- */

/* UDP gets half of the room, so that a flood of it from one program does not keep the
 * others from connecting. */
static bool is_crowded(wd_impl *im) {
    return pmx_hold_half_full(im->hold) || pmx_ask_waiting(im->ask) >= QUESTIONS / 2;
}

/* Hold the first packet of a new connection and ask the judge about it. */
static void ask_about(wd_impl *im, const pmx_packet *p, const pmx_wd_address *a,
                      pmx_nat_entry *e, uint64_t now) {
    e->if_index = a->network.if_index;
    e->sub_if_index = a->network.sub_if_index;
    pmx_question q;
    memset(&q, 0, sizeof(q));
    q.key = e->key;
    q.slot = pmx_nat_slot(im->nat, e);
    q.generation = e->generation;
    q.alias = e->alias;
    q.seen_at = a->timestamp;
    q.reported = all_reported(im);
    q.not_before = im->reports_since;
    if (p->proto == PMX_PROTO_UDP) {
        const int64_t since = pmx_nat_udp_since(im->nat, p->family, p->sport);
        q.not_before = since > q.not_before ? since : q.not_before;
        q.shared = im->ports[p->family == 6 ? 1 : 0][p->sport].shared;
    }
    if (stopping(im) || (p->proto == PMX_PROTO_UDP && is_crowded(im)) ||
        !pmx_hold_push(im->hold, q.slot, q.generation, p->ip, p->size, a, now) ||
        !pmx_ask_push(im->ask, &q, now, LOOKUP_MS)) {
        /* No room to think about it. TCP asks again in a second. */
        pmx_hold_take(im->hold, q.slot, q.generation, NULL, NULL);
        pmx_nat_forget(im->nat, e);
        im->stats.lost++;
    }
}

typedef struct release_ctx {
    wd_impl *im;
    pmx_nat_entry *e;
} release_ctx;

static void release_held(void *user, void *packet, size_t size, void *meta) {
    release_ctx *c = (release_ctx *)user;
    pmx_wd_address a = *(const pmx_wd_address *)meta;
    pmx_packet p;
    if (!pmx_packet_parse(packet, size, &p)) {
        return;
    }
    switch (c->e->state) {
    case PMX_NAT_DIRECT:
        break;
    case PMX_NAT_RELAYED:
        to_relay(c->im, &p, &a, c->e);
        break;
    default:
        refuse(c->im, &p, &a);
        return;
    }
    send_packets(c->im, packet, (UINT)size, &a, 1);
}

static void apply_verdicts(wd_impl *im, uint64_t now) {
    for (;;) {
        wd_verdict v[32];
        AcquireSRWLockExclusive(&im->verdict_lock);
        size_t n = im->verdict_len < PMX_ARRAY_LEN(v) ? im->verdict_len
                                                      : PMX_ARRAY_LEN(v);
        memcpy(v, im->verdicts, n * sizeof(v[0]));
        im->verdict_len -= n;
        memmove(im->verdicts, im->verdicts + n,
                im->verdict_len * sizeof(im->verdicts[0]));
        ReleaseSRWLockExclusive(&im->verdict_lock);
        if (n == 0) {
            return;
        }
        for (size_t i = 0; i < n; i++) {
            pmx_nat_entry *e = pmx_nat_at(im->nat, v[i].slot, v[i].generation);
            if (e != NULL && v[i].by_table && has_moved(im, e)) {
                im->stats.lost += pmx_hold_take(im->hold, v[i].slot, v[i].generation, NULL,
                                                NULL);
                pmx_nat_forget(im->nat, e);
                continue;
            }
            if (e == NULL || !pmx_nat_settle(im->nat, e, v[i].state, now)) {
                continue; /* the application gave up in the meantime */
            }
            e->tag = v[i].flow_id;
            release_ctx c = {im, e};
            /* When something new has begun on the same port, a datagram from before is
             * still good, but a connection attempt was given up, and there is nobody
             * left to be told about a refusal. */
            const bool late = e->replaced && (e->key.proto == PMX_PROTO_TCP ||
                                              e->state != PMX_NAT_DIRECT);
            pmx_hold_take(im->hold, v[i].slot, v[i].generation, late ? NULL : release_held,
                          &c);
            if (e->replaced) {
                pmx_nat_forget(im->nat, e);
            }
        }
    }
}

/* ---- pump: packets ------------------------------------------------------ */

/* An application's packet on its way out. True: send it, as it now is. */
static bool from_application(wd_impl *im, pmx_packet *p, pmx_wd_address *a,
                             uint64_t now) {
    pmx_nat_entry *e = NULL;
    pmx_nat_act act;
    pmx_conn_key k;
    if (p->proto == PMX_PROTO_TCP) {
        bool syn = (p->tcp.flags & (PMX_TCP_SYN | PMX_TCP_ACK)) == PMX_TCP_SYN;
        if (!syn && !pmx_nat_guarded(im->nat, p->family, p->sport)) {
            return true; /* nearly all traffic ends here */
        }
        pmx_packet_key(p, &k);
        p->tcp.at = a->timestamp;
        act = pmx_nat_tcp_out(im->nat, &k, &p->tcp, now, &e);
    } else if (p->proto == PMX_PROTO_UDP) {
        pmx_packet_key(p, &k);
        if (!all_reported(im)) {
            pmx_nat_udp_doubt(im->nat, a->timestamp); /* then no verdict is used twice */
        }
        if (a->timestamp < im->ahead) {
            im->stats.lost++; /* nobody can say any more who had the port at that time */
            return false;
        }
        apply_changes(im, a->timestamp);
        act = pmx_nat_udp_out(im->nat, &k, now, a->timestamp, &e);
        note_question(e, p);
    } else {
        im->stats.lost++; /* says it is TCP or UDP and has no such header */
        return false;
    }
    switch (act) {
    case PMX_NAT_PASS:
        return true;
    case PMX_NAT_TO_RELAY:
        to_relay(im, p, a, e);
        return true;
    case PMX_NAT_ASK:
        ask_about(im, p, a, e, now);
        return false;
    case PMX_NAT_WAIT:
        if (p->proto == PMX_PROTO_UDP &&
            (is_crowded(im) || !pmx_hold_push(im->hold, pmx_nat_slot(im->nat, e),
                                              e->generation, p->ip, p->size, a, now))) {
            im->stats.lost++;
        }
        return false;
    case PMX_NAT_REFUSE:
        refuse(im, p, a);
        return false;
    default:
        im->stats.lost += p->proto == PMX_PROTO_UDP;
        return false;
    }
}

static bool handle_packet(wd_impl *im, pmx_packet *p, pmx_wd_address *a,
                          uint64_t now) {
    if (a->outbound && !a->loopback) {
        return from_application(im, p, a, now);
    }
    if (p->sport == DNS_PORT) {
        learn_names(im, p, a, now);
        return true;
    }
    const wd_family *f = family_of(im, p->family);
    if (a->loopback && p->proto == PMX_PROTO_TCP && f->port != 0 &&
        p->sport == f->port) {
        pmx_nat_entry *e = NULL;
        if (pmx_nat_tcp_from_relay(im->nat, p->family, p->dport, &p->tcp, now, &e) !=
            PMX_NAT_TO_APP) {
            return false;
        }
        to_application(im, p, a, e);
        return true;
    }
    turn_away(im, p);
    return false;
}

static void handle_batch(wd_impl *im, uint8_t *bytes, UINT size, pmx_wd_address *a,
                         UINT count) {
    uint64_t now = pmx_now_ms();
    UINT at = 0, run_at = 0, run_first = 0, i = 0;
    pmx_reports_take(im->reports);
    im->asked = false;
    for (; i < count && at < size; i++) {
        pmx_packet p;
        if (!pmx_packet_parse(bytes + at, size - at, &p)) {
            complain(im, now, "the driver delivered a packet that cannot be read", 0);
            break; /* without its length the rest of the batch is lost too */
        }
        im->stats.packets++;
        if (!handle_packet(im, &p, &a[i], now)) {
            send_packets(im, bytes + run_at, at - run_at, &a[run_first], i - run_first);
            run_at = at + p.size;
            run_first = i + 1;
        }
        at += p.size;
    }
    send_packets(im, bytes + run_at, at - run_at, &a[run_first], i - run_first);
}

static void on_expired(void *user, pmx_nat_entry *e) {
    wd_impl *im = (wd_impl *)user;
    if (e->state == PMX_NAT_PENDING) {
        pmx_hold_take(im->hold, pmx_nat_slot(im->nat, e), e->generation, NULL, NULL);
    } else if (e->state == PMX_NAT_RELAYED && !e->answered) {
        report(im, e->tag, PMX_OUTCOME_FAILED, "The local relay did not answer");
    }
}

/* From the top down, so that nothing gets out between two of them. */
static void close_packet_handles(wd_impl *im) {
    HANDLE *const all[] = {&im->net, &im->plug, &im->out};
    for (size_t i = 0; i < PMX_ARRAY_LEN(all); i++) {
        if (*all[i] != NULL) {
            im->api->close(*all[i]);
            *all[i] = NULL;
        }
    }
}

/* ---- pump: stopping ----------------------------------------------------- */

/* Reset one relayed connection towards its application. */
static void reset_application(void *user, pmx_nat_entry *e) {
    wd_impl *im = (wd_impl *)user;
    uint8_t out[PMX_PACKET_REPLY_MAX];
    size_t n;
    if (!e->answered && !im->sys->end_connection(&e->key)) {
        /* Still connecting. A reset would only make it try again, and the retry
         * would go out direct. So let it connect, then reset it. */
        n = pmx_packet_build_tcp(out, &e->key, PMX_TCP_SYN | PMX_TCP_ACK, 0,
                                 e->app_next, 0);
        inject(im, out, n, e->key.family, e->if_index, e->sub_if_index);
        e->relay_next = 1;
    }
    n = pmx_packet_build_tcp(out, &e->key, PMX_TCP_RST | PMX_TCP_ACK, e->relay_next,
                             e->app_next, 0);
    inject(im, out, n, e->key.family, e->if_index, e->sub_if_index);
    pmx_nat_kill(im->nat, e, pmx_now_ms());
}

/* A connection Windows still lists although it was reset. */
static void insist(void *user, const pmx_conn_key *k) {
    wd_impl *im = (wd_impl *)user;
    pmx_nat_entry *e = pmx_nat_find(im->nat, k);
    if (e == NULL || e->state != PMX_NAT_DEAD) {
        return;
    }
    im->survivors++;
    if (im->sys->end_connection(k)) {
        return;
    }
    /* It ignored the reset because the sequence number was not the one it expects
     * next. An old acknowledgment makes it say which one that is, and the reset
     * that answers it (see refuse) then fits exactly. */
    uint8_t out[PMX_PACKET_REPLY_MAX];
    size_t n = pmx_packet_build_tcp(out, k, PMX_TCP_ACK, e->app_ack - 1, e->app_next,
                                    1024);
    inject(im, out, n, k->family, e->if_index, e->sub_if_index);
}

/* Count the relayed connections that Windows still has, and press on with them. */
static size_t press_survivors(wd_impl *im) {
    im->survivors = 0;
    if (!im->sys->each_connection(insist, im)) {
        im->survivors++; /* cannot tell, so do not claim it is done */
    }
    return im->survivors;
}

static void drain_step(wd_impl *im, uint64_t now) {
    if (im->drain_until_ms == 0) {
        im->drain_until_ms = now + DRAIN_MS;
        pmx_nat_each(im->nat, PMX_NAT_RELAYED, reset_application, im);
        return;
    }
    size_t left = press_survivors(im);
    if (left != 0 && now < im->drain_until_ms) {
        return;
    }
    if (left != 0) {
        PMX_LOGW("[backend:windivert] %zu proxied connection(s) did not end within "
                 "%u ms; what they still send will go out direct",
                 left, DRAIN_MS);
    }
    SetEvent(im->drained);
}

/* ---- pump: the driver is lost ------------------------------------------
 *
 * Nobody will read the packets any more, and that was not Stop. What the driver does
 * with them now depends on how the reading ended (2.2.2, its source and the lab):
 *
 *   handle open, unread   takes every packet off the wire and drops it when the queue
 *                         is full or it has waited too long
 *   handle shut down      lets every packet pass
 *   handle closed         the same, and sends on what is still in the queue
 *
 * The first is closed, and in the other two `plug` drops whatever comes by. So nothing
 * gets out, and there is time to end the proxied connections. The handles are closed
 * from the top down, and `net` not before everything in its queue is too old to be sent.
 * The machine stays closed until Stop or the next Start, unless the user chose to fail
 * open.
 *
 * Lost reports or a lost judge need none of this, see all_reported and ask_about: the
 * pump goes on and nothing passes unjudged.
 */
static void on_loss(wd_impl *im, DWORD error) {
    const bool by_itself = !stopping(im);
    const bool let_out = InterlockedCompareExchange(&im->let_out, 0, 0) != 0;
    if (by_itself) {
        PMX_LOGE("[backend:windivert] interception ended by itself (error %lu). %s",
                 (unsigned long)error,
                 let_out ? "Connections go out direct, because lockdown is set to fail "
                           "open."
                         : "Nothing leaves this PC until you start again or stop.");
    }
    pmx_ask_stop(im->ask); /* nobody is left to carry out a verdict */

    pmx_nat_each(im->nat, PMX_NAT_RELAYED, reset_application, im);
    const uint64_t until = pmx_now_ms() + DRAIN_MS;
    while (press_survivors(im) != 0 && pmx_now_ms() < until) {
        Sleep(DRAIN_CHECK_MS);
    }
    if (im->survivors != 0) {
        PMX_LOGW("[backend:windivert] %zu proxied connection(s) did not end; what they "
                 "send after Stop will go out direct", im->survivors);
    }
    im->api->set_param(im->net, PMX_WD_PARAM_QUEUE_TIME, STALE_MS);
    Sleep(2 * STALE_MS);
    if (by_itself && let_out) {
        close_packet_handles(im);
    }
}

/* ---- pump --------------------------------------------------------------- */

static void pump_main(void *arg) {
    wd_impl *im = (wd_impl *)arg;
    const pmx_wd_api *api = im->api;
    uint8_t *bytes = im->batch;
    pmx_wd_address *addr = im->batch_addr;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = im->received;
    /* Every outbound packet of the machine waits for this thread. */
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);

    pmx_reports_take(im->reports);

    UINT addr_size = 0;
    bool reading = false;
    uint64_t next_tick = 0, failing_ms = 0;
    DWORD error = NO_ERROR;
    for (;;) {
        DWORD got = 0;
        bool have = false;
        error = NO_ERROR;
        if (!reading) {
            UINT n = 0;
            addr_size = BATCH * (UINT)sizeof(*addr);
            ResetEvent(ov.hEvent);
            if (api->recv_ex(im->net, bytes, BATCH_BYTES, &n, 0, addr, &addr_size, &ov)) {
                got = n;
                have = true;
            } else if (GetLastError() == ERROR_IO_PENDING) {
                reading = true;
            } else {
                error = GetLastError();
            }
        }
        if (reading) {
            HANDLE any[3] = {ov.hEvent, im->wake, im->reported};
            DWORD wait = stopping(im) ? DRAIN_CHECK_MS : TICK_MS;
            WaitForMultipleObjects(3, any, FALSE, wait);
            pmx_reports_take(im->reports); /* the sooner a program is looked up, the better */
            if (WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0) {
                reading = false;
                if (GetOverlappedResult(im->net, &ov, &got, FALSE)) {
                    have = true;
                } else {
                    error = GetLastError();
                }
            }
        }
        if (error != NO_ERROR) {
            if (pmx_wd_is_over(error, &failing_ms)) {
                break;
            }
            complain(im, pmx_now_ms(), "reading from the driver failed", error);
            Sleep(1);
        }
        if (have) {
            failing_ms = 0;
            handle_batch(im, bytes, got, addr, addr_size / (UINT)sizeof(*addr));
        }
        uint64_t now = pmx_now_ms();
        bool ending = stopping(im);
        const DWORD deaf = pmx_reports_error(im->reports);
        if (deaf != 0 && !ending && InterlockedCompareExchange(&im->blind, 0, 0) == 0) {
            /* Every connection is still judged, and every single UDP datagram, by asking
             * Windows. That is slow, and a program that has gone by then counts as one
             * that cannot be identified. */
            PMX_LOGE("[backend:windivert] the driver stopped reporting which program "
                     "connects (error %lu). Start again to repair it.", (unsigned long)deaf);
            InterlockedExchange(&im->blind, 1);
        }
        apply_verdicts(im, now);
        if (now >= next_tick || (ending && im->drain_until_ms == 0)) {
            next_tick = now + (ending ? DRAIN_CHECK_MS : TICK_MS);
            pmx_nat_sweep(im->nat, now, CONNECTIONS / 16, on_expired, im);
            pmx_hold_expire(im->hold, now, HOLD_MS);
            if (ending && WaitForSingleObject(im->drained, 0) != WAIT_OBJECT_0) {
                drain_step(im, now);
            }
        }
    }
    /* As it should be: Stop has seen every proxied connection end and then shut the
     * handle down, and everything that was queued has been dealt with. */
    if (error != ERROR_NO_DATA || WaitForSingleObject(im->drained, 0) != WAIT_OBJECT_0) {
        on_loss(im, error);
    }
    SetEvent(im->drained);
}

/* ---- lookup: which program is that -------------------------------------- */

/* Look the program up while it is there: some connect or send and are gone, and later
 * nobody can say what they were. Remembered with the time the process started, so that
 * a number that is used again does not get the old one's name. */
static pmx_owner meet(wd_impl *im, uint32_t pid, int64_t at) {
    pmx_owner who = {pid, pid > PMX_SYSTEM_PID ? im->sys->started(pid) : 0};
    if (who.started == 0) {
        return who;
    }
    /* It ended and another one got its number before this was read, if this one started
     * after the connection. Only in the time since then: the clock may have been set. */
    const uint64_t now = im->sys->now();
    LARGE_INTEGER ticks, per_s;
    QueryPerformanceCounter(&ticks);
    QueryPerformanceFrequency(&per_s);
    const int64_t past = ticks.QuadPart > at ? ticks.QuadPart - at : 0;
    if (who.started <= now &&
        now - who.started < (uint64_t)past * 10000000u / (uint64_t)per_s.QuadPart) {
        who.started = 0;
        return who;
    }
    AcquireSRWLockExclusive(&im->program_lock);
    size_t slot = 0;
    bool known = false;
    const uint64_t use = ++im->program_clock;
    for (size_t i = 0; i < PROGRAMS && !known; i++) {
        wd_program *p = &im->programs[i];
        if (p->info.pid == pid && p->info.started == who.started) {
            p->used = use;
            known = true;
        } else if (p->used < im->programs[slot].used) {
            slot = i;
        }
    }
    ReleaseSRWLockExclusive(&im->program_lock);
    pmx_proc_info info;
    if (!known && im->sys->program(pid, &info) && info.started == who.started) {
        AcquireSRWLockExclusive(&im->program_lock);
        im->programs[slot].info = info;
        im->programs[slot].used = use;
        ReleaseSRWLockExclusive(&im->program_lock);
    }
    return who;
}

static void lookup_main(void *arg) {
    wd_impl *im = (wd_impl *)arg;
    pmx_report r;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    while (pmx_ask_lookup(im->ask, &r)) {
        LARGE_INTEGER before;
        QueryPerformanceCounter(&before);
        pmx_ask_found(im->ask, r.id, meet(im, r.pid, r.at), before.QuadPart);
    }
}

/* ---- judge -------------------------------------------------------------- */

static void post(wd_impl *im, const pmx_question *q, pmx_nat_state state,
                 uint64_t flow_id) {
    for (;;) {
        AcquireSRWLockExclusive(&im->verdict_lock);
        bool room = im->verdict_len < PMX_ARRAY_LEN(im->verdicts);
        if (room) {
            wd_verdict *v = &im->verdicts[im->verdict_len++];
            v->slot = q->slot;
            v->generation = q->generation;
            v->state = state;
            v->by_table = q->by_table;
            v->flow_id = flow_id;
        }
        ReleaseSRWLockExclusive(&im->verdict_lock);
        SetEvent(im->wake);
        if (room || pmx_ask_stopped(im->ask)) {
            return;
        }
        Sleep(1);
    }
}

/* Fill in who it is. What cannot be found out stays openly uncertain, and the rules
 * then take the strictest answer that program might get. */
static void find_program(wd_impl *im, pmx_owner who, pmx_flow *f, pmx_proc_info *info) {
    memset(info, 0, sizeof(*info));
    f->pid = who.pid;
    f->app_name[0] = f->app_path[0] = '\0';
    f->name_unsure = f->path_unsure = false;
    if (who.pid > 0 && who.pid <= PMX_SYSTEM_PID) {
        pmx_strlcpy(f->app_name, "System", sizeof(f->app_name));
        return;
    }
    bool found = false;
    AcquireSRWLockShared(&im->program_lock);
    for (size_t i = 0; i < PROGRAMS && who.started != 0 && !found; i++) {
        const pmx_proc_info *p = &im->programs[i].info;
        if (p->pid == who.pid && p->started == who.started) {
            *info = *p;
            found = true;
        }
    }
    ReleaseSRWLockShared(&im->program_lock);
    if (!found && who.started != 0) {
        found = im->sys->program(who.pid, info) && info->started == who.started;
    }
    if (found) {
        pmx_strlcpy(f->app_name, info->name, sizeof(f->app_name));
        pmx_strlcpy(f->app_path, info->path, sizeof(f->app_path));
    } else {
        info->now_name[0] = '\0';
    }
    f->name_unsure = !found || info->name_unsure;
    f->path_unsure = !found || info->path_unsure;
    if (f->app_name[0] == '\0') {
        pmx_strlcpy(f->app_name, "Unidentified program", sizeof(f->app_name));
    }
}

static void refresh_resolvers(wd_impl *im) {
    pmx_wd_server found[PMX_ARRAY_LEN(im->resolvers)];
    size_t n = 0;
    if (im->sys->dns_servers(found, PMX_ARRAY_LEN(found), &n)) {
        AcquireSRWLockExclusive(&im->resolver_lock);
        memcpy(im->resolvers, found, n * sizeof(found[0]));
        im->resolver_len = n;
        ReleaseSRWLockExclusive(&im->resolver_lock);
    }
    im->resolver_ms = pmx_now_ms();
}

/* A question to one of the DNS servers Windows is configured to use. The network can
 * change at any moment, so a server that is not on the list has it read again before
 * the answer is no. Once a second is enough for the same one: some programs have a DNS
 * server of their own and ask it all the time. */
static bool is_system_dns(wd_impl *im, const pmx_conn_key *k) {
    if (k->rport != DNS_PORT) {
        return false;
    }
    if (is_resolver(im, k->family, k->raddr)) {
        return true;
    }
    const uint64_t now = pmx_now_ms();
    size_t slot = 0;
    for (size_t i = 0; i < PMX_ARRAY_LEN(im->not_dns); i++) {
        if (im->not_dns[i].at.family == k->family &&
            memcmp(im->not_dns[i].at.ip, k->raddr, 16) == 0) {
            if (now - im->not_dns[i].ms < 1000) {
                return false;
            }
            slot = i;
            break;
        }
        if (im->not_dns[i].ms < im->not_dns[slot].ms) {
            slot = i;
        }
    }
    refresh_resolvers(im);
    if (is_resolver(im, k->family, k->raddr)) {
        return true;
    }
    im->not_dns[slot].at.family = k->family;
    memcpy(im->not_dns[slot].at.ip, k->raddr, 16);
    im->not_dns[slot].ms = now;
    return false;
}

/* This machine asking for its own address or renewing it. Any program can send from
 * these ports, so it has to be Windows' DHCP client, and it has to go where such a
 * question goes: to everybody, or to the server the address is from. */
static bool is_dhcp(wd_impl *im, const pmx_conn_key *k, uint32_t pid) {
    static const uint8_t everybody[4] = {255, 255, 255, 255};
    static const uint8_t servers[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0,
                                        0,    0,    0, 0, 0, 1, 0, 2};
    if (k->proto != PMX_PROTO_UDP ||
        (k->family == 4 ? k->lport != 68 || k->rport != 67 : k->lport != 546 || k->rport != 547)) {
        return false;
    }
    const bool there = k->family == 4 ? memcmp(k->raddr, everybody, 4) == 0 ||
                                            im->sys->dhcp_server(k)
                                      : memcmp(k->raddr, servers, 16) == 0;
    return there && pid != 0 && pid == im->sys->dhcp_client();
}

/* Send the connection to the relay. Returns NULL when it is on its way, otherwise
 * why it cannot be. */
static const char *route(wd_impl *im, const pmx_question *q, const pmx_flow *f,
                         const pmx_decision *d) {
    if (f->udp) {
        return "UDP cannot go through a proxy";
    }
    if (d->via_count == 0) {
        return d->via_hop_count > 1 ? "A proxy in the chain is missing or disabled"
                                    : "The proxy is missing or disabled";
    }
    wd_family *fam = family_of(im, q->key.family);
    if (fam->relay == NULL) {
        return "IPv6 cannot be relayed on this machine";
    }
    InterlockedExchange64(&fam->flow_of[q->alias], (LONG64)f->flow_id);
    /* Before the relay knows about it: its answer may come at once. */
    report(im, f->flow_id, PMX_OUTCOME_PENDING, NULL);
    if (pmx_relay_register(fam->relay, q->alias, pmx_flow_destination(f), f->dst_port,
                           d->via_chain, d->via_count) != PMX_OK) {
        return "Too many connections are waiting for a proxy";
    }
    return NULL;
}

static void deny(wd_impl *im, const pmx_question *q, const pmx_flow *f,
                 pmx_outcome outcome, const char *detail) {
    im->stats.refused++;
    report(im, f->flow_id, outcome, detail);
    post(im, q, PMX_NAT_REFUSED, f->flow_id);
}

/* Let it out as it is, unless the kill switch below would swallow it: then say so,
 * and fail the attempt now instead of leaving the program to time out. */
static void send_direct(wd_impl *im, const pmx_question *q, const pmx_flow *f,
                        const pmx_decision *d, pmx_outcome outcome,
                        const char *detail) {
    if (d->direct_dropped) {
        deny(im, q, f, PMX_OUTCOME_BLOCKED, PMX_DETAIL_KILL_SWITCH);
        return;
    }
    im->stats.direct += outcome == PMX_OUTCOME_ALLOWED;
    im->stats.leaked += outcome == PMX_OUTCOME_LEAKED;
    report(im, f->flow_id, outcome, detail);
    post(im, q, PMX_NAT_DIRECT, f->flow_id);
}

/* Everybody a packet can be from. None: nobody could be found. */
typedef struct wd_candidates {
    pmx_owner who[CANDIDATES + 1];
    size_t count;
} wd_candidates;

static int holds_back(pmx_verdict v) {
    return v == PMX_VERDICT_DIRECT ? 0 : v == PMX_VERDICT_PROXY ? 1 : 2;
}

static void judge(wd_impl *im, const pmx_question *q, const wd_candidates *from) {
    if (from->count == 1 && from->who[0].pid == im->own_pid) {
        post(im, q, PMX_NAT_DIRECT, 0);
        return;
    }
    pmx_flow f;
    memset(&f, 0, sizeof(f));
    f.flow_id = ++im->next_flow;
    f.created_ms = pmx_now_ms();
    f.ipv6 = q->key.family == 6;
    f.udp = q->key.proto == PMX_PROTO_UDP;
    f.dst_port = q->key.rport;
    inet_ntop(f.ipv6 ? AF_INET6 : AF_INET, q->key.raddr, f.dst_ip, sizeof(f.dst_ip));
    pmx_name_list names;
    const bool named = pmx_dnsmap_names(im->names, f.dst_ip, f.created_ms, &names) > 0;

    /* For every verdict, not just where it matters below: this is also what brings
     * the list of DNS servers up to date after the network has changed, and
     * learn_names believes nobody who is not on it. The question is still held, so
     * the list is right before the answer can come. */
    const bool system_dns = is_system_dns(im, &q->key);

    pmx_mutex_lock(im->mutex);
    pmx_decide_fn decide = im->decide;
    void *decide_user = im->decide_user;
    pmx_flow_cb flow_cb = im->flow_cb;
    void *flow_user = im->flow_user;
    pmx_mutex_unlock(im->mutex);

    /* When it can be from several programs, each is judged by its own rules and the
     * strictest answer counts: nobody gets out on somebody else's permission. */
    pmx_decision d;
    memset(&d, 0, sizeof(d));
    d.verdict = PMX_VERDICT_BLOCK;
    static const pmx_owner nobody = {0, 0};
    pmx_flow chosen = f;
    bool first = true;
    for (size_t i = 0; decide != NULL && i < (from->count > 0 ? from->count : 1); i++) {
        pmx_flow one = f;
        pmx_proc_info info;
        find_program(im, from->count > 0 ? from->who[i] : nobody, &one, &info);
        one.names = named ? &names : NULL;
        pmx_strlcpy(one.dst_host, named ? names.name[0] : one.dst_ip, sizeof(one.dst_host));
        /* A file that was renamed while the program runs: once for each of its names. */
        const int rounds = info.now_name[0] != '\0' ? 2 : 1;
        for (int round = 0; round < rounds; round++) {
            if (round == 1) {
                pmx_strlcpy(one.app_name, info.now_name, sizeof(one.app_name));
                pmx_strlcpy(one.app_path, info.now_path, sizeof(one.app_path));
            }
            pmx_decision its;
            memset(&its, 0, sizeof(its));
            its.verdict = PMX_VERDICT_BLOCK;
            decide(decide_user, &one, &its);
            if (first || holds_back(its.verdict) > holds_back(d.verdict)) {
                chosen = one;
                d = its;
                first = false;
            }
        }
    }
    f = chosen;
    if (decide != NULL) {
        InterlockedExchange(&im->let_out, !d.block_if_unroutable);
    }
    pmx_flow_set_decision(&f, &d);
    if (flow_cb != NULL) {
        flow_cb(flow_user, &f);
    }

    const char *why = NULL;
    switch (d.verdict) {
    case PMX_VERDICT_DIRECT:
        send_direct(im, q, &f, &d, PMX_OUTCOME_ALLOWED, NULL);
        return;
    case PMX_VERDICT_PROXY:
        /* Without these three "everything through the proxy" would leave the machine
         * without the tunnel its proxies are reached through, unable to find them, or
         * without an address. */
        if (d.vpn_server) {
            send_direct(im, q, &f, &d, PMX_OUTCOME_ALLOWED, "VPN server");
            return;
        }
        if (system_dns || (from->count == 1 && is_dhcp(im, &q->key, f.pid))) {
            send_direct(im, q, &f, &d, PMX_OUTCOME_ALLOWED,
                        q->key.rport == DNS_PORT
                            ? "DNS lookup, sent direct to the system's DNS server"
                            : "Network address request, sent direct");
            return;
        }
        why = route(im, q, &f, &d);
        if (why == NULL) {
            im->stats.relayed++;
            post(im, q, PMX_NAT_RELAYED, f.flow_id);
            return;
        }
        char detail[PMX_MAX_MSG];
        if (!d.block_if_unroutable) {
            snprintf(detail, sizeof(detail),
                     "%s; let out direct because lockdown is set to fail open", why);
            send_direct(im, q, &f, &d, PMX_OUTCOME_LEAKED, detail);
            return;
        }
        snprintf(detail, sizeof(detail), "%s; refused", why);
        deny(im, q, &f, PMX_OUTCOME_FAILED, detail);
        return;
    default:
        deny(im, q, &f, PMX_OUTCOME_BLOCKED,
             f.name_unsure || f.path_unsure
                 ? "The program could not be identified, so the strictest rule that may "
                   "be meant for it counts"
                 : NULL);
        return;
    }
}

static void judge_main(void *arg) {
    wd_impl *im = (wd_impl *)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    while (!pmx_ask_stopped(im->ask)) {
        pmx_question q;
        pmx_owner who = {0, 0};
        bool known = false;
        bool asked = pmx_ask_next(im->ask, &q, &who, &known, 1000);
        if (pmx_now_ms() - im->resolver_ms > RESOLVERS_MS) {
            refresh_resolvers(im); /* a DNS server on this machine shows no questions */
        }
        if (!asked) {
            continue;
        }
        wd_candidates from = {{{0, 0}}, 0};
        if (known) {
            from.who[from.count++] = who;
        }
        if (!known || who.pid <= PMX_SYSTEM_PID || q.shared) {
            /* The system's own tables know every process that has the socket. They cost
             * a millisecond, so they are asked only when there is no report, when it
             * names the system, which may just be another driver's doing, or when the
             * port has more than one socket. */
            uint32_t pid[CANDIDATES];
            const size_t n = im->sys->owners(&q.key, pid, CANDIDATES);
            q.by_table = true;
            if (who.pid <= PMX_SYSTEM_PID) {
                from.count = 0; /* the tables know the system's own sockets, too */
            }
            for (size_t i = 0; i < n && n <= CANDIDATES; i++) {
                if (from.count > 0 && pid[i] == from.who[0].pid) {
                    continue; /* the one the driver reported */
                }
                from.who[from.count++] = meet(im, pid[i], q.seen_at);
            }
            if (n > CANDIDATES) {
                from.count = 0; /* too many to go through: it could be anybody */
            }
        }
        judge(im, &q, &from);
    }
}

/* ---- relay callbacks ---------------------------------------------------- */

/* Why a proxy path failed, in words for the log. %s is the proxy at fault. */
static const struct {
    pmx_status st;
    const char *text;
} WHY[] = {
    {PMX_ERR_TIMEOUT, "%s did not answer in time"},
    {PMX_ERR_CONN_REFUSED, "%s is not accepting connections"},
    {PMX_ERR_NET, "%s cannot be reached or closed the connection"},
    {PMX_ERR_DNS, "The address of %s could not be looked up"},
    {PMX_ERR_PROXY_HANDSHAKE, "%s did not answer the way a proxy should"},
    {PMX_ERR_PROXY_AUTH, "%s rejected the user name or password"},
    {PMX_ERR_PROXY_REFUSED, "%s refused the connection"},
    {PMX_ERR_TARGET, "%s could not reach the destination"},
    {PMX_ERR_PROXY_FORBIDS, "%s does not allow the destination"},
    {PMX_ERR_TLS, "No secure connection to %s could be made"},
    {PMX_ERR_CERT_UNTRUSTED, "The certificate of %s is not trusted"},
    {PMX_ERR_CERT_NAME, "The certificate of %s is for another name"},
    {PMX_ERR_CERT_EXPIRED, "The certificate of %s has expired or is not valid yet"},
};

static void on_relay_result(void *user, pmx_port alias, pmx_status st,
                            const char *hop) {
    wd_family *fam = (wd_family *)user;
    uint64_t flow = (uint64_t)InterlockedCompareExchange64(&fam->flow_of[alias], 0, 0);
    if (st == PMX_OK) {
        report(fam->im, flow, PMX_OUTCOME_TUNNELED, NULL);
        return;
    }
    if (st == PMX_ERR_STATE) { /* says nothing about the proxy */
        report(fam->im, flow, PMX_OUTCOME_FAILED, "The relay was stopping or full");
        return;
    }
    char who[PMX_MAX_LABEL + 16], detail[PMX_MAX_MSG];
    snprintf(who, sizeof(who), hop != NULL && hop[0] != '\0' ? "proxy '%s'" : "the proxy",
             hop);
    snprintf(detail, sizeof(detail), "%s: %s", who, pmx_status_str(st));
    for (size_t i = 0; i < PMX_ARRAY_LEN(WHY); i++) {
        if (WHY[i].st == st) {
            snprintf(detail, sizeof(detail), WHY[i].text, who);
        }
    }
    if (detail[0] == 'p' || detail[0] == 't') { /* the proxy starts the sentence */
        detail[0] = (char)(detail[0] - 'a' + 'A');
    }
    report(fam->im, flow, PMX_OUTCOME_FAILED, detail);
}

/* ---- lifecycle ---------------------------------------------------------- */

/* Undo everything start did, in whatever state it got to. */
static void tear_down(wd_impl *im) {
    if (im->ask != NULL) {
        pmx_ask_stop(im->ask);
    }
    pmx_thread_join(im->judge_thread);
    InterlockedExchange(&im->stopping, 1);
    if (im->pump_thread != NULL && !pmx_thread_ended(im->pump_thread)) {
        SetEvent(im->wake);
        WaitForSingleObject(im->drained, DRAIN_MS + 3000);
    } else if (im->pump_thread != NULL &&
               WaitForSingleObject(im->drained, 0) != WAIT_OBJECT_0) {
        on_loss(im, NO_ERROR); /* ended from outside, it left everything as it was */
    }
    for (int i = 0; i < 2; i++) {
        pmx_relay_stop(im->fam[i].relay);
        im->fam[i].relay = NULL;
    }
    if (im->sock != NULL) {
        im->api->shutdown(im->sock, PMX_WD_SHUTDOWN_BOTH);
    }
    if (im->net != NULL) {
        im->api->shutdown(im->net, PMX_WD_SHUTDOWN_RECV);
    }
    pmx_thread_join(im->lookup_thread);
    pmx_thread_join(im->pump_thread);
    im->judge_thread = im->lookup_thread = im->pump_thread = NULL;
    if (im->sock != NULL) {
        im->api->close(im->sock);
    }
    im->sock = NULL;
    close_packet_handles(im);
    for (int i = 0; i < 2; i++) {
        free((void *)im->fam[i].flow_of);
        im->fam[i].flow_of = NULL;
        free(im->ports[i]);
        im->ports[i] = NULL;
    }
    pmx_reports_destroy(im->reports);
    im->reports = NULL;
    pmx_nat_destroy(im->nat);
    pmx_hold_destroy(im->hold);
    pmx_ask_destroy(im->ask);
    pmx_dnsmap_destroy(im->names);
    im->nat = NULL;
    im->hold = NULL;
    im->ask = NULL;
    im->names = NULL;
    free(im->batch);
    free(im->batch_addr);
    im->batch = NULL;
    im->batch_addr = NULL;
    HANDLE *const events[] = {&im->wake, &im->drained, &im->received, &im->reported};
    for (size_t i = 0; i < PMX_ARRAY_LEN(events); i++) {
        if (*events[i] != NULL) {
            CloseHandle(*events[i]);
            *events[i] = NULL;
        }
    }
}

static HANDLE open_layer(wd_impl *im, const char *filter, int layer, INT16 priority,
                         UINT64 flags, pmx_status *st) {
    HANDLE h = im->api->open(filter, layer, priority, flags);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        PMX_LOGE("[backend:windivert] %s (error %lu)", pmx_wd_open_error(e),
                 (unsigned long)e);
        *st = e == ERROR_ACCESS_DENIED ? PMX_ERR_PERMISSION : PMX_ERR_BACKEND;
        return NULL;
    }
    UINT64 major = 0, minor = 0;
    if (!im->api->get_param(h, PMX_WD_PARAM_VERSION_MAJOR, &major) ||
        !im->api->get_param(h, PMX_WD_PARAM_VERSION_MINOR, &minor) || major != 2 ||
        minor < 2) {
        PMX_LOGE("[backend:windivert] the loaded driver is version %llu.%llu, not 2.2; "
                 "restart the computer to unload it",
                 (unsigned long long)major, (unsigned long long)minor);
        im->api->close(h);
        *st = PMX_ERR_BACKEND;
        return NULL;
    }
    im->api->set_param(h, PMX_WD_PARAM_QUEUE_LENGTH, QUEUE_PACKETS);
    im->api->set_param(h, PMX_WD_PARAM_QUEUE_SIZE, QUEUE_BYTES);
    im->api->set_param(h, PMX_WD_PARAM_QUEUE_TIME, QUEUE_MS);
    return h;
}

/* The handle that drops what gets past `net`. When this program is killed, Windows closes
 * what it had open in the order of the handles' numbers, and what is still in the queue of
 * `net` is sent on at that moment. It ends here if this handle is still open then, so it
 * needs the higher number. Which number Windows gives out next cannot be foretold: not the
 * lowest that is free. So the handle is copied until a copy has a higher one. The driver
 * knows only the open device behind all of them, which stays open with the last. */
static HANDLE open_plug(wd_impl *im, pmx_status *st) {
    const size_t most = 16384;
    HANDLE plug = open_layer(im, "outbound and !loopback and " JUDGED, PMX_WD_LAYER_NETWORK,
                             PLUG_PRIORITY, PMX_WD_FLAG_DROP, st);
    HANDLE *low = plug != NULL ? (HANDLE *)malloc(most * sizeof(*low)) : NULL;
    HANDLE h = plug;
    size_t n = 0;
    while (low != NULL && h != NULL && (uintptr_t)h < (uintptr_t)im->net && n < most) {
        low[n++] = h;
        h = im->api->copy(plug);
    }
    if (h == NULL && n > 0) {
        h = low[--n]; /* no more copies: keep what there is */
    }
    if (n > 0) {
        PMX_LOGD("[backend:windivert] %llu copies for a handle that is closed later",
                 (unsigned long long)n);
    }
    while (n > 0) {
        im->api->close(low[--n]);
    }
    free(low);
    if (h != NULL && (uintptr_t)h < (uintptr_t)im->net) {
        PMX_LOGW("[backend:windivert] if this program is killed, a little more than usual "
                 "of what programs are sending can go out direct");
    }
    return h;
}

static pmx_status bring_up(wd_impl *im) {
    LARGE_INTEGER ticks;
    QueryPerformanceFrequency(&ticks);
    im->nat = pmx_nat_create(CONNECTIONS);
    im->hold = pmx_hold_create(HOLD_PACKETS, HOLD_BYTES, HOLD_PER_CONNECTION,
                               sizeof(pmx_wd_address));
    im->ask = pmx_ask_create(QUESTIONS, REPORTS, ticks.QuadPart * REPORT_MAX_AGE_S);
    im->names = pmx_dnsmap_create(0);
    im->wake = CreateEventW(NULL, FALSE, FALSE, NULL);
    im->drained = CreateEventW(NULL, TRUE, FALSE, NULL);
    im->received = CreateEventW(NULL, TRUE, FALSE, NULL);
    im->reported = CreateEventW(NULL, FALSE, FALSE, NULL);
    im->batch = (uint8_t *)malloc(BATCH_BYTES);
    im->batch_addr = (pmx_wd_address *)calloc(BATCH, sizeof(*im->batch_addr));
    for (int i = 0; i < 2; i++) {
        im->ports[i] = (wd_port *)calloc(65536, sizeof(wd_port));
        if (im->ports[i] == NULL) {
            return PMX_ERR_NO_MEMORY;
        }
    }
    if (im->nat == NULL || im->hold == NULL || im->ask == NULL || im->names == NULL ||
        im->wake == NULL || im->drained == NULL || im->received == NULL ||
        im->reported == NULL || im->batch == NULL || im->batch_addr == NULL) {
        return PMX_ERR_NO_MEMORY;
    }

    static const char *const listen_on[2] = {"127.0.0.1", "::1"};
    for (int i = 0; i < 2; i++) {
        wd_family *f = &im->fam[i];
        f->flow_of = (volatile LONG64 *)calloc(65536, sizeof(LONG64));
        if (f->flow_of == NULL) {
            return PMX_ERR_NO_MEMORY;
        }
        pmx_status st = pmx_relay_start_on(&f->relay, listen_on[i], 0);
        if (st != PMX_OK && i == 0) {
            PMX_LOGE("[backend:windivert] the local relay did not start: %s",
                     pmx_status_str(st));
            return st;
        }
        if (st != PMX_OK) {
            f->relay = NULL;
            f->port = 0;
            PMX_LOGW("[backend:windivert] no IPv6 relay (%s): IPv6 connections meant "
                     "for a proxy cannot be carried", pmx_status_str(st));
            continue;
        }
        f->port = pmx_relay_port(f->relay);
        pmx_nat_reserve_alias(im->nat, f->family, f->port);
        pmx_relay_set_result_cb(f->relay, on_relay_result, f);
    }
    refresh_resolvers(im);

    pmx_status st = PMX_OK;
    char why[PMX_MAX_MSG] = "";
    if (!im->sys->before_open(why, sizeof(why))) {
        PMX_LOGE("[backend:windivert] %s", why);
        return PMX_ERR_BACKEND;
    }
    im->sock = open_layer(im, "(event == CONNECT and (tcp or udp) and !loopback) or "
                              "(event == CLOSE and udp)",
                          PMX_WD_LAYER_SOCKET, NET_PRIORITY,
                          PMX_WD_FLAG_SNIFF | PMX_WD_FLAG_RECV_ONLY, &st);
    if (!im->sys->after_open(im->sock != NULL, why, sizeof(why))) {
        PMX_LOGE("[backend:windivert] %s", why);
        return PMX_ERR_BACKEND;
    }
    if (im->sock == NULL) {
        return st;
    }
    im->api->set_param(im->sock, PMX_WD_PARAM_QUEUE_TIME, REPORTS_MS);
    im->reports = pmx_reports_create(im->api, im->sock, im->reported, im->sys->report_reads,
                                     REPORTS_MS, im->sys->mark, on_report, im);
    if (im->reports == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    /* After that open, so that no socket falls between the list and the reports. */
    if (!learn_ports(im)) {
        PMX_LOGE("[backend:windivert] Windows does not list the UDP sockets");
        return PMX_ERR_BACKEND;
    }
    /* Outbound: everything that leaves the machine, and on loopback the relay's own
     * port, both ways: its answers are ours to readdress, and nobody else on this
     * machine may knock on it. Loopback counts as outbound. Inbound: only DNS
     * answers, so a download costs no more than its acknowledgments. */
    char relay_ports[256], filter[768];
    int n = snprintf(relay_ports, sizeof(relay_ports),
                     "(ip.SrcAddr == 127.0.0.1 and tcp.SrcPort == %u) or "
                     "(ip.DstAddr == 127.0.0.1 and tcp.DstPort == %u)",
                     im->fam[0].port, im->fam[0].port);
    if (im->fam[1].relay != NULL) {
        snprintf(relay_ports + n, sizeof(relay_ports) - (size_t)n,
                 " or (ipv6.SrcAddr == ::1 and tcp.SrcPort == %u) or "
                 "(ipv6.DstAddr == ::1 and tcp.DstPort == %u)",
                 im->fam[1].port, im->fam[1].port);
    }
    snprintf(filter, sizeof(filter),
             "(outbound? (loopback? (%s or udp.SrcPort == 53): " JUDGED "): "
             "(udp.SrcPort == 53 or (tcp.SrcPort == 53 and tcp.PayloadLength > 0)))",
             relay_ports);
    im->out = open_layer(im, "false", PMX_WD_LAYER_NETWORK, OUT_PRIORITY,
                         PMX_WD_FLAG_SEND_ONLY, &st);
    if (im->out == NULL) {
        return st;
    }
    /* From here on the machine's traffic waits for the threads below. `plug` must match
     * nothing that `net` does not, or it would drop what nobody has judged. */
    im->net = open_layer(im, filter, PMX_WD_LAYER_NETWORK, NET_PRIORITY, 0, &st);
    if (im->net == NULL) {
        return st;
    }
    im->plug = open_plug(im, &st);
    if (im->plug == NULL || st != PMX_OK) {
        return st;
    }
    if (pmx_thread_start(pump_main, im, &im->pump_thread) != PMX_OK ||
        pmx_thread_start(lookup_main, im, &im->lookup_thread) != PMX_OK ||
        pmx_thread_start(judge_main, im, &im->judge_thread) != PMX_OK) {
        return PMX_ERR_BACKEND;
    }
    im->sys->forget_names();
    return PMX_OK;
}

/* Started, and all of it still there. The pump ends when the packets are lost for good,
 * so asking the threads covers that, and also a thread that somebody ended from outside. */
static bool wd_is_active(pmx_backend *self) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    bool r = im->running && InterlockedCompareExchange(&im->blind, 0, 0) == 0 &&
             !pmx_thread_ended(im->pump_thread) &&
             !pmx_thread_ended(im->lookup_thread) && !pmx_thread_ended(im->judge_thread);
    pmx_mutex_unlock(im->mutex);
    return r;
}

static void drop_kept(wd_impl *im) {
    if (im->kept != NULL) {
        im->api->close(im->kept);
        im->kept = NULL;
    }
}

/* Everything between "not running" and "running". */
static pmx_status start_anew(wd_impl *im, const pmx_backend_config *cfg) {
    if (im->decide == NULL) {
        PMX_LOGE("[backend:windivert] nobody to decide about connections; not started");
        return PMX_ERR_STATE;
    }
    pmx_platform_state state = PMX_PLATFORM_READY;
    char detail[PMX_MAX_MSG] = "";
    const pmx_wd_api *api = im->sys->load(&state, detail, sizeof(detail));
    if (api == NULL) {
        PMX_LOGE("[backend:windivert] %s", detail);
        return state == PMX_PLATFORM_NOT_ADMIN    ? PMX_ERR_PERMISSION
               : state == PMX_PLATFORM_UNSUPPORTED ? PMX_ERR_UNSUPPORTED
                                                   : PMX_ERR_BACKEND;
    }
    im->api = api; /* not before: there may be a handle to close with the old one */
    InterlockedExchange(&im->stopping, 0);
    InterlockedExchange(&im->blind, 0);
    /* Until the first verdict, which brings the policy of its moment along. */
    InterlockedExchange(&im->let_out, cfg != NULL && !cfg->block_when_cannot_proxy);
    memset(&im->stats, 0, sizeof(im->stats));
    im->verdict_len = 0;
    im->change_len = 0;
    im->drain_until_ms = 0;
    im->complained_ms = 0;
    memset(im->not_dns, 0, sizeof(im->not_dns));
    pmx_status st = bring_up(im);
    if (st != PMX_OK) {
        tear_down(im);
    }
    return st;
}

/* Also the way back after a loss, and then the PC has to stay closed all the while: the
 * handle that drops everything outlives what is left of the lost start, and goes only
 * when the new one stands. If that fails it stays, until the next try or Stop. */
static pmx_status wd_start(pmx_backend *self, const pmx_backend_config *cfg) {
    wd_impl *im = (wd_impl *)self->impl;
    if (wd_is_active(self)) {
        return PMX_OK;
    }
    pmx_mutex_lock(im->mutex);
    const bool again = im->running;
    pmx_mutex_unlock(im->mutex);
    if (again && im->kept == NULL) {
        im->kept = im->plug;
        im->plug = NULL;
    }
    if (again) {
        tear_down(im);
    }
    pmx_status st = start_anew(im, cfg);
    if (st != PMX_OK) {
        if (again) {
            PMX_LOGE(im->kept != NULL
                         ? "[backend:windivert] starting again failed. Nothing leaves this "
                           "PC until it works or you stop."
                         : "[backend:windivert] starting again failed. Connections go out "
                           "direct.");
        }
        return st;
    }
    pmx_mutex_lock(im->mutex);
    im->running = true;
    pmx_mutex_unlock(im->mutex);
    drop_kept(im);
    PMX_LOGI("[backend:windivert] started: new connections follow your rules; those "
             "already open are not touched");
    return PMX_OK;
}

static pmx_status wd_stop(pmx_backend *self) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    bool was = im->running;
    im->running = false;
    pmx_mutex_unlock(im->mutex);
    if (!was) {
        return PMX_OK;
    }
    tear_down(im);
    drop_kept(im);
    PMX_LOGI("[backend:windivert] stopped (%llu direct, %llu proxied, %llu refused, "
             "%llu let out unproxied; %llu packets, %llu readdressed, %llu lost)",
             (unsigned long long)im->stats.direct,
             (unsigned long long)im->stats.relayed,
             (unsigned long long)im->stats.refused,
             (unsigned long long)im->stats.leaked,
             (unsigned long long)im->stats.packets,
             (unsigned long long)im->stats.rewritten,
             (unsigned long long)im->stats.lost);
    return PMX_OK;
}

static void wd_set_flow_cb(pmx_backend *self, pmx_flow_cb cb, void *user) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    im->flow_cb = cb;
    im->flow_user = user;
    pmx_mutex_unlock(im->mutex);
}

static void wd_set_decide_cb(pmx_backend *self, pmx_decide_fn fn, void *user) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    im->decide = fn;
    im->decide_user = user;
    pmx_mutex_unlock(im->mutex);
}

static void wd_set_outcome_cb(pmx_backend *self, pmx_outcome_cb cb, void *user) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    im->outcome_cb = cb;
    im->outcome_user = user;
    pmx_mutex_unlock(im->mutex);
}

static pmx_status wd_apply_decision(pmx_backend *self, const pmx_flow *flow,
                                    const pmx_decision *d) {
    (void)self;
    (void)flow;
    (void)d;
    return PMX_OK; /* every flow is reported with its verdict already carried out */
}

static void wd_destroy(pmx_backend *self) {
    if (self == NULL) {
        return;
    }
    wd_stop(self);
    wd_impl *im = (wd_impl *)self->impl;
    if (im != NULL) {
        pmx_mutex_destroy(im->mutex);
        free(im);
    }
    free(self);
}

pmx_backend *pmx_backend_windivert_create_on(const pmx_wd_system *sys) {
    pmx_backend *b = (pmx_backend *)calloc(1, sizeof(*b));
    wd_impl *im = (wd_impl *)calloc(1, sizeof(*im));
    pmx_mutex *m = pmx_mutex_create();
    if (b == NULL || im == NULL || m == NULL) {
        free(b);
        free(im);
        pmx_mutex_destroy(m);
        return NULL;
    }
    im->sys = sys;
    im->mutex = m;
    im->own_pid = GetCurrentProcessId();
    InitializeSRWLock(&im->verdict_lock);
    InitializeSRWLock(&im->resolver_lock);
    InitializeSRWLock(&im->program_lock);
    for (int i = 0; i < 2; i++) {
        im->fam[i].im = im;
        im->fam[i].family = i ? 6 : 4;
    }
    im->fam[0].loopback[0] = 127;
    im->fam[0].loopback[3] = 1;
    im->fam[1].loopback[15] = 1;

    b->name = "windivert";
    b->impl = im;
    b->caps.per_app = true;
    b->caps.can_block = true;
    /* Both rest on tests/live/redirect.ps1. Run it again after a change here. */
    b->caps.killswitch = true;
    b->caps.real = true;
    b->caps.host_names = true;
    b->start = wd_start;
    b->stop = wd_stop;
    b->is_active = wd_is_active;
    b->set_flow_cb = wd_set_flow_cb;
    b->set_decide_cb = wd_set_decide_cb;
    b->set_outcome_cb = wd_set_outcome_cb;
    b->apply_decision = wd_apply_decision;
    b->destroy = wd_destroy;
    return b;
}

pmx_backend *pmx_backend_windivert_create(void) {
    return pmx_backend_windivert_create_on(&pmx_wd_windows);
}

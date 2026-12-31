/*
 * test_windivert_backend.c: the whole WinDivert backend, on a driver made of arrays.
 *
 * The fake does with a packet what the source of the real one (2.2.2) does: a handle
 * takes it, one that was shut down lets it pass, one opened to drop needs no reader,
 * and closing a handle sends on what is still queued unless it is too old. What leaves
 * "the PC" is recorded, so the question of every test here is the same: did anything
 * get out that should not have?
 *
 * Nothing of this machine is touched except two listeners on its loopback address.
 */
#include "pmx_test.h"
#include "pmx_windivert_packet.h"
#include "pmx_windivert_reports.h"
#include "pmx_windivert_system.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_relay.h"
#include "proximight/pmx_thread.h"

#include <stdlib.h>
#include <string.h>

/* ---- the driver --------------------------------------------------------- */

#define STATUS_WAITING ((ULONG_PTR)0x103)
#define STATUS_EMPTY_PIPE ((ULONG_PTR)0xC00000D9u)   /* becomes ERROR_NO_DATA */
#define STATUS_NO_RESOURCES ((ULONG_PTR)0xC000009Au) /* ERROR_NO_SYSTEM_RESOURCES */

typedef struct fake_packet {
    uint8_t bytes[1500];
    UINT size;
    pmx_wd_address a;
    uint64_t at_ms;
} fake_packet;

typedef struct fake_handle {
    bool open, shut;
    bool takes; /* its filter matches packets */
    int layer;
    INT16 priority;
    UINT64 flags;
    UINT64 queue_ms;
    fake_packet queue[256];
    size_t len;
    struct { /* the reads that wait */
        OVERLAPPED *ov;
        void *into;
        pmx_wd_address *addr;
        UINT *addr_size;
    } read[64];
    size_t reads;
} fake_handle;

typedef struct packets {
    fake_packet p[256];
    size_t n;
} packets;

typedef struct fake_conn {
    pmx_conn_key key;
    uint32_t pid;
    bool alive;
    bool unlisted; /* Windows' tables do not have it (any more) */
} fake_conn;

static SRWLOCK g_lock = SRWLOCK_INIT;
static fake_handle g_h[16];
static size_t g_handles;
static packets g_wire, g_relay, g_app; /* left the PC, went to the relay, to a program */
static fake_conn g_conn[96];
static size_t g_conns;
static char g_calls[128]; /* what was called in which order */
static bool g_reads_fail, g_packets_late, g_reports_fail, g_reports_late, g_no_plug, g_before_says_no, g_after_says_no;
static pmx_wd_server g_dns[2];
static size_t g_dns_n;
static volatile LONG g_dns_reads; /* how often the list was asked for */
static uint32_t g_gone;           /* this process has ended, nobody can say what it was */
static volatile LONG g_met;       /* how many programs were looked up */
static uint32_t g_young;          /* this process started a moment ago */
static uint32_t g_slow;           /* looking this one up takes long, and what comes after waits */
static volatile bool g_slow_waits; /* for as long as this says */
static uint32_t g_renamed;        /* the file of this one is prog900.exe by now */
static void (*g_during_open)(void);
static bool g_dhcp_server;
static void (*g_during_owners)(void); /* happens before Windows can say who has it */

static void note(char c) {
    size_t n = strlen(g_calls);
    if (n + 1 < sizeof(g_calls)) {
        g_calls[n] = c;
        g_calls[n + 1] = '\0';
    }
}

static void keep(packets *l, const fake_packet *p) {
    if (l->n < PMX_ARRAY_LEN(l->p)) {
        l->p[l->n++] = *p;
    }
}

/* Reports are handed to a waiting read at once, or stay in the driver's queue for as
 * long as its own thread does not get to them. */
static void complete(fake_handle *h) {
    const bool reports = h->layer == PMX_WD_LAYER_SOCKET;
    while (h->reads > 0) {
        UINT bytes = 0, n = 0;
        ULONG_PTR status = 0;
        if (reports ? g_reports_fail : g_reads_fail) {
            status = STATUS_NO_RESOURCES;
        } else if (h->len > 0 && !(reports ? g_reports_late : g_packets_late)) {
            for (; n < h->len && n < 16; n++) {
                if (h->read[0].into != NULL) {
                    memcpy((uint8_t *)h->read[0].into + bytes, h->queue[n].bytes,
                           h->queue[n].size);
                }
                h->read[0].addr[n] = h->queue[n].a;
                bytes += h->queue[n].size;
            }
            memmove(h->queue, h->queue + n, (h->len - n) * sizeof(h->queue[0]));
            h->len -= n;
            *h->read[0].addr_size = n * (UINT)sizeof(pmx_wd_address);
        } else if (h->shut || !h->open) {
            status = STATUS_EMPTY_PIPE;
        } else {
            return;
        }
        OVERLAPPED *ov = h->read[0].ov;
        memmove(h->read, h->read + 1, --h->reads * sizeof(h->read[0]));
        ov->InternalHigh = bytes;
        ov->Internal = status;
        SetEvent(ov->hEvent);
    }
}

/* A packet on its way through the handles below `priority`. */
static void travel(const fake_packet *p, int priority) {
    for (;;) {
        fake_handle *next = NULL;
        for (size_t i = 0; i < g_handles; i++) {
            fake_handle *h = &g_h[i];
            if (h->open && h->takes && h->layer == PMX_WD_LAYER_NETWORK &&
                h->priority < priority &&
                (next == NULL || h->priority > next->priority)) {
                next = h;
            }
        }
        if (next == NULL) {
            break;
        }
        priority = next->priority;
        if (next->flags & PMX_WD_FLAG_DROP) {
            if (p->a.outbound && !p->a.loopback) {
                return;
            }
        } else if (!next->shut) {
            if (next->len < PMX_ARRAY_LEN(next->queue)) {
                next->queue[next->len] = *p;
                next->queue[next->len++].at_ms = pmx_now_ms();
            }
            complete(next);
            return;
        }
    }
    if (p->a.outbound) {
        keep(&g_wire, p);
    }
}

static size_t g_low_plugs; /* so many numbers below all others are free for it */
static bool g_no_copy;

static HANDLE fake_open(const char *filter, int layer, INT16 priority, UINT64 flags) {
    HANDLE r = INVALID_HANDLE_VALUE;
    AcquireSRWLockExclusive(&g_lock);
    CHECK(filter != NULL && filter[0] != '\0');
    bool drop = (flags & PMX_WD_FLAG_DROP) != 0;
    note(layer == PMX_WD_LAYER_SOCKET ? 's' : drop ? 'd' : strcmp(filter, "false") ? 'n' : 'o');
    if ((drop && g_no_plug) || g_handles == PMX_ARRAY_LEN(g_h)) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    } else {
        fake_handle *h = &g_h[g_handles];
        if (drop && g_low_plugs > 0) {
            h = &g_h[--g_low_plugs]; /* kept free by the test */
        } else {
            g_handles++;
        }
        memset(h, 0, sizeof(*h));
        h->open = true;
        h->layer = layer;
        h->priority = priority;
        h->flags = flags;
        h->takes = strcmp(filter, "false") != 0;
        h->queue_ms = 2000;
        r = (HANDLE)h;
    }
    ReleaseSRWLockExclusive(&g_lock);
    return r;
}

static BOOL fake_recv(HANDLE hd, void *packet, UINT size, UINT *received, UINT64 flags,
                      pmx_wd_address *addr, UINT *addr_size, OVERLAPPED *ov) {
    fake_handle *h = (fake_handle *)hd;
    (void)size;
    (void)flags;
    AcquireSRWLockExclusive(&g_lock);
    (void)received;
    CHECK(ov != NULL && h->reads < PMX_ARRAY_LEN(h->read));
    CHECK(h->layer == PMX_WD_LAYER_SOCKET || h->reads == 0);
    h->read[h->reads].ov = ov;
    h->read[h->reads].into = packet;
    h->read[h->reads].addr = addr;
    h->read[h->reads++].addr_size = addr_size;
    ov->Internal = STATUS_WAITING;
    complete(h);
    ReleaseSRWLockExclusive(&g_lock);
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}

static void swap_ends(pmx_conn_key *k) {
    pmx_conn_key o = *k;
    k->lport = o.rport;
    k->rport = o.lport;
    memcpy(k->laddr, o.raddr, 16);
    memcpy(k->raddr, o.laddr, 16);
}

static BOOL fake_send(HANDLE hd, const void *packet, UINT size, UINT *sent, UINT64 flags,
                      const pmx_wd_address *addr, UINT addr_size, OVERLAPPED *ov) {
    fake_handle *h = (fake_handle *)hd;
    uint8_t copy[64 * 1024];
    UINT at = 0;
    (void)sent;
    (void)flags;
    (void)ov;
    AcquireSRWLockExclusive(&g_lock);
    CHECK(h->open && size <= sizeof(copy));
    memcpy(copy, packet, size);
    for (UINT i = 0; i < addr_size / sizeof(*addr); i++) {
        pmx_packet p;
        fake_packet f;
        CHECK(pmx_packet_parse(copy + at, size - at, &p) && p.size <= sizeof(f.bytes));
        memset(&f, 0, sizeof(f));
        memcpy(f.bytes, p.ip, p.size);
        f.size = p.size;
        f.a = addr[i];
        at += p.size;
        pmx_conn_key k;
        pmx_packet_key(&p, &k);
        if (!f.a.outbound) {
            keep(&g_app, &f);
            swap_ends(&k);
            for (size_t c = 0; c < g_conns && (p.tcp.flags & PMX_TCP_RST); c++) {
                if (memcmp(&g_conn[c].key, &k, sizeof(k)) == 0) {
                    g_conn[c].alive = false;
                }
            }
        } else if (p.ip[p.family == 4 ? 16 : 39] == (p.family == 4 ? 127 : 1)) {
            keep(&g_relay, &f);
        } else {
            travel(&f, h->priority);
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return TRUE;
}

static BOOL fake_shutdown(HANDLE hd, int how) {
    fake_handle *h = (fake_handle *)hd;
    AcquireSRWLockExclusive(&g_lock);
    CHECK(how & PMX_WD_SHUTDOWN_RECV);
    h->shut = true;
    complete(h);
    ReleaseSRWLockExclusive(&g_lock);
    return TRUE;
}

static BOOL fake_close(HANDLE hd) {
    fake_handle *h = (fake_handle *)hd;
    AcquireSRWLockExclusive(&g_lock);
    CHECK(h->open);
    note(h->layer == PMX_WD_LAYER_SOCKET ? 'S'
         : h->flags & PMX_WD_FLAG_DROP   ? 'D'
         : h->takes                      ? 'N'
                                         : 'O');
    h->open = false;
    complete(h);
    for (size_t i = 0; i < h->len && h->layer == PMX_WD_LAYER_NETWORK; i++) {
        if (pmx_now_ms() - h->queue[i].at_ms <= h->queue_ms) {
            travel(&h->queue[i], h->priority);
        }
    }
    h->len = 0;
    ReleaseSRWLockExclusive(&g_lock);
    return TRUE;
}

/* The same device behind another number: a low one as long as there are any. */
static HANDLE fake_copy(HANDLE hd) {
    HANDLE r = NULL;
    AcquireSRWLockExclusive(&g_lock);
    CHECK(((fake_handle *)hd)->open);
    if (!g_no_copy && g_handles < PMX_ARRAY_LEN(g_h)) {
        fake_handle *h = g_low_plugs > 0 ? &g_h[--g_low_plugs] : &g_h[g_handles++];
        *h = *(fake_handle *)hd;
        r = (HANDLE)h;
    }
    ReleaseSRWLockExclusive(&g_lock);
    return r;
}

static BOOL fake_set(HANDLE hd, int param, UINT64 value) {
    if (param == PMX_WD_PARAM_QUEUE_TIME) {
        CHECK(value >= 100 && value <= 16000); /* what the driver accepts */
        ((fake_handle *)hd)->queue_ms = value;
    }
    return TRUE;
}

static BOOL fake_get(HANDLE hd, int param, UINT64 *value) {
    (void)hd;
    *value = 2;
    return param == PMX_WD_PARAM_VERSION_MAJOR || param == PMX_WD_PARAM_VERSION_MINOR;
}

static const pmx_wd_api FAKE_API = {fake_open,  fake_recv, fake_send, fake_shutdown,
                                    fake_close, fake_set,  fake_get,  fake_copy};

/* ---- the rest of Windows ------------------------------------------------ */

static const pmx_wd_api *sys_load(pmx_platform_state *st, char *detail, size_t size) {
    (void)st;
    (void)detail;
    (void)size;
    return &FAKE_API;
}
static bool sys_before(char *detail, size_t size) {
    note('(');
    if (g_during_open != NULL) {
        g_during_open();
    }
    pmx_strlcpy(detail, "the entry is in the way.", size);
    return !g_before_says_no;
}
static bool sys_after(bool opened, char *detail, size_t size) {
    note(opened ? ')' : '!');
    pmx_strlcpy(detail, "that is another driver.", size);
    return !g_after_says_no;
}
static bool sys_dns(pmx_wd_server *out, size_t cap, size_t *count) {
    CHECK(cap >= PMX_ARRAY_LEN(g_dns));
    InterlockedIncrement(&g_dns_reads);
    AcquireSRWLockShared(&g_lock);
    memcpy(out, g_dns, g_dns_n * sizeof(g_dns[0]));
    *count = g_dns_n;
    ReleaseSRWLockShared(&g_lock);
    return true;
}
static void sys_forget(void) {}
static void socket_event(const pmx_conn_key *k, uint32_t pid, int event);
static uint16_t sys_mark(void) {
    static uint16_t port = 60000;
    pmx_conn_key k;
    memset(&k, 0, sizeof(k));
    k.family = 4;
    k.proto = PMX_PROTO_UDP;
    k.lport = ++port;
    socket_event(&k, GetCurrentProcessId(), PMX_WD_EVENT_SOCKET_CLOSE);
    socket_event(&k, GetCurrentProcessId(), PMX_WD_EVENT_SOCKET_CLOSE);
    return port;
}
static bool sys_udp_ports(pmx_udp_port_fn fn, void *user) {
    AcquireSRWLockShared(&g_lock);
    for (size_t i = 0; i < g_conns; i++) {
        if (g_conn[i].alive && g_conn[i].key.proto == PMX_PROTO_UDP) {
            fn(user, g_conn[i].key.family, g_conn[i].key.lport, g_conn[i].pid);
        }
    }
    ReleaseSRWLockShared(&g_lock);
    return true;
}
static size_t sys_owners(const pmx_conn_key *k, uint32_t *pid, size_t max) {
    size_t n = 0;
    if (g_during_owners != NULL) {
        g_during_owners();
    }
    AcquireSRWLockShared(&g_lock);
    for (size_t i = 0; i < g_conns; i++) {
        const pmx_conn_key *c = &g_conn[i].key;
        const bool it = k->proto == PMX_PROTO_UDP
                            ? c->proto == k->proto && c->lport == k->lport
                            : memcmp(c, k, sizeof(*k)) == 0;
        bool new_one = it && g_conn[i].alive && !g_conn[i].unlisted;
        for (size_t j = 0; j < n && j < max; j++) {
            new_one = new_one && pid[j] != g_conn[i].pid;
        }
        if (new_one && n < max) {
            pid[n] = g_conn[i].pid;
        }
        n += new_one;
    }
    ReleaseSRWLockShared(&g_lock);
    return n;
}
#define NOW 1000000000000ull
static uint64_t sys_now(void) { return NOW; }
static uint64_t sys_started(uint32_t pid) {
    if (pid == g_slow) {
        do {
            Sleep(g_slow_waits ? 1 : 120);
        } while (g_slow_waits);
    }
    return pid == g_gone ? 0 : pid == g_young ? NOW - 1 : pid + 1000;
}
static bool sys_program(uint32_t pid, pmx_proc_info *info) {
    InterlockedIncrement(&g_met);
    if (pid == g_gone) {
        return false;
    }
    memset(info, 0, sizeof(*info));
    info->pid = pid;
    info->started = sys_started(pid);
    snprintf(info->name, sizeof(info->name), "prog%u.exe", pid);
    if (pid == g_renamed) {
        pmx_strlcpy(info->now_name, "prog900.exe", sizeof(info->now_name));
    }
    return true;
}
static bool sys_dhcp_server(const pmx_conn_key *k) {
    (void)k;
    return g_dhcp_server;
}
static uint32_t sys_dhcp_client(void) { return 68; }
static bool sys_end(const pmx_conn_key *k) {
    bool ended = false;
    AcquireSRWLockExclusive(&g_lock);
    for (size_t i = 0; i < g_conns && k->family == 4; i++) {
        if (memcmp(&g_conn[i].key, k, sizeof(*k)) == 0 && g_conn[i].alive) {
            g_conn[i].alive = false;
            ended = true;
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return ended;
}
static bool sys_each(pmx_wd_connection_fn fn, void *user) {
    fake_conn all[PMX_ARRAY_LEN(g_conn)];
    AcquireSRWLockShared(&g_lock);
    size_t n = g_conns;
    memcpy(all, g_conn, sizeof(all));
    ReleaseSRWLockShared(&g_lock);
    for (size_t i = 0; i < n; i++) {
        if (all[i].alive && all[i].key.proto == PMX_PROTO_TCP) {
            fn(user, &all[i].key);
        }
    }
    return true;
}

static pmx_wd_system g_system = {
    .load = sys_load,
    .before_open = sys_before,
    .after_open = sys_after,
    .dns_servers = sys_dns,
    .forget_names = sys_forget,
    .report_reads = PMX_REPORT_READS,
    .mark = sys_mark,
    .udp_ports = sys_udp_ports,
    .owners = sys_owners,
    .started = sys_started,
    .now = sys_now,
    .program = sys_program,
    .dhcp_server = sys_dhcp_server,
    .dhcp_client = sys_dhcp_client,
    .end_connection = sys_end,
    .each_connection = sys_each,
};

/* ---- the engine's side -------------------------------------------------- */

typedef struct seen_flow {
    pmx_flow f;
    pmx_outcome outcome;
    char detail[PMX_MAX_MSG];
} seen_flow;

static seen_flow g_flow[64];
static size_t g_flows;
static bool g_fail_open, g_kill_switch;

/* 443 and up through the proxy, 51820 is a VPN server among them, 25 blocked, and so is
 * whatever prog9xx.exe does, and a program nobody can name. 67 and 547 are for the
 * proxy as well, which is what makes DHCP an exception. */
static void decide(void *user, const pmx_flow *f, pmx_decision *d) {
    (void)user;
    memset(d, 0, sizeof(*d));
    d->verdict = f->dst_port == 25 || f->name_unsure ||
                         strncmp(f->app_name, "prog9", 5) == 0
                     ? PMX_VERDICT_BLOCK
                 : f->dst_port == 67 ? PMX_VERDICT_PROXY
                 : f->dst_port >= 443 ? PMX_VERDICT_PROXY
                                      : PMX_VERDICT_DIRECT;
    d->block_if_unroutable = !g_fail_open;
    d->direct_dropped = g_kill_switch;
    d->vpn_server = f->dst_port == 51820;
    d->via_count = d->via_hop_count = 1;
    pmx_strlcpy(d->via_chain[0].host, "127.0.0.1", sizeof(d->via_chain[0].host));
    d->via_chain[0].port = 9;
    pmx_strlcpy(d->host, f->dst_host, sizeof(d->host));
}

static void on_flow(void *user, const pmx_flow *f) {
    (void)user;
    AcquireSRWLockExclusive(&g_lock);
    if (g_flows < PMX_ARRAY_LEN(g_flow)) {
        g_flow[g_flows].f = *f;
        g_flow[g_flows++].f.names = NULL;
    }
    ReleaseSRWLockExclusive(&g_lock);
}

static void on_outcome(void *user, uint64_t id, pmx_outcome o, const char *detail) {
    (void)user;
    AcquireSRWLockExclusive(&g_lock);
    for (size_t i = 0; i < g_flows; i++) {
        if (g_flow[i].f.flow_id == id) {
            g_flow[i].outcome = o;
            pmx_strlcpy(g_flow[i].detail, detail != NULL ? detail : "",
                        sizeof(g_flow[i].detail));
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
}

static int g_lost_lines;
static void sink(void *user, pmx_log_level level, uint64_t ts, const char *line) {
    (void)user;
    (void)ts;
    if (level == PMX_LOG_ERROR && (strstr(line, "ended by itself") != NULL ||
                                   strstr(line, "stopped reporting") != NULL)) {
        g_lost_lines++;
    }
}

/* ---- programs ----------------------------------------------------------- */

static pmx_conn_key key(uint8_t family, uint8_t proto, uint16_t lport, uint8_t last,
                        uint16_t rport) {
    pmx_conn_key k;
    memset(&k, 0, sizeof(k));
    k.family = family;
    k.proto = proto;
    k.lport = lport;
    k.rport = rport;
    if (family == 4) {
        const uint8_t me[4] = {10, 0, 0, 5}, to[4] = {203, 0, 113, last};
        memcpy(k.laddr, me, 4);
        memcpy(k.raddr, to, 4);
    } else {
        const uint8_t net[4] = {0x20, 0x01, 0x0d, 0xb8};
        memcpy(k.laddr, net, 4);
        memcpy(k.raddr, net, 4);
        k.laddr[15] = 5;
        k.raddr[14] = 1;
        k.raddr[15] = last;
    }
    return k;
}

static void push(const uint8_t *bytes, size_t size, bool outbound, bool loopback) {
    fake_packet p;
    memset(&p, 0, sizeof(p));
    memcpy(p.bytes, bytes, size);
    p.size = (UINT)size;
    p.a.layer = PMX_WD_LAYER_NETWORK;
    p.a.outbound = outbound;
    p.a.loopback = loopback;
    p.a.ipv6 = bytes[0] >> 4 == 6;
    p.a.tcp_checksum = p.a.ip_checksum = 1;
    p.a.network.if_index = 7;
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    p.a.timestamp = now.QuadPart;
    AcquireSRWLockExclusive(&g_lock);
    travel(&p, 32767);
    ReleaseSRWLockExclusive(&g_lock);
}

/* A TCP segment of the program, on its way out. */
static void tcp_out(const pmx_conn_key *k, uint8_t flags, uint32_t seq, uint32_t ack) {
    uint8_t b[PMX_PACKET_REPLY_MAX];
    pmx_conn_key o = *k;
    swap_ends(&o);
    push(b, pmx_packet_build_tcp(b, &o, flags, seq, ack, 1024), true, false);
}

/* The driver reports what a socket does, unless nobody listens any more. */
static void socket_event(const pmx_conn_key *k, uint32_t pid, int event) {
    AcquireSRWLockExclusive(&g_lock);
    for (size_t i = 0; i < g_handles; i++) {
        fake_handle *h = &g_h[i];
        if (h->open && h->layer == PMX_WD_LAYER_SOCKET && !h->shut) {
            CHECK(h->len < PMX_ARRAY_LEN(h->queue));
            memset(&h->queue[h->len], 0, sizeof(h->queue[0]));
            pmx_wd_address *a = &h->queue[h->len].a;
            a->layer = PMX_WD_LAYER_SOCKET;
            a->event = (UINT32)event;
            a->ipv6 = k->family == 6;
            a->socket.pid = pid;
            a->socket.endpoint = pid; /* each program here has one socket */
            a->socket.proto = k->proto;
            a->socket.lport = k->lport;
            a->socket.rport = k->rport;
            for (int w = 0; w < 4; w++) {
                UINT32 l, r;
                memcpy(&l, k->laddr + (k->family == 6 ? (3 - w) * 4 : 0), 4);
                memcpy(&r, k->raddr + (k->family == 6 ? (3 - w) * 4 : 0), 4);
                a->socket.laddr[w] = k->family == 6 || w == 0 ? ntohl(l) : 0;
                a->socket.raddr[w] = k->family == 6 || w == 0 ? ntohl(r) : 0;
            }
            LARGE_INTEGER now;
            QueryPerformanceCounter(&now);
            a->timestamp = now.QuadPart;
            h->len++;
            complete(h);
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
}

/* Windows lists the connection, or for UDP the socket. */
static fake_conn *listed(const pmx_conn_key *k, uint32_t pid) {
    AcquireSRWLockExclusive(&g_lock);
    fake_conn *c = &g_conn[g_conns++];
    c->key = *k;
    c->pid = pid;
    c->alive = true;
    ReleaseSRWLockExclusive(&g_lock);
    return c;
}

/* The program opens a connection and the SYN leaves. */
static void open_connection(const pmx_conn_key *k, uint32_t pid) {
    listed(k, pid);
    socket_event(k, pid, PMX_WD_EVENT_SOCKET_CONNECT);
    if (k->proto == PMX_PROTO_TCP) {
        tcp_out(k, PMX_TCP_SYN, 100, 0);
    }
}

static void close_socket(fake_conn *c) {
    AcquireSRWLockExclusive(&g_lock);
    c->alive = false;
    ReleaseSRWLockExclusive(&g_lock);
    socket_event(&c->key, c->pid, PMX_WD_EVENT_SOCKET_CLOSE);
}

/* A UDP datagram between the ends of `k`, out or in. */
static void udp(const pmx_conn_key *k, bool out, const uint8_t *data, size_t len) {
    uint8_t b[600];
    memset(b, 0, sizeof(b));
    b[0] = 0x45;
    b[2] = (uint8_t)((28 + len) >> 8);
    b[3] = (uint8_t)(28 + len);
    b[8] = 64;
    b[9] = PMX_PROTO_UDP;
    memcpy(b + 12, out ? k->laddr : k->raddr, 4);
    memcpy(b + 16, out ? k->raddr : k->laddr, 4);
    const uint16_t s = out ? k->lport : k->rport, d = out ? k->rport : k->lport;
    b[20] = (uint8_t)(s >> 8);
    b[21] = (uint8_t)s;
    b[22] = (uint8_t)(d >> 8);
    b[23] = (uint8_t)d;
    b[24] = (uint8_t)((8 + len) >> 8);
    b[25] = (uint8_t)(8 + len);
    memcpy(b + 28, data, len);
    push(b, 28 + len, out, false);
}

/* How many packets of this connection are in the list, with all of `flags` set. */
static size_t count(const packets *l, const pmx_conn_key *k, uint8_t flags) {
    size_t n = 0;
    AcquireSRWLockShared(&g_lock);
    for (size_t i = 0; i < l->n; i++) {
        fake_packet f = l->p[i];
        pmx_packet p;
        pmx_conn_key o;
        pmx_packet_parse(f.bytes, f.size, &p);
        pmx_packet_key(&p, &o);
        if (l == &g_app) {
            swap_ends(&o);
        }
        n += memcmp(&o, k, sizeof(o)) == 0 && (p.tcp.flags & flags) == flags;
    }
    ReleaseSRWLockShared(&g_lock);
    return n;
}

static bool alive(const pmx_conn_key *k) {
    bool a = false;
    AcquireSRWLockShared(&g_lock);
    for (size_t i = 0; i < g_conns; i++) {
        a = a || (memcmp(&g_conn[i].key, k, sizeof(*k)) == 0 && g_conn[i].alive);
    }
    ReleaseSRWLockShared(&g_lock);
    return a;
}

static seen_flow flow_of(const pmx_conn_key *k) {
    seen_flow r;
    memset(&r, 0, sizeof(r));
    AcquireSRWLockShared(&g_lock);
    for (size_t i = 0; i < g_flows; i++) {
        char ip[PMX_MAX_IP];
        snprintf(ip, sizeof(ip), "%u.%u.%u.%u", k->raddr[0], k->raddr[1], k->raddr[2],
                 k->raddr[3]);
        if (g_flow[i].f.dst_port == k->rport && strcmp(g_flow[i].f.dst_ip, ip) == 0) {
            r = g_flow[i];
        }
    }
    ReleaseSRWLockShared(&g_lock);
    return r;
}

#define WAIT_FOR(cond, ms)                                                      \
    do {                                                                        \
        const uint64_t until_ = pmx_now_ms() + (ms);                            \
        while (!(cond) && pmx_now_ms() < until_) Sleep(2);                      \
        CHECK(cond);                                                            \
    } while (0)

/* The relay's answer to a proxied SYN, so that the connection is up. */
static void relay_answers(const pmx_conn_key *k, size_t which) {
    pmx_packet p;
    pmx_conn_key o;
    WAIT_FOR(g_relay.n > which, 2000);
    AcquireSRWLockShared(&g_lock);
    fake_packet syn = g_relay.p[which];
    ReleaseSRWLockShared(&g_lock);
    CHECK(pmx_packet_parse(syn.bytes, syn.size, &p));
    pmx_packet_key(&p, &o);
    uint8_t b[PMX_PACKET_REPLY_MAX];
    size_t n = pmx_packet_build_tcp(b, &o, PMX_TCP_SYN | PMX_TCP_ACK, 5000, 101, 1024);
    push(b, n, true, true);
    WAIT_FOR(count(&g_app, k, PMX_TCP_SYN | PMX_TCP_ACK) == 1, 2000);
}

/* ---- running it --------------------------------------------------------- */

static pmx_backend *g_b;
static bool g_v6; /* this PC has ::1 */

static void fresh(void) {
    CHECK_EQ_INT(g_b->stop(g_b), PMX_OK);
    memset(g_h, 0, sizeof(g_h));
    memset(g_conn, 0, sizeof(g_conn));
    memset(g_flow, 0, sizeof(g_flow));
    g_wire.n = g_relay.n = g_app.n = 0;
    g_handles = g_conns = g_flows = 0;
    g_calls[0] = '\0';
    g_low_plugs = 0;
    g_packets_late = false;
    g_reads_fail = g_reports_fail = g_reports_late = g_no_plug = g_no_copy = g_before_says_no = g_after_says_no = false;
    g_fail_open = g_kill_switch = g_dhcp_server = false;
    g_during_open = g_during_owners = NULL;
    g_gone = g_young = g_renamed = g_slow = 0;
    g_slow_waits = false;
    g_system.report_reads = PMX_REPORT_READS;
    g_lost_lines = 0;
    memset(g_dns, 0, sizeof(g_dns));
    g_dns[0].family = 4;
    g_dns[0].ip[0] = 10;
    g_dns[0].ip[3] = 1;
    g_dns_n = 1;
}

static void start(void) {
    pmx_backend_config cfg;
    pmx_backend_config_defaults(&cfg);
    cfg.block_when_cannot_proxy = !g_fail_open;
    CHECK_EQ_INT(g_b->start(g_b, &cfg), PMX_OK);
    CHECK(g_b->is_active(g_b));
}

static fake_handle *net_handle(void) {
    for (size_t i = g_handles; i > 0; i--) {
        if (g_h[i - 1].layer == PMX_WD_LAYER_NETWORK && g_h[i - 1].takes &&
            !(g_h[i - 1].flags & PMX_WD_FLAG_DROP)) {
            return &g_h[i - 1];
        }
    }
    return NULL;
}

static void reports(bool fail, bool late) {
    AcquireSRWLockExclusive(&g_lock);
    g_reports_fail = fail;
    g_reports_late = late;
    for (size_t i = 0; i < g_handles; i++) {
        if (g_h[i].open && g_h[i].layer == PMX_WD_LAYER_SOCKET) {
            complete(&g_h[i]);
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
}

static size_t open_handles(void) {
    size_t n = 0;
    for (size_t i = 0; i < g_handles; i++) {
        n += g_h[i].open;
    }
    return n;
}

/* The verdicts, and what Stop leaves behind. */
static void ordinary(void) {
    const pmx_conn_key web = key(4, PMX_PROTO_TCP, 50001, 9, 80);
    const pmx_conn_key tls = key(4, PMX_PROTO_TCP, 50002, 9, 443);
    const pmx_conn_key mail = key(4, PMX_PROTO_TCP, 50003, 9, 25);
    const pmx_conn_key quic = key(4, PMX_PROTO_UDP, 50004, 9, 443);
    fresh();
    start();
    CHECK_STR_EQ(g_calls, "(s)ond"); /* the entry was checked around the first open */

    open_connection(&web, 100);
    WAIT_FOR(count(&g_wire, &web, PMX_TCP_SYN) == 1, 2000);
    seen_flow f = flow_of(&web);
    CHECK_STR_EQ(f.f.app_name, "prog100.exe");
    CHECK_EQ_INT(f.outcome, PMX_OUTCOME_ALLOWED);

    open_connection(&tls, 101);
    relay_answers(&tls, 0);
    CHECK_EQ_INT(flow_of(&tls).outcome, PMX_OUTCOME_PENDING);
    tcp_out(&tls, PMX_TCP_ACK | 0x20, 101, 5001);
    WAIT_FOR(g_relay.n == 2, 2000);
    CHECK_EQ_INT(count(&g_relay, &tls, 0x20), 0); /* not urgent any more */
    CHECK_EQ_INT(g_relay.p[1].bytes[33], PMX_TCP_ACK);

    open_connection(&mail, 102);
    open_connection(&quic, 103);
    udp(&quic, true, (const uint8_t *)"x", 1);
    WAIT_FOR(flow_of(&mail).outcome == PMX_OUTCOME_BLOCKED, 2000);
    WAIT_FOR(flow_of(&quic).outcome == PMX_OUTCOME_FAILED, 2000);
    WAIT_FOR(!alive(&mail), 2000);

    CHECK_EQ_INT(g_b->stop(g_b), PMX_OK);
    CHECK(!g_b->is_active(g_b));
    CHECK_STR_EQ(g_calls, "(s)ondSNDO");
    CHECK(!alive(&tls) && alive(&web));
    CHECK_EQ_INT(g_wire.n, 1); /* the one direct SYN, nothing else ever left */
    CHECK_EQ_INT(g_lost_lines, 0);
}

/* Windows would start the wrong driver, or did. */
static void wrong_driver(void) {
    fresh();
    g_before_says_no = true;
    CHECK_EQ_INT(g_b->start(g_b, NULL), PMX_ERR_BACKEND);
    CHECK_STR_EQ(g_calls, "("); /* nothing was opened */
    CHECK(!g_b->is_active(g_b));
    fresh();
    g_after_says_no = true;
    CHECK_EQ_INT(g_b->start(g_b, NULL), PMX_ERR_BACKEND);
    CHECK_STR_EQ(g_calls, "(s)S"); /* no packet was ever in its hands */
    CHECK(!g_b->is_active(g_b));
    /* Without the handle that keeps the PC closed it does not start either. */
    fresh();
    g_no_plug = true;
    CHECK_EQ_INT(g_b->start(g_b, NULL), PMX_ERR_BACKEND);
    CHECK(!g_b->is_active(g_b));
    CHECK_EQ_INT(open_handles(), 0);
}

/* When the program is killed, Windows closes the handles in the order of their numbers.
 * The one that drops what the first one lets go of has to be the later one. */
static void order_of_handles(void) {
    for (size_t low = 0; low < 12; low++) {
        fresh();
        g_handles = 5; /* the numbers below are free */
        g_low_plugs = low % 6;
        g_no_copy = low >= 6; /* then it has to do with the number it got */
        start();
        const fake_handle *net = net_handle(), *plug = NULL;
        for (size_t i = 0; i < g_handles; i++) {
            if (g_h[i].open && (g_h[i].flags & PMX_WD_FLAG_DROP)) {
                CHECK(plug == NULL); /* and only one of them stays */
                plug = &g_h[i];
            }
        }
        CHECK(plug != NULL && (low > 6 ? plug < net : plug > net));
        CHECK_EQ_INT(open_handles(), 4);
        CHECK_EQ_INT(g_b->stop(g_b), PMX_OK);
        CHECK_EQ_INT(open_handles(), 0);
    }
}

/* The server of the user's own VPN, under "everything through the proxy". */
static void vpn(void) {
    const pmx_conn_key tun = key(4, PMX_PROTO_UDP, 50010, 77, 51820);
    fresh();
    start();
    open_connection(&tun, 4);
    udp(&tun, true, (const uint8_t *)"hello", 5);
    WAIT_FOR(count(&g_wire, &tun, 0) == 1, 2000);
    seen_flow f = flow_of(&tun);
    CHECK_EQ_INT(f.outcome, PMX_OUTCOME_ALLOWED);
    CHECK_STR_EQ(f.detail, "VPN server");
    /* The kill switch would drop it: then the log must not say it went out. */
    const pmx_conn_key other = key(4, PMX_PROTO_UDP, 50011, 78, 51820);
    g_kill_switch = true;
    open_connection(&other, 4);
    udp(&other, true, (const uint8_t *)"hello", 5);
    WAIT_FOR(flow_of(&other).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_EQ_INT(count(&g_wire, &other, 0), 0);
}

/* "site.test is 203.0.113.<last>", as an answer to question `id`. */
static size_t dns_answer(uint8_t *m, uint16_t id, uint8_t last) {
    static const uint8_t REST[] = {
        0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 4, 's', 'i', 't', 'e', 4, 't', 'e', 's', 't', 0,
        0, 1, 0, 1, 0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 203, 0, 113, 0};
    m[0] = (uint8_t)(id >> 8);
    m[1] = (uint8_t)id;
    memcpy(m + 2, REST, sizeof(REST));
    m[1 + sizeof(REST)] = last;
    return 2 + sizeof(REST);
}

/* The network changes and with it the DNS server, right after the list of them was
 * read. The first question to the new one goes direct by a rule, and its answer must be
 * believed all the same; the old server's must not. */
static void dns_after_a_change(void) {
    uint8_t m[128];
    fresh();
    start();
    AcquireSRWLockExclusive(&g_lock);
    g_dns[0].ip[3] = 53;
    ReleaseSRWLockExclusive(&g_lock);

    pmx_conn_key ask = key(4, PMX_PROTO_UDP, 50020, 0, 53);
    ask.raddr[0] = 10;
    ask.raddr[1] = ask.raddr[2] = 0;
    ask.raddr[3] = 53;
    open_connection(&ask, 200);
    size_t n = dns_answer(m, 0x1234, 30);
    udp(&ask, true, m, 12);
    WAIT_FOR(count(&g_wire, &ask, 0) == 1, 2000);
    CHECK_EQ_INT(flow_of(&ask).f.verdict, PMX_VERDICT_DIRECT);
    udp(&ask, false, m, n);

    pmx_conn_key old = ask;
    old.lport = 50021;
    old.raddr[3] = 1;
    open_connection(&old, 200);
    n = dns_answer(m, 0x4321, 31);
    udp(&old, true, m, 12);
    WAIT_FOR(count(&g_wire, &old, 0) == 1, 2000);
    udp(&old, false, m, n);

    const pmx_conn_key named = key(4, PMX_PROTO_TCP, 50022, 30, 80);
    const pmx_conn_key bare = key(4, PMX_PROTO_TCP, 50023, 31, 80);
    open_connection(&named, 201);
    open_connection(&bare, 201);
    WAIT_FOR(count(&g_wire, &named, PMX_TCP_SYN) == 1, 2000);
    WAIT_FOR(count(&g_wire, &bare, PMX_TCP_SYN) == 1, 2000);
    CHECK_STR_EQ(flow_of(&named).f.dst_host, "site.test");
    CHECK_STR_EQ(flow_of(&bare).f.dst_host, "203.0.113.31");

    /* A program with DNS servers of its own asks all the time, from a new port each
     * time. That must not have the list read for every question. */
    const LONG reads = g_dns_reads;
    for (uint16_t i = 0; i < 20; i++) {
        pmx_conn_key own = ask;
        own.lport = (uint16_t)(50100 + i);
        own.raddr[0] = own.raddr[1] = own.raddr[2] = own.raddr[3] = i % 2 ? 8 : 9;
        listed(&own, 200);
        udp(&own, true, m, 12);
        WAIT_FOR(count(&g_wire, &own, 0) == 1, 2000);
    }
    CHECK(g_dns_reads - reads >= 2 && g_dns_reads - reads <= 6);
}

typedef enum loss {
    LOSS_SHUT = 0, /* the handle for the packets was shut down behind the pump's back */
    LOSS_CLOSED,   /* or closed                                                      */
    LOSS_FAILS,    /* it is open, and no read works any more                         */
    LOSS__COUNT
} loss;

/* Interception ends without Stop while a proxied IPv4 and IPv6 connection are up. */
static void lost(loss how, bool fail_open) {
    const pmx_conn_key a = key(4, PMX_PROTO_TCP, 50030, 9, 443);
    const pmx_conn_key b = key(6, PMX_PROTO_TCP, 50031, 9, 443);
    const pmx_conn_key later = key(4, PMX_PROTO_TCP, 50032, 9, 80);
    const pmx_conn_key after = key(4, PMX_PROTO_TCP, 50033, 9, 80);
    fresh();
    g_fail_open = fail_open;
    start();
    open_connection(&a, 300);
    relay_answers(&a, 0);
    if (g_v6) {
        open_connection(&b, 300);
        relay_answers(&b, 1);
        tcp_out(&b, PMX_TCP_ACK, 101, 5001);
    }
    tcp_out(&a, PMX_TCP_ACK, 101, 5001);
    WAIT_FOR(g_relay.n == (g_v6 ? 4u : 2u), 2000);

    /* The programs go on sending: before anybody can have noticed, and later, when it
     * waits in the driver's queue. */
    fake_handle *net = net_handle();
    AcquireSRWLockExclusive(&g_lock);
    net->shut = how == LOSS_SHUT;
    net->open = how != LOSS_CLOSED;
    g_reads_fail = how == LOSS_FAILS;
    ReleaseSRWLockExclusive(&g_lock);
    for (uint32_t i = 0; i < 5; i++) {
        tcp_out(&a, PMX_TCP_ACK, 102 + i, 5001);
        tcp_out(&b, PMX_TCP_ACK, 102 + i, 5001);
    }
    AcquireSRWLockExclusive(&g_lock);
    complete(net);
    net->open = true; /* closing it twice is not what this is about */
    net->shut = how != LOSS_FAILS;
    ReleaseSRWLockExclusive(&g_lock);

    WAIT_FOR(!g_b->is_active(g_b), 6000);
    WAIT_FOR(!alive(&a) && !alive(&b), 2000);
    CHECK_EQ_INT(g_lost_lines, 1);
    WAIT_FOR(open_handles() == (fail_open ? 1u : 4u), 2000);
    if (!fail_open) {
        /* Even if one of them had not ended. */
        tcp_out(&a, PMX_TCP_ACK, 110, 5001);
        tcp_out(&b, PMX_TCP_ACK, 110, 5001);
    }
    open_connection(&later, 301);
    CHECK_EQ_INT(count(&g_wire, &later, 0), fail_open ? 1 : 0);

    /* Stop at once: what is still queued may not get out on closing. */
    const size_t sent = g_wire.n;
    CHECK_EQ_INT(g_b->stop(g_b), PMX_OK);
    CHECK_EQ_INT(count(&g_wire, &a, 0), 0);
    CHECK_EQ_INT(count(&g_wire, &b, 0), 0);
    CHECK_EQ_INT(g_wire.n, sent);
    CHECK_EQ_INT(open_handles(), 0);
    open_connection(&after, 302);
    CHECK_EQ_INT(count(&g_wire, &after, 0), 1); /* stopped means out of the way */
}

/* Starting again needs no Stop in between, and repairs it. */
static void start_after_loss(void) {
    const pmx_conn_key tls = key(4, PMX_PROTO_TCP, 50040, 9, 443);
    fresh();
    start();
    fake_shutdown(net_handle(), PMX_WD_SHUTDOWN_RECV);
    WAIT_FOR(!g_b->is_active(g_b), 6000);
    start();
    CHECK_EQ_INT(open_handles(), 4);
    CHECK_STR_EQ(g_calls, "(s)ondSNO(s)ondD"); /* the dropping handle goes last */
    open_connection(&tls, 400);
    WAIT_FOR(g_relay.n == 1, 2000);
    CHECK_EQ_INT(g_wire.n, 0);
}

/* Reads that fail for a moment and work again are nothing to stop for. */
static void a_hiccup(void) {
    const pmx_conn_key web = key(4, PMX_PROTO_TCP, 50050, 9, 80);
    fresh();
    start();
    AcquireSRWLockExclusive(&g_lock);
    g_reads_fail = true;
    complete(net_handle());
    ReleaseSRWLockExclusive(&g_lock);
    open_connection(&web, 500);
    Sleep(300);
    CHECK_EQ_INT(g_wire.n, 0);
    g_reads_fail = false;
    WAIT_FOR(count(&g_wire, &web, PMX_TCP_SYN) == 1, 2000);
    CHECK(g_b->is_active(g_b));
    CHECK_EQ_INT(g_lost_lines, 0);
}

/* The driver no longer says who connects. Nothing gets out unjudged for that: Windows
 * is asked for the owner. But it is not in order, and says so. */
static void no_more_reports(void) {
    const pmx_conn_key web = key(4, PMX_PROTO_TCP, 50060, 9, 80);
    const pmx_conn_key mail = key(4, PMX_PROTO_TCP, 50061, 9, 25);
    fresh();
    start();
    reports(true, false);
    WAIT_FOR(!g_b->is_active(g_b), 6000);
    CHECK_EQ_INT(g_lost_lines, 1);
    open_connection(&web, 600);
    open_connection(&mail, 601);
    WAIT_FOR(count(&g_wire, &web, PMX_TCP_SYN) == 1, 2000);
    WAIT_FOR(flow_of(&mail).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_STR_EQ(flow_of(&web).f.app_name, "prog600.exe");
    CHECK_STR_EQ(flow_of(&mail).f.app_name, "prog601.exe");
    CHECK_EQ_INT(g_wire.n, 1);
    CHECK_EQ_INT(g_b->stop(g_b), PMX_OK);
    CHECK_EQ_INT(open_handles(), 0);
}

/* The PC stays closed while a lost start is repeated, however long that takes and
 * however it ends. */
static const pmx_conn_key *g_tries;
static void try_to_connect(void) { tcp_out(g_tries, PMX_TCP_SYN, 100, 0); }

static void closed_while_starting_again(void) {
    const pmx_conn_key during = key(4, PMX_PROTO_TCP, 50070, 9, 80);
    const pmx_conn_key after = key(4, PMX_PROTO_TCP, 50071, 9, 80);
    pmx_backend_config cfg;
    pmx_backend_config_defaults(&cfg);
    fresh();
    start();
    listed(&during, 700);
    g_tries = &during;
    fake_shutdown(net_handle(), PMX_WD_SHUTDOWN_RECV);
    WAIT_FOR(!g_b->is_active(g_b), 6000);
    g_during_open = try_to_connect; /* when nothing of the old start is left */
    for (int i = 0; i < 3; i++) {
        g_before_says_no = i < 2;
        CHECK_EQ_INT(g_b->start(g_b, &cfg), i < 2 ? PMX_ERR_BACKEND : PMX_OK);
        CHECK(g_b->is_active(g_b) == (i == 2));
        CHECK_EQ_INT(count(&g_wire, &during, 0), 0);
        if (i < 2) {
            try_to_connect();
            CHECK_EQ_INT(count(&g_wire, &during, 0), 0);
            CHECK_EQ_INT(open_handles(), 1);
        }
    }
    try_to_connect(); /* Windows repeats it, and now it is judged */
    WAIT_FOR(count(&g_wire, &during, PMX_TCP_SYN) == 1, 2000);
    CHECK_EQ_INT(open_handles(), 4);

    /* A failure is over when the user presses Stop. */
    fake_shutdown(net_handle(), PMX_WD_SHUTDOWN_RECV);
    WAIT_FOR(!g_b->is_active(g_b), 6000);
    g_during_open = NULL;
    g_before_says_no = true;
    CHECK_EQ_INT(g_b->start(g_b, &cfg), PMX_ERR_BACKEND);
    CHECK_EQ_INT(g_b->stop(g_b), PMX_OK);
    CHECK_EQ_INT(open_handles(), 0);
    open_connection(&after, 701);
    CHECK_EQ_INT(count(&g_wire, &after, 0), 1);
}

/* Programs that connect or send and are gone. */
static void gone_at_once(void) {
    const pmx_conn_key a = key(4, PMX_PROTO_TCP, 50080, 9, 80);
    const pmx_conn_key b = key(4, PMX_PROTO_TCP, 50081, 10, 80);
    const pmx_conn_key c = key(4, PMX_PROTO_UDP, 50082, 11, 80);
    const pmx_conn_key d = key(4, PMX_PROTO_TCP, 50083, 12, 80);
    fresh();
    start();
    /* It was there when the driver reported it, and nowhere to be found when its
     * packet was judged. */
    LONG met = g_met;
    socket_event(&a, 810, PMX_WD_EVENT_SOCKET_CONNECT);
    WAIT_FOR(g_met > met, 2000);
    Sleep(20);
    g_gone = 810;
    tcp_out(&a, PMX_TCP_SYN, 100, 0);
    WAIT_FOR(count(&g_wire, &a, PMX_TCP_SYN) == 1, 2000);
    CHECK_STR_EQ(flow_of(&a).f.app_name, "prog810.exe");
    CHECK(!flow_of(&a).f.name_unsure);

    /* Gone even before that. TCP and UDP, reported and not reported. */
    socket_event(&b, 810, PMX_WD_EVENT_SOCKET_CONNECT);
    tcp_out(&b, PMX_TCP_SYN, 100, 0);
    socket_event(&c, 810, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&c, true, (const uint8_t *)"x", 1);
    tcp_out(&d, PMX_TCP_SYN, 100, 0);
    const pmx_conn_key *const all[] = {&b, &c, &d};
    for (size_t i = 0; i < PMX_ARRAY_LEN(all); i++) {
        WAIT_FOR(flow_of(all[i]).outcome == PMX_OUTCOME_BLOCKED, 2000);
        seen_flow f = flow_of(all[i]);
        CHECK(f.f.name_unsure && f.f.path_unsure);
        CHECK_STR_EQ(f.f.app_name, "Unidentified program");
        CHECK(strstr(f.detail, "could not be identified") != NULL);
        CHECK_EQ_INT(count(&g_wire, all[i], 0), 0);
    }
    /* It ended, and a program that started after the connection has its number now. */
    const pmx_conn_key n = key(4, PMX_PROTO_TCP, 50086, 15, 80);
    g_gone = 0;
    g_young = 811;
    socket_event(&n, 811, PMX_WD_EVENT_SOCKET_CONNECT);
    tcp_out(&n, PMX_TCP_SYN, 100, 0);
    WAIT_FOR(flow_of(&n).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_STR_EQ(flow_of(&n).f.app_name, "Unidentified program");
    /* The same when Windows is asked who has the connection now. */
    const pmx_conn_key y = key(4, PMX_PROTO_TCP, 50088, 17, 80);
    listed(&y, 811);
    tcp_out(&y, PMX_TCP_SYN, 100, 0);
    WAIT_FOR(flow_of(&y).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_STR_EQ(flow_of(&y).f.app_name, "Unidentified program");
    /* The rule for the name its file has now counts as much as the one it started with. */
    const pmx_conn_key m = key(4, PMX_PROTO_TCP, 50087, 16, 80);
    g_renamed = 812;
    open_connection(&m, 812);
    WAIT_FOR(flow_of(&m).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_STR_EQ(flow_of(&m).f.app_name, "prog900.exe");
    CHECK_EQ_INT(count(&g_wire, &m, 0), 0);

    /* "System" according to the driver alone is what another driver's packets look like.
     * Windows lists the system's real sockets. */
    const pmx_conn_key s = key(4, PMX_PROTO_TCP, 50084, 13, 80);
    const pmx_conn_key r = key(4, PMX_PROTO_TCP, 50085, 14, 80);
    socket_event(&s, 4, PMX_WD_EVENT_SOCKET_CONNECT);
    tcp_out(&s, PMX_TCP_SYN, 100, 0);
    WAIT_FOR(flow_of(&s).outcome == PMX_OUTCOME_BLOCKED, 2000);
    open_connection(&r, 4);
    WAIT_FOR(count(&g_wire, &r, PMX_TCP_SYN) == 1, 2000);
    CHECK_STR_EQ(flow_of(&r).f.app_name, "System");
}

/* One program after another on the same UDP port, to the same place. */
static void port_changes_hands(void) {
    const pmx_conn_key k = key(4, PMX_PROTO_UDP, 40123, 10, 81);
    const uint8_t *x = (const uint8_t *)"x";
    fresh();
    start();
    fake_conn *first = listed(&k, 100);
    socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&k, true, x, 1);
    WAIT_FOR(count(&g_wire, &k, 0) == 1, 2000);
    udp(&k, true, x, 1);
    WAIT_FOR(count(&g_wire, &k, 0) == 2, 2000); /* on the verdict it has */
    const size_t judged = g_flows;
    close_socket(first);
    Sleep(20);
    fake_conn *second = listed(&k, 900);
    socket_event(&k, 900, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&k, true, x, 1);
    WAIT_FOR(g_flows == judged + 1, 2000);
    WAIT_FOR(flow_of(&k).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_STR_EQ(flow_of(&k).f.app_name, "prog900.exe");
    CHECK_EQ_INT(count(&g_wire, &k, 0), 2);

    /* Both at the same time: nobody can tell whose it is, so neither gets out on the
     * other's permission. */
    close_socket(second);
    Sleep(20);
    listed(&k, 100);
    socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&k, true, x, 1);
    WAIT_FOR(count(&g_wire, &k, 0) == 3, 2000);
    listed(&k, 901);
    socket_event(&k, 901, PMX_WD_EVENT_SOCKET_CONNECT);
    Sleep(20);
    udp(&k, true, x, 1);
    WAIT_FOR(flow_of(&k).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_EQ_INT(count(&g_wire, &k, 0), 3);
    CHECK_STR_EQ(flow_of(&k).f.app_name, "prog901.exe");

    /* Without the driver's reports no verdict lasts: Windows' tables decide again. */
    const pmx_conn_key late = key(4, PMX_PROTO_UDP, 40200, 10, 81);
    reports(true, false);
    WAIT_FOR(!g_b->is_active(g_b), 6000);
    fake_conn *third = listed(&late, 102);
    udp(&late, true, x, 1);
    WAIT_FOR(count(&g_wire, &late, 0) == 1, 2000);
    udp(&late, true, x, 1);
    WAIT_FOR(count(&g_wire, &late, 0) == 2, 2000);
    AcquireSRWLockExclusive(&g_lock);
    third->pid = 902;
    ReleaseSRWLockExclusive(&g_lock);
    udp(&late, true, x, 1);
    WAIT_FOR(flow_of(&late).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_EQ_INT(count(&g_wire, &late, 0), 2);
}

/* The last datagram of one program, the first of the next one, and all that was reported
 * about them are read at the same moment. */
static void all_at_once(void) {
    const uint8_t *x = (const uint8_t *)"x";
    const pmx_conn_key k = key(4, PMX_PROTO_UDP, 40150, 10, 81);
    fresh();
    start();
    fake_conn *first = listed(&k, 100);
    socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&k, true, x, 1);
    WAIT_FOR(count(&g_wire, &k, 0) == 1, 2000);
    g_packets_late = true;
    udp(&k, true, x, 1);
    close_socket(first);
    listed(&k, 900);
    socket_event(&k, 900, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&k, true, x, 1);
    Sleep(30);
    AcquireSRWLockExclusive(&g_lock);
    g_packets_late = false;
    complete(net_handle());
    ReleaseSRWLockExclusive(&g_lock);
    WAIT_FOR(flow_of(&k).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_STR_EQ(flow_of(&k).f.app_name, "prog900.exe");
    CHECK_EQ_INT(count(&g_wire, &k, 0), 2);
    CHECK_EQ_INT(g_flows, 2);

    /* One that was reported, sent nothing and closed; then a packet nothing was reported
     * about. It is not the first one's. */
    const pmx_conn_key u = key(4, PMX_PROTO_UDP, 40151, 11, 81);
    fake_conn *silent = listed(&u, 100);
    socket_event(&u, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    close_socket(silent);
    listed(&u, 900);
    udp(&u, true, x, 1);
    WAIT_FOR(flow_of(&u).outcome == PMX_OUTCOME_BLOCKED, 2000);
    CHECK_STR_EQ(flow_of(&u).f.app_name, "prog900.exe");
}

/* Packets overtake each other in the driver: the last one of a blocked program comes after
 * the first one of the allowed program that has its port now. */
static void in_the_wrong_order(void) {
    const uint8_t *x = (const uint8_t *)"x";
    for (int settled = 0; settled < 2; settled++) {
        const pmx_conn_key k = key(4, PMX_PROTO_UDP, (uint16_t)(40190 + settled), 10, 81);
        const pmx_conn_key t = key(4, PMX_PROTO_TCP, (uint16_t)(50340 + settled), 21, 80);
        fresh();
        start();
        fake_conn *a = listed(&k, 900), *b = listed(&t, 900);
        socket_event(&k, 900, PMX_WD_EVENT_SOCKET_CONNECT);
        socket_event(&t, 900, PMX_WD_EVENT_SOCKET_CONNECT);
        g_packets_late = true;
        udp(&k, true, x, 1);
        tcp_out(&t, PMX_TCP_SYN, 100, 0);
        close_socket(a);
        b->alive = false;
        AcquireSRWLockExclusive(&g_lock);
        fake_handle *net = net_handle();
        const fake_packet old[2] = {net->queue[0], net->queue[1]};
        CHECK_EQ_INT(net->len, 2);
        net->len = 0;
        ReleaseSRWLockExclusive(&g_lock);
        listed(&k, 100);
        listed(&t, 100);
        socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
        socket_event(&t, 100, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        tcp_out(&t, PMX_TCP_SYN, 9000, 0);
        for (int late = 0; late < 2; late++) {
            AcquireSRWLockExclusive(&g_lock);
            if (late == 1) {
                net->queue[net->len++] = old[0];
                net->queue[net->len++] = old[1];
            }
            g_packets_late = false;
            if (late == 1 || settled) {
                complete(net);
            }
            ReleaseSRWLockExclusive(&g_lock);
            if (late == 0 && settled) {
                WAIT_FOR(count(&g_wire, &k, 0) == 1, 2000);
                WAIT_FOR(count(&g_wire, &t, PMX_TCP_SYN) == 1, 2000);
            }
        }
        WAIT_FOR(count(&g_wire, &k, 0) >= 1, 2000);
        WAIT_FOR(count(&g_wire, &t, PMX_TCP_SYN) >= 1, 2000);
        Sleep(50);
        CHECK_EQ_INT(count(&g_wire, &k, 0), 1);
        CHECK_EQ_INT(count(&g_wire, &t, PMX_TCP_SYN), 1);
    }
}

/* A program sends and closes, and the next one has the port before it is known what the
 * first one was. Its datagram is still judged as its own, and gets out. */
static void after_the_next_one(void) {
    const uint8_t *x = (const uint8_t *)"x";
    const pmx_conn_key busy = key(4, PMX_PROTO_TCP, 50320, 20, 80);
    for (int i = 0; i < 2; i++) {
        const uint32_t before = i ? 900 : 100, next = i ? 100 : 900;
        const pmx_conn_key k = key(4, PMX_PROTO_UDP, (uint16_t)(40160 + i), 10, 81);
        fresh();
        start();
        g_slow = 950;
        socket_event(&busy, 950, PMX_WD_EVENT_SOCKET_CONNECT);
        fake_conn *first = listed(&k, before);
        socket_event(&k, before, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        udp(&k, true, x, 1);
        close_socket(first);
        listed(&k, next);
        socket_event(&k, next, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        WAIT_FOR(g_flows == 2, 3000);
        WAIT_FOR(count(&g_wire, &k, 0) == (i ? 1u : 2u), 2000);
        Sleep(30);
        CHECK_EQ_INT(count(&g_wire, &k, 0), i ? 1 : 2);
    }
}

/* Windows says who has a port now. When it changed hands since the datagram was sent,
 * that is somebody else. */
static pmx_conn_key g_moving;
static fake_conn *g_mover;
static uint32_t g_new_owner;
static bool g_new_sends; /* right away, before Windows has answered */
static void port_moves(void) {
    g_during_owners = NULL;
    close_socket(g_mover);
    if (g_new_owner != 0) {
        listed(&g_moving, g_new_owner);
    }
    if (g_new_sends) {
        socket_event(&g_moving, g_new_owner, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&g_moving, true, (const uint8_t *)"x", 1);
        Sleep(50);
    }
}

static void moved_since(void) {
    const uint8_t *x = (const uint8_t *)"x";
    for (int how = 0; how < 3; how++) {
        const pmx_conn_key k = key(4, PMX_PROTO_UDP, (uint16_t)(40170 + how), 10, 81);
        const bool shared = how == 1;
        fresh();
        g_moving = k;
        g_mover = listed(&k, 900); /* from before Start: nothing is reported about it */
        g_new_owner = shared ? 0 : 100;
        g_new_sends = how == 2;
        start();
        if (shared) {
            listed(&k, 100); /* has the port as well, and stays */
            socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
            Sleep(20);
        }
        g_during_owners = port_moves;
        udp(&k, true, x, 1);
        WAIT_FOR(g_flows == (g_new_sends ? 2u : 1u), 2000);
        Sleep(50);
        CHECK_EQ_INT(count(&g_wire, &k, 0), g_new_sends ? 1 : 0);
        udp(&k, true, x, 1); /* and this one is from the other */
        WAIT_FOR(count(&g_wire, &k, 0) == (g_new_sends ? 2u : 1u), 2000);
    }
}

/* So much is reported between two datagrams that the older one is judged too late. */
static void overtaken(void) {
    const uint8_t *x = (const uint8_t *)"x";
    const pmx_conn_key k = key(4, PMX_PROTO_UDP, 40180, 10, 81);
    fresh();
    start();
    fake_conn *first = listed(&k, 900);
    socket_event(&k, 900, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&k, true, x, 1);
    WAIT_FOR(flow_of(&k).outcome == PMX_OUTCOME_BLOCKED, 2000);
    g_packets_late = true;
    udp(&k, true, x, 1);
    close_socket(first);
    listed(&k, 100);
    socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    for (uint16_t i = 0; i < 5000; i++) {
        const pmx_conn_key o = key(4, PMX_PROTO_UDP, (uint16_t)(10000 + i), 0, 0);
        socket_event(&o, 300, PMX_WD_EVENT_SOCKET_CLOSE);
        if (i % 50 == 49) {
            Sleep(1);
        }
    }
    Sleep(50);
    AcquireSRWLockExclusive(&g_lock);
    g_packets_late = false;
    complete(net_handle());
    ReleaseSRWLockExclusive(&g_lock);
    Sleep(100);
    CHECK_EQ_INT(count(&g_wire, &k, 0), 0);
    CHECK_EQ_INT(g_flows, 1);
    udp(&k, true, x, 1);
    WAIT_FOR(count(&g_wire, &k, 0) == 1, 2000);
    CHECK_STR_EQ(flow_of(&k).f.app_name, "prog100.exe");
}

/* One program floods the PC with datagrams, each from another port, and it takes long to
 * find out what it is. The others connect all the same. */
static void flood(void) {
    const uint8_t *x = (const uint8_t *)"x";
    const pmx_conn_key web = key(4, PMX_PROTO_TCP, 50330, 9, 80);
    fresh();
    start();
    g_slow = 950;
    g_slow_waits = true;
    for (uint16_t i = 0; i < 2600; i++) {
        pmx_conn_key k = key(4, PMX_PROTO_UDP, (uint16_t)(20000 + i), 10, 81);
        socket_event(&k, 950, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        if (i % 50 == 49) {
            Sleep(1); /* as much as the driver here can keep */
        }
    }
    open_connection(&web, 100);
    Sleep(30);
    CHECK_EQ_INT(g_flows, 0);
    g_slow_waits = false;
    WAIT_FOR(count(&g_wire, &web, PMX_TCP_SYN) == 1, 2000);
    CHECK_EQ_INT(g_wire.n, 1);
}

/* Several programs with the same UDP port at the same time, as with port 5353. The
 * driver reports only the first datagram of each to a place, so whoever comes later must
 * not leave the others an open door. */
static void shared_port(void) {
    const uint8_t *x = (const uint8_t *)"x";
    const pmx_conn_key k = key(4, PMX_PROTO_UDP, 5353, 10, 81);
    const pmx_conn_key m = key(4, PMX_PROTO_UDP, 5354, 11, 81);
    fresh();
    listed(&k, 900); /* had it before Start, and has been sending there */
    start();
    listed(&k, 100);
    socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&k, true, x, 1);
    WAIT_FOR(flow_of(&k).outcome == PMX_OUTCOME_BLOCKED, 2000);
    udp(&k, true, x, 1); /* from the one that had it before */
    Sleep(30);
    CHECK_EQ_INT(count(&g_wire, &k, 0), 0);

    /* The one that came later closes, and a third one comes. The first is still there. */
    listed(&m, 901);
    socket_event(&m, 901, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&m, true, x, 1);
    WAIT_FOR(flow_of(&m).outcome == PMX_OUTCOME_BLOCKED, 2000);
    fake_conn *a = listed(&m, 100);
    socket_event(&m, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&m, true, x, 1);
    WAIT_FOR(g_flows == 3, 2000);
    WAIT_FOR(flow_of(&m).outcome == PMX_OUTCOME_BLOCKED, 2000);
    close_socket(a);
    listed(&m, 101);
    socket_event(&m, 101, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&m, true, x, 1);
    WAIT_FOR(g_flows == 4, 2000);
    udp(&m, true, x, 1); /* this one is from the first */
    Sleep(30);
    CHECK_EQ_INT(count(&g_wire, &m, 0), 0);

    /* A socket's end is reported twice, and the second time the next one has the port. */
    const pmx_conn_key t = key(4, PMX_PROTO_UDP, 5356, 13, 81);
    fake_conn *b = listed(&t, 100);
    socket_event(&t, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&t, true, x, 1);
    WAIT_FOR(count(&g_wire, &t, 0) == 1, 2000);
    close_socket(b);
    socket_event(&t, 101, PMX_WD_EVENT_SOCKET_CONNECT);
    socket_event(&t, 100, PMX_WD_EVENT_SOCKET_CLOSE);
    udp(&t, true, x, 1); /* 101 is not in Windows' tables: only its report says who */
    WAIT_FOR(count(&g_wire, &t, 0) == 2, 2000);
    CHECK_STR_EQ(flow_of(&t).f.app_name, "prog101.exe");
    /* And what was sent on after its program had closed is reported as the system's. */
    socket_event(&t, 101, PMX_WD_EVENT_SOCKET_CLOSE);
    socket_event(&t, 4, PMX_WD_EVENT_SOCKET_CONNECT);
    listed(&t, 900); /* the one after the next, already there when Windows is asked */
    socket_event(&t, 102, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&t, true, x, 1);
    WAIT_FOR(count(&g_wire, &t, 0) == 3, 2000);
    CHECK_STR_EQ(flow_of(&t).f.app_name, "prog102.exe");

    /* What this backend sends on is reported once more, as the system's. That is not a
     * second program. */
    const pmx_conn_key o = key(4, PMX_PROTO_UDP, 5355, 12, 81);
    listed(&o, 100);
    socket_event(&o, 100, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&o, true, x, 1);
    WAIT_FOR(count(&g_wire, &o, 0) == 1, 2000);
    const size_t judged = g_flows;
    socket_event(&o, 4, PMX_WD_EVENT_SOCKET_CONNECT);
    udp(&o, true, x, 1);
    WAIT_FOR(count(&g_wire, &o, 0) == 2, 2000);
    CHECK_EQ_INT(g_flows, judged);
}

/* The reports are stuck in the driver's own queue: for a moment, and for long. */
static void on_time(void *arg) {
    Sleep(30);
    reports(false, false);
    (void)arg;
}

static void driver_behind(void) {
    const uint8_t *x = (const uint8_t *)"x";
    const pmx_conn_key k = key(4, PMX_PROTO_UDP, 40140, 10, 81);
    const pmx_conn_key u = key(4, PMX_PROTO_UDP, 40141, 11, 81);
    for (int stuck = 0; stuck < 2; stuck++) {
        fresh();
        g_system.report_reads = 4; /* never enough to rely on */
        start();
        fake_conn *first = listed(&k, 100);
        socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        WAIT_FOR(count(&g_wire, &k, 0) == 1, 2000);
        udp(&k, true, x, 1);
        WAIT_FOR(count(&g_wire, &k, 0) == 2, 2000);
        CHECK_EQ_INT(g_flows, 1);
        fake_conn *silent = listed(&u, 100); /* reported, and has sent nothing yet */
        socket_event(&u, 100, PMX_WD_EVENT_SOCKET_CONNECT);
        Sleep(20);
        reports(false, true);
        pmx_thread *t = NULL;
        if (stuck) {
            /* What was decided is not relied on, but it goes on. */
            for (size_t i = 3; i < 6; i++) {
                udp(&k, true, x, 1);
                WAIT_FOR(count(&g_wire, &k, 0) == i, 2000);
            }
            CHECK_EQ_INT(g_flows, 4);
        } else {
            CHECK(pmx_thread_start(on_time, NULL, &t) == PMX_OK);
        }
        const size_t sent = count(&g_wire, &k, 0);
        close_socket(first);
        listed(&k, 900);
        socket_event(&k, 900, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        WAIT_FOR(flow_of(&k).outcome == PMX_OUTCOME_BLOCKED, 2000);
        CHECK_STR_EQ(flow_of(&k).f.app_name, "prog900.exe");
        CHECK_EQ_INT(count(&g_wire, &k, 0), sent);
        pmx_thread_join(t);
        reports(false, true);
        close_socket(silent);
        listed(&u, 900);
        socket_event(&u, 900, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&u, true, x, 1);
        WAIT_FOR(flow_of(&u).outcome == PMX_OUTCOME_BLOCKED, 2000);
        CHECK_STR_EQ(flow_of(&u).f.app_name, "prog900.exe");
    }
}

/* Finding out what a program is takes long, for one of them or for all. A packet must not
 * be taken for one of the program that had the port before. */
static void slow_lookup(void) {
    const uint8_t *x = (const uint8_t *)"x";
    const pmx_conn_key busy = key(4, PMX_PROTO_TCP, 50300, 20, 80);
    for (int unused = 0; unused < 2; unused++) {
        const pmx_conn_key k = key(4, PMX_PROTO_UDP, (uint16_t)(40130 + unused), 10, 81);
        fresh();
        start();
        g_slow = 950;
        if (unused) { /* the first program's own report is late as well, and left over */
            socket_event(&busy, 950, PMX_WD_EVENT_SOCKET_CONNECT);
            Sleep(5);
        }
        fake_conn *first = listed(&k, 100);
        socket_event(&k, 100, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        WAIT_FOR(count(&g_wire, &k, 0) == 1, 2000);
        CHECK_STR_EQ(flow_of(&k).f.app_name, "prog100.exe");
        Sleep(160);
        udp(&k, true, x, 1);
        WAIT_FOR(count(&g_wire, &k, 0) == 2, 2000);
        const size_t judged = g_flows;

        socket_event(&busy, 950, PMX_WD_EVENT_SOCKET_CONNECT);
        Sleep(5); /* from here on nothing is read for a while */
        udp(&k, true, x, 1); /* still the first one: it goes on, and is no news */
        WAIT_FOR(count(&g_wire, &k, 0) == 3, 2000);
        CHECK_EQ_INT(g_flows, judged);
        close_socket(first);
        listed(&k, 900);
        socket_event(&k, 900, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, x, 1);
        WAIT_FOR(flow_of(&k).outcome == PMX_OUTCOME_BLOCKED, 2000);
        CHECK_STR_EQ(flow_of(&k).f.app_name, "prog900.exe");
        Sleep(200);
        udp(&k, true, x, 1);
        Sleep(30);
        CHECK_EQ_INT(count(&g_wire, &k, 0), 3);

        /* The same with TCP. */
        const pmx_conn_key t = key(4, PMX_PROTO_TCP, (uint16_t)(50310 + unused), 21, 80);
        socket_event(&busy, 950, PMX_WD_EVENT_SOCKET_CONNECT);
        fake_conn *one = listed(&t, 100);
        socket_event(&t, 100, PMX_WD_EVENT_SOCKET_CONNECT);
        tcp_out(&t, PMX_TCP_SYN, 100, 0);
        WAIT_FOR(count(&g_wire, &t, PMX_TCP_SYN) == 1, 2000);
        one->alive = false;
        socket_event(&busy, 950, PMX_WD_EVENT_SOCKET_CONNECT);
        listed(&t, 900);
        socket_event(&t, 900, PMX_WD_EVENT_SOCKET_CONNECT);
        tcp_out(&t, PMX_TCP_SYN, 9000, 0);
        WAIT_FOR(flow_of(&t).outcome == PMX_OUTCOME_BLOCKED, 2000);
        CHECK_STR_EQ(flow_of(&t).f.app_name, "prog900.exe");
        CHECK_EQ_INT(count(&g_wire, &t, PMX_TCP_SYN), 1);
    }
}

/* Everything goes through the proxy, except this PC asking for its address. Any program
 * can use those ports. */
static void dhcp(void) {
    static const struct {
        uint8_t to[4];
        uint16_t lport;
        uint32_t pid;
        bool server, out;
    } CASE[] = {{{255, 255, 255, 255}, 68, 68, false, true},
                {{255, 255, 255, 255}, 68, 300, false, false},
                {{10, 0, 0, 1}, 68, 68, true, true},
                {{10, 0, 0, 1}, 68, 300, true, false},
                {{203, 0, 113, 10}, 68, 68, false, false},
                {{203, 0, 113, 10}, 68, 300, false, false},
                {{255, 255, 255, 255}, 40000, 68, false, false}};
    fresh();
    start();
    for (size_t i = 0; i < PMX_ARRAY_LEN(CASE); i++) {
        pmx_conn_key k = key(4, PMX_PROTO_UDP, CASE[i].lport, 0, 67);
        memcpy(k.raddr, CASE[i].to, 4);
        g_dhcp_server = CASE[i].server;
        g_wire.n = 0;
        g_flows = 0;
        fake_conn *c = listed(&k, CASE[i].pid);
        socket_event(&k, CASE[i].pid, PMX_WD_EVENT_SOCKET_CONNECT);
        udp(&k, true, (const uint8_t *)"x", 1);
        WAIT_FOR(flow_of(&k).outcome == (CASE[i].out ? PMX_OUTCOME_ALLOWED : PMX_OUTCOME_FAILED),
                 2000);
        Sleep(10);
        CHECK_EQ_INT(count(&g_wire, &k, 0), CASE[i].out ? 1 : 0);
        close_socket(c);
        Sleep(20);
    }
}

/* Somebody else on this PC knocks on the relay's port. */
static void stranger(void) {
    const pmx_conn_key tls = key(4, PMX_PROTO_TCP, 50090, 9, 443);
    fresh();
    start();
    open_connection(&tls, 300);
    WAIT_FOR(g_relay.n == 1, 2000);
    pmx_packet p;
    fake_packet syn = g_relay.p[0];
    CHECK(pmx_packet_parse(syn.bytes, syn.size, &p));
    pmx_conn_key k;
    memset(&k, 0, sizeof(k));
    k.family = 4;
    k.proto = PMX_PROTO_TCP;
    k.laddr[0] = k.raddr[0] = 127;
    k.laddr[3] = k.raddr[3] = 1;
    const uint16_t from[] = {50091, p.sport}; /* any port, and that of a real connection */
    for (size_t i = 0; i < 2; i++) {
        k.lport = from[i];
        k.rport = p.dport;
        pmx_conn_key back = k;
        swap_ends(&back);
        uint8_t b[PMX_PACKET_REPLY_MAX];
        const size_t before = g_relay.n;
        push(b, pmx_packet_build_tcp(b, &back, PMX_TCP_SYN, 7, 0, 1024), true, true);
        WAIT_FOR(g_relay.n == before + 1, 2000); /* the answer, on loopback as well */
        fake_packet a = g_relay.p[before];
        pmx_packet r;
        CHECK(pmx_packet_parse(a.bytes, a.size, &r));
        CHECK_EQ_INT(r.sport, p.dport); /* from the relay's port, so not the knock itself */
        CHECK_EQ_INT(r.dport, from[i]);
        CHECK(r.tcp.flags & PMX_TCP_RST);
    }
}

/* An answer counts only for a question that was asked: the right server is not enough. */
static void dns_ids(void) {
    uint8_t m[128];
    fresh();
    start();
    pmx_conn_key ask = key(4, PMX_PROTO_UDP, 50095, 0, 53);
    const uint8_t server[4] = {10, 0, 0, 1};
    memcpy(ask.raddr, server, 4);
    open_connection(&ask, 200);
    dns_answer(m, 0x1111, 40);
    udp(&ask, true, m, 12);
    WAIT_FOR(count(&g_wire, &ask, 0) == 1, 2000);
    udp(&ask, false, m, dns_answer(m, 0x1112, 41)); /* wrong id */
    udp(&ask, false, m, dns_answer(m, 0x1111, 40));
    pmx_conn_key other = ask;
    other.lport = 50096; /* right id, on a port nobody asked from */
    udp(&other, false, m, dns_answer(m, 0x1111, 42));
    WAIT_FOR(g_app.n == 3, 2000);
    static const struct {
        uint8_t last;
        const char *host;
    } WANT[] = {{40, "site.test"}, {41, "203.0.113.41"}, {42, "203.0.113.42"}};
    for (size_t i = 0; i < PMX_ARRAY_LEN(WANT); i++) {
        const pmx_conn_key k = key(4, PMX_PROTO_TCP, (uint16_t)(50097 + i), WANT[i].last, 80);
        open_connection(&k, 201);
        WAIT_FOR(count(&g_wire, &k, PMX_TCP_SYN) == 1, 2000);
        CHECK_STR_EQ(flow_of(&k).f.dst_host, WANT[i].host);
    }
}

int main(void) {
    pmx_net_init();
    pmx_log_set_sink(sink, NULL);
    pmx_relay *r = NULL;
    g_v6 = pmx_relay_start_on(&r, "::1", 0) == PMX_OK;
    pmx_relay_stop(r);
    g_b = pmx_backend_windivert_create_on(&g_system);
    CHECK(g_b != NULL);
    if (g_b == NULL) {
        return pmx_test_report();
    }
    g_b->set_decide_cb(g_b, decide, NULL);
    g_b->set_flow_cb(g_b, on_flow, NULL);
    g_b->set_outcome_cb(g_b, on_outcome, NULL);

    ordinary();
    wrong_driver();
    order_of_handles();
    vpn();
    dns_after_a_change();
    for (int how = 0; how < LOSS__COUNT; how++) {
        lost((loss)how, false);
        lost((loss)how, true);
    }
    start_after_loss();
    closed_while_starting_again();
    gone_at_once();
    port_changes_hands();
    all_at_once();
    in_the_wrong_order();
    after_the_next_one();
    moved_since();
    overtaken();
    flood();
    shared_port();
    slow_lookup();
    driver_behind();
    dhcp();
    stranger();
    dns_ids();
    a_hiccup();
    no_more_reports();

    g_b->destroy(g_b);
    pmx_log_set_sink(NULL, NULL);
    return pmx_test_report();
}

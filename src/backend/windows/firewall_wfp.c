/*
 * firewall_wfp.c: the Windows kill switch, enforced by the Windows Filtering
 * Platform.
 *
 * THE FILTERS, one sublayer (pmx_posture.h has the exact list and the reasons)
 *
 * 1. OUTBOUND_IPPACKET (v4 and v6), the last stop before the network adapter.
 *    Everything is blocked here except loopback and the addresses in the
 *    posture. Every packet passes this layer, so it covers TCP, UDP, ICMP and raw
 *    sockets, and also connections that were open before the switch engaged.
 *
 *    This is also the layer where WinDivert sits. Sublayers are visited from
 *    high weight to low, and ours comes right after its own: WinDivert sees a
 *    packet first and can absorb it, and only what it sends back out, with its
 *    new address, is judged here. Filtering at the connect layer instead would
 *    refuse a proxied program's connection before it could be redirected.
 *
 * 2. ALE_AUTH_CONNECT. The packet layer knows addresses but not ports or
 *    programs, so each address opened above is narrowed here to the ports, and
 *    for some holes the program, that the posture names. Addresses outside the
 *    posture are left alone at this layer for the reason given above.
 *
 * 3. OUTBOUND_TRANSPORT. The ports again, for each TCP segment. Windows itself
 *    answers "closed" when somebody knocks on a port without a program, and no
 *    connect or accept filter is asked about that.
 *
 * 4. ALE_AUTH_RECV_ACCEPT. A connection that somebody else starts never passes a
 *    connect filter, and its answers go to an open address on any port. So nothing is
 *    accepted but loopback, DHCP offers and IPv6 neighbour messages.
 *
 * 5. OUTBOUND_ICMP_ERROR: this machine reports no errors to anybody.
 *
 * 6. IPFORWARD. Packets of virtual machines and containers behind this
 *    computer's NAT never reach layer 1, so they are blocked here outright.
 *
 * TWO THREADS OF ITS OWN
 *
 * Every WFP call can wait for the lock that another program holds, sometimes for
 * many seconds. So all of them are made by one worker thread. The caller hands
 * over what it wants and asks later (busy) how it went; it never waits for WFP. A
 * second thread reads the network adapters, which takes a tenth of a second, so
 * that the worker is always there to put a removed filter back.
 *
 * CHANGING THE POSTURE
 *
 * An update deletes the old filters and adds the new ones in one transaction in
 * the live session, so every packet is judged by the old set or by the new one.
 * If that cannot be done, the old set stays. When the session itself is of no use
 * any more, a second one is opened, filled and committed first, and only then the
 * old one closed. No session is ever closed while a transaction of ours is open:
 * closing waits for the lock, and waiting for a lock one holds never ends.
 *
 * NOTHING OUTLIVES THE PROCESS
 *
 * The session is dynamic: every object in it is removed by Windows the moment
 * the handle closes, whether by Stop, a crash or a kill. Nothing is written
 * persistently, so there is nothing to clean up on the next start.
 *
 * WHAT THIS CANNOT STOP: a driver that writes to the adapter below the IP
 * layer (Npcap, for example), and another program with administrator rights.
 * If that removes the filters, Windows reports it and the general block is back with
 * the first call, about a millisecond later (tens of them on a very busy machine).
 * Until then everything gets out, and it can do so again and again. A
 * connection made in between stops too, because layer 1 judges every packet. If it
 * also keeps the lock, nobody can put them back or even look, and check() says so.
 */
#include "proximight/pmx_lockdown.h"
#include "proximight/pmx_dnsclient.h"
#include "proximight/pmx_posture.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_thread.h"

#include <stddef.h>

#if defined(PMX_HAVE_WFP)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* Data1 is replaced by the process id and Data3 by a counter, so neither two copies
 * of ProxiMight nor two sessions of one ever fight over a key, and the objects stay
 * recognisable in `netsh wfp show state`. */
static const GUID kProviderKey = {
    0, 0x9a3b, 0x4e58, {0xb1, 0x62, 0x3c, 0x54, 0x8e, 0x11, 0xa7, 0x02}};
static const GUID kSublayerKey = {
    0, 0x9a3c, 0x4e58, {0xb1, 0x62, 0x3c, 0x54, 0x8e, 0x11, 0xa7, 0x02}};

/* Below WinDivert, whose sublayers take 65535 and the next ones down, because it
 * must see a packet before we judge it. Above everything else, so that no other
 * product's "hard permit" can settle the matter before our block is reached. */
#define PMX_SUBLAYER_WEIGHT 0xF000

/* How long one attempt waits for a program that holds the WFP lock. Only the worker
 * waits. */
#define TXN_WAIT_MS 2000
/* The worker looks after the filters this often even when nothing is reported. */
#define LOOK_INTERVAL_MS 1000
/* ... and this soon after the filters could not be put in place. */
#define RETRY_MS 100
/* A look or a change takes milliseconds. If the worker is not back after this, it waits
 * for the lock, and not every WFP call keeps to TXN_WAIT_MS. */
#define WORK_MAX_MS 2000
/* The adapters are read once a second while there are filters. Older than this means
 * that there were none for a while, and a start reads them itself. */
#define SEEN_MAX_AGE_MS 3000
/* How many rules besides the base ones it looks at each time. */
#define LOOK_STEP 64
/* destroy() waits this long for the worker, then leaves the rest to it. */
#define QUIT_WAIT_MS 300

/* One filter session: Windows removes everything in it when `engine` closes. */
typedef struct wfp_session {
    HANDLE engine;
    HANDLE changes; /* the subscription to deletions, or NULL */
    GUID provider;
    GUID sublayer;
    UINT64 *ids; /* the filters now in force, in the order of the rules */
    size_t id_count;
} wfp_session;

/* A filter in force, for the callback that hears of deletions. */
typedef struct known_filter {
    UINT64 id;
    size_t rule; /* its place in wfp_fw.rules     */
    bool blocks; /* without it something gets out */
} known_filter;

/* Enough for the ones that matter; the complete set follows anyway. */
#define GONE_MAX 32

/* What the caller wants to be in force. */
typedef struct wfp_job {
    pmx_fw_endpoint *allow;
    size_t count;
    pmx_lockdown_policy policy;
} wfp_job;

typedef struct wfp_fw {
    /* The worker's alone. */
    wfp_session now;
    size_t look_at; /* where the next look continues */
    wfp_job current; /* what `now` was built from */
    unsigned sessions; /* opened so far, for unique keys */
    DWORD last_rc;     /* of the last apply(), to report a trouble once */
    bool owed;         /* `current` is not in force yet: the lock was taken */
    bool look_now;     /* something may have happened before `known` was told */
    pmx_fw_rule *rules; /* what now.ids stand for */
    pmx_thread *reader; /* reads the network adapters               */
    FWP_BYTE_BLOB *self_app;

    /* Shared, under `lock`. Never held during a WFP call. */
    SRWLOCK lock;
    CONDITION_VARIABLE wake; /* something for the worker to do   */
    CONDITION_VARIABLE done; /* the worker finished something    */
    CONDITION_VARIABLE read; /* something for the reader to do   */
    wfp_job *next;  /* the newest engage() not yet taken up      */
    bool off;       /* disengage() not yet taken up              */
    bool quit;
    bool orphaned;  /* the owner is gone; the worker frees all   */
    bool finished;  /* the worker has returned                   */
    bool touched;   /* somebody deleted one of our filters       */
    size_t gone[GONE_MAX]; /* rules whose blocking filter that was */
    size_t gone_count;
    unsigned asked; /* counts engage() and disengage()           */
    unsigned served;
    pmx_status result; /* of the last one served                 */
    bool engaged;
    bool on;           /* filters are wanted                     */
    bool unsure;       /* nobody can check: the lock is taken    */
    ULONGLONG working; /* the worker is at it since then, 0 = no */
    bool stale;        /* the network is not what it was         */
    pmx_net_facts seen; /* the network at `seen_at`, 0 = never   */
    ULONGLONG seen_at;
    pmx_posture posture; /* in force; empty when nothing is      */
    known_filter *known; /* now.ids, sorted                      */
    size_t known_count;
    pmx_thread *thread;
} wfp_fw;

typedef struct filter_batch {
    const wfp_session *to;
    FWP_BYTE_BLOB *self_app;
    UINT64 *ids;
    size_t count;
    size_t cap;
    DWORD rc;
} filter_batch;

static pmx_status map_win_err(DWORD e) {
    if (e == ERROR_SUCCESS) {
        return PMX_OK;
    }
    if (e == (DWORD)FWP_E_TIMEOUT) {
        return PMX_ERR_TIMEOUT; /* another program holds the lock */
    }
    return e == ERROR_ACCESS_DENIED ? PMX_ERR_PERMISSION : PMX_ERR_FIREWALL;
}

/* ---- what the adapters say ---------------------------------------------- */

static bool from_sockaddr(const SOCKET_ADDRESS *sa, pmx_addr *out) {
    memset(out, 0, sizeof(*out));
    if (sa->lpSockaddr == NULL) {
        return false;
    }
    if (sa->lpSockaddr->sa_family == AF_INET) {
        memcpy(out->b, &((const struct sockaddr_in *)sa->lpSockaddr)->sin_addr, 4);
        return true;
    }
    if (sa->lpSockaddr->sa_family == AF_INET6) {
        memcpy(out->b, &((const struct sockaddr_in6 *)sa->lpSockaddr)->sin6_addr,
               16);
        out->v6 = true;
        return true;
    }
    return false;
}

static bool gather_facts(pmx_net_facts *f) {
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_FRIENDLY_NAME;
    memset(f, 0, sizeof(*f));
    pmx_dns_source_ports(&f->dns_from, &f->dns_to);
    IP_ADAPTER_ADDRESSES *aa = NULL;
    ULONG size = 16 * 1024;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 4 && rc == ERROR_BUFFER_OVERFLOW; i++) {
        free(aa);
        aa = (IP_ADAPTER_ADDRESSES *)malloc(size);
        if (aa == NULL) {
            return false;
        }
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, aa, &size);
    }
    if (rc != ERROR_SUCCESS) {
        free(aa);
        return rc == ERROR_NO_DATA; /* no adapters at all is a valid answer */
    }
    for (IP_ADAPTER_ADDRESSES *a = aa; a != NULL; a = a->Next) {
        pmx_addr addr;
        if (a->OperStatus != IfOperStatusUp ||
            a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress;
             d != NULL; d = d->Next) {
            if (from_sockaddr(&d->Address, &addr)) {
                pmx_facts_add_dns(f, &addr);
            }
        }
        if (a->Dhcpv4Enabled && a->Dhcpv4Server.lpSockaddr != NULL &&
            from_sockaddr(&a->Dhcpv4Server, &addr)) {
            pmx_facts_add_dhcp(f, &addr);
        }
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u != NULL;
             u = u->Next) {
            if (from_sockaddr(&u->Address, &addr)) {
                pmx_facts_add_own(f, &addr);
                pmx_facts_add_onlink6(f, &addr, u->OnLinkPrefixLength);
            }
        }
    }
    free(aa);
    return true;
}

/* ---- filters ------------------------------------------------------------ */

/* Conditions of one filter, with room for the values they point at. */
typedef struct filter_match {
    FWPM_FILTER_CONDITION0 cond[5];
    UINT32 count;
    FWP_V4_ADDR_AND_MASK v4;
    FWP_V6_ADDR_AND_MASK v6;
    FWP_RANGE0 ports;
} filter_match;

static void match_network(filter_match *m, const GUID *field,
                          const pmx_net_prefix *to) {
    FWPM_FILTER_CONDITION0 *c = &m->cond[m->count++];
    c->fieldKey = *field;
    c->matchType = FWP_MATCH_EQUAL;
    if (to->net.v6) {
        memcpy(m->v6.addr, to->net.b, 16);
        m->v6.prefixLength = to->len;
        c->conditionValue.type = FWP_V6_ADDR_MASK;
        c->conditionValue.v6AddrMask = &m->v6;
    } else {
        /* WFP takes IPv4 in host byte order. */
        m->v4.addr = ((UINT32)to->net.b[0] << 24) | ((UINT32)to->net.b[1] << 16) |
                     ((UINT32)to->net.b[2] << 8) | (UINT32)to->net.b[3];
        m->v4.mask = to->len == 0 ? 0 : 0xFFFFFFFFu << (32 - to->len);
        c->conditionValue.type = FWP_V4_ADDR_MASK;
        c->conditionValue.v4AddrMask = &m->v4;
    }
}

static void match_loopback(filter_match *m) {
    FWPM_FILTER_CONDITION0 *c = &m->cond[m->count++];
    c->fieldKey = FWPM_CONDITION_FLAGS;
    c->matchType = FWP_MATCH_FLAGS_ALL_SET;
    c->conditionValue.type = FWP_UINT32;
    c->conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
}

static void match_u8(filter_match *m, const GUID *field, UINT8 v) {
    FWPM_FILTER_CONDITION0 *c = &m->cond[m->count++];
    c->fieldKey = *field;
    c->matchType = FWP_MATCH_EQUAL;
    c->conditionValue.type = FWP_UINT8;
    c->conditionValue.uint8 = v;
}

static void match_u16(filter_match *m, const GUID *field, UINT16 v) {
    FWPM_FILTER_CONDITION0 *c = &m->cond[m->count++];
    c->fieldKey = *field;
    c->matchType = FWP_MATCH_EQUAL;
    c->conditionValue.type = FWP_UINT16;
    c->conditionValue.uint16 = v;
}

static void match_local_ports(filter_match *m, UINT16 from, UINT16 to) {
    FWPM_FILTER_CONDITION0 *c = &m->cond[m->count++];
    m->ports.valueLow.type = FWP_UINT16;
    m->ports.valueLow.uint16 = from;
    m->ports.valueHigh.type = FWP_UINT16;
    m->ports.valueHigh.uint16 = to;
    c->fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
    c->matchType = FWP_MATCH_RANGE;
    c->conditionValue.type = FWP_RANGE_TYPE;
    c->conditionValue.rangeValue = &m->ports;
}

static void match_app(filter_match *m, FWP_BYTE_BLOB *app) {
    FWPM_FILTER_CONDITION0 *c = &m->cond[m->count++];
    c->fieldKey = FWPM_CONDITION_ALE_APP_ID;
    c->matchType = FWP_MATCH_EQUAL;
    c->conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c->conditionValue.byteBlob = app;
}

/* The first failure sticks and every later add is skipped. */
static void add_filter(filter_batch *b, const GUID *layer, FWP_ACTION_TYPE action,
                       UINT8 weight, const wchar_t *name, filter_match *m) {
    if (b->rc != ERROR_SUCCESS) {
        return;
    }
    if (b->count == b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 64;
        UINT64 *ids = (UINT64 *)realloc(b->ids, cap * sizeof(*ids));
        if (ids == NULL) {
            b->rc = ERROR_NOT_ENOUGH_MEMORY;
            return;
        }
        b->ids = ids;
        b->cap = cap;
    }
    FWPM_FILTER0 f;
    memset(&f, 0, sizeof(f));
    f.layerKey = *layer;
    f.subLayerKey = b->to->sublayer;
    f.providerKey = (GUID *)&b->to->provider;
    f.displayData.name = (wchar_t *)name;
    f.action.type = action;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = weight;
    if (m != NULL) {
        f.numFilterConditions = m->count;
        f.filterCondition = m->cond;
    }
    b->rc = FwpmFilterAdd0(b->to->engine, &f, NULL, &b->ids[b->count]);
    if (b->rc == ERROR_SUCCESS) {
        b->count++;
    }
}

static void add_named(filter_batch *b, const pmx_fw_rule *r, filter_match *m) {
    static const GUID *const kLayers[PMX_RULE__COUNT][2] = {
        {&FWPM_LAYER_OUTBOUND_IPPACKET_V4, &FWPM_LAYER_OUTBOUND_IPPACKET_V6},
        {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6},
        {&FWPM_LAYER_OUTBOUND_TRANSPORT_V4, &FWPM_LAYER_OUTBOUND_TRANSPORT_V6},
        {&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6},
        {&FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, &FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6},
        {&FWPM_LAYER_IPFORWARD_V4, &FWPM_LAYER_IPFORWARD_V6}};
    wchar_t name[96];
    swprintf(name, PMX_ARRAY_LEN(name), L"ProxiMight lockdown: %hs", r->why);
    add_filter(b, kLayers[r->layer][r->v6 ? 1 : 0],
               r->permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK, r->weight, name, m);
}

static void add_rule(filter_batch *b, const pmx_fw_rule *r) {
    filter_match m;
    memset(&m, 0, sizeof(m));
    if (r->loopback) {
        match_loopback(&m);
    }
    if (r->has_net) {
        match_network(&m, &FWPM_CONDITION_IP_REMOTE_ADDRESS, &r->to);
    }
    if (r->proto != PMX_PROTO_ANY) {
        match_u8(&m, &FWPM_CONDITION_IP_PROTOCOL, r->proto);
    }
    if (r->port != 0) {
        /* For ICMP these layers carry the type in the local port field. */
        match_u16(&m,
                  r->proto == PMX_PROTO_ICMPV6 || r->proto == PMX_PROTO_ICMP
                      ? &FWPM_CONDITION_ICMP_TYPE
                      : &FWPM_CONDITION_IP_REMOTE_PORT,
                  r->port);
    }
    if (r->local_from != 0) {
        match_local_ports(&m, r->local_from, r->local_to);
    }
    if (r->self_only) {
        match_app(&m, b->self_app);
    }
    if (r->put_back) {
        static wchar_t system_name[] = L"System";
        FWP_BYTE_BLOB system_app = {sizeof(system_name), (UINT8 *)system_name};
        match_app(&m, &system_app);
        add_named(b, r, &m); /* while system_app is there to be read */
        return;
    }
    add_named(b, r, &m);
}

/* ---- sessions (worker only) --------------------------------------------- */

/* Runs on a thread of Windows. Only leaves a note: a WFP call from here could wait
 * for the very change that is being reported. */
static void CALLBACK on_filter_change(void *context, const FWPM_FILTER_CHANGE0 *c) {
    wfp_fw *im = (wfp_fw *)context;
    if (c->changeType != FWPM_CHANGE_DELETE) {
        return;
    }
    AcquireSRWLockExclusive(&im->lock);
    size_t lo = 0, hi = im->known_count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (im->known[mid].id < c->filterId) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo < im->known_count && im->known[lo].id == c->filterId) {
        im->touched = true;
        if (im->known[lo].blocks) {
            /* Open until it is back, and that can take a while if whoever did this
             * holds the lock as well. Do not claim otherwise meanwhile. */
            im->engaged = false;
            if (im->gone_count < GONE_MAX) {
                im->gone[im->gone_count++] = im->known[lo].rule;
            }
        }
        WakeConditionVariable(&im->wake);
    }
    ReleaseSRWLockExclusive(&im->lock);
}

/* Waits until no change report is running. Never call it with im->lock held, nor
 * between a transaction's begin and its end. */
static void close_session(wfp_session *s) {
    if (s->changes != NULL) {
        FwpmFilterUnsubscribeChanges0(s->engine, s->changes);
    }
    if (s->engine != NULL) {
        FwpmEngineClose0(s->engine);
    }
    free(s->ids);
    memset(s, 0, sizeof(*s));
}

/* Ask to be told of deletions. Fails while another program holds the lock, so the worker
 * tries again until it has it; before that, only the regular look finds them. */
static void subscribe(wfp_fw *im, wfp_session *s) {
    FWPM_FILTER_SUBSCRIPTION0 sub;
    memset(&sub, 0, sizeof(sub));
    sub.flags = FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE;
    if (FwpmFilterSubscribeChanges0(s->engine, &sub, on_filter_change, im,
                                    &s->changes) != ERROR_SUCCESS) {
        s->changes = NULL;
    }
}

static DWORD open_session(wfp_fw *im, wfp_session *s) {
    FWPM_SESSION0 session;
    memset(s, 0, sizeof(*s));
    memset(&session, 0, sizeof(session));
    /* THE safety flag: everything below dies with this handle. */
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"ProxiMight lockdown";
    session.txnWaitTimeoutInMSec = TXN_WAIT_MS;
    DWORD rc = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &s->engine);
    if (rc != ERROR_SUCCESS) {
        s->engine = NULL;
        return rc;
    }
    /* Keys of its own: the previous session may still hold its set. */
    im->sessions++;
    s->provider = kProviderKey;
    s->sublayer = kSublayerKey;
    s->provider.Data1 = s->sublayer.Data1 = GetCurrentProcessId();
    s->provider.Data3 = s->sublayer.Data3 = (USHORT)im->sessions;
    subscribe(im, s);
    return ERROR_SUCCESS;
}

static DWORD add_identity(const wfp_session *s) {
    FWPM_PROVIDER0 prov;
    memset(&prov, 0, sizeof(prov));
    prov.providerKey = s->provider;
    prov.displayData.name = L"ProxiMight";
    prov.displayData.description = L"Per-application proxifier kill switch";
    DWORD rc = FwpmProviderAdd0(s->engine, &prov, NULL);
    if (rc != ERROR_SUCCESS) {
        return rc;
    }
    FWPM_SUBLAYER0 sub;
    memset(&sub, 0, sizeof(sub));
    sub.subLayerKey = s->sublayer;
    sub.displayData.name = L"ProxiMight lockdown";
    sub.providerKey = (GUID *)&s->provider;
    sub.weight = PMX_SUBLAYER_WEIGHT;
    return FwpmSubLayerAdd0(s->engine, &sub, NULL);
}

/* Put `rules` in force in this session, replacing what it held. All or nothing. */
static DWORD fill_session(const wfp_fw *im, wfp_session *s, const pmx_fw_rule *rules,
                          size_t count, const char **step) {
    *step = "begin";
    DWORD rc = FwpmTransactionBegin0(s->engine, 0);
    if (rc != ERROR_SUCCESS) {
        return rc;
    }
    filter_batch b;
    memset(&b, 0, sizeof(b));
    b.to = s;
    b.self_app = im->self_app;
    if (s->ids == NULL) {
        *step = "register";
        b.rc = add_identity(s);
    }
    for (size_t i = 0; i < s->id_count && b.rc == ERROR_SUCCESS; i++) {
        *step = "replace";
        const DWORD d = FwpmFilterDeleteById0(s->engine, s->ids[i]);
        /* Someone else removed it already; the new set replaces it anyway. */
        b.rc = d == (DWORD)FWP_E_FILTER_NOT_FOUND ? ERROR_SUCCESS : d;
    }
    for (size_t i = 0; i < count && b.rc == ERROR_SUCCESS; i++) {
        *step = "add";
        add_rule(&b, &rules[i]);
    }
    if (b.rc == ERROR_SUCCESS) {
        *step = "commit";
        b.rc = FwpmTransactionCommit0(s->engine);
    }
    if (b.rc != ERROR_SUCCESS) {
        FwpmTransactionAbort0(s->engine);
        free(b.ids);
        return b.rc;
    }
    free(s->ids);
    s->ids = b.ids;
    s->id_count = b.count;
    return ERROR_SUCCESS;
}

/* What we can say about the filters of a session. */
typedef enum presence {
    THERE = 0,
    GONE,      /* Windows says that one of them does not exist               */
    UNCERTAIN, /* the lock is taken: nothing learnt, so nothing changes       */
    BROKEN     /* the session does not answer any more                       */
} presence;

static presence look_for(const wfp_session *s, size_t i) {
    FWPM_FILTER0 *f = NULL;
    const DWORD rc = FwpmFilterGetById0(s->engine, s->ids[i], &f);
    if (rc == ERROR_SUCCESS) {
        FwpmFreeMemory0((void **)&f);
        return THERE;
    }
    return rc == (DWORD)FWP_E_FILTER_NOT_FOUND ? GONE
           : rc == (DWORD)FWP_E_TIMEOUT        ? UNCERTAIN
                                               : BROKEN;
}

/* The rules that block everything and come first. */
static presence look_for_blocks(const wfp_session *s) {
    if (s->engine == NULL || s->id_count < PMX_BASE_RULES) {
        return GONE;
    }
    for (size_t i = 0; i < PMX_BASE_RULES; i++) {
        const presence p = look_for(s, i);
        if (p != THERE) {
            return p;
        }
    }
    return THERE;
}

/* The rest, a part at a time. Deletions are reported to us; this is for the case
 * that a report was lost. */
static presence look_for_others(wfp_fw *im) {
    const wfp_session *s = &im->now;
    for (size_t n = 0; n < LOOK_STEP && n + PMX_BASE_RULES < s->id_count; n++) {
        if (im->look_at < PMX_BASE_RULES || im->look_at >= s->id_count) {
            im->look_at = PMX_BASE_RULES;
        }
        const presence p = look_for(s, im->look_at++);
        if (p != THERE) {
            return p;
        }
    }
    return THERE;
}

/* ---- the worker --------------------------------------------------------- */

static void free_job(wfp_job *j) {
    if (j != NULL) {
        free(j->allow);
        free(j);
    }
}

static int by_id(const void *a, const void *b) {
    const UINT64 x = ((const known_filter *)a)->id, y = ((const known_filter *)b)->id;
    return (x > y) - (x < y);
}

/* Say what is in force now. Takes over p's holes; NULL = nothing. */
static void publish(wfp_fw *im, const pmx_posture *p, const pmx_fw_rule *rules) {
    known_filter *known = NULL;
    if (p != NULL && im->now.id_count > 0) {
        known = (known_filter *)malloc(im->now.id_count * sizeof(*known));
        if (known != NULL) {
            for (size_t i = 0; i < im->now.id_count; i++) {
                known[i].id = im->now.ids[i];
                known[i].rule = i;
                known[i].blocks = !rules[i].permit;
            }
            qsort(known, im->now.id_count, sizeof(*known), by_id);
        }
    }
    AcquireSRWLockExclusive(&im->lock);
    pmx_posture old = im->posture;
    known_filter *old_known = im->known;
    memset(&im->posture, 0, sizeof(im->posture));
    if (p != NULL) {
        im->posture = *p;
    }
    im->engaged = im->on = p != NULL;
    im->unsure = false;
    im->stale = false;
    im->touched = false; /* that was about the previous set */
    im->gone_count = 0;
    im->known = known;
    im->known_count = known != NULL ? im->now.id_count : 0;
    ReleaseSRWLockExclusive(&im->lock);
    WakeConditionVariable(&im->read);
    pmx_posture_free(&old);
    free(old_known);
}

/* The filters are gone and could not be put back: stop claiming them. */
static void publish_loss(wfp_fw *im) {
    AcquireSRWLockExclusive(&im->lock);
    im->engaged = false;
    pmx_posture old = im->posture;
    memset(&im->posture, 0, sizeof(im->posture));
    ReleaseSRWLockExclusive(&im->lock);
    pmx_posture_free(&old);
}

/* Bring a job into force. On failure what was in force before still is, unless it
 * is gone, and then `engaged` says so. */
/* Reads the adapters and leaves the result in `seen`. An older one never replaces a
 * newer one. */
static bool read_network(wfp_fw *im, pmx_net_facts *facts) {
    const ULONGLONG began = GetTickCount64();
    if (!gather_facts(facts)) {
        return false;
    }
    AcquireSRWLockExclusive(&im->lock);
    if (began >= im->seen_at) {
        im->seen = *facts;
        im->seen_at = began;
        /* The caller engages again, after looking the proxies' names up on the new
         * network. */
        im->stale = im->engaged && !pmx_facts_equal(facts, &im->posture.facts);
    }
    ReleaseSRWLockExclusive(&im->lock);
    return true;
}

/* Reading the adapters takes a tenth of a second, sometimes more. The worker must not
 * be away for that long, or a removed filter stays away as well. */
static void reader_main(void *arg) {
    wfp_fw *im = (wfp_fw *)arg;
    AcquireSRWLockExclusive(&im->lock);
    while (!im->quit) {
        SleepConditionVariableSRW(&im->read, &im->lock,
                                  im->on ? LOOK_INTERVAL_MS : INFINITE, 0);
        if (im->quit || !im->on) {
            continue;
        }
        ReleaseSRWLockExclusive(&im->lock);
        pmx_net_facts facts;
        read_network(im, &facts);
        AcquireSRWLockExclusive(&im->lock);
    }
    ReleaseSRWLockExclusive(&im->lock);
}

static bool blocks_all(const pmx_fw_rule *r) {
    return !r->permit && !r->has_net &&
           (r->layer == PMX_RULE_PACKET || r->layer == PMX_RULE_FORWARD);
}

/* A blocking filter is gone and the network open. Each call into the filtering service
 * can take milliseconds, and the complete set needs a hundred of them, so the rules that
 * are missing come first and one by one: with the first call it is shut again. What this
 * leaves double is replaced by the complete set. */
static void shut_at_once(wfp_fw *im) {
    size_t gone[GONE_MAX];
    AcquireSRWLockExclusive(&im->lock);
    const size_t n = im->gone_count;
    memcpy(gone, im->gone, n * sizeof(gone[0]));
    im->gone_count = 0;
    ReleaseSRWLockExclusive(&im->lock);
    if (n == 0 || im->rules == NULL) {
        return;
    }
    UINT64 *ids = (UINT64 *)realloc(im->now.ids, (im->now.id_count + PMX_BASE_RULES + n) *
                                                     sizeof(*ids));
    if (ids == NULL) {
        return;
    }
    im->now.ids = ids;
    filter_batch b;
    memset(&b, 0, sizeof(b));
    b.to = &im->now;
    b.self_app = im->self_app;
    /* If all were removed, only the first may have been reported yet. So the general
     * block always comes along, after a single other one and before several. */
    if (n == 1 && !blocks_all(&im->rules[gone[0]])) {
        add_rule(&b, &im->rules[gone[0]]);
    }
    for (size_t i = 0; i < PMX_BASE_RULES; i++) {
        if (blocks_all(&im->rules[i])) {
            add_rule(&b, &im->rules[i]);
        }
    }
    for (size_t i = 0; n > 1 && i < n; i++) {
        if (!blocks_all(&im->rules[gone[i]])) {
            add_rule(&b, &im->rules[gone[i]]);
        }
    }
    for (size_t i = 0; i < b.count; i++) {
        im->now.ids[im->now.id_count++] = b.ids[i];
    }
    free(b.ids);
    if (b.rc != ERROR_SUCCESS) { /* the lock, most likely: the same again next time */
        AcquireSRWLockExclusive(&im->lock);
        if (im->gone_count == 0) {
            memcpy(im->gone, gone, n * sizeof(gone[0]));
            im->gone_count = n;
        }
        ReleaseSRWLockExclusive(&im->lock);
    }
}

/* A repair takes the last known facts however old they are: the network is open until it
 * is done, and the reader finds out soon enough what is new. */
static pmx_status apply(wfp_fw *im, const wfp_job *j, bool repair) {
    pmx_net_facts facts;
    AcquireSRWLockShared(&im->lock);
    const bool known = im->seen_at != 0 &&
                       (repair || GetTickCount64() - im->seen_at < SEEN_MAX_AGE_MS);
    if (known) {
        facts = im->seen;
    }
    ReleaseSRWLockShared(&im->lock);
    if (!known && !read_network(im, &facts)) {
        /* Carry on with no system holes: closed is the safe direction, and the
         * next look asks for another try once the adapters can be read. */
        PMX_LOGW("[firewall:wfp] could not read the network adapters; DNS and "
                 "DHCP stay blocked until they can be read.");
    }
    pmx_posture p;
    pmx_status st = pmx_posture_build(j->allow, j->count, &j->policy, &facts, &p);
    if (st != PMX_OK) {
        return st;
    }
    pmx_fw_rule *rules = NULL;
    size_t count = 0;
    st = pmx_posture_rules(&p, &rules, &count);
    if (st != PMX_OK) {
        pmx_posture_free(&p);
        return st;
    }

    const char *step = "open";
    DWORD rc = ERROR_SUCCESS;
    bool placed = false;
    if (im->now.engine != NULL) {
        rc = fill_session(im, &im->now, rules, count, &step);
        placed = rc == ERROR_SUCCESS;
    }
    if (!placed && rc != (DWORD)FWP_E_TIMEOUT) {
        /* No session yet, or one that takes no more orders (the filtering service
         * restarted, our sublayer was removed). The new one holds before the old
         * one goes. */
        wfp_session fresh;
        rc = open_session(im, &fresh);
        if (rc == ERROR_SUCCESS) {
            rc = fill_session(im, &fresh, rules, count, &step);
            if (rc == ERROR_SUCCESS) {
                wfp_session old = im->now;
                im->now = fresh;
                close_session(&old);
                placed = true;
            } else if (im->now.engine == NULL && rc == (DWORD)FWP_E_TIMEOUT) {
                im->now = fresh; /* empty, but ready for the next attempt */
            } else {
                close_session(&fresh);
            }
        }
    }

    const bool news = rc != im->last_rc; /* say each trouble once */
    im->last_rc = rc;
    im->owed = rc == (DWORD)FWP_E_TIMEOUT;
    if (placed) {
        im->look_at = 0;
        im->look_now = true;
        const size_t endpoints = p.endpoints, v6_closed = p.v6_closed,
                     rejected = p.rejected;
        publish(im, &p, rules); /* first of all: from here on deletions are noticed */
        free(im->rules);
        im->rules = rules;
        PMX_LOGI("[firewall:wfp] blocking everything except %zu endpoint "
                 "address(es), %zu DNS server(s)%s, DHCP and loopback%s (%zu "
                 "filters).",
                 endpoints, facts.dns_count,
                 j->policy.block_dns_leak ? " for ProxiMight only" : "",
                 j->policy.block_ipv6 ? "; no IPv6" : "", im->now.id_count);
        if (v6_closed > 0) {
            PMX_LOGW("[firewall:wfp] %zu IPv6 endpoint(s) stay unreachable because "
                     "IPv6 is blocked.", v6_closed);
        }
        if (rejected > 0) {
            PMX_LOGW("[firewall:wfp] %zu allowlist entr(ies) are not usable "
                     "addresses and stay unreachable.", rejected);
        }
        return PMX_OK;
    }
    pmx_posture_free(&p);
    free(rules);

    /* Is the old set still there? If that cannot be told, it was there a moment ago
     * and nobody reported otherwise. */
    const presence blocks = look_for_blocks(&im->now);
    if (blocks == GONE || blocks == BROKEN) {
        publish_loss(im);
    }
    AcquireSRWLockExclusive(&im->lock);
    const bool still = im->engaged;
    im->unsure = blocks == UNCERTAIN;
    ReleaseSRWLockExclusive(&im->lock);
    if (!news) {
        return map_win_err(rc);
    }
    if (rc == ERROR_ACCESS_DENIED) {
        PMX_LOGE("[firewall:wfp] the kill switch needs Administrator. Traffic is "
                 "NOT being blocked.");
    } else if (still) {
        PMX_LOGE("[firewall:wfp] could not change the filters (%s, 0x%08lx); the "
                 "previous set stays in force.", step, (unsigned long)rc);
    } else {
        PMX_LOGE("[firewall:wfp] could not install the filters (%s, 0x%08lx). "
                 "Traffic is NOT being blocked.", step, (unsigned long)rc);
    }
    return map_win_err(rc);
}

/* Once a second, and at once when one of our filters was deleted. */
static void look_after(wfp_fw *im) {
    im->look_now = false;
    if (im->now.engine == NULL) {
        return;
    }
    AcquireSRWLockShared(&im->lock);
    const bool told = im->touched;
    ReleaseSRWLockShared(&im->lock);
    if (im->now.id_count == 0 || im->owed || told) {
        const bool news = told && im->last_rc == ERROR_SUCCESS; /* else it was said */
        shut_at_once(im);
        apply(im, &im->current, true); /* or: the lock was taken the last time */
        if (news) {
            PMX_LOGE("[firewall:wfp] somebody removed filters of the kill switch; %s.",
                     im->last_rc == ERROR_SUCCESS ? "they are back"
                                                  : "they could not be put back yet");
        }
        return;
    }
    presence p = look_for_blocks(&im->now);
    if (p == THERE) {
        p = look_for_others(im);
    }
    AcquireSRWLockExclusive(&im->lock);
    im->unsure = p == UNCERTAIN;
    ReleaseSRWLockExclusive(&im->lock);
    if (p == GONE || p == BROKEN) {
        if (im->last_rc == ERROR_SUCCESS) { /* else it has been said */
            PMX_LOGE("[firewall:wfp] %s; putting the filters back.",
                     p == BROKEN ? "Windows closed the filter session"
                                 : "somebody removed filters of the kill switch");
        }
        apply(im, &im->current, true);
        return;
    }
}

static void free_all(wfp_fw *im) {
    free_job(im->next);
    free(im->current.allow);
    free(im->rules);
    free(im->known);
    pmx_posture_free(&im->posture);
    if (im->self_app != NULL) {
        FwpmFreeMemory0((void **)&im->self_app);
    }
    free(im);
}

static void worker_main(void *arg) {
    wfp_fw *im = (wfp_fw *)arg;
    /* It sleeps nearly all the time. When it wakes because a filter was removed, the
     * network is open until it gets its turn, so it goes before busy programs. */
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    AcquireSRWLockExclusive(&im->lock);
    while (!im->quit) {
        if (im->next == NULL && !im->off && !im->touched) {
            /* Without a session there is nothing to look after. */
            const BOOL told = SleepConditionVariableSRW(
                &im->wake, &im->lock,
                im->look_now              ? 0
                : im->now.engine == NULL ? INFINITE
                : im->owed || im->unsure ? RETRY_MS
                                          : LOOK_INTERVAL_MS, 0);
            if (told && !im->touched) {
                continue;
            }
        }
        if (im->quit) {
            break;
        }
        const unsigned serving = im->asked;
        wfp_job *job = im->next;
        const bool off = im->off;
        const bool repair = im->touched; /* the caller may have noticed first */
        im->next = NULL;
        im->off = false;
        im->working = GetTickCount64();
        ReleaseSRWLockExclusive(&im->lock);

        pmx_status st = PMX_OK;
        if (off) {
            close_session(&im->now);
            publish(im, NULL, NULL);
            PMX_LOGI("[firewall:wfp] all filters removed, traffic flows normally.");
        } else if (job != NULL) {
            if (repair) {
                shut_at_once(im);
            }
            st = apply(im, job, repair);
            free(im->current.allow);
            im->current = *job; /* also after a failure: it is what is wanted */
            free(job);
        } else {
            look_after(im);
        }
        if (im->now.engine != NULL && im->now.changes == NULL && !im->owed) {
            subscribe(im, &im->now);
        }

        AcquireSRWLockExclusive(&im->lock);
        im->working = 0;
        if (off || job != NULL) {
            im->served = serving;
            im->result = st;
            WakeAllConditionVariable(&im->done);
        } else if (im->touched && im->next == NULL && !im->off && !im->quit) {
            /* Could not be put back yet. Not in a tight loop. */
            SleepConditionVariableSRW(&im->wake, &im->lock, RETRY_MS, 0);
        }
    }
    ReleaseSRWLockExclusive(&im->lock);

    close_session(&im->now);
    WakeConditionVariable(&im->read);
    pmx_thread_join(im->reader);

    AcquireSRWLockExclusive(&im->lock);
    im->finished = true;
    im->engaged = false;
    const bool mine = im->orphaned;
    WakeAllConditionVariable(&im->done);
    ReleaseSRWLockExclusive(&im->lock);
    if (mine) {
        free_all(im);
    }
}

/* ---- pmx_firewall vtable (any call returns at once) --------------------- */

static pmx_status wfp_engage(pmx_firewall *self, const pmx_fw_endpoint *allow,
                             size_t allow_count,
                             const pmx_lockdown_policy *policy) {
    wfp_fw *im = (wfp_fw *)self->impl;
    wfp_job *job = (wfp_job *)calloc(1, sizeof(*job));
    if (job == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    if (allow_count > 0) {
        job->allow = (pmx_fw_endpoint *)malloc(allow_count * sizeof(*job->allow));
        if (job->allow == NULL) {
            free(job);
            return PMX_ERR_NO_MEMORY;
        }
        memcpy(job->allow, allow, allow_count * sizeof(*job->allow));
    }
    job->count = allow_count;
    job->policy = *policy;

    AcquireSRWLockExclusive(&im->lock);
    wfp_job *replaced = im->next;
    im->next = job;
    im->off = false; /* a stop not yet begun is overtaken, without a gap */
    im->asked++;
    WakeConditionVariable(&im->wake);
    ReleaseSRWLockExclusive(&im->lock);
    free_job(replaced);
    return PMX_OK;
}

static pmx_status wfp_disengage(pmx_firewall *self) {
    wfp_fw *im = (wfp_fw *)self->impl;
    AcquireSRWLockExclusive(&im->lock);
    wfp_job *dropped = im->next;
    im->next = NULL;
    im->off = true;
    im->asked++;
    WakeConditionVariable(&im->wake);
    ReleaseSRWLockExclusive(&im->lock);
    free_job(dropped);
    return PMX_OK;
}

static bool wfp_busy(pmx_firewall *self, int wait_ms, pmx_status *result) {
    wfp_fw *im = (wfp_fw *)self->impl;
    const ULONGLONG end = GetTickCount64() + (ULONGLONG)(wait_ms > 0 ? wait_ms : 0);
    AcquireSRWLockExclusive(&im->lock);
    while (im->served != im->asked) {
        const ULONGLONG now = GetTickCount64();
        if (now >= end || !SleepConditionVariableSRW(&im->done, &im->lock,
                                                     (DWORD)(end - now), 0)) {
            break;
        }
    }
    const bool busy = im->served != im->asked;
    if (!busy && result != NULL) {
        *result = im->result;
    }
    ReleaseSRWLockExclusive(&im->lock);
    return busy;
}

static bool wfp_is_engaged(pmx_firewall *self) {
    wfp_fw *im = (wfp_fw *)self->impl;
    AcquireSRWLockShared(&im->lock);
    const bool yes = im->engaged;
    ReleaseSRWLockShared(&im->lock);
    return yes;
}

static pmx_fw_check wfp_check(pmx_firewall *self) {
    wfp_fw *im = (wfp_fw *)self->impl;
    AcquireSRWLockShared(&im->lock);
    const bool unsure = im->unsure || (im->working != 0 &&
                                       GetTickCount64() - im->working > WORK_MAX_MS);
    const pmx_fw_check c = !im->engaged ? PMX_FW_LOST
                           : unsure     ? PMX_FW_UNSURE
                           : im->stale  ? PMX_FW_STALE
                                        : PMX_FW_IN_FORCE;
    ReleaseSRWLockShared(&im->lock);
    return c;
}

static bool wfp_permits(pmx_firewall *self, const char *ip, pmx_port port,
                        bool udp, bool own_process) {
    wfp_fw *im = (wfp_fw *)self->impl;
    pmx_addr to;
    const bool known = pmx_addr_parse(ip, &to);
    AcquireSRWLockShared(&im->lock);
    const bool yes =
        im->posture.holes == NULL || /* not in force */
        (known && pmx_posture_permits(&im->posture, &to,
                                      udp ? PMX_PROTO_UDP : PMX_PROTO_TCP, port,
                                      own_process));
    ReleaseSRWLockShared(&im->lock);
    return yes;
}

static bool wfp_requires_priv(pmx_firewall *self) {
    (void)self;
    return true;
}

static void wfp_destroy(pmx_firewall *self) {
    if (self == NULL) {
        return;
    }
    wfp_fw *im = (wfp_fw *)self->impl;
    const ULONGLONG end = GetTickCount64() + QUIT_WAIT_MS;
    AcquireSRWLockExclusive(&im->lock);
    im->quit = true;
    WakeConditionVariable(&im->wake);
    while (!im->finished) {
        const ULONGLONG now = GetTickCount64();
        if (now >= end || !SleepConditionVariableSRW(&im->done, &im->lock,
                                                     (DWORD)(end - now), 0)) {
            break;
        }
    }
    /* Another program holds the lock and closing has to wait for it. The worker
     * finishes on its own; if the process ends first, Windows does it. */
    im->orphaned = !im->finished;
    const bool mine = im->finished;
    pmx_thread *thread = im->thread;
    ReleaseSRWLockExclusive(&im->lock);
    if (mine) {
        pmx_thread_join(thread);
        free_all(im);
    }
    free(self);
}

static FWP_BYTE_BLOB *own_app_id(void) {
    wchar_t path[1024];
    FWP_BYTE_BLOB *app = NULL;
    const DWORD cap = (DWORD)PMX_ARRAY_LEN(path);
    const DWORD n = GetModuleFileNameW(NULL, path, cap);
    if (n == 0 || n >= cap ||
        FwpmGetAppIdFromFileName0(path, &app) != ERROR_SUCCESS) {
        return NULL;
    }
    return app;
}

pmx_firewall *pmx_firewall_wfp_create(void) {
    pmx_firewall *fw = (pmx_firewall *)calloc(1, sizeof(*fw));
    wfp_fw *im = (wfp_fw *)calloc(1, sizeof(*im));
    if (fw == NULL || im == NULL) {
        free(fw);
        free(im);
        return NULL;
    }
    InitializeSRWLock(&im->lock);
    InitializeConditionVariable(&im->wake);
    InitializeConditionVariable(&im->done);
    InitializeConditionVariable(&im->read);
    im->self_app = own_app_id();
    if (im->self_app == NULL) {
        PMX_LOGE("[firewall:wfp] could not identify the ProxiMight program file; "
                 "the kill switch is not available.");
        free(fw);
        free(im);
        return NULL;
    }
    const bool reads = pmx_thread_start(reader_main, im, &im->reader) == PMX_OK;
    if (!reads || pmx_thread_start(worker_main, im, &im->thread) != PMX_OK) {
        PMX_LOGE("[firewall:wfp] could not start its threads; the kill switch is "
                 "not available.");
        if (reads) {
            AcquireSRWLockExclusive(&im->lock);
            im->quit = true;
            ReleaseSRWLockExclusive(&im->lock);
            WakeConditionVariable(&im->read);
            pmx_thread_join(im->reader);
        }
        free_all(im);
        free(fw);
        return NULL;
    }
    fw->name = "wfp";
    fw->impl = im;
    fw->engage = wfp_engage;
    fw->disengage = wfp_disengage;
    fw->is_engaged = wfp_is_engaged;
    fw->busy = wfp_busy;
    fw->check = wfp_check;
    fw->permits = wfp_permits;
    fw->requires_privilege = wfp_requires_priv;
    fw->destroy = wfp_destroy;
    PMX_LOGI("[firewall:wfp] available (needs Administrator to engage).");
    return fw;
}

#else /* !PMX_HAVE_WFP */

pmx_firewall *pmx_firewall_wfp_create(void) {
    PMX_LOGI("[firewall:wfp] not built (PMX_ENABLE_WFP is off). Lockdown is only "
             "simulated.");
    return NULL;
}

#endif

/*
 * pmx_live.c: the engine without the window, for the lab scenarios.
 *
 * Builds a profile from the command line (or loads one), starts the real backend,
 * pumps like the GUI does and prints what happens as one JSON object per line.
 * Lab VMs only: it changes how the whole machine's traffic is routed.
 *
 *   pmx_live --proxy A=socks5://10.77.0.2:1080
 *            --rule "app=curl.exe|host=*.lab.test|port=80|do=A" --default direct
 *            [--chain AB=A,B] [--profile file] [--lockdown closed|backup|open]
 *            [--verify-first] [--block-dns] [--check host:port] [--seconds n] [--stop-file f] [--cycles n]
 *            [--vpn host:port/udp|tcp] [--break how --break-file f] [--again-file f]
 *            [--phase name] [--slow-lookups ms] [--report-reads n] [--timing]
 *            [--scramble-handles n]
 *            [--probe] [--verbose]
 *   pmx_live --replay-original 203.0.113.10 [--seconds n]
 *
 * It ends after --seconds, or when --stop-file appears.
 *
 * --phase is the list of wirecheck.py that holds while the kill switch blocks.
 *
 * --break makes interception end by itself once --break-file appears: "net-shutdown" and
 * "socket" shut a driver handle down behind the backend's back, "net-fails" makes every
 * read of the packets fail, "pump-killed" ends the thread that reads them. When
 * --again-file appears the engine is started again, as the window's button does.
 *
 * --scramble-handles lets go of n handles before Start, so that the numbers of the next
 * ones come in any order, as in a program with a window.
 *
 * --slow-lookups delays every third answer to the question which program a process is,
 * by up to that time, and one in a hundred by ten times as much. --report-reads is how
 * many reads wait for the driver's reports; with few of them its own queue is in use all
 * the time.
 *
 * --timing says at the end how often Windows was asked what, and how long it took.
 *
 * --replay-original is a saboteur, not part of the engine: beside a running
 * pmx_live it copies every packet a program sends to that address and puts the
 * unchanged copy back below the backend, as if the backend had failed to readdress
 * it. With the kill switch on, none of them may reach the network.
 */
#include "proximight/pmx.h"
#include "pmx_windivert_system.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static CRITICAL_SECTION g_out;
static bool g_verbose;

static void put_string(const char *key, const char *s) {
    printf(",\"%s\":\"", key);
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            printf("\\%c", c);
        } else if (c < 0x20) {
            printf("\\u%04x", c);
        } else {
            putchar(c);
        }
    }
    putchar('"');
}

static void begin(const char *event) {
    EnterCriticalSection(&g_out);
    printf("{\"ev\":\"%s\",\"ms\":%llu", event, (unsigned long long)pmx_now_ms());
}

static void end(void) {
    printf("}\n");
    LeaveCriticalSection(&g_out);
}

/* What was printed gets out here and not line by line: the engine's threads log as well,
 * and must not wait for a file. */
static void rest(DWORD ms) {
    EnterCriticalSection(&g_out);
    fflush(stdout);
    LeaveCriticalSection(&g_out);
    pmx_sleep_ms((int)ms);
}

static void on_log(void *user, pmx_log_level level, uint64_t ts, const char *line) {
    (void)user;
    (void)ts;
    if (level >= PMX_LOG_WARN || g_verbose) {
        begin("log");
        put_string("level", pmx_log_level_str(level));
        put_string("text", line);
        end();
    }
}

static int usage(const char *why) {
    fprintf(stderr, "pmx_live: %s\n", why);
    return 2;
}

/* ---- the profile -------------------------------------------------------- */

/* NAME=type://[user:pass@]host:port */
static bool add_proxy(pmx_profile *pf, const char *spec) {
    char buf[1024];
    pmx_strlcpy(buf, spec, sizeof(buf));
    char *url = strchr(buf, '=');
    char *rest = url != NULL ? strstr(url, "://") : NULL;
    if (rest == NULL) {
        return false;
    }
    *url++ = '\0';
    *rest = '\0';
    rest += 3;
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    if (p == NULL || !pmx_proxy_type_from_str(url, &p->type)) {
        return false;
    }
    pmx_strlcpy(p->label, buf, sizeof(p->label));
    p->enabled = true;
    p->use_auth = false;
    char *at = strrchr(rest, '@');
    if (at != NULL) {
        *at = '\0';
        char *pass = strchr(rest, ':');
        if (pass != NULL) {
            *pass++ = '\0';
            pmx_strlcpy(p->password, pass, sizeof(p->password));
        }
        pmx_strlcpy(p->username, rest, sizeof(p->username));
        p->use_auth = true;
        rest = at + 1;
    }
    char *port = strrchr(rest, ':');
    if (port == NULL) {
        return false;
    }
    *port++ = '\0';
    pmx_strlcpy(p->host, rest, sizeof(p->host));
    p->port = (pmx_port)atoi(port);
    return true;
}

static pmx_id proxy_named(pmx_profile *pf, const char *name) {
    for (size_t i = 0; i < pf->proxy_count; i++) {
        if (strcmp(pf->proxies[i].label, name) == 0) {
            return pf->proxies[i].id;
        }
    }
    return PMX_ID_NONE;
}

static bool add_chain(pmx_profile *pf, const char *spec) {
    char buf[512];
    pmx_strlcpy(buf, spec, sizeof(buf));
    char *hops = strchr(buf, '=');
    if (hops == NULL) {
        return false;
    }
    *hops++ = '\0';
    pmx_chain *c = pmx_profile_add_chain(pf);
    if (c == NULL) {
        return false;
    }
    pmx_strlcpy(c->label, buf, sizeof(c->label));
    c->enabled = true;
    char *ctx = NULL;
    for (char *h = strtok_s(hops, ",", &ctx); h != NULL; h = strtok_s(NULL, ",", &ctx)) {
        pmx_id id = proxy_named(pf, h);
        if (id == PMX_ID_NONE || pmx_chain_add_hop(c, id) != PMX_OK) {
            return false;
        }
    }
    return true;
}

static bool set_action(pmx_profile *pf, pmx_rule *r, const char *what) {
    r->target_kind = PMX_TARGET_NONE;
    r->target_id = PMX_ID_NONE;
    if (_stricmp(what, "direct") == 0) {
        r->action = PMX_ACTION_DIRECT;
        return true;
    }
    if (_stricmp(what, "block") == 0) {
        r->action = PMX_ACTION_BLOCK;
        return true;
    }
    r->action = PMX_ACTION_PROXY;
    r->target_kind = PMX_TARGET_PROXY;
    r->target_id = proxy_named(pf, what);
    for (size_t i = 0; r->target_id == PMX_ID_NONE && i < pf->chain_count; i++) {
        if (strcmp(pf->chains[i].label, what) == 0) {
            r->target_kind = PMX_TARGET_CHAIN;
            r->target_id = pf->chains[i].id;
        }
    }
    return r->target_id != PMX_ID_NONE;
}

/* app=..|host=..|port=..|do=direct|block|<proxy or chain>, in any order */
static bool add_rule(pmx_profile *pf, const char *spec) {
    char buf[2048];
    pmx_strlcpy(buf, spec, sizeof(buf));
    pmx_rule *r = pmx_profile_add_rule(pf);
    if (r == NULL) {
        return false;
    }
    r->enabled = true;
    snprintf(r->name, sizeof(r->name), "rule %u", (unsigned)pf->rule_count);
    bool done = false;
    char *ctx = NULL;
    for (char *f = strtok_s(buf, "|", &ctx); f != NULL; f = strtok_s(NULL, "|", &ctx)) {
        char *v = strchr(f, '=');
        if (v == NULL) {
            return false;
        }
        *v++ = '\0';
        if (strcmp(f, "name") == 0) {
            pmx_strlcpy(r->name, v, sizeof(r->name));
        } else if (strcmp(f, "app") == 0) {
            pmx_strlcpy(r->app_pattern, v, sizeof(r->app_pattern));
        } else if (strcmp(f, "host") == 0) {
            pmx_strlcpy(r->host_pattern, v, sizeof(r->host_pattern));
        } else if (strcmp(f, "port") == 0) {
            pmx_strlcpy(r->port_spec, v, sizeof(r->port_spec));
        } else if (strcmp(f, "do") == 0) {
            done = set_action(pf, r, v);
        } else {
            return false;
        }
    }
    return done;
}

/* host:port/udp or host:port/tcp, a VPN that is enabled */
static bool add_vpn(pmx_profile *pf, const char *spec) {
    char buf[PMX_MAX_HOST + 16];
    pmx_strlcpy(buf, spec, sizeof(buf));
    char *proto = strrchr(buf, '/'), *port = strrchr(buf, ':');
    pmx_vpn *v = proto != NULL && port != NULL ? pmx_profile_add_vpn(pf) : NULL;
    if (v == NULL) {
        return false;
    }
    *proto++ = '\0';
    *port++ = '\0';
    v->enabled = true;
    v->endpoint_count = 1;
    pmx_strlcpy(v->endpoints[0].host, buf, sizeof(v->endpoints[0].host));
    v->endpoints[0].port = (pmx_port)atoi(port);
    v->endpoints[0].udp = strcmp(proto, "udp") == 0;
    return true;
}

/* ---- breaking it on purpose ---------------------------------------------
 *
 * The real driver, with a hand on the handles and the thread that uses them. */

static pmx_wd_system g_system;
static pmx_wd_api g_real, g_wrapped;
static HANDLE g_net, g_sock;
static volatile LONG g_reads_fail;
static volatile DWORD g_reader;

static HANDLE open_and_note(const char *filter, int layer, INT16 priority, UINT64 flags) {
    HANDLE h = g_real.open(filter, layer, priority, flags);
    if (h != INVALID_HANDLE_VALUE && layer == PMX_WD_LAYER_SOCKET) {
        g_sock = h;
    } else if (h != INVALID_HANDLE_VALUE && !(flags & PMX_WD_FLAG_DROP)) {
        g_net = h;
        InterlockedExchange(&g_reads_fail, 0);
    }
    return h;
}

static BOOL recv_or_fail(HANDLE h, void *packet, UINT size, UINT *received, UINT64 flags,
                         pmx_wd_address *addr, UINT *addr_size, OVERLAPPED *ov) {
    if (h == g_net) {
        g_reader = GetCurrentThreadId();
        if (InterlockedCompareExchange(&g_reads_fail, 0, 0) != 0) {
            SetLastError(ERROR_NO_SYSTEM_RESOURCES);
            return FALSE;
        }
    }
    return g_real.recv_ex(h, packet, size, received, flags, addr, addr_size, ov);
}

static const pmx_wd_api *load_wrapped(pmx_platform_state *state, char *detail, size_t size) {
    const pmx_wd_api *api = pmx_wd_windows.load(state, detail, size);
    if (api == NULL) {
        return NULL;
    }
    g_real = g_wrapped = *api;
    g_wrapped.open = open_and_note;
    g_wrapped.recv_ex = recv_or_fail;
    return &g_wrapped;
}

/* What the backend asks Windows for, with a clock on it. */
typedef struct timing {
    const char *what;
    volatile LONG calls;
    volatile LONG64 all, longest; /* ticks */
} timing;
static timing g_time[] = {{"owners", 0, 0, 0}, {"started", 0, 0, 0}, {"program", 0, 0, 0},
                          {"dns servers", 0, 0, 0}, {"marker", 0, 0, 0},
                          {"decide", 0, 0, 0},      {"tell the engine", 0, 0, 0}};

static int64_t clock_now(void) {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

static void clocked(timing *t, int64_t since) {
    const int64_t took = clock_now() - since;
    InterlockedIncrement(&t->calls);
    InterlockedAdd64(&t->all, took);
    if (took > t->longest) {
        InterlockedExchange64(&t->longest, took);
    }
}

static size_t timed_owners(const pmx_conn_key *k, uint32_t *pid, size_t max) {
    const int64_t t = clock_now();
    const size_t n = pmx_wd_windows.owners(k, pid, max);
    clocked(&g_time[0], t);
    return n;
}
static uint64_t timed_started(uint32_t pid) {
    const int64_t t = clock_now();
    const uint64_t s = pmx_wd_windows.started(pid);
    clocked(&g_time[1], t);
    return s;
}
static bool timed_program(uint32_t pid, pmx_proc_info *info) {
    const int64_t t = clock_now();
    const bool ok = pmx_wd_windows.program(pid, info);
    clocked(&g_time[2], t);
    return ok;
}
static bool timed_dns(pmx_wd_server *out, size_t cap, size_t *count) {
    const int64_t t = clock_now();
    const bool ok = pmx_wd_windows.dns_servers(out, cap, count);
    clocked(&g_time[3], t);
    return ok;
}
static uint16_t timed_mark(void) {
    const int64_t t = clock_now();
    const uint16_t port = pmx_wd_windows.mark();
    clocked(&g_time[4], t);
    return port;
}

/* The engine's part of a verdict. */
static pmx_decide_fn g_decide;
static pmx_flow_cb g_flow;
static void (*g_set_decide)(pmx_backend *, pmx_decide_fn, void *);
static void (*g_set_flow)(pmx_backend *, pmx_flow_cb, void *);

static void timed_decide(void *user, const pmx_flow *f, pmx_decision *d) {
    const int64_t t = clock_now();
    g_decide(user, f, d);
    clocked(&g_time[5], t);
}
static void timed_flow(void *user, const pmx_flow *f) {
    const int64_t t = clock_now();
    g_flow(user, f);
    clocked(&g_time[6], t);
}
static void set_timed_decide(pmx_backend *b, pmx_decide_fn fn, void *user) {
    g_decide = fn;
    g_set_decide(b, fn != NULL ? timed_decide : NULL, user);
}
static void set_timed_flow(pmx_backend *b, pmx_flow_cb fn, void *user) {
    g_flow = fn;
    g_set_flow(b, fn != NULL ? timed_flow : NULL, user);
}

static void say_timing(void) {
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    for (size_t i = 0; i < PMX_ARRAY_LEN(g_time); i++) {
        const timing *t = &g_time[i];
        printf("{\"ev\":\"timing\",\"what\":\"%s\",\"calls\":%ld,\"mean_us\":%.1f,"
               "\"longest_us\":%.0f}\n",
               t->what, t->calls,
               t->calls > 0 ? (double)t->all * 1e6 / (double)f.QuadPart / t->calls : 0.0,
               (double)t->longest * 1e6 / (double)f.QuadPart);
    }
}

static int g_slow_ms;

static uint64_t slow_started(uint32_t pid) {
    static volatile LONG calls;
    const unsigned n = (unsigned)InterlockedIncrement(&calls) * 2654435761u >> 7;
    if (n % 100 == 0) {
        Sleep((DWORD)g_slow_ms * 10);
    } else if (n % 3 == 0) {
        Sleep(n / 300 % ((DWORD)g_slow_ms + 1));
    }
    return pmx_wd_windows.started(pid);
}

static bool break_it(const char *how) {
    if (strcmp(how, "net-shutdown") == 0) {
        return g_real.shutdown(g_net, PMX_WD_SHUTDOWN_RECV) != 0;
    }
    if (strcmp(how, "socket") == 0) {
        return g_real.shutdown(g_sock, PMX_WD_SHUTDOWN_BOTH) != 0;
    }
    if (strcmp(how, "net-fails") == 0) {
        InterlockedExchange(&g_reads_fail, 1);
        return true;
    }
    if (strcmp(how, "pump-killed") == 0) {
        HANDLE t = OpenThread(THREAD_TERMINATE, FALSE, g_reader);
#pragma warning(suppress : 6258) /* ending it without a chance to clean up is the point */
        bool ok = t != NULL && TerminateThread(t, 0);
        if (t != NULL) {
            CloseHandle(t);
        }
        return ok;
    }
    return false;
}

/* ---- running ------------------------------------------------------------ */

static uint64_t g_seen_seq;
static pmx_conn_event g_rows[512];
static struct {
    uint64_t seq;
    pmx_outcome outcome;
} g_shown[4096];

static void print_events(pmx_engine *e) {
    size_t n = pmx_engine_recent_events(e, g_rows, PMX_ARRAY_LEN(g_rows));
    for (size_t i = 0; i < n; i++) {
        const pmx_conn_event *r = &g_rows[i];
        size_t slot = (size_t)(r->seq % PMX_ARRAY_LEN(g_shown));
        if (g_shown[slot].seq == r->seq && g_shown[slot].outcome == r->outcome) {
            continue;
        }
        g_shown[slot].seq = r->seq;
        g_shown[slot].outcome = r->outcome;
        g_seen_seq = r->seq > g_seen_seq ? r->seq : g_seen_seq;
        begin("flow");
        printf(",\"seq\":%llu,\"port\":%u,\"udp\":%s", (unsigned long long)r->seq,
               (unsigned)r->port, r->udp ? "true" : "false");
        put_string("app", r->app_name);
        put_string("host", r->host);
        put_string("ip", r->host_ip);
        put_string("verdict", pmx_verdict_str(r->verdict));
        put_string("rule", r->rule_name);
        put_string("via", r->verdict == PMX_VERDICT_PROXY ? r->via_label : "");
        put_string("outcome", pmx_outcome_str(r->outcome));
        put_string("detail", r->outcome_detail);
        end();
    }
}

static void print_status(pmx_engine *e, const char *event) {
    pmx_engine_status s;
    pmx_engine_get_status(e, &s);
    begin(event);
    printf(",\"total\":%llu,\"tunneled\":%llu,\"failed\":%llu,\"leaked\":%llu,"
           "\"dropped\":%llu,\"real\":%s,\"blocking\":%s",
           (unsigned long long)s.flows_total, (unsigned long long)s.flows_tunneled,
           (unsigned long long)s.flows_failed, (unsigned long long)s.flows_leaked,
           (unsigned long long)s.flows_dropped, s.backend_real ? "true" : "false",
           s.lockdown_blocking ? "true" : "false");
    put_string("backend", s.backend_name);
    put_string("lockdown", pmx_lockdown_state_str(s.lockdown_state));
    put_string("firewall", pmx_lockdown_firewall_name(pmx_engine_lockdown(e)));
    end();
}

/* Tell a capture on the lab network when the kill switch is in force. It goes to the
 * proxy's own port, which stays open then. See wirecheck.py. */
static void mark(const char *phase) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to;
    char text[64];
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons(1080);
    inet_pton(AF_INET, "10.77.0.2", &to.sin_addr);
    int n = snprintf(text, sizeof(text), "PMXPHASE %s", phase);
    int sent = sendto(s, text, n, 0, (struct sockaddr *)&to, sizeof(to));
    /* The redirect holds the datagram for a moment and puts it back. If its socket is
     * gone by then, Windows takes it for one from "System". */
    rest(100);
    closesocket(s);
    begin("phase");
    put_string("name", phase);
    printf(",\"sent\":%s", sent == n ? "true" : "false");
    end();
}

static bool file_exists(const char *path) {
    return path != NULL && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

static void count_resources(const char *event, int cycle) {
    DWORD handles = 0, threads = 0;
    GetProcessHandleCount(GetCurrentProcess(), &handles);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 t;
    t.dwSize = sizeof(t);
    if (snap != INVALID_HANDLE_VALUE) {
        for (BOOL ok = Thread32First(snap, &t); ok; ok = Thread32Next(snap, &t)) {
            threads += t.th32OwnerProcessID == GetCurrentProcessId();
        }
        CloseHandle(snap);
    }
    begin(event);
    printf(",\"cycle\":%d,\"handles\":%lu,\"threads\":%lu", cycle, handles, threads);
    end();
}

static int replay_original(const char *ip, int seconds) {
    pmx_platform_state state;
    char detail[PMX_MAX_MSG] = "", filter[128];
    const pmx_wd_api *api = pmx_wd_load(&state, detail, sizeof(detail));
    if (api == NULL) {
        return usage(detail);
    }
    snprintf(filter, sizeof(filter), "outbound and !loopback and tcp and ip.DstAddr == %s", ip);
    /* Above the backend (priority 100) to see the packet first, below it to send. */
    HANDLE in = api->open(filter, PMX_WD_LAYER_NETWORK, 200,
                          PMX_WD_FLAG_SNIFF | PMX_WD_FLAG_RECV_ONLY);
    HANDLE out = api->open("false", PMX_WD_LAYER_NETWORK, -100, 0);
    if (in == INVALID_HANDLE_VALUE || out == INVALID_HANDLE_VALUE) {
        return usage("the driver did not open");
    }
    begin("replaying");
    end();
    rest(0); /* somebody waits for that */
    static uint8_t packet[65536];
    uint64_t until = pmx_now_ms() + (uint64_t)seconds * 1000;
    unsigned sent = 0, failed = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    while (pmx_now_ms() < until) {
        pmx_wd_address a;
        UINT n = 0, size = sizeof(a);
        DWORD got = 0;
        ResetEvent(ov.hEvent);
        if (api->recv_ex(in, packet, sizeof(packet), &n, 0, &a, &size, &ov)) {
            got = n;
        } else {
            while (WaitForSingleObject(ov.hEvent, 50) == WAIT_TIMEOUT &&
                   pmx_now_ms() < until) {
            }
            if (!GetOverlappedResult(in, &ov, &got, FALSE)) {
                break;
            }
        }
        if (api->send_ex(out, packet, got, NULL, 0, &a, sizeof(a), NULL)) {
            sent++;
        } else {
            failed++;
        }
    }
    begin("replayed");
    printf(",\"sent\":%u,\"failed\":%u", sent, failed);
    end();
    api->close(in);
    api->close(out);
    return 0;
}

static void scramble_handles(size_t n) {
    HANDLE *h = (HANDLE *)calloc(n + 1, sizeof(*h));
    for (size_t i = 0; h != NULL && i < n; i++) h[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
    srand((unsigned)GetTickCount());
    for (size_t i = 0; h != NULL && i < n; i++) {
        const size_t j = i + (size_t)rand() % (n - i);
        HANDLE t = h[j];
        h[j] = h[i];
        CloseHandle(t);
    }
    free(h);
}

int main(int argc, char **argv) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32); /* as the program itself */
    setvbuf(stdout, NULL, _IOFBF, 1u << 18);
    InitializeCriticalSection(&g_out);
    pmx_log_init(NULL, PMX_LOG_DEBUG);
    pmx_log_set_sink(on_log, NULL);

    pmx_engine *e = pmx_engine_create();
    if (e == NULL) {
        return usage("no engine");
    }
    pmx_profile *pf = pmx_engine_profile(e);
    const char *stop_file = NULL, *replay = NULL;
    int reads = 0;
    bool timed = false;
    const char *breaking = NULL, *break_file = NULL, *again_file = NULL;
    int seconds = 60, cycles = 0;
    bool probe = false;
    const char *phase = "strict";

    pmx_profile_clear(pf);
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    pf->lockdown.block_until_verified = false;
    pf->default_rule.action = PMX_ACTION_DIRECT;
    pf->default_rule.target_kind = PMX_TARGET_NONE;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        bool ok = true;
        if (strcmp(a, "--probe") == 0) {
            probe = true;
            continue;
        } else if (strcmp(a, "--timing") == 0) {
            timed = true;
            continue;
        } else if (strcmp(a, "--verbose") == 0) {
            g_verbose = true;
            continue;
        } else if (strcmp(a, "--verify-first") == 0) {
            pf->lockdown.block_until_verified = true;
            continue;
        } else if (strcmp(a, "--block-dns") == 0) {
            pf->lockdown.block_dns_leak = true;
            continue;
        } else if (v == NULL) {
            return usage(a);
        } else if (strcmp(a, "--profile") == 0) {
            ok = pmx_engine_load_profile(e, v) == PMX_OK;
        } else if (strcmp(a, "--proxy") == 0) {
            ok = add_proxy(pf, v);
        } else if (strcmp(a, "--chain") == 0) {
            ok = add_chain(pf, v);
        } else if (strcmp(a, "--rule") == 0) {
            ok = add_rule(pf, v);
        } else if (strcmp(a, "--default") == 0) {
            ok = set_action(pf, &pf->default_rule, v);
        } else if (strcmp(a, "--lockdown") == 0) {
            pf->lockdown.mode = strcmp(v, "closed") == 0   ? PMX_LOCKDOWN_FAIL_CLOSED
                                : strcmp(v, "backup") == 0 ? PMX_LOCKDOWN_FAIL_BACKUP
                                : strcmp(v, "open") == 0   ? PMX_LOCKDOWN_FAIL_OPEN
                                                           : PMX_LOCKDOWN_OFF;
            pf->lockdown.health_interval_ms = 500;
        } else if (strcmp(a, "--check") == 0) {
            /* What the health watcher asks a proxy for. The default is a site on the
             * Internet, which the lab does not have. */
            const char *colon = strrchr(v, ':');
            ok = colon != NULL;
            if (ok) {
                pmx_check_opts *c = &pf->settings.check;
                pmx_strlcpy(c->probe_host, v, sizeof(c->probe_host));
                c->probe_host[colon - v] = '\0';
                c->probe_port = (pmx_port)atoi(colon + 1);
            }
        } else if (strcmp(a, "--vpn") == 0) {
            ok = add_vpn(pf, v);
        } else if (strcmp(a, "--phase") == 0) {
            phase = v;
        } else if (strcmp(a, "--break") == 0) {
            breaking = v;
        } else if (strcmp(a, "--scramble-handles") == 0) {
            scramble_handles((size_t)atoi(v));
        } else if (strcmp(a, "--slow-lookups") == 0) {
            g_slow_ms = atoi(v);
        } else if (strcmp(a, "--report-reads") == 0) {
            reads = atoi(v);
        } else if (strcmp(a, "--break-file") == 0) {
            break_file = v;
        } else if (strcmp(a, "--again-file") == 0) {
            again_file = v;
        } else if (strcmp(a, "--replay-original") == 0) {
            replay = v;
        } else if (strcmp(a, "--seconds") == 0) {
            seconds = atoi(v);
        } else if (strcmp(a, "--stop-file") == 0) {
            stop_file = v;
        } else if (strcmp(a, "--cycles") == 0) {
            cycles = atoi(v);
        } else {
            return usage(a);
        }
        if (!ok) {
            return usage(v);
        }
        i++;
    }

    if (replay != NULL) {
        pmx_engine_destroy(e);
        return replay_original(replay, seconds);
    }

    char detail[PMX_MAX_MSG] = "";
    pmx_platform_state state = pmx_backend_platform_probe(detail, sizeof(detail));
    static const char *const states[] = {"ready", "no-driver", "bad-driver", "other-driver",
                                         "not-admin", "unsupported"};
    begin("probe");
    put_string("state", states[state]);
    put_string("detail", detail);
    end();
    if (probe) {
        pmx_engine_destroy(e);
        return 0;
    }

    g_system = pmx_wd_windows;
    g_system.load = load_wrapped;
    if (timed) {
        g_system.owners = timed_owners;
        g_system.started = timed_started;
        g_system.program = timed_program;
        g_system.dns_servers = timed_dns;
        g_system.mark = timed_mark;
    }
    if (g_slow_ms > 0) {
        g_system.started = slow_started;
    }
    if (reads > 0) {
        g_system.report_reads = (size_t)reads;
    }
    pmx_backend *b = breaking != NULL || g_slow_ms > 0 || reads > 0 || timed
                         ? pmx_backend_windivert_create_on(&g_system)
                         : pmx_backend_platform_create();
    if (b != NULL && timed) {
        g_set_decide = b->set_decide_cb;
        g_set_flow = b->set_flow_cb;
        b->set_decide_cb = set_timed_decide;
        b->set_flow_cb = set_timed_flow;
    }
    if (b == NULL || pmx_engine_set_backend(e, b) != PMX_OK) {
        return usage("no backend");
    }
    pmx_engine_pump(e);

    int rc = 0;
    for (int c = 1; c <= cycles; c++) {
        if (c == 2) {
            count_resources("cycle", c); /* after the first, everything lazy exists */
        }
        pmx_status st = pmx_engine_start(e);
        if (st != PMX_OK) {
            begin("error");
            put_string("text", pmx_status_str(st));
            end();
            rc = 1;
            break;
        }
        for (int k = 0; k < 8; k++) {
            pmx_engine_pump(e);
            print_events(e);
            rest(25);
        }
        pmx_engine_stop(e);
        pmx_engine_pump(e);
        if (c == cycles) {
            count_resources("cycle", c);
        }
    }
    if (cycles == 0) {
        uint64_t t0 = pmx_now_ms();
        pmx_status st = pmx_engine_start(e);
        if (st != PMX_OK) {
            begin("error");
            put_string("text", pmx_status_str(st));
            end();
            pmx_engine_destroy(e);
            return 1;
        }
        begin("started");
        printf(",\"took\":%llu,\"pid\":%lu", (unsigned long long)(pmx_now_ms() - t0),
               GetCurrentProcessId());
        end();
        uint64_t until = pmx_now_ms() + (uint64_t)seconds * 1000, status_at = 0;
        bool marked = false, broken = false, lost = false;
        while (pmx_now_ms() < until && !file_exists(stop_file)) {
            pmx_engine_pump(e);
            print_events(e);
            if (breaking != NULL && !broken && file_exists(break_file)) {
                broken = true;
                begin("broken");
                put_string("how", breaking);
                end();
                if (!break_it(breaking)) {
                    return usage("it could not be broken");
                }
            }
            pmx_engine_status now;
            pmx_engine_get_status(e, &now);
            if (now.backend_lost && !lost) {
                lost = true;
                print_status(e, "lost");
            }
            if (lost && file_exists(again_file)) {
                again_file = NULL;
                st = pmx_engine_start(e);
                lost = st != PMX_OK;
                print_status(e, lost ? "not-again" : "again");
            }
            if (pf->lockdown.mode != PMX_LOCKDOWN_OFF && pmx_now_ms() >= status_at) {
                pmx_engine_status s;
                pmx_engine_get_status(e, &s);
                if (s.lockdown_blocking && !marked) {
                    marked = true;
                    mark(phase);
                }
                print_status(e, "status");
                status_at = pmx_now_ms() + 250;
            }
            rest(10);
        }
        if (marked) {
            mark("open");
        }
        const bool asked = file_exists(stop_file);
        t0 = pmx_now_ms();
        pmx_engine_stop(e);
        uint64_t took = pmx_now_ms() - t0;
        pmx_engine_pump(e);
        print_events(e);
        begin("stopped");
        printf(",\"took\":%llu", (unsigned long long)took);
        put_string("by", asked ? "file" : "time");
        end();
        print_status(e, "totals");
        if (timed) {
            say_timing();
        }
    }
    pmx_engine_destroy(e);
    pmx_log_set_sink(NULL, NULL);
    pmx_log_shutdown();
    return rc;
}

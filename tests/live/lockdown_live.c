/*
 * lockdown_live.c: drives the real kill switch in the lab and says PASS or FAIL.
 *
 * NEVER RUN THIS ON A MACHINE YOU NEED ONLINE. It installs WFP filters that cut
 * the network. It is meant for the lab described in tests/live/README.md, and
 * lockdown.ps1 runs it there.
 *
 *   scenarios             the packet filter scenarios (about 40 s)
 *   hold <s> [option...]  engage, print ENGAGED, keep it for <s> seconds
 *                         options: v6 (allow IPv6), dns (block DNS),
 *                         name (allow the proxies by name), mark:<phase>
 *                         (which list of wirecheck.py applies; default strict),
 *                         until:<file> (stop early when that file appears)
 *   refuse                try to engage, print the outcome (run unelevated)
 *   failover <s> <mode>   run an engine on proxies A and B for <s> seconds and
 *                         print every state change and where a new flow goes;
 *                         mode: backup, closed, open, or alone (fail open with
 *                         proxy A only)
 *   moved on|off          a proxy given by name gets another address in the hosts
 *                         file while the switch is on (or, as the control, off)
 *   hosts                 DNS blocked, proxy name only in the hosts file
 *   vpn                   an enabled VPN profile opens its server and nothing else
 *   locked                another program holds the Windows filter engine
 *   removed               somebody deletes one filter, all of them, and keeps the lock
 *   ask <name>            ProxiMight's own DNS question
 *
 * The attempts that must fail are made by lockdown_probe.exe beside this file.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winsafer.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <icmpapi.h>

#include "proximight/pmx.h"
#include "proximight/pmx_dnsclient.h"
#include "proximight/pmx_hostwatch.h"
#include "proximight/pmx_posture.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROXY_A "10.77.0.2"
#define PROXY_B "10.77.0.3"
#define DEST "203.0.113.10"
#define DEST2 "203.0.113.20"
#define DEST6 "2001:db8:113::10"
#define RESOLVER "10.77.0.1"

static int g_fail, g_checks;
static ULONGLONG g_start;

static void result(int ok, const char *name, const char *fmt, ...) {
    va_list ap;
    printf("%s %5.1f  %-46s ", ok ? "PASS" : "FAIL",
           (double)(GetTickCount64() - g_start) / 1000.0, name);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
    g_checks++;
    if (!ok) {
        g_fail++;
    }
}

/* The last line of a run that got to its end, and its exit code. */
static int finish(void) {
    printf("DONE %d checks, %d failed\n", g_checks, g_fail);
    return g_fail;
}

/* ---- running the probe -------------------------------------------------- */

typedef struct probe {
    PROCESS_INFORMATION pi;
    HANDLE out;
    char text[4096];
    size_t len;
    int code;
} probe;

static void probe_path(char *out, size_t cap) {
    GetModuleFileNameA(NULL, out, (DWORD)cap);
    char *slash = strrchr(out, '\\');
    snprintf(slash + 1, cap - (size_t)(slash + 1 - out), "lockdown_probe.exe");
}

/* The token of an ordinary user, made from ours. */
static HANDLE plain_token(void) {
    SAFER_LEVEL_HANDLE level = NULL;
    HANDLE token = NULL;
    if (SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER,
                         SAFER_LEVEL_OPEN, &level, NULL)) {
        SaferComputeTokenFromLevel(level, NULL, &token, 0, NULL);
        SaferCloseLevel(level);
    }
    return token;
}

static void run_program(probe *p, char *cmd, HANDLE token) {
    memset(p, 0, sizeof(*p));
    SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
    HANDLE wr = NULL;
    CreatePipe(&p->out, &wr, &sa, 1 << 16);
    SetHandleInformation(p->out, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
    const BOOL ok =
        token != NULL
            ? CreateProcessAsUserA(token, NULL, cmd, NULL, NULL, TRUE,
                                   CREATE_NO_WINDOW, NULL, NULL, &si, &p->pi)
            : CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL,
                             NULL, &si, &p->pi);
    if (!ok) {
        printf("cannot start %s (%lu)\n", cmd, GetLastError());
        exit(99);
    }
    CloseHandle(wr);
}

static void probe_start(probe *p, const char *fmt, ...) {
    char exe[MAX_PATH], args[512], cmd[1024];
    va_list ap;
    probe_path(exe, sizeof(exe));
    va_start(ap, fmt);
    vsnprintf(args, sizeof(args), fmt, ap);
    va_end(ap);
    snprintf(cmd, sizeof(cmd), "\"%s\" %s", exe, args);
    run_program(p, cmd, NULL);
}

/* Waits for the end; keeps the whole output in p->text. */
static int probe_finish(probe *p) {
    DWORD n;
    while (p->len + 1 < sizeof(p->text) &&
           ReadFile(p->out, p->text + p->len, (DWORD)(sizeof(p->text) - 1 - p->len),
                    &n, NULL) && n > 0) {
        p->len += n;
    }
    p->text[p->len] = '\0';
    DWORD code = 1;
    WaitForSingleObject(p->pi.hProcess, INFINITE);
    GetExitCodeProcess(p->pi.hProcess, &code);
    CloseHandle(p->pi.hProcess);
    CloseHandle(p->pi.hThread);
    CloseHandle(p->out);
    p->code = (int)code;
    return p->code == 0;
}

/* The same, for the first line only. */
static int probe_wait(probe *p) {
    const int ok = probe_finish(p);
    p->text[strcspn(p->text, "\r\n")] = '\0';
    return ok;
}

static void probe_kill(probe *p) {
    TerminateProcess(p->pi.hProcess, 1);
    probe_wait(p);
}

/* The time stamps a stream has printed so far; returns the last one. */
static ULONGLONG stream_last(probe *p, int *lines) {
    static char all[1 << 16];
    DWORD avail = 0, n = 0;
    ULONGLONG last = 0;
    *lines = 0;
    PeekNamedPipe(p->out, all, sizeof(all) - 1, &n, &avail, NULL);
    all[n] = '\0';
    for (char *c = all; *c != '\0';) {
        last = _strtoui64(c, NULL, 10);
        (*lines)++;
        c += strcspn(c, "\n");
        c += *c == '\n';
    }
    return last;
}

/* Several attempts at once, so that the ones that time out overlap. */
typedef struct attempt {
    const char *name;
    const char *args;
    probe p;
} attempt;

static void run_all(attempt *a, size_t n, int want, const char *prefix) {
    for (size_t i = 0; i < n; i++) {
        probe_start(&a[i].p, "%s", a[i].args);
    }
    for (size_t i = 0; i < n; i++) {
        char name[96];
        const int got = probe_wait(&a[i].p);
        snprintf(name, sizeof(name), "%s: %s", prefix, a[i].name);
        result(got == want, name, "[%s] %s", a[i].args, a[i].p.text);
    }
}

/* ---- the kill switch ---------------------------------------------------- */

static void to_stdout(void *user, pmx_log_level level, uint64_t ts,
                      const char *line) {
    (void)user;
    (void)level;
    (void)ts;
    printf("      %s\n", line);
    fflush(stdout);
}

typedef struct rig {
    pmx_firewall *fw;
    pmx_lockdown *ld;
    pmx_lockdown_policy pol;
} rig;

/* The longest any call has kept the caller, which is the GUI thread in the app. */
static double g_slowest;

static double ms_since(LARGE_INTEGER from) {
    LARGE_INTEGER now, f;
    QueryPerformanceCounter(&now);
    QueryPerformanceFrequency(&f);
    return 1000.0 * (double)(now.QuadPart - from.QuadPart) / (double)f.QuadPart;
}

static void poll_timed(rig *r) {
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    pmx_lockdown_poll(r->ld);
    const double took = ms_since(t);
    g_slowest = took > g_slowest ? took : g_slowest;
}

/* Until the firewall's own thread has carried out what it was told. */
static bool settle(rig *r, int ms) {
    const ULONGLONG end = GetTickCount64() + (ULONGLONG)ms;
    while (r->fw->busy(r->fw, 1, NULL) && GetTickCount64() < end) {
        poll_timed(r);
    }
    poll_timed(r);
    return !r->fw->busy(r->fw, 0, NULL);
}

static void allow(rig *r, const char *const *hosts, const pmx_port *ports,
                  size_t n) {
    pmx_fw_endpoint eps[8];
    memset(eps, 0, sizeof(eps));
    for (size_t i = 0; i < n; i++) {
        pmx_strlcpy(eps[i].host, hosts[i], sizeof(eps[i].host));
        eps[i].port = ports[i];
    }
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    pmx_lockdown_set_allowlist(r->ld, eps, n);
    const double took = ms_since(t);
    g_slowest = took > g_slowest ? took : g_slowest;
}

static void set_policy(rig *r) {
    pmx_lockdown_set_policy(r->ld, &r->pol);
    settle(r, 5000);
}

static int rig_open(rig *r) {
    pmx_lockdown_policy_defaults(&r->pol);
    r->fw = pmx_firewall_platform_create();
    if (r->fw == NULL || strcmp(r->fw->name, "wfp") != 0) {
        printf("this build has no WFP firewall\n");
        return 0;
    }
    r->ld = pmx_lockdown_create(&r->pol, r->fw);
    return r->ld != NULL;
}

static void rig_close(rig *r) {
    pmx_lockdown_destroy(r->ld);
    r->fw->destroy(r->fw);
}

static const char *state(const rig *r) {
    return pmx_lockdown_state_str(pmx_lockdown_get_state(r->ld));
}

static void pump(rig *r, int ms) {
    const ULONGLONG end = GetTickCount64() + (ULONGLONG)ms;
    do {
        poll_timed(r);
        Sleep(10);
    } while (GetTickCount64() < end);
}

/* Fetch http://dst/ through the relay, the way a redirected program does: say
 * where a source port is headed, then connect from it. */
static pmx_status via_proxy(const pmx_proxy *p, const char *dst, char *out,
                            size_t cap) {
    static pmx_relay *relay;
    static pmx_port src = 21000;
    pmx_socket s = PMX_INVALID_SOCKET;
    out[0] = '\0';
    if (relay == NULL && pmx_relay_start(&relay, 0) != PMX_OK) {
        return PMX_ERR_STATE;
    }
    src = src >= 41000 ? 21000 : (pmx_port)(src + 1);
    pmx_status st = pmx_relay_register(relay, src, dst, 80, p, 1);
    if (st == PMX_OK) {
        st = pmx_tcp_connect_from("127.0.0.1", pmx_relay_port(relay), src, 1000, &s);
    }
    if (st != PMX_OK) {
        return st;
    }
    static const char req[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    char buf[1024];
    size_t got = 0, n = 0;
    pmx_send_all(s, req, sizeof(req) - 1);
    while (got + 1 < sizeof(buf) &&
           pmx_recv_some(s, buf + got, sizeof(buf) - 1 - got, &n, 3000) == PMX_OK &&
           n > 0) {
        got += n;
    }
    buf[got] = '\0';
    pmx_socket_close(s);
    const char *b = strstr(buf, "{\"seen_from\"");
    if (b == NULL) {
        return PMX_ERR_NET;
    }
    snprintf(out, cap, "%.*s", (int)strcspn(b, ","), b);
    return PMX_OK;
}

static void make_proxy(pmx_proxy *p, const char *host) {
    memset(p, 0, sizeof(*p));
    p->type = PMX_PROXY_SOCKS5;
    pmx_strlcpy(p->host, host, sizeof(p->host));
    p->port = 1080;
    p->enabled = true;
}

static int own_ping(const char *ip);

/* Tell wirecheck.py which rules apply from here on. Goes to the proxy's own port,
 * which is always open. The ping after it is there so that no phase is empty: an
 * empty one could as well be a capture that saw nothing. */
static void mark(const char *phase) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to;
    char text[64];
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons(1080);
    inet_pton(AF_INET, PROXY_A, &to.sin_addr);
    const int n = snprintf(text, sizeof(text), "PMXPHASE %s", phase);
    sendto(s, text, n, 0, (struct sockaddr *)&to, sizeof(to));
    closesocket(s);
    if (strcmp(phase, "open") != 0 && strcmp(phase, "engaging") != 0) {
        own_ping(PROXY_A);
    }
}

static int own_ping(const char *ip) {
    char data[8] = "pmx", reply[256];
    struct in_addr a;
    inet_pton(AF_INET, ip, &a);
    HANDLE h = IcmpCreateFile();
    DWORD n = IcmpSendEcho(h, a.s_addr, data, sizeof(data), NULL, reply,
                           sizeof(reply), 1000);
    IcmpCloseHandle(h);
    return n > 0 && ((ICMP_ECHO_REPLY *)reply)->Status == IP_SUCCESS;
}

static void flush_dns(void) {
    typedef BOOL(WINAPI * flush_fn)(void);
    HMODULE m = LoadLibraryW(L"dnsapi.dll");
    flush_fn f = m ? (flush_fn)(void *)GetProcAddress(m, "DnsFlushResolverCache")
                   : NULL;
    if (f != NULL) {
        f();
    }
}

static void flush_neighbours(void) {
    FlushIpNetTable2(AF_INET6, 0);
}

/* What another administrator could do: delete `most` of our filters from a session
 * of his own, only those whose name ends in `suffix`. With most == 0 it only counts
 * them. */
static int touch_with(HANDLE e, const wchar_t *suffix, int most) {
    HANDLE h = NULL;
    FWPM_FILTER0 **f = NULL;
    UINT32 n = 0;
    int c = 0;
    FwpmFilterCreateEnumHandle0(e, NULL, &h);
    FwpmFilterEnum0(e, h, 100000, &f, &n);
    for (UINT32 i = 0; i < n && (most == 0 || c < most); i++) {
        const wchar_t *name = f[i]->displayData.name;
        const size_t len = name != NULL ? wcslen(name) : 0;
        if (len >= wcslen(suffix) && wcsncmp(name, L"ProxiMight lockdown", 19) == 0 &&
            wcscmp(name + len - wcslen(suffix), suffix) == 0 &&
            (most == 0 || FwpmFilterDeleteById0(e, f[i]->filterId) == 0)) {
            c++;
        }
    }
    FwpmFreeMemory0((void **)&f);
    FwpmFilterDestroyEnumHandle0(e, h);
    return c;
}

/* Several go in one transaction, so that no half of them is there for a moment. */
static int touch_filters(const wchar_t *suffix, int most) {
    HANDLE e = NULL;
    int c = 0;
    if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e) != 0) {
        return -1;
    }
    if (most <= 1) {
        c = touch_with(e, suffix, most);
    } else if (FwpmTransactionBegin0(e, 0) == 0) {
        c = touch_with(e, suffix, most);
        if (FwpmTransactionCommit0(e) != 0) {
            FwpmTransactionAbort0(e);
            c = -1;
        }
    }
    FwpmEngineClose0(e);
    return c;
}

/* A packet that takes an unusual road. It carries its road's name as a tag, and only
 * the capture can tell whether it left: once with the switch off, never with it on. */
static void raw_road(const char *how) {
    probe p;
    probe_start(&p, "raw %s PMXTAG-%s", how, how);
    probe_wait(&p);
    printf("      %s: %s\n", how, p.text);
}

static void raw_roads(bool open) {
    static const char *const kV4[] = {"udp",    "udpvia", "6in4",  "6in4via",
                                      "teredo", "route",  "mapped"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(kV4); i++) {
        raw_road(kV4[i]);
    }
    if (open) { /* with the switch on they come later, when IPv6 is allowed */
        raw_road("dstopt");
        raw_road("routing");
    }
}

/* A process of its own takes the lock. Taking it here and then touching the kill
 * switch from the same thread is a deadlock inside Windows. */
static int hold_lock(HANDLE e, int ms) {
    HANDLE told = OpenEventA(EVENT_MODIFY_STATE, FALSE, "Local\\pmx-lock-taken");
    SetEvent(told);
    Sleep((DWORD)ms);
    FwpmTransactionAbort0(e);
    return 0; /* Windows closes the sessions */
}

static int take_lock(int ms) {
    HANDLE e = NULL;
    if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e) != 0 ||
        FwpmTransactionBegin0(e, 0) != 0) {
        return 1;
    }
    return hold_lock(e, ms);
}

static DWORD WINAPI next_in_line(void *arg) {
    return FwpmTransactionBegin0(*(HANDLE *)arg, 0);
}

/* Deletes all our filters and has the lock again before they can be put back: a second
 * session waits for it while the first one still deletes. It gives up after some
 * tries, or it would go on deleting when the test is long over. */
static int wreck(int ms) {
    for (int i = 0; i < 20; i++) {
        HANDLE first = NULL, second = NULL;
        DWORD rc = 1;
        if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &first) != 0 ||
            FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &second) != 0 ||
            FwpmTransactionBegin0(first, 0) != 0) {
            return 1;
        }
        touch_with(first, L"", 1 << 20);
        HANDLE t = CreateThread(NULL, 0, next_in_line, &second, 0, NULL);
        Sleep(50);
        FwpmTransactionCommit0(first);
        WaitForSingleObject(t, INFINITE);
        GetExitCodeThread(t, &rc);
        CloseHandle(t);
        /* `first` stays open until the lock is free: closing waits for it, and it is
         * this very thread that has it. */
        if (rc == 0 && touch_with(second, L"", 0) == 0) {
            return hold_lock(second, ms);
        }
        if (rc == 0) {
            FwpmTransactionAbort0(second);
        }
        FwpmEngineClose0(second);
        FwpmEngineClose0(first);
    }
    return 2;
}

static HANDLE other_program(const char *what, int ms) {
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    HANDLE told = CreateEventA(NULL, FALSE, FALSE, "Local\\pmx-lock-taken");
    memset(&pi, 0, sizeof(pi));
    GetModuleFileNameA(NULL, self, sizeof(self));
    snprintf(cmd, sizeof(cmd), "\"%s\" %s %d", self, what, ms);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL,
                        &si, &pi) ||
        WaitForSingleObject(told, 5000) != WAIT_OBJECT_0) {
        printf("the lock could not be taken\n");
        TerminateProcess(pi.hProcess, 1); /* it must not outlive this */
        exit(98);
    }
    CloseHandle(told);
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

/* When Windows took a filter out, and when it put the next one in, as it says itself.
 * Counting filters to find out takes longer than the repair. */
typedef struct filter_clock {
    SRWLOCK lock;
    LARGE_INTEGER out, in;
} filter_clock;

static void CALLBACK on_change(void *context, const FWPM_FILTER_CHANGE0 *c) {
    filter_clock *k = (filter_clock *)context;
    AcquireSRWLockExclusive(&k->lock);
    if (c->changeType == FWPM_CHANGE_DELETE && k->out.QuadPart == 0) {
        QueryPerformanceCounter(&k->out);
    } else if (c->changeType == FWPM_CHANGE_ADD && k->out.QuadPart != 0 &&
               k->in.QuadPart == 0) {
        QueryPerformanceCounter(&k->in);
    }
    ReleaseSRWLockExclusive(&k->lock);
}

/* Windows reports a removed filter, so it is back long before the regular look, once a
 * second, would find it. The rounds start at different moments between two looks. */
static void notified(rig *r) {
    static filter_clock k;
    HANDLE e = NULL, h = NULL;
    FWPM_FILTER_SUBSCRIPTION0 sub;
    LARGE_INTEGER f;
    memset(&sub, 0, sizeof(sub));
    sub.flags = FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_ADD | FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE;
    if (FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, NULL, &e) != 0 ||
        FwpmFilterSubscribeChanges0(e, &sub, on_change, &k, &h) != 0) {
        result(0, "a removed filter is reported, not searched for", "no subscription");
        return;
    }
    QueryPerformanceFrequency(&f);
    double longest = 0;
    int rounds = 0;
    for (int i = 0; i < 10; i++) {
        pump(r, 100 + (i * 370) % 1000);
        const int before = touch_filters(L"", 0);
        AcquireSRWLockExclusive(&k.lock);
        k.out.QuadPart = k.in.QuadPart = 0;
        ReleaseSRWLockExclusive(&k.lock);
        const int hit = touch_filters(L"other ports of an allowed address", 1);
        double took = -1;
        for (int n = 0; n < 500 && took < 0; n++) {
            Sleep(5);
            AcquireSRWLockShared(&k.lock);
            if (k.in.QuadPart != 0) {
                took = 1000.0 * (double)(k.in.QuadPart - k.out.QuadPart) / (double)f.QuadPart;
            }
            ReleaseSRWLockShared(&k.lock);
        }
        /* The missing one is back; the complete set, without doubles, follows. */
        int now = -1;
        for (int n = 0; n < 40 && (now = touch_filters(L"", 0)) != before; n++) {
            pump(r, 50);
        }
        rounds += hit == 1 && took >= 0 && now == before;
        printf("      round %d: %.1f ms\n", i, took);
        longest = took > longest ? took : longest;
    }
    FwpmFilterUnsubscribeChanges0(e, h);
    FwpmEngineClose0(e);
    result(rounds == 10 && longest < 50, "a removed filter is reported, not searched for",
           "%d of 10 times complete again, after %.1f ms at most", rounds, longest);
}

typedef struct gap {
    int sent, answered;
    double from, to; /* first and last one that got out, ms */
} gap;

static DWORD WINAPI remove_all(void *arg) {
    Sleep(200);
    *(int *)arg = touch_filters(L"", 1 << 20);
    return 0;
}

/* Two datagrams every millisecond to an echo server for `ms`, each with its number: an
 * answer means that it left. The packet filters alone stand in its way. */
static gap flood(rig *r, int ms) {
    enum { MOST = 8192 };
    static double at[MOST];
    static bool back[MOST];
    gap g = {0, 0, -1, -1};
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    u_long nb = 1;
    struct sockaddr_in to;
    LARGE_INTEGER t;
    memset(back, 0, sizeof(back));
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons(7007);
    inet_pton(AF_INET, DEST, &to.sin_addr);
    ioctlsocket(s, FIONBIO, &nb);
    QueryPerformanceCounter(&t);
    while (ms_since(t) < ms + 300) {
        const double now = ms_since(t);
        if (now < ms && g.sent < MOST && now >= g.sent * 0.5) {
            char text[64];
            const int n = snprintf(text, sizeof(text), "PMXGAP %d ", g.sent);
            at[g.sent] = now;
            sendto(s, text, n, 0, (struct sockaddr *)&to, sizeof(to));
            if (++g.sent % 20 == 0) {
                poll_timed(r);
            }
        }
        char buf[512];
        const int got = recv(s, buf, sizeof(buf) - 1, 0);
        if (got > 0) {
            buf[got] = '\0';
            const char *p = strstr(buf, "PMXGAP ");
            const int k = p != NULL ? atoi(p + 7) : -1;
            if (k >= 0 && k < g.sent && !back[k]) {
                back[k] = true;
                g.answered++;
            }
        }
    }
    closesocket(s);
    for (int i = 0; i < g.sent; i++) {
        if (back[i]) {
            g.from = g.from < 0 ? at[i] : g.from;
            g.to = at[i];
        }
    }
    return g;
}

/* Connections that were made in a gap, and stay open. */
typedef struct crowd {
    SOCKET in[64];
    int count;
} crowd;

/* Tries a new connection every half millisecond and keeps those that got through. */
static void crowd_gather(crowd *c, rig *r, int ms) {
    enum { AT_ONCE = 400 };
    static SOCKET s[AT_ONCE];
    static double since[AT_ONCE];
    struct sockaddr_in to;
    LARGE_INTEGER t;
    int tries = 0;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons(80);
    inet_pton(AF_INET, DEST, &to.sin_addr);
    for (int i = 0; i < AT_ONCE; i++) {
        s[i] = INVALID_SOCKET;
    }
    QueryPerformanceCounter(&t);
    while (ms_since(t) < ms) {
        const double now = ms_since(t);
        if (now >= tries * 0.5) {
            const int i = tries++ % AT_ONCE;
            u_long nb = 1;
            if (s[i] != INVALID_SOCKET) {
                closesocket(s[i]);
            }
            s[i] = socket(AF_INET, SOCK_STREAM, 0);
            since[i] = now;
            ioctlsocket(s[i], FIONBIO, &nb);
            connect(s[i], (struct sockaddr *)&to, sizeof(to));
        }
        if (tries % 40 == 0) {
            poll_timed(r);
        }
        for (int i = 0; i < AT_ONCE; i++) {
            WSAPOLLFD p = {s[i], POLLOUT, 0};
            if (s[i] != INVALID_SOCKET && ms_since(t) - since[i] < 30 &&
                WSAPoll(&p, 1, 0) == 1 && (p.revents & POLLOUT) &&
                !(p.revents & (POLLERR | POLLHUP)) && c->count < 64) {
                c->in[c->count++] = s[i];
                s[i] = INVALID_SOCKET;
            }
        }
    }
    for (int i = 0; i < AT_ONCE; i++) {
        if (s[i] != INVALID_SOCKET) {
            closesocket(s[i]);
        }
    }
}

/* Every one of them asks the web server for something, all the time. The tag in it tells
 * wirecheck.py whether that left. Returns how many got an answer. */
static int crowd_push(const crowd *c, rig *r, int ms) {
    static bool answered[64];
    static const char ask_for[] = "GET /PMXTAG-gap HTTP/1.1\r\nHost: x\r\n\r\n";
    LARGE_INTEGER t;
    int n = 0;
    memset(answered, 0, sizeof(answered));
    QueryPerformanceCounter(&t);
    while (ms_since(t) < ms) {
        for (int i = 0; i < c->count; i++) {
            char buf[512];
            send(c->in[i], ask_for, (int)sizeof(ask_for) - 1, 0);
            if (recv(c->in[i], buf, sizeof(buf), 0) > 0 && !answered[i]) {
                answered[i] = true;
                n++;
            }
        }
        poll_timed(r);
        Sleep(20);
    }
    return n;
}

/* The worst an administrator can do short of ending us: every filter goes, the blocking
 * ones too. How long is the network open, and does the state say so? */
static int removed(void) {
    static const char *const kBoth[] = {PROXY_A, PROXY_B};
    static const pmx_port kPorts[] = {1080, 1080};
    rig r;
    probe p;
    if (!rig_open(&r)) {
        return 1;
    }
    gap g = flood(&r, 500);
    result(g.answered > g.sent * 9 / 10, "flood, switch off", "%d of %d datagrams came back",
           g.answered, g.sent);

    allow(&r, kBoth, kPorts, 2);
    mark("engaging");
    pmx_lockdown_arm(r.ld);
    mark("strict");
    g = flood(&r, 500);
    result(g.answered == 0, "flood, switch on", "%d of %d datagrams came back", g.answered,
           g.sent);
    notified(&r);

    mark("engaging");
    int worst = 0, all = 0, hit = 0;
    double width = 0;
    double widths = 0;
    for (int i = 0; i < 20; i++) {
        int gone = 0;
        HANDLE h = CreateThread(NULL, 0, remove_all, &gone, 0, NULL);
        g = flood(&r, 450);
        WaitForSingleObject(h, INFINITE);
        CloseHandle(h);
        settle(&r, 2000);
        hit += gone >= PMX_BASE_RULES;
        all += g.answered;
        worst = g.answered > worst ? g.answered : worst;
        width = g.answered > 0 && g.to - g.from > width ? g.to - g.from : width;
        widths += g.answered > 0 ? g.to - g.from : 0;
        printf("      round %d: %d filters removed, %d of %d datagrams got out, "
               "within %.1f ms\n", i, gone, g.answered, g.sent,
               g.answered > 0 ? g.to - g.from : 0.0);
    }
    mark("strict");
    pump(&r, 1200);
    /* None at all would mean that the echo server is away, not that we are this good. */
    result(hit == 20 && all > 0 && width < 50, "all filters removed: open only for a moment",
           "20 times, open for %.1f ms on average and %.1f ms at most, %d datagrams in the "
           "worst round, %d in all, state \"%s\"", widths / 20, width, worst, all, state(&r));

    /* A connection that was made in the gap must not live on: the packet filters judge
     * every packet, whoever let the connection in. The capture has the last word: no
     * tagged request while blocked, and some of them once the switch is off, or these
     * connections were dead anyway. */
    static crowd made;
    mark("engaging");
    for (int i = 0; i < 20; i++) {
        int gone = 0;
        HANDLE h = CreateThread(NULL, 0, remove_all, &gone, 0, NULL);
        crowd_gather(&made, &r, 350);
        WaitForSingleObject(h, INFINITE);
        CloseHandle(h);
        settle(&r, 2000);
    }
    mark("strict");
    const int spoke = crowd_push(&made, &r, 2500);
    result(made.count > 0 && spoke == 0, "connections made in the gap are cut off after it",
           "%d were made in 20 gaps, %d of them got an answer", made.count, spoke);
    mark("open");
    pmx_lockdown_disarm(r.ld);
    settle(&r, 5000);
    const int alive = crowd_push(&made, &r, 8000);
    printf("      switch off: %d of %d get an answer now\n", alive, made.count);
    for (int i = 0; i < made.count; i++) {
        closesocket(made.in[i]);
    }
    mark("engaging");
    pmx_lockdown_arm(r.ld);
    settle(&r, 5000);

    /* And whoever removed them keeps us from putting them back. */
    mark("engaging");
    HANDLE child = other_program("wreck", 6000);
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    poll_timed(&r);
    double claimed = 0;
    int open = 0;
    g_slowest = 0;
    while (WaitForSingleObject(child, 0) == WAIT_TIMEOUT) {
        poll_timed(&r);
        if (pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld)) &&
            !pmx_lockdown_unchecked(r.ld)) {
            claimed = ms_since(t);
        }
        if (!open) {
            probe_start(&p, "tcp " DEST " 80 1500");
            open = probe_wait(&p);
        }
        Sleep(1);
    }
    const char *const said = pmx_lockdown_unchecked(r.ld)
                                 ? "cannot be checked"
                                 : pmx_lockdown_state_str(pmx_lockdown_get_state(r.ld));
    CloseHandle(child);
    QueryPerformanceCounter(&t);
    while (touch_filters(L"", 0) < PMX_BASE_RULES && ms_since(t) < 5000) {
        poll_timed(&r);
    }
    const double again = ms_since(t);
    mark("strict");
    probe_start(&p, "tcp " DEST " 80 700");
    const int still = probe_wait(&p);
    pump(&r, 1500);
    result(open && claimed < 4500 && !still && again < 1000 && g_slowest < 50 &&
               !pmx_lockdown_unchecked(r.ld) &&
               pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld)),
           "all removed and the lock kept for 6 s: the doubt is told",
           "the network was open; \"%s\" after %.0f ms; filters back within %.0f ms of "
           "the release, slowest call %.1f ms", said, claimed, again, g_slowest);
    mark("open");
    rig_close(&r);
    return finish();
}

/* ---- scenarios ---------------------------------------------------------- */

static int scenarios(void) {
    static const char *const kNamed[] = {PROXY_A, "proxy-b.lab.test"};
    static const char *const kV6[] = {PROXY_A, DEST6};
    static const pmx_port kPorts[] = {1080, 1080};
    static const pmx_port kV6Ports[] = {1080, 80};
    char text[256];
    pmx_proxy a, b;
    make_proxy(&a, PROXY_A);
    make_proxy(&b, "proxy-b.lab.test");
    b.use_auth = true;
    pmx_strlcpy(b.username, "labuser", sizeof(b.username));
    pmx_strlcpy(b.password, "labpass", sizeof(b.password));

    probe listener;
    probe_start(&listener, "listen 7999");

    /* The same list before, during and after. */
    attempt out[] = {
        {"TCP", "tcp " DEST " 80 1500", {0}},
        {"TCP, other host and port", "tcp " DEST2 " 8080 1500", {0}},
        {"UDP", "udp " DEST " 7007 1500", {0}},
        {"ICMP", "ping " DEST " 1500", {0}},
        {"TCP over IPv6", "tcp " DEST6 " 80 1500", {0}},
        {"ICMP over IPv6", "ping " DEST6 " 1500", {0}},
        {"another port of an allowed proxy", "tcp " PROXY_A " 8080 1500", {0}},
        {"the same through an IPv6 socket", "tcp ::ffff:" PROXY_A " 8080 1500", {0}},
        {"IPv4 through an IPv6 socket", "tcp ::ffff:" DEST " 80 1500", {0}},
        {"neighbour on the link over IPv6", "ping fd77::1 1500", {0}},
        {"DNS server that is not the system's", "dnsto " DEST2 " beta.lab.test 1000", {0}},
        {"multicast (LLMNR)", "udp 224.0.0.252 5355 1000", {0}},
        {"broadcast", "udp 255.255.255.255 7008 1000", {0}},
        {"subnet broadcast", "udp 10.77.0.255 7008 1000", {0}},
        {"another port of the DNS server", "udp " RESOLVER " 7007 1000", {0}},
    };
    run_all(out, PMX_ARRAY_LEN(out), 1, "before");
    raw_roads(true);

    probe tcp_stream, tcp6_stream, udp_stream, side_stream;
    probe_start(&tcp_stream, "stream " DEST " 80 60");
    probe_start(&tcp6_stream, "stream " DEST6 " 80 60");
    probe_start(&side_stream, "stream " DEST " 8080 60");
    probe_start(&udp_stream, "udpstream " DEST2 " 7007 60");
    Sleep(2500);

    rig r;
    if (!rig_open(&r)) {
        return 1;
    }
    allow(&r, kNamed, kPorts, 2);
    mark("engaging");
    const ULONGLONG t0 = GetTickCount64();
    pmx_status st = pmx_lockdown_arm(r.ld);
    const ULONGLONG t1 = GetTickCount64();
    mark("strict");
    result(st == PMX_OK && r.fw->is_engaged(r.fw), "engage",
           "%s in %llu ms, state \"%s\"", pmx_status_str(st), t1 - t0, state(&r));
    pump(&r, 1500);
    pmx_lockdown_on_health(r.ld, true, NULL);
    pmx_lockdown_on_health(r.ld, true, NULL);
    result(pmx_lockdown_get_state(r.ld) == PMX_LD_ARMED_HEALTHY, "armed",
           "\"%s\", slowest call %.1f ms", state(&r), g_slowest);

    run_all(out, PMX_ARRAY_LEN(out), 0, "blocked");
    raw_roads(false);

    int lines = 0;
    ULONGLONG last = stream_last(&tcp_stream, &lines);
    result(lines > 0 && last < t1 + 2000, "open TCP connection goes silent",
           "%d lines, last one %lld ms after engaging", lines,
           (long long)(last - t1));
    last = stream_last(&tcp6_stream, &lines);
    result(lines > 0 && last < t1 + 2000, "open IPv6 connection goes silent",
           "%d lines, last one %lld ms after engaging", lines,
           (long long)(last - t1));
    last = stream_last(&udp_stream, &lines);
    result(lines > 0 && last < t1 + 100, "open UDP exchange goes silent",
           "%d replies, last one %lld ms after engaging", lines,
           (long long)(last - t1));

    st = via_proxy(&a, DEST, text, sizeof(text));
    result(st == PMX_OK && strstr(text, PROXY_A) != NULL, "allowed: proxy by address",
           "%s %s", pmx_status_str(st), text);
    st = via_proxy(&b, DEST, text, sizeof(text));
    result(st == PMX_OK && strstr(text, PROXY_B) != NULL, "allowed: proxy by name",
           "%s %s", pmx_status_str(st), text);
    result(own_ping(PROXY_A), "allowed: ping of the proxy", PROXY_A);
    attempt good[] = {
        {"another program reaches the proxy port", "tcp " PROXY_A " 1080 1500", {0}},
        {"loopback", "tcp 127.0.0.1 7999 1500", {0}},
        {"loopback over IPv6", "tcp ::1 7999 1500", {0}},
        {"this machine's own address", "tcp 10.77.0.51 7999 1500", {0}},
        {"this machine's own IPv6 address", "tcp fd77::51 7999 1500", {0}},
    };
    run_all(good, PMX_ARRAY_LEN(good), 1, "allowed");

    /* DNS switch. */
    flush_dns();
    attempt dns_ok[] = {{"system DNS, switch off", "dns alpha.lab.test", {0}},
                        {"system DNS asked directly", "dnsto " RESOLVER " beta.lab.test 1000", {0}}};
    run_all(dns_ok, PMX_ARRAY_LEN(dns_ok), 1, "allowed");
    r.pol.block_dns_leak = true;
    set_policy(&r);
    mark("nodns");
    flush_dns();
    attempt dns_no[] = {{"system DNS, switch on", "dns alpha.lab.test", {0}},
                        {"system DNS asked directly", "dnsto " RESOLVER " beta.lab.test 1000", {0}}};
    run_all(dns_no, PMX_ARRAY_LEN(dns_no), 0, "blocked");
    static const char *const kFresh[] = {PROXY_A, "PROXY-B.lab.test"};
    make_proxy(&b, "PROXY-B.lab.test");
    b.use_auth = true;
    pmx_strlcpy(b.username, "labuser", sizeof(b.username));
    pmx_strlcpy(b.password, "labpass", sizeof(b.password));
    allow(&r, kFresh, kPorts, 2);
    pump(&r, 1000);
    st = via_proxy(&b, DEST, text, sizeof(text));
    result(st == PMX_OK, "DNS blocked: ProxiMight still finds its proxy", "%s %s",
           pmx_status_str(st), text);
    mark("strict");
    r.pol.block_dns_leak = false;
    set_policy(&r);

    /* IPv6 switch: the same allowlisted IPv6 endpoint, closed then open. */
    allow(&r, kV6, kV6Ports, 2);
    settle(&r, 2000);
    attempt v6_no[] = {{"allowlisted IPv6 endpoint, switch on", "tcp " DEST6 " 80 1500", {0}}};
    run_all(v6_no, 1, 0, "blocked");
    mark("v6");
    r.pol.block_ipv6 = false;
    set_policy(&r);
    flush_neighbours();
    attempt v6_yes[] = {{"allowlisted IPv6 endpoint, switch off", "tcp " DEST6 " 80 3000", {0}}};
    run_all(v6_yes, 1, 1, "allowed");
    attempt v6_rest[] = {
        {"other port of the IPv6 endpoint", "tcp " DEST6 " 8080 1500", {0}},
        {"IPv6 neighbour, TCP", "tcp fd77::1 22 1500", {0}},
        {"IPv6 neighbour, ping", "ping fd77::1 1500", {0}},
        {"IPv4 with IPv6 allowed", "tcp " DEST " 80 1500", {0}},
    };
    run_all(v6_rest, PMX_ARRAY_LEN(v6_rest), 0, "blocked");
    raw_road("dstopt");
    raw_road("routing");
    r.pol.block_ipv6 = true;
    set_policy(&r);
    mark("strict");

    /* Change the allowlist as fast as possible while a client hammers. */
    probe hammer;
    probe_start(&hammer, "hammer 6 " DEST " 80 " DEST2 " 8080 " DEST6 " 80 " DEST
                         " 7007 " DEST2 " 7007");
    Sleep(300);
    int updates = 0, bad = 0, via = 0, via_ok = 0;
    ULONGLONG worst = 0;
    const ULONGLONG until = GetTickCount64() + 5000;
    while (GetTickCount64() < until) {
        const ULONGLONG u0 = GetTickCount64();
        allow(&r, kNamed, kPorts, updates % 2 ? 1 : 2);
        settle(&r, 2000);
        const ULONGLONG took = GetTickCount64() - u0;
        worst = took > worst ? took : worst;
        updates++;
        if (!pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld))) {
            bad++;
        }
        if (updates % 20 == 0) {
            via++;
            via_ok += via_proxy(&a, DEST, text, sizeof(text)) == PMX_OK;
        }
    }
    const int through = probe_wait(&hammer);
    result(!through, "blocked: hammering during allowlist updates",
           "%d updates, slowest %llu ms; %s", updates, worst, hammer.text);
    result(bad == 0 && via > 0 && via == via_ok, "proxy stays usable during updates",
           "%d of %d fetches through the proxy worked, %d bad states", via_ok, via,
           bad);

    /* As many endpoints as fit, the proxy last. */
    static pmx_fw_endpoint many[PMX_MAX_ALLOWLIST + 1];
    for (size_t i = 0; i <= PMX_MAX_ALLOWLIST; i++) {
        snprintf(many[i].host, sizeof(many[i].host), "198.18.%d.%d", (int)(i / 250),
                 (int)(i % 250) + 1);
        many[i].port = 1080;
    }
    pmx_strlcpy(many[PMX_MAX_ALLOWLIST - 1].host, PROXY_A, sizeof(many[0].host));
    pmx_strlcpy(many[PMX_MAX_ALLOWLIST].host, PROXY_B, sizeof(many[0].host));
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    g_slowest = 0;
    st = pmx_lockdown_set_allowlist(r.ld, many, PMX_MAX_ALLOWLIST + 1);
    const double kept = ms_since(t);
    settle(&r, 10000);
    const double big = ms_since(t);
    pump(&r, 1500);
    probe last_in, first_out;
    probe_start(&last_in, "tcp " PROXY_A " 1080 1500");
    probe_start(&first_out, "tcp " PROXY_B " 1080 1500");
    const int in = probe_wait(&last_in), over = probe_wait(&first_out);
    result(st == PMX_ERR_UNSUPPORTED && in && !over &&
               pmx_lockdown_allowlist_dropped(r.ld) == 1 && kept < 100 &&
               g_slowest < 100,
           "1025 endpoints: 1024 open, one refused loudly",
           "in force after %.0f ms, the caller was kept %.1f ms, slowest call after "
           "that %.1f ms; last one in: %s; one too many: %s", big, kept, g_slowest,
           last_in.text, first_out.text);
    /* With that many filters, the loss of a single one must not take long. */
    const int full = touch_filters(L"", 0);
    const int one = touch_filters(L"other ports of an allowed address", 1);
    QueryPerformanceCounter(&t);
    while (touch_filters(L"", 0) != full && ms_since(t) < 5000) {
        pump(&r, 10);
    }
    const double healed = ms_since(t);
    result(one == 1 && healed < 1500, "one of thousands of filters removed",
           "%d of %d deleted, complete again after %.0f ms", one, full, healed);
    /* The proxy given by name has to be looked up again. */
    QueryPerformanceCounter(&t);
    allow(&r, kNamed, kPorts, 2);
    while (pmx_lockdown_unresolved(r.ld) > 0 && ms_since(t) < 5000) {
        pump(&r, 1);
    }
    settle(&r, 5000);
    printf("      the name is known again after %.0f ms\n", ms_since(t));

    /* Someone else removes the holes: no gap while they are put back. */
    const int holes = touch_filters(L"allowed address", 1 << 20);
    probe shut;
    probe_start(&hammer, "hammer 3 " DEST " 80 " DEST2 " 8080 " DEST " 7007");
    pump(&r, 2500);
    const int slipped = probe_wait(&hammer);
    probe_start(&shut, "tcp " PROXY_A " 1080 1000");
    const int reopened = probe_wait(&shut);
    result(holes > 0 && reopened && !slipped,
           "holes removed by someone else come back",
           "%d deleted, proxy reachable again: %s; meanwhile %s", holes,
           reopened ? "yes" : "no", hammer.text);

    /* Someone else removes the filters. How long that opens the network is measured by
     * "removed"; here it is that a program started right after it does not get out. */
    mark("open");
    const int before_all = touch_filters(L"", 0);
    const int gone = touch_filters(L"", 1 << 20);
    const ULONGLONG d0 = GetTickCount64();
    while (touch_filters(L"", 0) != before_all && GetTickCount64() - d0 < 5000) {
        poll_timed(&r);
    }
    const ULONGLONG back = GetTickCount64() - d0;
    probe hole;
    probe_start(&hole, "tcp " DEST " 80 700");
    const int leaked = probe_wait(&hole);
    poll_timed(&r);
    result(gone == before_all && !leaked && back < 3000 &&
               pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld)),
           "filters removed by someone else come back",
           "%d deleted (%s), blocked again after %llu ms, state \"%s\"", gone,
           hole.text, back, state(&r));

    pmx_lockdown_disarm(r.ld);
    result(pmx_lockdown_get_state(r.ld) == PMX_LD_INACTIVE &&
               !r.fw->is_engaged(r.fw), "disengage", "state \"%s\"", state(&r));
    run_all(out, PMX_ARRAY_LEN(out), 1, "after");
    rig_close(&r);

    /* A killed process must not leave the machine cut off. */
    char self[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, self, sizeof(self));
    snprintf(cmd, sizeof(cmd), "\"%s\" hold 60", self);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL,
                       &si, &pi)) {
        probe p;
        int cut = 0;
        for (int i = 0; i < 20 && !cut; i++) {
            Sleep(200);
            probe_start(&p, "tcp " DEST " 80 300");
            cut = !probe_wait(&p);
        }
        own_ping(PROXY_A); /* something allowed in this phase, for the capture */
        mark("open"); /* the victim cannot say so itself */
        TerminateProcess(pi.hProcess, 1);
        const ULONGLONG k0 = GetTickCount64();
        ULONGLONG restored = 0;
        while (GetTickCount64() - k0 < 10000 && restored == 0) {
            probe_start(&p, "tcp " DEST " 80 200");
            if (probe_wait(&p)) {
                restored = GetTickCount64() - k0;
            }
        }
        result(cut && restored > 0, "killed while engaged",
               "network was cut: %s, back %llu ms after the kill",
               cut ? "yes" : "no", restored);
    } else {
        result(0, "killed while engaged", "cannot start the victim");
    }

    /* The same program without administrator rights. */
    char again[MAX_PATH + 16];
    probe plain;
    snprintf(again, sizeof(again), "\"%s\" refuse", self);
    HANDLE token = plain_token();
    run_program(&plain, again, token);
    const int refused = token != NULL && probe_finish(&plain);
    for (char *l = plain.text; (l = strstr(l, "\nPASS")) != NULL; l++) {
        g_checks++;
    }
    result(refused && strstr(plain.text, "DONE 2 checks, 0 failed") != NULL,
           "without administrator rights: ran to its end", "%s", refused ? "yes" : "no");
    char *done = strstr(plain.text, "DONE");
    printf("%.*s", done != NULL ? (int)(done - plain.text) : (int)plain.len, plain.text);

    probe_kill(&tcp_stream);
    probe_kill(&tcp6_stream);
    probe_kill(&side_stream);
    probe_kill(&udp_stream);
    probe_kill(&listener);
    return finish();
}

static int hold(int argc, char **argv) {
    rig r;
    if (!rig_open(&r)) {
        return 1;
    }
    const char *hosts[] = {PROXY_A, PROXY_B};
    static const pmx_port ports[] = {1080, 1080};
    const int seconds = atoi(argv[0]);
    const char *phase = "strict", *stop = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "v6") == 0) r.pol.block_ipv6 = false;
        if (strcmp(argv[i], "dns") == 0) r.pol.block_dns_leak = true;
        if (strncmp(argv[i], "mark:", 5) == 0) phase = argv[i] + 5;
        if (strncmp(argv[i], "until:", 6) == 0) stop = argv[i] + 6;
        if (strcmp(argv[i], "name") == 0) {
            hosts[0] = "proxy-a.lab.test";
            hosts[1] = "proxy-b.lab.test";
        }
    }
    pmx_log_set_level(PMX_LOG_INFO);
    set_policy(&r);
    allow(&r, hosts, ports, 2);
    mark("engaging");
    pmx_status st = pmx_lockdown_arm(r.ld);
    mark(phase);
    printf("%s: %s, state \"%s\"\n", st == PMX_OK ? "ENGAGED" : "NOT ENGAGED",
           pmx_status_str(st), state(&r));
    fflush(stdout);
    pmx_lockdown_state seen = pmx_lockdown_get_state(r.ld);
    const ULONGLONG end = GetTickCount64() + 1000ull * (ULONGLONG)seconds;
    while (GetTickCount64() < end &&
           (stop == NULL || GetFileAttributesA(stop) == INVALID_FILE_ATTRIBUTES)) {
        pump(&r, 50);
        if (pmx_lockdown_get_state(r.ld) != seen) {
            seen = pmx_lockdown_get_state(r.ld);
            printf("%8llu ms  state \"%s\"\n", GetTickCount64() - g_start, state(&r));
            fflush(stdout);
        }
    }
    mark("open");
    rig_close(&r);
    return 0;
}

static int refuse(void) {
    rig r;
    if (!rig_open(&r)) {
        return 1;
    }
    static const char *const kA[] = {PROXY_A};
    static const pmx_port kPort[] = {1080};
    allow(&r, kA, kPort, 1);
    pmx_status st = pmx_lockdown_arm(r.ld);
    pump(&r, 200);
    const pmx_lockdown_state s = pmx_lockdown_get_state(r.ld);
    result(st == PMX_ERR_PERMISSION && s == PMX_LD_FAILED_OPEN &&
               !r.fw->is_engaged(r.fw),
           "unelevated: refused and reported", "%s, state \"%s\"",
           pmx_status_str(st), state(&r));
    probe p;
    probe_start(&p, "tcp " DEST " 80 1500");
    const int open = probe_wait(&p);
    result(open, "unelevated: the network is indeed open", "%s", p.text);
    rig_close(&r);
    return finish();
}

/* ---- failover through a real engine ------------------------------------- */

/* A backend that is not the simulation, so the engine arms the real firewall,
 * and that redirects nothing. */
static pmx_status nb_start(pmx_backend *b, const pmx_backend_config *c) {
    (void)b;
    (void)c;
    return PMX_OK;
}
static pmx_status nb_stop(pmx_backend *b) {
    (void)b;
    return PMX_OK;
}
static bool nb_active(pmx_backend *b) {
    (void)b;
    return true;
}
static void nb_flow(pmx_backend *b, pmx_flow_cb cb, void *user) {
    (void)b;
    (void)cb;
    (void)user;
}
static void nb_destroy(pmx_backend *b) { free(b); }

static pmx_engine *real_engine(void) {
    pmx_engine *e = pmx_engine_create();
    pmx_backend *nb = (pmx_backend *)calloc(1, sizeof(*nb));
    nb->name = "none";
    nb->start = nb_start;
    nb->stop = nb_stop;
    nb->is_active = nb_active;
    nb->set_flow_cb = nb_flow;
    nb->destroy = nb_destroy;
    pmx_engine_set_backend(e, nb);
    pmx_profile *pf = pmx_engine_profile(e);
    while (pf->proxy_count > 0) pmx_profile_remove_proxy(pf, pf->proxies[0].id);
    while (pf->rule_count > 0) pmx_profile_remove_rule(pf, pf->rules[0].id);
    return e;
}

static int failover(int seconds, const char *mode) {
    pmx_engine *e = real_engine();
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_proxy tmp;
    pmx_id ids[2];
    const bool alone = strcmp(mode, "alone") == 0;
    for (int i = 0; i < 2; i++) {
        pmx_proxy *p = pmx_profile_add_proxy(pf);
        ids[i] = p->id;
        make_proxy(&tmp, i ? PROXY_B : PROXY_A);
        p->type = tmp.type;
        p->port = tmp.port;
        p->enabled = i == 0 || !alone;
        pmx_strlcpy(p->host, tmp.host, sizeof(p->host));
        pmx_strlcpy(p->label, i ? "B" : "A", sizeof(p->label));
        if (i) {
            p->use_auth = true;
            pmx_strlcpy(p->username, "labuser", sizeof(p->username));
            pmx_strlcpy(p->password, "labpass", sizeof(p->password));
        }
    }
    pmx_chain *c = pmx_profile_add_chain(pf);
    c->mode = PMX_CHAIN_REDUNDANCY;
    c->enabled = true;
    pmx_chain_add_hop(c, ids[0]);
    pmx_chain_add_hop(c, ids[1]);
    pf->default_rule.action = PMX_ACTION_PROXY;
    pf->default_rule.target_kind = PMX_TARGET_CHAIN;
    pf->default_rule.target_id = c->id;
    pf->lockdown.mode = strcmp(mode, "backup") == 0   ? PMX_LOCKDOWN_FAIL_BACKUP
                        : strcmp(mode, "open") == 0 || alone ? PMX_LOCKDOWN_FAIL_OPEN
                                                    : PMX_LOCKDOWN_FAIL_CLOSED;
    pf->lockdown.health_interval_ms = 1000;
    pf->lockdown.failures_before_trip = 2;
    pf->lockdown.successes_before_restore = 2;
    pmx_strlcpy(pf->settings.check.probe_host, DEST,
                sizeof(pf->settings.check.probe_host));
    pf->settings.check.probe_port = 80;

    pmx_status st = pmx_engine_start(e);
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    printf("start: %s, interval 1000 ms, trip after 2, restore after 2\n",
           pmx_status_str(st));
    pmx_lockdown_state seen = PMX_LD_STATE__COUNT;
    ULONGLONG next_flow = 0;
    char last_flow[256] = "";
    const ULONGLONG end = GetTickCount64() + 1000ull * (ULONGLONG)seconds;
    while (GetTickCount64() < end) {
        pmx_engine_pump(e);
        pmx_engine_status es;
        pmx_engine_get_status(e, &es);
        SYSTEMTIME now;
        GetSystemTime(&now);
        if (es.lockdown_state != seen) {
            seen = es.lockdown_state;
            printf("%02d:%02d:%02d.%03d  state \"%s\", blocking %s\n", now.wHour,
                   now.wMinute, now.wSecond, now.wMilliseconds,
                   pmx_lockdown_state_str(seen), es.lockdown_blocking ? "yes" : "no");
            fflush(stdout);
            next_flow = 0;
        }
        if (GetTickCount64() >= next_flow) {
            next_flow = GetTickCount64() + 500;
            pmx_flow f;
            pmx_decision d;
            memset(&f, 0, sizeof(f));
            pmx_strlcpy(f.app_name, "app.exe", sizeof(f.app_name));
            pmx_strlcpy(f.dst_host, DEST, sizeof(f.dst_host));
            f.dst_port = 80;
            pmx_engine_decide(e, &f, &d);
            char text[128] = "";
            st = d.via_count == 1 ? via_proxy(&d.via_chain[0], DEST, text, sizeof(text))
                                  : PMX_ERR_STATE;
            probe p;
            if (d.via_count == 0 && !d.block_if_unroutable) {
                /* What a backend does with this answer: let it out as it is. */
                probe_start(&p, "tcp " DEST " 80 500");
                st = probe_wait(&p) ? PMX_OK : PMX_ERR_NET;
                snprintf(text, sizeof(text), "%.100s", p.text);
            }
            probe_start(&p, "tcp " DEST2 " 80 300");
            const int direct = probe_wait(&p);
            char flow[256];
            snprintf(flow, sizeof(flow), "new flow via %s: %s %s | direct: %s",
                     d.via_count ? d.via_chain[0].label : "nothing",
                     pmx_status_str(st), text, direct ? "open" : "blocked");
            if (strcmp(flow, last_flow) != 0) {
                pmx_strlcpy(last_flow, flow, sizeof(last_flow));
                printf("%02d:%02d:%02d.%03d    %s\n", now.wHour, now.wMinute,
                       now.wSecond, now.wMilliseconds, flow);
                fflush(stdout);
            }
        }
        Sleep(16);
    }
    pmx_engine_stop(e);
    pmx_engine_destroy(e);
    return finish();
}

/* ---- a proxy given by name whose address changes ------------------------ */

/* The system's answer, announced on the wire the moment it changes and before
 * anybody can act on it. */
static pmx_status watching_resolver(void *user, const char *host,
                                    bool (*cancelled)(void *), void *ctx,
                                    pmx_ip_text *out, size_t max, size_t *count) {
    char *last = (char *)user;
    struct addrinfo hints, *res = NULL;
    (void)cancelled;
    (void)ctx;
    *count = 0;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (max == 0 || getaddrinfo(host, NULL, &hints, &res) != 0) {
        return PMX_ERR_DNS;
    }
    inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, out[0],
              sizeof(out[0]));
    freeaddrinfo(res);
    *count = 1;
    if (last[0] != '\0' && strcmp(last, out[0]) != 0) {
        mark("moved");
    }
    pmx_strlcpy(last, out[0], sizeof(pmx_ip_text));
    return PMX_OK;
}

/* Send the name to another address, for every program on this machine.
 * lockdown.ps1 puts the original file back. */
static void move_name(const char *line) {
    char path[MAX_PATH];
    GetSystemDirectoryA(path, sizeof(path));
    strcat_s(path, sizeof(path), "\\drivers\\etc\\hosts");
    FILE *f = fopen(path, "a");
    if (f == NULL) {
        printf("cannot write %s\n", path);
        exit(99);
    }
    fprintf(f, "\r\n%s\r\n", line);
    fclose(f);
    flush_dns();
}

static int moved(const char *sw) {
    const bool on = strcmp(sw, "on") == 0;
    static pmx_ip_text last;
    pmx_engine *e = real_engine();
    pmx_hostwatch_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.resolve = watching_resolver;
    cfg.user = last;
    cfg.refresh_ms = 4000;
    pmx_lockdown_set_resolver(pmx_engine_lockdown(e), &cfg);

    pmx_profile *pf = pmx_engine_profile(e);
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    pmx_proxy want;
    make_proxy(&want, "proxy-a.lab.test");
    want.id = p->id;
    want.use_auth = true; /* A does not ask, B insists */
    pmx_strlcpy(want.username, "labuser", sizeof(want.username));
    pmx_strlcpy(want.password, "labpass", sizeof(want.password));
    *p = want;
    pf->lockdown.mode = on ? PMX_LOCKDOWN_FAIL_CLOSED : PMX_LOCKDOWN_OFF;
    pf->lockdown.health_interval_ms = 500;
    /* The probe asks for another server than the fetches below, so the proxies'
     * log tells the two apart. */
    pmx_strlcpy(pf->settings.check.probe_host, DEST2,
                sizeof(pf->settings.check.probe_host));
    pf->settings.check.probe_port = 80;
    if (on) {
        mark("engaging");
    }
    pmx_engine_start(e);
    for (int i = 0; i < 150; i++) {
        pmx_engine_pump(e);
        Sleep(10);
    }
    mark("pinned");

    int fetches = 0, failed = 0, wrong = 0, trips = 0;
    char where[8] = "";
    bool changed = false;
    ULONGLONG t_change = 0, t_open = 0, t_fetch = 0;
    const ULONGLONG t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 12000) {
        if (!changed && GetTickCount64() - t0 > 2500) {
            move_name(PROXY_B " proxy-a.lab.test");
            changed = true;
            t_change = GetTickCount64();
        }
        pmx_engine_pump(e);
        pmx_engine_status es;
        pmx_engine_get_status(e, &es);
        /* Ask the filters first: a fetch that arrives from B must have been
         * preceded by "B is open". */
        const bool b_open =
            pmx_lockdown_permits(pmx_engine_lockdown(e), PROXY_B, 1080, false, true);
        if (on && b_open && t_open == 0) {
            t_open = GetTickCount64();
        }
        trips += on && es.lockdown_state == PMX_LD_FAILED_OPEN;
        char text[128];
        fetches++;
        if (via_proxy(&want, DEST, text, sizeof(text)) != PMX_OK) {
            failed++;
            continue;
        }
        const char *from = strstr(text, PROXY_B) != NULL ? "B" : "A";
        wrong += *from == 'B' && !b_open;
        if (strcmp(from, where) != 0) {
            printf("      %6llu ms after the name changed: fetches arrive from %s\n",
                   changed ? GetTickCount64() - t_change : 0ull, from);
            strcpy_s(where, sizeof(where), from);
            if (*from == 'B' && t_fetch == 0) {
                t_fetch = GetTickCount64();
            }
        }
        Sleep(40);
    }
    mark("open");
    if (on) {
        result(t_open > 0 && t_fetch >= t_open && wrong == 0, "name moved: filters first",
               "new address opened %llu ms after the change, first fetch from it "
               "%llu ms later", t_open - t_change, t_fetch - t_open);
        result(failed == 0 && trips == 0, "name moved: nothing broke",
               "%d fetches through the relay, %d failed", fetches, failed);
    } else {
        printf("      switch off: %d fetches, %d failed, first one from B %llu ms "
               "after the change\n", fetches, failed, t_fetch - t_change);
    }
    pmx_engine_stop(e);
    pmx_engine_destroy(e);
    return finish();
}

/* ---- a VPN server on the allowlist --------------------------------------- */

static void engine_for(pmx_engine *e, int ms) {
    for (int i = 0; i < ms / 10; i++) {
        pmx_engine_pump(e);
        Sleep(10);
    }
}

/* An engine whose profile has a proxy and a WireGuard tunnel to DEST:7007. No tunnel
 * comes up; what counts is that its client could reach the server, and nobody more. */
static int vpn(void) {
    static attempt to_server[] = {{"the server's port", "udp " DEST " 7007 1000", {0}}};
    static attempt rest[] = {
        {"another port of the VPN server", "tcp " DEST " 80 1000", {0}},
        {"the same port of another host", "udp " DEST2 " 7007 1000", {0}}};
    pmx_engine *e = real_engine();
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    pmx_proxy want;
    make_proxy(&want, PROXY_A);
    want.id = p->id;
    *p = want;
    pmx_vpn *v = pmx_profile_add_vpn(pf);
    if (pmx_vpn_parse_wireguard("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                                "AAAAAAAAAAAA=\nAddress = 10.99.0.2/32\n[Peer]\nPublicKey = "
                                "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = "
                                DEST ":7007\nAllowedIPs = 0.0.0.0/0\n", v) != PMX_OK) {
        result(0, "VPN profile", "cannot be read");
        return finish();
    }
    v->enabled = true;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    run_all(to_server, 1, 1, "VPN, before");
    run_all(rest, 2, 1, "VPN, before");
    mark("engaging");
    pmx_engine_start(e);
    engine_for(e, 300);
    mark("vpn");
    run_all(to_server, 1, 1, "VPN server allowed");
    run_all(rest, 2, 0, "VPN server allowed, blocked");
    pf->vpns[0].enabled = false;
    engine_for(e, 500);
    mark("strict");
    run_all(to_server, 1, 0, "VPN switched off, blocked");
    mark("open");
    pmx_engine_stop(e);
    engine_for(e, 100);
    run_all(to_server, 1, 1, "VPN, after");
    pmx_engine_destroy(e);
    return finish();
}

/* ---- another program holds the Windows filter engine --------------------- */

static void lock_over(HANDLE child) {
    WaitForSingleObject(child, INFINITE);
    CloseHandle(child);
}

static int locked(void) {
    static const char *const kBoth[] = {PROXY_A, PROXY_B};
    static const pmx_port kPorts[] = {1080, 1080};
    rig r;
    probe hammer, p;
    if (!rig_open(&r)) {
        return 1;
    }
    allow(&r, kBoth, kPorts, 2);
    mark("engaging");
    pmx_lockdown_arm(r.ld);
    mark("strict");
    pump(&r, 500);
    const int full = touch_filters(L"", 0);

    /* Nothing changes, and the lock stays taken across many looks. */
    probe_start(&hammer, "hammer 9 " DEST " 80 " DEST2 " 8080 " DEST " 7007");
    g_slowest = 0;
    HANDLE child = other_program("lock", 8000);
    int other_state = 0;
    ULONGLONG t0 = GetTickCount64(), doubt = 0;
    while (GetTickCount64() - t0 < 7500) {
        poll_timed(&r);
        if (doubt == 0 && pmx_lockdown_unchecked(r.ld)) {
            doubt = GetTickCount64() - t0;
        }
        other_state += !pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld));
        Sleep(10);
    }
    lock_over(child);
    pump(&r, 1500);
    int through = probe_wait(&hammer);
    result(!through && other_state == 0 && g_slowest < 50 && doubt > 0 &&
               !pmx_lockdown_unchecked(r.ld) && touch_filters(L"", 0) == full,
           "lock taken for 8 s: nothing happens",
           "slowest call %.1f ms, %d of %d filters, %d times not blocking, \"cannot be "
           "checked\" from %llu ms until the release; %s",
           g_slowest, touch_filters(L"", 0), full, other_state, doubt, hammer.text);

    /* The allowlist changes meanwhile. */
    probe_start(&hammer, "hammer 8 " DEST " 80 " DEST2 " 8080 " DEST " 7007");
    g_slowest = 0;
    child = other_program("lock", 5000);
    allow(&r, kBoth, kPorts, 1);
    other_state = 0;
    t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 4500) {
        poll_timed(&r);
        other_state += !pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld));
        Sleep(10);
    }
    lock_over(child);
    t0 = GetTickCount64();
    int gone = 0;
    while (!gone && GetTickCount64() - t0 < 6000) {
        pump(&r, 50);
        gone = !pmx_lockdown_permits(r.ld, PROXY_B, 1080, false, false);
    }
    const ULONGLONG late = GetTickCount64() - t0;
    probe_start(&p, "tcp " PROXY_B " 1080 700");
    const int b_open = probe_wait(&p);
    through = probe_wait(&hammer);
    result(gone && !b_open && !through && other_state == 0 && g_slowest < 50,
           "lock taken during a change: done afterwards",
           "slowest call %.1f ms, in force %llu ms after the release, %d times not "
           "blocking; %s", g_slowest, late, other_state, hammer.text);

    /* Stop while it is taken: no waiting, and no early "Inactive". */
    child = other_program("lock", 3000);
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    pmx_lockdown_disarm(r.ld);
    const double stop = ms_since(t);
    const bool said_blocking = pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld));
    probe_start(&p, "tcp " DEST " 80 400");
    const int cut = !probe_wait(&p);
    mark("open");
    lock_over(child);
    t0 = GetTickCount64();
    while (pmx_lockdown_get_state(r.ld) != PMX_LD_INACTIVE && GetTickCount64() - t0 < 5000) {
        pump(&r, 20);
    }
    probe_start(&p, "tcp " DEST " 80 1500");
    const int open = probe_wait(&p);
    result(stop < 500 && said_blocking == (cut != 0) && open, "lock taken at Stop",
           "the call took %.0f ms and said \"%s\" while the network was %s; open again "
           "after the release: %s", stop, said_blocking ? "blocking" : "not blocking",
           cut ? "cut" : "open", p.text);

    /* Start while it is taken: the state tells the truth, and it starts by itself. */
    child = other_program("lock", 4000);
    QueryPerformanceCounter(&t);
    const pmx_status st = pmx_lockdown_arm(r.ld);
    const double start = ms_since(t);
    const pmx_lockdown_state at_once = pmx_lockdown_get_state(r.ld);
    probe_start(&p, "tcp " DEST " 80 700");
    const int leaked = probe_wait(&p);
    lock_over(child);
    t0 = GetTickCount64();
    while (!pmx_lockdown_state_blocks(pmx_lockdown_get_state(r.ld)) &&
           GetTickCount64() - t0 < 8000) {
        pump(&r, 20);
    }
    const ULONGLONG by_itself = GetTickCount64() - t0;
    mark("strict");
    probe_start(&p, "tcp " DEST " 80 700");
    const int still = probe_wait(&p);
    result(st == PMX_ERR_TIMEOUT && start < 500 && at_once == PMX_LD_FAILED_OPEN &&
               leaked && !still,
           "lock taken at Start", "%s after %.0f ms, state \"%s\", and the network was "
           "open; blocking by itself %llu ms after the release", pmx_status_str(st), start,
           pmx_lockdown_state_str(at_once), by_itself);

    /* A start like that must not leave it deaf to what others do to its filters. */
    notified(&r);

    /* On and off in quick succession leaves nothing behind. */
    mark("open");
    int bad = 0;
    for (int i = 0; i < 100; i++) {
        pmx_lockdown_disarm(r.ld);
        bad += r.fw->is_engaged(r.fw);
        bad += pmx_lockdown_arm(r.ld) != PMX_OK;
        bad += !r.fw->is_engaged(r.fw);
    }
    pmx_lockdown_disarm(r.ld);
    const int left = touch_filters(L"", 0);
    result(bad == 0 && left == 0, "100 times on and off", "%d wrong states, %d filters "
           "left", bad, left);
    rig_close(&r);
    return finish();
}

/* DNS blocked, and a proxy whose name is only in the hosts file. */
static int hosts_only(void) {
    rig r;
    if (!rig_open(&r)) {
        return 1;
    }
    static const char *const kName[] = {"only-in-hosts.lab.test"};
    static const pmx_port kPort[] = {1080};
    move_name(PROXY_A " only-in-hosts.lab.test");
    r.pol.block_dns_leak = true;
    set_policy(&r);
    allow(&r, kName, kPort, 1);
    pmx_lockdown_arm(r.ld);
    const ULONGLONG t0 = GetTickCount64();
    pump(&r, 50);
    while (pmx_lockdown_unresolved(r.ld) > 0 && GetTickCount64() - t0 < 15000) {
        pump(&r, 20);
    }
    const ULONGLONG took = GetTickCount64() - t0;
    pump(&r, 50);
    pmx_proxy p;
    char text[256];
    make_proxy(&p, kName[0]);
    pmx_status st = via_proxy(&p, DEST, text, sizeof(text));
    result(st == PMX_OK && strstr(text, PROXY_A) != NULL,
           "DNS blocked: a proxy named in the hosts file", "found after %llu ms, %s %s",
           took, pmx_status_str(st), text);
    rig_close(&r);
    return finish();
}

static bool never(void *ctx) {
    (void)ctx;
    return false;
}

/* ProxiMight's own DNS question, which Block DNS must let through. */
static int ask(const char *name) {
    pmx_ip_text ips[PMX_HOST_ADDRS];
    size_t n = 0;
    pmx_status st = pmx_dns_resolve_direct(name, never, NULL, ips, PMX_HOST_ADDRS, &n);
    printf("%s %s\n", n > 0 ? "OK" : "NO", n > 0 ? ips[0] : pmx_status_str(st));
    return n > 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    g_start = GetTickCount64();
    setvbuf(stdout, NULL, _IONBF, 0);
    pmx_net_init();
    freopen("NUL", "w", stderr); /* the log sink below prints the same lines */
    pmx_log_set_level(PMX_LOG_WARN);
    pmx_log_set_sink(to_stdout, NULL);
    const char *cmd = argc > 1 ? argv[1] : "";
    if (strcmp(cmd, "scenarios") == 0) return scenarios();
    if (strcmp(cmd, "hold") == 0 && argc > 2) return hold(argc - 2, argv + 2);
    if (strcmp(cmd, "refuse") == 0) return refuse();
    if (strcmp(cmd, "failover") == 0 && argc > 3) {
        return failover(atoi(argv[2]), argv[3]);
    }
    if (strcmp(cmd, "moved") == 0 && argc > 2) return moved(argv[2]);
    if (strcmp(cmd, "hosts") == 0) return hosts_only();
    if (strcmp(cmd, "vpn") == 0) return vpn();
    if (strcmp(cmd, "locked") == 0) return locked();
    if (strcmp(cmd, "removed") == 0) return removed();
    if (strcmp(cmd, "lock") == 0 && argc > 2) return take_lock(atoi(argv[2]));
    if (strcmp(cmd, "wreck") == 0 && argc > 2) return wreck(atoi(argv[2]));
    if (strcmp(cmd, "mark") == 0 && argc > 2) {
        mark(argv[2]);
        return 0;
    }
    if (strcmp(cmd, "ask") == 0 && argc > 2) return ask(argv[2]);
    printf("This cuts the network of the machine it runs on. Lab use only; see "
           "the top of tests/live/lockdown_live.c.\n");
    return 2;
}

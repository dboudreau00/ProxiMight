#include "pmx_windivert_system.h"
#include "pmx_windivert_reports.h"
#include "pmx_windivert_service.h"

#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <winsvc.h>

#include <stdlib.h>
#include <string.h>

/* ---- the driver --------------------------------------------------------- */

static bool before_open(char *detail, size_t size) {
    if (!pmx_wd_service_lock(detail, size)) {
        return false;
    }
    if (!pmx_wd_entry_prepare(&pmx_wd_service_table, pmx_wd_driver_path(), detail,
                              size)) {
        pmx_wd_service_unlock();
        return false;
    }
    return true;
}

static bool after_open(bool opened, char *detail, size_t size) {
    bool ok = !opened || pmx_wd_entry_confirm(&pmx_wd_service_table, detail, size);
    pmx_wd_service_unlock();
    return ok;
}

/* A socket on loopback that nothing is ever sent from. */
static uint16_t mark(void) {
    struct sockaddr_in a;
    int size = sizeof(a);
    uint16_t port = 0;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    SOCKET s = WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0,
                          WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) {
        return 0;
    }
    if (bind(s, (const struct sockaddr *)&a, sizeof(a)) == 0 &&
        getsockname(s, (struct sockaddr *)&a, &size) == 0) {
        port = ntohs(a.sin_port);
    }
    closesocket(s);
    return port;
}

/* ---- names -------------------------------------------------------------- */

/* NULL with the reason in *rc. The caller frees it. */
static IP_ADAPTER_ADDRESSES *adapters(ULONG *rc) {
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
    ULONG size = 32 * 1024;
    IP_ADAPTER_ADDRESSES *all = NULL;
    *rc = ERROR_BUFFER_OVERFLOW;
    for (int i = 0; i < 4 && *rc == ERROR_BUFFER_OVERFLOW; i++) {
        free(all);
        all = (IP_ADAPTER_ADDRESSES *)malloc(size);
        *rc = all == NULL ? ERROR_OUTOFMEMORY
                          : GetAdaptersAddresses(AF_UNSPEC, flags, NULL, all, &size);
    }
    if (*rc != NO_ERROR) {
        free(all);
        all = NULL;
    }
    return all;
}

static bool dns_servers(pmx_wd_server *out, size_t cap, size_t *count) {
    ULONG rc;
    IP_ADAPTER_ADDRESSES *all = adapters(&rc);
    size_t n = 0;
    for (IP_ADAPTER_ADDRESSES *a = all; a != NULL; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) {
            continue;
        }
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress;
             d != NULL && n < cap; d = d->Next) {
            const struct sockaddr *sa = d->Address.lpSockaddr;
            memset(&out[n], 0, sizeof(out[n]));
            if (sa->sa_family == AF_INET) {
                out[n].family = 4;
                memcpy(out[n].ip, &((const struct sockaddr_in *)sa)->sin_addr, 4);
                n++;
            } else if (sa->sa_family == AF_INET6) {
                out[n].family = 6;
                memcpy(out[n].ip, &((const struct sockaddr_in6 *)sa)->sin6_addr, 16);
                n++;
            }
        }
    }
    free(all);
    *count = n;
    /* No adapter with an address at all is an answer too: the network is gone. */
    return rc == NO_ERROR || rc == ERROR_NO_DATA;
}

static bool dhcp_server(const pmx_conn_key *k) {
    ULONG rc;
    IP_ADAPTER_ADDRESSES *all = adapters(&rc);
    bool found = false;
    for (IP_ADAPTER_ADDRESSES *a = all; a != NULL && !found; a = a->Next) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)a->Dhcpv4Server.lpSockaddr;
        found = k->family == 4 && a->OperStatus == IfOperStatusUp && a->Dhcpv4Enabled &&
                s != NULL && s->sin_family == AF_INET &&
                memcmp(&s->sin_addr, k->raddr, 4) == 0;
    }
    free(all);
    return found;
}

static uint32_t dhcp_client(void) {
    SERVICE_STATUS_PROCESS st;
    DWORD need = 0, pid = 0;
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE s = m != NULL ? OpenServiceW(m, L"Dhcp", SERVICE_QUERY_STATUS) : NULL;
    if (s != NULL && QueryServiceStatusEx(s, SC_STATUS_PROCESS_INFO, (BYTE *)&st, sizeof(st),
                                          &need)) {
        pid = st.dwProcessId;
    }
    if (s != NULL) {
        CloseServiceHandle(s);
    }
    if (m != NULL) {
        CloseServiceHandle(m);
    }
    return pid;
}

/* Names learned by Windows before we were watching never show up as a packet again
 * until they expire. */
static void forget_names(void) {
    HMODULE dll = LoadLibraryExW(L"dnsapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (dll == NULL) {
        return;
    }
    BOOL(WINAPI * flush)(void);
    *(FARPROC *)&flush = GetProcAddress(dll, "DnsFlushResolverCache");
    if (flush != NULL) {
        flush();
    }
    FreeLibrary(dll);
}

/* ---- programs ----------------------------------------------------------- */

static uint64_t started(uint32_t pid) {
    uint64_t at = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h != NULL) {
        FILETIME c, x, k, u;
        if (GetProcessTimes(h, &c, &x, &k, &u)) {
            at = ((uint64_t)c.dwHighDateTime << 32) | c.dwLowDateTime;
        }
        CloseHandle(h);
    }
    return at;
}

static uint64_t now(void) {
    FILETIME t;
    GetSystemTimePreciseAsFileTime(&t);
    return ((uint64_t)t.dwHighDateTime << 32) | t.dwLowDateTime;
}

static bool program(uint32_t pid, pmx_proc_info *info) {
    return pmx_procinfo_for_pid(pid, info) == PMX_OK;
}

/* ---- connections -------------------------------------------------------- */

/* This is the only way to fail a connection attempt quickly: a reset makes Windows
 * repeat the SYN four times over two seconds, as for any closed port. */
static bool end_connection(const pmx_conn_key *k) {
    if (k->family != 4 || k->proto != PMX_PROTO_TCP) {
        return false;
    }
    MIB_TCPROW r;
    memset(&r, 0, sizeof(r));
    r.dwState = MIB_TCP_STATE_DELETE_TCB;
    memcpy(&r.dwLocalAddr, k->laddr, 4);
    memcpy(&r.dwRemoteAddr, k->raddr, 4);
    r.dwLocalPort = htons(k->lport);
    r.dwRemotePort = htons(k->rport);
    return SetTcpEntry(&r) == NO_ERROR;
}

static bool can_send(DWORD state) {
    return state >= MIB_TCP_STATE_SYN_SENT && state <= MIB_TCP_STATE_LAST_ACK;
}

static void *tcp_table(ULONG family) {
    ULONG size = 256 * 1024;
    for (int i = 0; i < 5; i++) {
        void *t = malloc(size);
        if (t == NULL) {
            return NULL;
        }
        DWORD rc = GetExtendedTcpTable(t, &size, FALSE, family,
                                       TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (rc == NO_ERROR) {
            return t;
        }
        free(t);
        if (rc != ERROR_INSUFFICIENT_BUFFER) {
            return NULL;
        }
        size += size / 4; /* it can grow between two calls */
    }
    return NULL;
}

static bool each_connection(pmx_wd_connection_fn fn, void *user) {
    pmx_conn_key k;
    const MIB_TCPTABLE_OWNER_PID *v4 = (const MIB_TCPTABLE_OWNER_PID *)tcp_table(AF_INET);
    const MIB_TCP6TABLE_OWNER_PID *v6 =
        (const MIB_TCP6TABLE_OWNER_PID *)tcp_table(AF_INET6);
    for (DWORD i = 0; v4 != NULL && i < v4->dwNumEntries; i++) {
        const MIB_TCPROW_OWNER_PID *r = &v4->table[i];
        if (can_send(r->dwState)) {
            memset(&k, 0, sizeof(k));
            k.family = 4;
            k.proto = PMX_PROTO_TCP;
            k.lport = ntohs((u_short)r->dwLocalPort);
            k.rport = ntohs((u_short)r->dwRemotePort);
            memcpy(k.laddr, &r->dwLocalAddr, 4);
            memcpy(k.raddr, &r->dwRemoteAddr, 4);
            fn(user, &k);
        }
    }
    for (DWORD i = 0; v6 != NULL && i < v6->dwNumEntries; i++) {
        const MIB_TCP6ROW_OWNER_PID *r = &v6->table[i];
        if (can_send(r->dwState)) {
            memset(&k, 0, sizeof(k));
            k.family = 6;
            k.proto = PMX_PROTO_TCP;
            k.lport = ntohs((u_short)r->dwLocalPort);
            k.rport = ntohs((u_short)r->dwRemotePort);
            memcpy(k.laddr, r->ucLocalAddr, 16);
            memcpy(k.raddr, r->ucRemoteAddr, 16);
            fn(user, &k);
        }
    }
    bool ok = v4 != NULL && v6 != NULL;
    free((void *)v4);
    free((void *)v6);
    return ok;
}

const pmx_wd_system pmx_wd_windows = {
    .load = pmx_wd_load,
    .before_open = before_open,
    .after_open = after_open,
    .dns_servers = dns_servers,
    .forget_names = forget_names,
    .report_reads = PMX_REPORT_READS,
    .mark = mark,
    .udp_ports = pmx_procinfo_udp_ports,
    .owners = pmx_procinfo_owners,
    .started = started,
    .now = now,
    .program = program,
    .dhcp_server = dhcp_server,
    .dhcp_client = dhcp_client,
    .end_connection = end_connection,
    .each_connection = each_connection,
};

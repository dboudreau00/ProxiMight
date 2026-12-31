#include "proximight/pmx_procinfo.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>

/* The whole text or nothing: a name that was cut or altered on the way is one that no
 * rule was written for. */
static bool to_utf8(const wchar_t *from, char *to, size_t cap) {
    if (from[0] != L'\0' && WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, from, -1, to,
                                                (int)cap, NULL, NULL) > 0) {
        return true;
    }
    to[0] = '\0';
    return false;
}

static const wchar_t *base_of(const wchar_t *path) {
    const wchar_t *b = wcsrchr(path, L'\\');
    return b != NULL ? b + 1 : path;
}

/* The part of a path that both spellings have: from the backslash after the volume. */
static const wchar_t *in_volume(const wchar_t *path) {
    static const wchar_t DISK[] = L"\\Device\\HarddiskVolume";
    if (path[0] != L'\0' && path[1] == L':') {
        return path + 2;
    }
    if (_wcsnicmp(path, DISK, PMX_ARRAY_LEN(DISK) - 1) == 0) {
        const wchar_t *p = wcschr(path + PMX_ARRAY_LEN(DISK) - 1, L'\\');
        return p != NULL ? p : path;
    }
    return path;
}

static bool on_own_disk(const wchar_t *path) {
    const wchar_t root[4] = {path[0], L':', L'\\', L'\0'};
    if (path[0] == L'\0' || path[1] != L':') {
        return false;
    }
    const UINT type = GetDriveTypeW(root);
    return type == DRIVE_FIXED || type == DRIVE_REMOVABLE || type == DRIVE_CDROM ||
           type == DRIVE_RAMDISK;
}

static bool same_file(const wchar_t *started, const wchar_t *now) {
    const wchar_t *a = in_volume(started), *b = in_volume(now);
    if (b == now && b[0] == L'\\') {
        b++; /* \\server\share\..., which natively ends in \server\share\... */
    }
    const size_t n = wcslen(a), m = wcslen(b);
    return n >= m && CompareStringOrdinal(a + (n - m), -1, b, -1, TRUE) == CSTR_EQUAL;
}

void pmx_procinfo_from_paths(pmx_proc_info *out, const wchar_t *started,
                             const wchar_t *now) {
    if (started == NULL) { /* it may have been renamed, and nobody can say */
        out->name_unsure = out->path_unsure = true;
        return;
    }
    out->name_unsure = !to_utf8(base_of(started), out->name, sizeof(out->name));
    if (now == NULL) {
        out->path_unsure = true;
        return;
    }
    if (same_file(started, now)) {
        out->path_unsure = !to_utf8(now, out->path, sizeof(out->path));
        return;
    }
    /* Renamed or moved, which it can only be within its volume. */
    const wchar_t *tail = in_volume(started);
    char drive[3] = {(char)now[0], ':', '\0'};
    char rest[PMX_MAX_PATH];
    out->path_unsure = now[1] != L':' || tail == started || !to_utf8(tail, rest, sizeof(rest)) ||
                       strlen(rest) + 3 > sizeof(out->path);
    if (!out->path_unsure) {
        snprintf(out->path, sizeof(out->path), "%s%s", drive, rest);
    }
    if (!to_utf8(base_of(now), out->now_name, sizeof(out->now_name))) {
        out->name_unsure = true;
    }
    if (!to_utf8(now, out->now_path, sizeof(out->now_path))) {
        out->path_unsure = true;
    }
}

pmx_status pmx_procinfo_for_pid(uint32_t pid, pmx_proc_info *out) {
    if (out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->pid = pid;
    if (pid == 0 || pid == 4) { /* the kernel's own; it has no image to ask for */
        pmx_strlcpy(out->name, "System", sizeof(out->name));
        return PMX_OK;
    }

    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (h == NULL) {
        return PMX_ERR_NOT_FOUND;
    }
    FILETIME created, x, k, u;
    if (GetProcessTimes(h, &created, &x, &k, &u)) {
        out->started = ((uint64_t)created.dwHighDateTime << 32) | created.dwLowDateTime;
    }
    /* As long as Windows lets a path get. The native one is as it was at the start, and
     * still there when the process is ending; the other follows the file. */
    const DWORD most = 32768;
    WCHAR *started = (WCHAR *)malloc(most * sizeof(WCHAR));
    WCHAR *now = (WCHAR *)malloc(most * sizeof(WCHAR));
    WCHAR *full = (WCHAR *)malloc(most * sizeof(WCHAR));
    bool some = false;
    if (started != NULL && now != NULL && full != NULL) {
        DWORD n = most, m = most;
        some = QueryFullProcessImageNameW(h, PROCESS_NAME_NATIVE, started, &n) && n > 0;
        bool where = QueryFullProcessImageNameW(h, 0, now, &m) && m > 0;
        /* Started by a short name, it keeps that, but rules are about the real one. Only
         * the disk knows it. A server may take long to answer or be gone, and everybody
         * else would wait for that, so there it stays open. */
        const bool may_be_short = where && wcschr(now, L'~') != NULL;
        const DWORD longer =
            may_be_short && on_own_disk(now) ? GetLongPathNameW(now, full, most) : 0;
        const bool have_long = longer > 0 && longer < most;
        pmx_procinfo_from_paths(out, some ? started : NULL,
                                !where ? NULL : have_long ? full : now);
        if (may_be_short && !have_long) {
            out->name_unsure = out->path_unsure = true;
        }
    }
    CloseHandle(h);
    free(started);
    free(now);
    free(full);
    return some && out->started != 0 ? PMX_OK : PMX_ERR_NOT_FOUND;
}

/* Scan the IPv4 owner-PID TCP table; call `match` for each row. Returns the
 * owning PID of the first matching row, or 0. */
static DWORD find_owner(uint32_t local_addr, pmx_port local_port,
                        uint32_t remote_addr, pmx_port remote_port,
                        bool port_only) {
    DWORD size = 0;
    if (GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL,
                            0) != ERROR_INSUFFICIENT_BUFFER) {
        return 0;
    }
    MIB_TCPTABLE_OWNER_PID *tbl = (MIB_TCPTABLE_OWNER_PID *)malloc(size);
    if (tbl == NULL) {
        return 0;
    }
    DWORD owner = 0;
    if (GetExtendedTcpTable(tbl, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL,
                            0) == NO_ERROR) {
        for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
            MIB_TCPROW_OWNER_PID *r = &tbl->table[i];
            uint16_t lp = ntohs((uint16_t)(r->dwLocalPort & 0xFFFF));
            if (lp != local_port) {
                continue;
            }
            if (!port_only) {
                uint16_t rp = ntohs((uint16_t)(r->dwRemotePort & 0xFFFF));
                if (local_addr != 0 && r->dwLocalAddr != htonl(local_addr)) {
                    continue;
                }
                if (remote_port != 0 && rp != remote_port) {
                    continue;
                }
                if (remote_addr != 0 && r->dwRemoteAddr != htonl(remote_addr)) {
                    continue;
                }
            }
            owner = r->dwOwningPid;
            break;
        }
    }
    free(tbl);
    return owner;
}

pmx_status pmx_procinfo_by_local_port(pmx_port local_port, pmx_proc_info *out) {
    if (out == NULL || local_port == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    DWORD pid = find_owner(0, local_port, 0, 0, true);
    if (pid == 0) {
        return PMX_ERR_NOT_FOUND;
    }
    return pmx_procinfo_for_pid((uint32_t)pid, out);
}

pmx_status pmx_procinfo_for_tcp(uint32_t local_addr, pmx_port local_port,
                                uint32_t remote_addr, pmx_port remote_port,
                                pmx_proc_info *out) {
    if (out == NULL || local_port == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    DWORD pid = find_owner(local_addr, local_port, remote_addr, remote_port, false);
    if (pid == 0) {
        /* Fall back to a port-only match (the tuple can race the table). */
        pid = find_owner(0, local_port, 0, 0, true);
    }
    if (pid == 0) {
        return PMX_ERR_NOT_FOUND;
    }
    return pmx_procinfo_for_pid((uint32_t)pid, out);
}

/* One of the four owner tables, or NULL. The caller frees it. */
static void *owner_table(bool tcp, ULONG family) {
    ULONG size = 32 * 1024;
    for (int attempt = 0; attempt < 5; attempt++) {
        void *t = malloc(size);
        if (t == NULL) {
            return NULL;
        }
        DWORD rc = tcp ? GetExtendedTcpTable(t, &size, FALSE, family,
                                             TCP_TABLE_OWNER_PID_ALL, 0)
                       : GetExtendedUdpTable(t, &size, FALSE, family,
                                             UDP_TABLE_OWNER_PID, 0);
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

static bool port_is(DWORD field, pmx_port port) {
    return ntohs((u_short)(field & 0xFFFF)) == port;
}

static bool all_zero(const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    while (n-- > 0) {
        if (*b++ != 0) {
            return false;
        }
    }
    return true;
}

/* A row without an owner is a connection the system is winding down. */
static void add_owner(DWORD owner, uint32_t *pid, size_t max, size_t *count) {
    for (size_t i = 0; i < *count && i < max; i++) {
        if (pid[i] == owner) {
            return;
        }
    }
    if (owner != 0) {
        if (*count < max) {
            pid[*count] = owner;
        }
        (*count)++;
    }
}

bool pmx_procinfo_udp_ports(pmx_udp_port_fn fn, void *user) {
    void *a = owner_table(false, AF_INET), *b = owner_table(false, AF_INET6);
    const MIB_UDPTABLE_OWNER_PID *v4 = (const MIB_UDPTABLE_OWNER_PID *)a;
    const MIB_UDP6TABLE_OWNER_PID *v6 = (const MIB_UDP6TABLE_OWNER_PID *)b;
    for (DWORD i = 0; v4 != NULL && i < v4->dwNumEntries; i++) {
        fn(user, 4, ntohs((u_short)v4->table[i].dwLocalPort), v4->table[i].dwOwningPid);
    }
    for (DWORD i = 0; v6 != NULL && i < v6->dwNumEntries; i++) {
        const MIB_UDP6ROW_OWNER_PID *r = &v6->table[i];
        const pmx_port port = ntohs((u_short)r->dwLocalPort);
        fn(user, 6, port, r->dwOwningPid);
        /* One for both families is in the IPv4 table as well, but not on every Windows. */
        bool listed = !all_zero(r->ucLocalAddr, 16);
        for (DWORD j = 0; v4 != NULL && j < v4->dwNumEntries && !listed; j++) {
            listed = port_is(v4->table[j].dwLocalPort, port) &&
                     v4->table[j].dwOwningPid == r->dwOwningPid;
        }
        if (!listed) {
            fn(user, 4, port, r->dwOwningPid);
        }
    }
    free(a);
    free(b);
    return a != NULL && b != NULL;
}

size_t pmx_procinfo_owners(const pmx_conn_key *key, uint32_t *pid, size_t max) {
    size_t n = 0;
    if (key == NULL || pid == NULL || max == 0) {
        return 0;
    }
    const bool v6 = key->family == 6, tcp = key->proto == PMX_PROTO_TCP;
    void *t = tcp && !v6 ? owner_table(true, AF_INET) : NULL;
    const MIB_TCPTABLE_OWNER_PID *t4 = (const MIB_TCPTABLE_OWNER_PID *)t;
    for (DWORD i = 0; t4 != NULL && i < t4->dwNumEntries; i++) {
        const MIB_TCPROW_OWNER_PID *r = &t4->table[i];
        if (port_is(r->dwLocalPort, key->lport) && port_is(r->dwRemotePort, key->rport) &&
            memcmp(&r->dwLocalAddr, key->laddr, 4) == 0 &&
            memcmp(&r->dwRemoteAddr, key->raddr, 4) == 0) {
            add_owner(r->dwOwningPid, pid, max, &n);
        }
    }
    free(t);
    t = tcp && v6 ? owner_table(true, AF_INET6) : NULL;
    const MIB_TCP6TABLE_OWNER_PID *t6 = (const MIB_TCP6TABLE_OWNER_PID *)t;
    for (DWORD i = 0; t6 != NULL && i < t6->dwNumEntries; i++) {
        const MIB_TCP6ROW_OWNER_PID *r = &t6->table[i];
        if (port_is(r->dwLocalPort, key->lport) && port_is(r->dwRemotePort, key->rport) &&
            memcmp(r->ucLocalAddr, key->laddr, 16) == 0 &&
            memcmp(r->ucRemoteAddr, key->raddr, 16) == 0) {
            add_owner(r->dwOwningPid, pid, max, &n);
        }
    }
    free(t);
    t = !tcp && !v6 ? owner_table(false, AF_INET) : NULL;
    const MIB_UDPTABLE_OWNER_PID *u4 = (const MIB_UDPTABLE_OWNER_PID *)t;
    for (DWORD i = 0; u4 != NULL && i < u4->dwNumEntries; i++) {
        const MIB_UDPROW_OWNER_PID *r = &u4->table[i];
        if (port_is(r->dwLocalPort, key->lport) &&
            (r->dwLocalAddr == 0 || memcmp(&r->dwLocalAddr, key->laddr, 4) == 0)) {
            add_owner(r->dwOwningPid, pid, max, &n);
        }
    }
    free(t);
    /* Also for IPv4: a dual-stack socket is only listed in the IPv6 table. */
    t = !tcp ? owner_table(false, AF_INET6) : NULL;
    const MIB_UDP6TABLE_OWNER_PID *u6 = (const MIB_UDP6TABLE_OWNER_PID *)t;
    for (DWORD i = 0; u6 != NULL && i < u6->dwNumEntries; i++) {
        const MIB_UDP6ROW_OWNER_PID *r = &u6->table[i];
        if (port_is(r->dwLocalPort, key->lport) &&
            (all_zero(r->ucLocalAddr, 16) ||
             (v6 && memcmp(r->ucLocalAddr, key->laddr, 16) == 0))) {
            add_owner(r->dwOwningPid, pid, max, &n);
        }
    }
    free(t);
    return n;
}

#else /* !_WIN32 */

void pmx_procinfo_from_paths(pmx_proc_info *out, const wchar_t *started,
                             const wchar_t *now) {
    (void)started;
    (void)now;
    out->name_unsure = out->path_unsure = true;
}

bool pmx_procinfo_udp_ports(pmx_udp_port_fn fn, void *user) {
    (void)fn;
    (void)user;
    return false;
}
size_t pmx_procinfo_owners(const pmx_conn_key *key, uint32_t *pid, size_t max) {
    (void)key;
    (void)pid;
    (void)max;
    return 0;
}

pmx_status pmx_procinfo_for_pid(uint32_t pid, pmx_proc_info *out) {
    (void)pid;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    return PMX_ERR_UNSUPPORTED;
}
pmx_status pmx_procinfo_by_local_port(pmx_port local_port, pmx_proc_info *out) {
    (void)local_port;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    return PMX_ERR_UNSUPPORTED;
}
pmx_status pmx_procinfo_for_tcp(uint32_t local_addr, pmx_port local_port,
                                uint32_t remote_addr, pmx_port remote_port,
                                pmx_proc_info *out) {
    (void)local_addr;
    (void)local_port;
    (void)remote_addr;
    (void)remote_port;
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    return PMX_ERR_UNSUPPORTED;
}

#endif

pmx_status pmx_procinfo_owner(const pmx_conn_key *key, uint32_t *pid) {
    if (key == NULL || pid == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    size_t n = pmx_procinfo_owners(key, pid, 1);
    return n == 1 ? PMX_OK : n == 0 ? PMX_ERR_NOT_FOUND : PMX_ERR_STATE;
}

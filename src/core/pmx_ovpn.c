#include "pmx_ovpn.h"

#include "proximight/pmx_log.h"
#include "proximight/pmx_proc.h"
#include "proximight/pmx_protect.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROMPT "ENTER PASSWORD:"
#define ACCEPTED "SUCCESS:"

static void set_why(char *why, size_t cap, const char *text) {
    if (why != NULL && cap > 0) {
        pmx_strlcpy(why, text, cap);
    }
}

static int left_until(uint64_t end_ms) {
    uint64_t now = pmx_now_ms();
    return now >= end_ms ? 0 : (int)(end_ms - now);
}

/* ---- the conversation ----------------------------------------------------- */

/* Read one line without its line end. Byte by byte, because what follows the
 * line belongs to the next step; the replies are a few hundred bytes. */
static pmx_status read_line(pmx_socket s, char *line, size_t cap, size_t *budget,
                            uint64_t end_ms) {
    size_t n = 0;
    for (;;) {
        int left = left_until(end_ms);
        if (left <= 0) {
            return PMX_ERR_TIMEOUT;
        }
        if (*budget == 0) {
            return PMX_ERR_PARSE;
        }
        char c = 0;
        pmx_status st = pmx_recv_exact(s, &c, 1, left);
        if (st != PMX_OK) {
            return st;
        }
        (*budget)--;
        if (c == '\n') {
            break;
        }
        if (n + 1 >= cap) {
            return PMX_ERR_PARSE;
        }
        line[n++] = c;
    }
    if (n > 0 && line[n - 1] == '\r') {
        n--;
    }
    line[n] = '\0';
    return PMX_OK;
}

static pmx_status no_answer(pmx_status st, char *why, size_t why_cap) {
    set_why(why, why_cap,
            st == PMX_ERR_TIMEOUT ? "OpenVPN did not answer in time"
            : st == PMX_ERR_PARSE ? "the control port sent something unexpected"
                                  : "OpenVPN closed the control connection");
    return st;
}

pmx_status pmx_ovpn_exchange(pmx_socket s, const char *password,
                             const char *command, int timeout_ms, char *out,
                             size_t cap, char *why, size_t why_cap) {
    if (password == NULL || password[0] == '\0' || command == NULL ||
        out == NULL || cap == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    out[0] = '\0';
    set_why(why, why_cap, "");
    uint64_t end_ms = pmx_now_ms() + (uint64_t)timeout_ms;

    /* The prompt, exactly and from the first byte. A port that greets us any
     * other way is open to everyone or is not OpenVPN, and learns nothing. */
    for (size_t i = 0; i < sizeof(PROMPT) - 1; i++) {
        char c = 0;
        int left = left_until(end_ms);
        pmx_status st = left > 0 ? pmx_recv_exact(s, &c, 1, left) : PMX_ERR_TIMEOUT;
        if (st == PMX_OK && c != PROMPT[i]) {
            st = PMX_ERR_PARSE;
        }
        if (st != PMX_OK) {
            return no_answer(st, why, why_cap);
        }
    }

    char login[PMX_OVPN_PASSWORD_LEN + 2];
    int n = snprintf(login, sizeof(login), "%s\n", password);
    pmx_status st = (n > 0 && (size_t)n < sizeof(login))
                        ? pmx_send_all(s, login, (size_t)n)
                        : PMX_ERR_INVALID_ARG;
    pmx_protect_wipe(login, sizeof(login));
    if (st != PMX_OK) {
        return no_answer(st, why, why_cap);
    }

    char line[1024];
    size_t budget = cap + sizeof(line); /* the reply, and some chatter around it */
    st = read_line(s, line, sizeof(line), &budget, end_ms);
    if (st != PMX_OK) {
        return no_answer(st, why, why_cap);
    }
    if (strncmp(line, ACCEPTED, sizeof(ACCEPTED) - 1) != 0) {
        set_why(why, why_cap, "OpenVPN refused ProxiMight's control password");
        return PMX_ERR_PERMISSION;
    }

    char cmd[64];
    n = snprintf(cmd, sizeof(cmd), "%s\n", command);
    if (n <= 0 || (size_t)n >= sizeof(cmd)) {
        return PMX_ERR_INVALID_ARG;
    }
    st = pmx_send_all(s, cmd, (size_t)n);
    size_t used = 0;
    while (st == PMX_OK) {
        st = read_line(s, line, sizeof(line), &budget, end_ms);
        if (st != PMX_OK) {
            break;
        }
        if (line[0] == '>') {
            continue; /* a notice, not part of the reply */
        }
        size_t len = strlen(line);
        if (used + len + 2 > cap) {
            st = PMX_ERR_PARSE;
            break;
        }
        memcpy(out + used, line, len);
        used += len;
        out[used++] = '\n';
        out[used] = '\0';
        if (strcmp(line, "END") == 0) {
            return PMX_OK;
        }
    }
    out[0] = '\0';
    return no_answer(st, why, why_cap);
}

pmx_status pmx_ovpn_free_port(pmx_port *out) {
    if (out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_socket s = PMX_INVALID_SOCKET;
    pmx_status st = pmx_tcp_listen("127.0.0.1", 0, &s, out);
    if (st == PMX_OK) {
        pmx_socket_close(s);
    }
    return st;
}

/* ---- Windows: the file, and who is behind a port --------------------------- */
#if defined(_WIN32)

#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <wchar.h>

#define FILE_PREFIX L"proximight-ovpn-"

/* Rows between 127.0.0.1:lport and 127.0.0.1:rport, or listeners on lport when
 * rport is 0. *foreign is set when one of them belongs to another process. */
static int count_rows(pmx_port lport, pmx_port rport, uint32_t pid, bool *foreign) {
    MIB_TCPTABLE_OWNER_PID *t = NULL;
    DWORD size = 16 * 1024;
    DWORD rc = ERROR_INSUFFICIENT_BUFFER;
    for (int i = 0; i < 5 && rc == ERROR_INSUFFICIENT_BUFFER; i++) {
        free(t);
        size += 4096; /* the table can grow between two calls */
        t = (MIB_TCPTABLE_OWNER_PID *)malloc(size);
        if (t == NULL) {
            return 0;
        }
        rc = GetExtendedTcpTable(t, &size, FALSE, AF_INET,
                                 TCP_TABLE_OWNER_PID_ALL, 0);
    }
    int found = 0;
    *foreign = false;
    if (rc == NO_ERROR) {
        const DWORD loopback = htonl(INADDR_LOOPBACK);
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            const MIB_TCPROW_OWNER_PID *r = &t->table[i];
            if (ntohs((u_short)r->dwLocalPort) != lport) {
                continue;
            }
            if (rport == 0) {
                /* A listener on every address can take our connection too. */
                if (r->dwState != MIB_TCP_STATE_LISTEN ||
                    (r->dwLocalAddr != loopback && r->dwLocalAddr != 0)) {
                    continue;
                }
            } else if (r->dwState != MIB_TCP_STATE_ESTAB ||
                       r->dwLocalAddr != loopback ||
                       r->dwRemoteAddr != loopback ||
                       ntohs((u_short)r->dwRemotePort) != rport) {
                continue;
            }
            found++;
            if (r->dwOwningPid != pid) {
                *foreign = true;
            }
        }
    }
    free(t);
    return found;
}

bool pmx_ovpn_port_is_ours(pmx_port port, uint32_t pid) {
    bool foreign = false;
    return port != 0 && pid != 0 && count_rows(port, 0, pid, &foreign) > 0 &&
           !foreign;
}

static const char *const STRANGER =
    "another program is on OpenVPN's control port, so it was left alone";

pmx_status pmx_ovpn_exchange_with(pmx_socket s, pmx_port port, uint32_t pid,
                                  const char *password, const char *command,
                                  int timeout_ms, char *out, size_t cap, char *why,
                                  size_t why_cap) {
    if (out != NULL && cap > 0) {
        out[0] = '\0';
    }
    struct sockaddr_in me;
    int len = sizeof(me);
    bool foreign = true;
    if (getsockname((SOCKET)s, (struct sockaddr *)&me, &len) != 0 ||
        count_rows(port, ntohs(me.sin_port), pid, &foreign) != 1 || foreign) {
        set_why(why, why_cap, STRANGER);
        return PMX_ERR_PERMISSION;
    }
    return pmx_ovpn_exchange(s, password, command, timeout_ms, out, cap, why, why_cap);
}

pmx_status pmx_ovpn_ask(pmx_port port, uint32_t pid, const char *password,
                        const char *command, int timeout_ms, char *out,
                        size_t cap, char *why, size_t why_cap) {
    if (out != NULL && cap > 0) {
        out[0] = '\0';
    }
    if (!pmx_ovpn_port_is_ours(port, pid)) {
        set_why(why, why_cap, STRANGER);
        return PMX_ERR_PERMISSION;
    }
    pmx_socket s = PMX_INVALID_SOCKET;
    pmx_status st = pmx_tcp_connect("127.0.0.1", port, timeout_ms, &s);
    if (st != PMX_OK) {
        set_why(why, why_cap, "OpenVPN's control port cannot be reached");
        return st;
    }
    /* The listener can have changed since the check, so this looks at who holds the
     * other end of this very connection before it says anything. */
    st = pmx_ovpn_exchange_with(s, port, pid, password, command, timeout_ms, out,
                                cap, why, why_cap);
    pmx_socket_close(s);
    return st;
}

/* Elevated: administrators only, so that a program of the same user without
 * those rights cannot read the password. Otherwise: this user only. */
static PSECURITY_DESCRIPTOR file_security(void) {
    WCHAR sddl[256];
    if (pmx_proc_is_elevated()) {
        wcscpy_s(sddl, 256, L"O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)");
    } else {
        HANDLE token = NULL;
        BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        DWORD size = 0;
        LPWSTR sid = NULL;
        bool ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
                  GetTokenInformation(token, TokenUser, buf, sizeof(buf), &size) &&
                  ConvertSidToStringSidW(((TOKEN_USER *)buf)->User.Sid, &sid);
        if (token != NULL) {
            CloseHandle(token);
        }
        if (!ok) {
            return NULL;
        }
        swprintf(sddl, 256, L"D:P(A;;FA;;;%s)", sid);
        LocalFree(sid);
    }
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, NULL)) {
        return NULL;
    }
    return sd;
}

static bool random_hex(char *out, size_t digits) {
    unsigned char raw[PMX_OVPN_PASSWORD_LEN / 2];
    if (digits / 2 > sizeof(raw) ||
        !BCRYPT_SUCCESS(BCryptGenRandom(NULL, raw, (ULONG)(digits / 2),
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return false;
    }
    for (size_t i = 0; i < digits / 2; i++) {
        snprintf(out + i * 2, 3, "%02x", raw[i]);
    }
    pmx_protect_wipe(raw, sizeof(raw));
    return true;
}

pmx_status pmx_ovpn_secret_create(pmx_ovpn_secret *s) {
    if (s == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(s, 0, sizeof(*s));
    char tag[17];
    WCHAR dir[MAX_PATH + 1];
    WCHAR path[MAX_PATH + 64];
    DWORD n = GetTempPathW(MAX_PATH + 1, dir);
    if (n == 0 || n > MAX_PATH || !random_hex(tag, 16) ||
        !random_hex(s->password, PMX_OVPN_PASSWORD_LEN)) {
        pmx_ovpn_secret_wipe(s);
        return PMX_ERR_IO;
    }
    swprintf(path, MAX_PATH + 64, L"%s" FILE_PREFIX L"%hs.txt", dir, tag);

    PSECURITY_DESCRIPTOR sd = file_security();
    if (sd == NULL) {
        pmx_ovpn_secret_wipe(s);
        return PMX_ERR_IO;
    }
    SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
    /* Others may read while we hold it, which OpenVPN needs, but nobody can
     * write, rename or delete it. */
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_NEW,
                           FILE_ATTRIBUTE_TEMPORARY, NULL);
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) {
        pmx_ovpn_secret_wipe(s);
        return PMX_ERR_IO;
    }
    s->file = h;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, s->path,
                            sizeof(s->path), NULL, NULL) == 0) {
        s->path[0] = '\0';
        CloseHandle(h);
        s->file = NULL;
        DeleteFileW(path);
        pmx_ovpn_secret_wipe(s);
        return PMX_ERR_IO;
    }

    /* A disk without permissions (FAT) would leave the file open to everyone. */
    DWORD flags = 0, wrote = 0;
    bool ok = GetVolumeInformationByHandleW(h, NULL, 0, NULL, NULL, &flags, NULL, 0) &&
              (flags & FILE_PERSISTENT_ACLS) != 0 &&
              WriteFile(h, s->password, PMX_OVPN_PASSWORD_LEN, &wrote, NULL) &&
              wrote == PMX_OVPN_PASSWORD_LEN && WriteFile(h, "\n", 1, &wrote, NULL);
    if (!ok) {
        pmx_ovpn_secret_wipe(s);
        return PMX_ERR_IO;
    }
    return PMX_OK;
}

bool pmx_ovpn_secret_drop_file(pmx_ovpn_secret *s) {
    if (s == NULL || s->path[0] == '\0') {
        return true;
    }
    if (s->file != NULL) {
        CloseHandle((HANDLE)s->file);
        s->file = NULL;
    }
    WCHAR path[MAX_PATH + 64];
    if (MultiByteToWideChar(CP_UTF8, 0, s->path, -1, path, MAX_PATH + 64) != 0 &&
        !DeleteFileW(path) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        return false;
    }
    s->path[0] = '\0';
    return true;
}

void pmx_ovpn_secret_wipe(pmx_ovpn_secret *s) {
    if (s == NULL) {
        return;
    }
    /* OpenVPN or a virus scanner can have it open for a moment. */
    for (int i = 0; i < 20 && !pmx_ovpn_secret_drop_file(s); i++) {
        pmx_sleep_ms(25);
    }
    if (s->path[0] != '\0') {
        PMX_LOGW("[vpn] a used control password file could not be deleted yet");
    }
    pmx_protect_wipe(s, sizeof(*s));
}

void pmx_ovpn_secret_sweep(void) {
    WCHAR dir[MAX_PATH + 1];
    WCHAR path[MAX_PATH * 2 + 64];
    DWORD n = GetTempPathW(MAX_PATH + 1, dir);
    if (n == 0 || n > MAX_PATH) {
        return;
    }
    swprintf(path, MAX_PATH * 2 + 64, L"%s" FILE_PREFIX L"*.txt", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(path, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        return;
    }
    do {
        /* Fails for a file that another running ProxiMight still holds. */
        swprintf(path, MAX_PATH * 2 + 64, L"%s%s", dir, fd.cFileName);
        DeleteFileW(path);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

#else /* Tunnels are only started on Windows. */

pmx_status pmx_ovpn_secret_create(pmx_ovpn_secret *s) {
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
    return PMX_ERR_UNSUPPORTED;
}
bool pmx_ovpn_secret_drop_file(pmx_ovpn_secret *s) {
    (void)s;
    return true;
}
void pmx_ovpn_secret_wipe(pmx_ovpn_secret *s) {
    if (s != NULL) {
        pmx_protect_wipe(s, sizeof(*s));
    }
}
void pmx_ovpn_secret_sweep(void) {}
bool pmx_ovpn_port_is_ours(pmx_port port, uint32_t pid) {
    (void)port;
    (void)pid;
    return false;
}
pmx_status pmx_ovpn_ask(pmx_port port, uint32_t pid, const char *password,
                        const char *command, int timeout_ms, char *out,
                        size_t cap, char *why, size_t why_cap) {
    (void)port;
    (void)pid;
    (void)password;
    (void)command;
    (void)timeout_ms;
    if (out != NULL && cap > 0) {
        out[0] = '\0';
    }
    set_why(why, why_cap, "not available on this system");
    return PMX_ERR_UNSUPPORTED;
}

#endif

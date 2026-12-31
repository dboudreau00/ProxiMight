#include "proximight/pmx_dnsclient.h"
#include "proximight/pmx_net.h"

#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <stdlib.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

#define DNS_HEADER 12
#define DNS_NAME_MAX 253

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

static char lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

size_t pmx_dns_build_query(uint16_t id, const char *name, uint16_t qtype,
                           uint8_t *out, size_t cap) {
    if (name == NULL || out == NULL) {
        return 0;
    }
    size_t len = strlen(name);
    if (len > 0 && name[len - 1] == '.') {
        len--;
    }
    if (len == 0 || len > DNS_NAME_MAX || cap < DNS_HEADER + len + 2 + 4) {
        return 0;
    }
    memset(out, 0, DNS_HEADER);
    out[0] = (uint8_t)(id >> 8);
    out[1] = (uint8_t)id;
    out[2] = 0x01; /* recursion desired */
    out[5] = 1;    /* one question */
    size_t n = DNS_HEADER;
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i < len && name[i] != '.') {
            continue;
        }
        const size_t label = i - start;
        if (label == 0 || label > 63) {
            return 0;
        }
        out[n++] = (uint8_t)label;
        memcpy(out + n, name + start, label);
        n += label;
        start = i + 1;
    }
    out[n++] = 0;
    out[n++] = (uint8_t)(qtype >> 8);
    out[n++] = (uint8_t)qtype;
    out[n++] = 0;
    out[n++] = 1; /* class IN */
    return n;
}

/* Step over an encoded name. Returns the offset behind it, 0 when malformed. A
 * pointer ends a name, and where it points does not matter here. */
static size_t skip_name(const uint8_t *msg, size_t len, size_t at) {
    size_t total = 0;
    while (at < len) {
        const uint8_t l = msg[at];
        if ((l & 0xC0) == 0xC0) {
            return at + 2 <= len ? at + 2 : 0;
        }
        if ((l & 0xC0) != 0) {
            return 0;
        }
        at++;
        if (l == 0) {
            return at;
        }
        total += (size_t)l + 1;
        if (total > DNS_NAME_MAX + 1 || at + l > len) {
            return 0;
        }
        at += l;
    }
    return 0;
}

pmx_status pmx_dns_parse_answer(const uint8_t *msg, size_t len, uint16_t id,
                                const char *name, uint16_t qtype,
                                pmx_ip_text *out, size_t max, size_t *count) {
    if (msg == NULL || name == NULL || out == NULL || count == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    uint8_t asked[DNS_HEADER + DNS_NAME_MAX + 2 + 4];
    const size_t qlen = pmx_dns_build_query(id, name, qtype, asked, sizeof(asked));
    /* The question must come back exactly as asked, in any letter case. */
    if (qlen == 0 || len < qlen || rd16(msg) != id || (msg[2] & 0x80) == 0 ||
        rd16(msg + 4) != 1) {
        return PMX_ERR_PARSE;
    }
    for (size_t i = DNS_HEADER; i < qlen; i++) {
        if (lower((char)msg[i]) != lower((char)asked[i])) {
            return PMX_ERR_PARSE;
        }
    }
    if ((msg[3] & 0x0F) != 0) {
        return PMX_ERR_DNS; /* the server says no */
    }
    const uint16_t answers = rd16(msg + 6);
    const size_t want = qtype == PMX_DNS_AAAA ? 16 : 4;
    size_t at = qlen;
    size_t found = 0;
    for (uint16_t i = 0; i < answers; i++) {
        at = skip_name(msg, len, at);
        if (at == 0 || at + 10 > len) {
            return PMX_ERR_PARSE;
        }
        const uint16_t type = rd16(msg + at);
        const uint16_t cls = rd16(msg + at + 2);
        const size_t rdlen = rd16(msg + at + 8);
        at += 10;
        if (at + rdlen > len) {
            return PMX_ERR_PARSE;
        }
        if (type == qtype && cls == 1) {
            char text[PMX_MAX_IP];
            if (rdlen != want ||
                inet_ntop(want == 16 ? AF_INET6 : AF_INET, msg + at, text,
                          sizeof(text)) == NULL) {
                return PMX_ERR_PARSE;
            }
            bool known = false;
            for (size_t k = 0; k < *count && !known; k++) {
                known = strcmp(out[k], text) == 0;
            }
            if (!known && *count < max) {
                pmx_strlcpy(out[(*count)++], text, sizeof(pmx_ip_text));
            }
            found++;
        }
        at += rdlen;
    }
    return found > 0 ? PMX_OK : PMX_ERR_DNS;
}

/* 2^12 ports and 2^16 query numbers: guessing an answer is as hard as with most
 * resolvers, and the block is small enough to mean something in a filter. */
#define SOURCE_PORTS 4096

#if defined(_WIN32)

static INIT_ONCE g_ports_once = INIT_ONCE_STATIC_INIT;
static uint16_t g_first_port;

static uint16_t random16(void) {
    uint16_t v = 0;
    BCryptGenRandom(NULL, (PUCHAR)&v, sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return v;
}

static BOOL CALLBACK pick_ports(PINIT_ONCE once, PVOID arg, PVOID *ctx) {
    (void)once;
    (void)arg;
    (void)ctx;
    /* Below the ports Windows hands out by itself (49152 and up). */
    g_first_port = (uint16_t)(16384 + random16() % (49152 - 16384 - SOURCE_PORTS));
    return TRUE;
}

void pmx_dns_source_ports(uint16_t *from, uint16_t *to) {
    InitOnceExecuteOnce(&g_ports_once, pick_ports, NULL, NULL);
    *from = g_first_port;
    *to = (uint16_t)(g_first_port + SOURCE_PORTS - 1);
}

/* Some ports are taken or reserved, so try a few. */
static bool bind_source(SOCKET s, int family) {
    uint16_t from, to;
    pmx_dns_source_ports(&from, &to);
    const BOOL alone = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&alone,
               sizeof(alone));
    for (int i = 0; i < 32; i++) {
        struct sockaddr_storage any;
        const u_short port = htons((u_short)(from + random16() % SOURCE_PORTS));
        memset(&any, 0, sizeof(any));
        any.ss_family = (ADDRESS_FAMILY)family;
        if (family == AF_INET) {
            ((struct sockaddr_in *)&any)->sin_port = port;
        } else {
            ((struct sockaddr_in6 *)&any)->sin6_port = port;
        }
        if (bind(s, (const struct sockaddr *)&any,
                 family == AF_INET ? (int)sizeof(struct sockaddr_in)
                                   : (int)sizeof(struct sockaddr_in6)) == 0) {
            return true;
        }
    }
    return false;
}

#define MAX_SERVERS 8
#define TRIES 2
#define WAIT_MS 1500

typedef struct dns_server {
    struct sockaddr_storage sa;
    int len;
} dns_server;

static size_t system_servers(dns_server *out, size_t max) {
    size_t n = 0;
    ULONG size = 16 * 1024;
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    IP_ADAPTER_ADDRESSES *aa = NULL;
    for (int i = 0; i < 4 && rc == ERROR_BUFFER_OVERFLOW; i++) {
        free(aa);
        aa = (IP_ADAPTER_ADDRESSES *)malloc(size);
        if (aa == NULL) {
            return 0;
        }
        rc = GetAdaptersAddresses(AF_UNSPEC,
                                  GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST |
                                      GAA_FLAG_SKIP_MULTICAST |
                                      GAA_FLAG_SKIP_FRIENDLY_NAME,
                                  NULL, aa, &size);
    }
    for (IP_ADAPTER_ADDRESSES *a = aa; rc == ERROR_SUCCESS && a != NULL;
         a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) {
            continue;
        }
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress;
             d != NULL && n < max; d = d->Next) {
            const int len = d->Address.iSockaddrLength;
            if (d->Address.lpSockaddr == NULL || len <= 0 ||
                (size_t)len > sizeof(out[n].sa)) {
                continue;
            }
            memset(&out[n], 0, sizeof(out[n]));
            memcpy(&out[n].sa, d->Address.lpSockaddr, (size_t)len);
            out[n].len = len;
            if (out[n].sa.ss_family == AF_INET) {
                ((struct sockaddr_in *)&out[n].sa)->sin_port = htons(53);
            } else {
                ((struct sockaddr_in6 *)&out[n].sa)->sin6_port = htons(53);
            }
            n++;
        }
    }
    free(aa);
    return n;
}

/* One question to one server. PMX_ERR_TIMEOUT when nothing usable came back. */
static pmx_status ask(const dns_server *srv, const char *host, uint16_t qtype,
                      bool (*cancelled)(void *), void *cancel_ctx,
                      pmx_ip_text *out, size_t max, size_t *count) {
    const uint16_t id = random16();
    uint8_t q[512];
    const size_t qlen = pmx_dns_build_query(id, host, qtype, q, sizeof(q));
    if (qlen == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    SOCKET s = socket(srv->sa.ss_family, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET) {
        return PMX_ERR_NET;
    }
    /* Connected, so only this server's answers are delivered. */
    pmx_status st = PMX_ERR_TIMEOUT;
    if (!bind_source(s, srv->sa.ss_family) ||
        connect(s, (const struct sockaddr *)&srv->sa, srv->len) != 0 ||
        send(s, (const char *)q, (int)qlen, 0) != (int)qlen) {
        closesocket(s);
        return PMX_ERR_NET;
    }
    const uint64_t start = pmx_now_ms();
    while (st == PMX_ERR_TIMEOUT && pmx_now_ms() - start < WAIT_MS &&
           !cancelled(cancel_ctx)) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(s, &r);
        struct timeval tv = {0, 50 * 1000};
        if (select(0, &r, NULL, NULL, &tv) != 1) {
            continue;
        }
        uint8_t msg[1500];
        const int n = recv(s, (char *)msg, sizeof(msg), 0);
        if (n < 0) {
            st = PMX_ERR_NET;
        } else {
            const pmx_status ps = pmx_dns_parse_answer(
                msg, (size_t)n, id, host, qtype, out, max, count);
            if (ps != PMX_ERR_PARSE) {
                st = ps;
            }
        }
    }
    closesocket(s);
    return st;
}

pmx_status pmx_dns_resolve_direct(const char *host, bool (*cancelled)(void *),
                                  void *cancel_ctx, pmx_ip_text *out, size_t max,
                                  size_t *count) {
    static const uint16_t kTypes[] = {PMX_DNS_A, PMX_DNS_AAAA};
    dns_server srv[MAX_SERVERS];
    const size_t n = system_servers(srv, MAX_SERVERS);
    *count = 0;
    for (int t = 0; t < TRIES; t++) {
        for (size_t i = 0; i < n; i++) {
            bool answered = false;
            for (size_t k = 0; k < PMX_ARRAY_LEN(kTypes); k++) {
                const pmx_status st = ask(&srv[i], host, kTypes[k], cancelled,
                                          cancel_ctx, out, max, count);
                if (cancelled(cancel_ctx)) {
                    return PMX_ERR_DNS;
                }
                if (st != PMX_OK && st != PMX_ERR_DNS) {
                    break; /* this server is not answering; try the next */
                }
                answered = true;
            }
            if (answered) {
                return *count > 0 ? PMX_OK : PMX_ERR_DNS;
            }
        }
    }
    return PMX_ERR_DNS;
}

#else

void pmx_dns_source_ports(uint16_t *from, uint16_t *to) {
    *from = *to = 0;
}

pmx_status pmx_dns_resolve_direct(const char *host, bool (*cancelled)(void *),
                                  void *cancel_ctx, pmx_ip_text *out, size_t max,
                                  size_t *count) {
    (void)host;
    (void)cancelled;
    (void)cancel_ctx;
    (void)out;
    (void)max;
    *count = 0;
    return PMX_ERR_UNSUPPORTED;
}

#endif

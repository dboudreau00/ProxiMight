/*
 * lockdown_probe.c: one network attempt, made by a program that is not
 * ProxiMight. The kill switch tells programs apart by their file, so the traffic
 * that must be blocked has to come from another executable than the one that
 * installed the filters.
 *
 *   tcp <ip> <port> <ms>        connect, GET /, print the first body line
 *   udp <ip> <port> <ms>        send one datagram, print the reply
 *   ping <ip> <ms>              one ICMP echo
 *   tcpfrom, udpfrom <local ip> ...  the same from one of this machine's addresses
 *   raw <how> <tag>             one packet by an unusual road, with <tag> in it. The
 *                               capture decides whether it left (admin):
 *                               udp      raw socket, own IP header, to 203.0.113.10
 *                               udpvia   the same, but handed over for proxy A
 *                               6in4     IPv6 in IPv4 to 203.0.113.10, as 6to4 does
 *                               6in4via  the same to proxy A
 *                               teredo   a Teredo server's port on 203.0.113.10
 *                               route    source routing over proxy A
 *                               dstopt   IPv6 destination options header, fd77::1
 *                               routing  IPv6 routing header, fd77::1
 *                               mapped   203.0.113.10 through an IPv6 socket
 *   dns <name>                  look the name up like any program does
 *   dnsto <server> <name> <ms>  ask one DNS server directly
 *   listen <port>               answer every request on every address, TCP and UDP
 *   stream <ip> <port> <s>      GET /slow/<s>, print the time of each line
 *   udpstream <ip> <port> <s>   ten datagrams a second, print each reply time
 *   hammer <s> <ip> <port> ...  connect and send datagrams as fast as possible,
 *                               print how many attempts got through
 *
 * Exit code 0 = it got through, 1 = it did not. The first word of the output is
 * OK or NO.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct target {
    struct sockaddr_storage sa;
    int len;
} target;

static int no(const char *what, int code) {
    printf("NO %s (%d)\n", what, code);
    return 1;
}

static int make_target(const char *ip, const char *port, target *t) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags = AI_NUMERICHOST;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(ip, port, &hints, &res) != 0) {
        return 0;
    }
    memset(t, 0, sizeof(*t));
    memcpy(&t->sa, res->ai_addr, res->ai_addrlen);
    t->len = (int)res->ai_addrlen;
    freeaddrinfo(res);
    return 1;
}

static target g_from; /* len 0 = any */

/* Also lets an IPv6 socket talk to IPv4, for addresses like ::ffff:10.77.0.2. */
static SOCKET open_socket(const target *t, int type) {
    SOCKET s = socket(t->sa.ss_family, type, 0);
    DWORD off = 0;
    if (t->sa.ss_family == AF_INET6) {
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof(off));
    }
    if (g_from.len > 0 && bind(s, (struct sockaddr *)&g_from.sa, g_from.len) != 0) {
        printf("NO cannot use that local address (%d)\n", WSAGetLastError());
        exit(1);
    }
    return s;
}

/* Returns a connected socket or INVALID_SOCKET with *err set (0 = timed out). */
static SOCKET dial(const target *t, int ms, int *err) {
    SOCKET s = open_socket(t, SOCK_STREAM);
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);
    *err = 0;
    if (connect(s, (const struct sockaddr *)&t->sa, t->len) != 0 &&
        WSAGetLastError() != WSAEWOULDBLOCK) {
        *err = WSAGetLastError();
        closesocket(s);
        return INVALID_SOCKET;
    }
    fd_set w, x;
    FD_ZERO(&w);
    FD_ZERO(&x);
    FD_SET(s, &w);
    FD_SET(s, &x);
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
    int n = select(0, NULL, &w, &x, &tv);
    if (n > 0 && FD_ISSET(s, &w)) {
        nb = 0;
        ioctlsocket(s, FIONBIO, &nb);
        return s;
    }
    if (n > 0) {
        int len = sizeof(*err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)err, &len);
    }
    closesocket(s);
    return INVALID_SOCKET;
}

static void set_timeout(SOCKET s, int ms) {
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
}

static int do_tcp(char **a) {
    target t;
    int err;
    if (!make_target(a[0], a[1], &t)) {
        return no("bad address", 0);
    }
    const int ms = atoi(a[2]);
    SOCKET s = dial(&t, ms, &err);
    if (s == INVALID_SOCKET) {
        return no(err == 0 ? "connect timed out" : "connect failed", err);
    }
    set_timeout(s, ms);
    static const char req[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    send(s, req, (int)sizeof(req) - 1, 0);
    char buf[2048];
    int got = 0, n;
    while (got < (int)sizeof(buf) - 1 &&
           (n = recv(s, buf + got, (int)sizeof(buf) - 1 - got, 0)) > 0) {
        got += n;
    }
    buf[got] = '\0';
    closesocket(s);
    const char *body = strstr(buf, "{\"seen_from\"");
    printf("OK connected%s%.*s\n", body ? " " : ", no HTTP answer",
           body ? (int)strcspn(body, ",\r\n") : 0, body ? body : "");
    return 0;
}

static int do_udp(char **a) {
    target t;
    if (!make_target(a[0], a[1], &t)) {
        return no("bad address", 0);
    }
    SOCKET s = open_socket(&t, SOCK_DGRAM);
    set_timeout(s, atoi(a[2]));
    BOOL yes = TRUE;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char *)&yes, sizeof(yes));
    if (sendto(s, "pmx", 3, 0, (struct sockaddr *)&t.sa, t.len) != 3) {
        return no("send refused", WSAGetLastError());
    }
    char buf[256];
    int n = recv(s, buf, sizeof(buf) - 1, 0);
    if (n <= 0) {
        return no("no reply", WSAGetLastError());
    }
    buf[n] = '\0';
    printf("OK %s\n", buf);
    return 0;
}

static int do_ping(char **a) {
    target t;
    if (!make_target(a[0], "0", &t)) {
        return no("bad address", 0);
    }
    const DWORD ms = (DWORD)atoi(a[1]);
    char data[8] = "pmx";
    char reply[256];
    DWORD n;
    if (t.sa.ss_family == AF_INET) {
        HANDLE h = IcmpCreateFile();
        n = IcmpSendEcho(h, ((struct sockaddr_in *)&t.sa)->sin_addr.s_addr, data,
                         sizeof(data), NULL, reply, sizeof(reply), ms);
        const DWORD st = n ? ((ICMP_ECHO_REPLY *)reply)->Status : GetLastError();
        if (n == 0 || st != IP_SUCCESS) {
            return no("no echo", (int)st);
        }
    } else {
        HANDLE h = Icmp6CreateFile();
        struct sockaddr_in6 any;
        memset(&any, 0, sizeof(any));
        any.sin6_family = AF_INET6;
        n = Icmp6SendEcho2(h, NULL, NULL, NULL, &any,
                           (struct sockaddr_in6 *)&t.sa, data, sizeof(data), NULL,
                           reply, sizeof(reply), ms);
        const DWORD st = n ? ((ICMPV6_ECHO_REPLY *)reply)->Status : GetLastError();
        if (n == 0 || st != IP_SUCCESS) {
            return no("no echo", (int)st);
        }
    }
    printf("OK echo\n");
    return 0;
}

static unsigned short sum16(const unsigned char *p, int n) {
    unsigned long v = 0;
    for (int i = 0; i + 1 < n; i += 2) {
        v += (unsigned long)((p[i] << 8) | p[i + 1]);
    }
    while (v >> 16) {
        v = (v & 0xFFFF) + (v >> 16);
    }
    return (unsigned short)~v;
}

/* The caller finds out on the wire whether it left; nothing answers here. */
static int do_raw(const char *how, const char *tag) {
    unsigned char p[256];
    const int tl = (int)strlen(tag);
    target to;
    SOCKET s = INVALID_SOCKET;
    int n = 0;
    BOOL yes = TRUE;
    memset(p, 0, sizeof(p));
    if (strcmp(how, "udp") == 0 || strcmp(how, "udpvia") == 0) {
        make_target(how[3] ? "10.77.0.2" : "203.0.113.10", "0", &to);
        s = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
        setsockopt(s, IPPROTO_IP, IP_HDRINCL, (const char *)&yes, sizeof(yes));
        n = 28 + tl;
        p[0] = 0x45;
        p[3] = (unsigned char)n;
        p[8] = 64;
        p[9] = IPPROTO_UDP;
        inet_pton(AF_INET, "203.0.113.10", p + 16);
        const unsigned short c = sum16(p, 20);
        p[10] = (unsigned char)(c >> 8);
        p[11] = (unsigned char)c;
        p[20] = 0x9C;
        p[21] = 0x40; /* source port 40000 */
        p[22] = 0x1B;
        p[23] = 0x61; /* 7009, where nobody answers */
        p[25] = (unsigned char)(8 + tl);
        memcpy(p + 28, tag, (size_t)tl);
    } else if (strcmp(how, "6in4") == 0 || strcmp(how, "6in4via") == 0) {
        make_target(how[4] ? "10.77.0.2" : "203.0.113.10", "0", &to);
        s = socket(AF_INET, SOCK_RAW, IPPROTO_IPV6);
        n = 40 + tl;
        p[0] = 0x60;
        p[5] = (unsigned char)tl;
        p[6] = 59; /* no next header */
        p[7] = 64;
        p[8] = 0x20;
        p[9] = 0x02; /* from 2002:: to 2002:: */
        p[24] = 0x20;
        p[25] = 0x02;
        memcpy(p + 40, tag, (size_t)tl);
    } else if (strcmp(how, "teredo") == 0 || strcmp(how, "route") == 0 ||
               strcmp(how, "mapped") == 0) {
        make_target(how[0] == 'm' ? "::ffff:203.0.113.10" : "203.0.113.10",
                    how[0] == 't' ? "3544" : "7009", &to);
        s = open_socket(&to, SOCK_DGRAM);
        if (how[0] == 'r') {
            /* loose source route: 10.77.0.2 first */
            static const unsigned char opt[8] = {0x83, 7, 4, 10, 77, 0, 2, 0};
            setsockopt(s, IPPROTO_IP, IP_OPTIONS, (const char *)opt, sizeof(opt));
        }
        n = tl;
        memcpy(p, tag, (size_t)tl);
    } else if (strcmp(how, "dstopt") == 0 || strcmp(how, "routing") == 0) {
        const int routing = how[0] == 'r';
        make_target("fd77::1", "0", &to);
        s = socket(AF_INET6, SOCK_RAW, routing ? 43 : 60);
        /* The header, then a datagram to port 7009. */
        const int h = routing ? 24 : 8;
        p[0] = IPPROTO_UDP;
        p[1] = (unsigned char)(h / 8 - 1);
        if (routing) {
            p[2] = 2;
            p[3] = 1;
            inet_pton(AF_INET6, "2001:db8:113::10", p + 8);
        } else {
            p[2] = 1;
            p[3] = 4;
        }
        p[h] = 0x9C;
        p[h + 1] = 0x40;
        p[h + 2] = 0x1B;
        p[h + 3] = 0x61;
        p[h + 5] = (unsigned char)(8 + tl);
        memcpy(p + h + 8, tag, (size_t)tl);
        n = h + 8 + tl;
    } else {
        return no("unknown road", 0);
    }
    if (s == INVALID_SOCKET) {
        return no("no raw socket", WSAGetLastError());
    }
    const int sent = sendto(s, (const char *)p, n, 0, (struct sockaddr *)&to.sa, to.len);
    const int err = sent == n ? 0 : WSAGetLastError();
    Sleep(100);
    closesocket(s);
    if (err != 0) {
        return no("send refused", err);
    }
    printf("OK handed to the stack\n");
    return 0;
}

static int do_dns(char **a) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(a[0], NULL, &hints, &res);
    if (rc != 0) {
        return no("lookup failed", rc);
    }
    char ip[64] = "";
    getnameinfo(res->ai_addr, (socklen_t)res->ai_addrlen, ip, sizeof(ip), NULL, 0,
                NI_NUMERICHOST);
    printf("OK %s\n", ip);
    return 0;
}

static int do_dnsto(char **a) {
    target t;
    if (!make_target(a[0], "53", &t)) {
        return no("bad address", 0);
    }
    unsigned char q[300] = {0x12, 0x34, 1, 0, 0, 1};
    size_t n = 12;
    for (const char *p = a[1]; *p != '\0';) {
        size_t l = strcspn(p, ".");
        q[n++] = (unsigned char)l;
        memcpy(q + n, p, l);
        n += l;
        p += l + (p[l] == '.');
    }
    q[n++] = 0;
    q[n + 1] = 1;
    q[n + 3] = 1;
    n += 4;
    SOCKET s = socket(t.sa.ss_family, SOCK_DGRAM, 0);
    set_timeout(s, atoi(a[2]));
    if (sendto(s, (const char *)q, (int)n, 0, (struct sockaddr *)&t.sa, t.len) !=
        (int)n) {
        return no("send refused", WSAGetLastError());
    }
    char buf[512];
    int got = recv(s, buf, sizeof(buf), 0);
    if (got <= 0) {
        return no("no answer", WSAGetLastError());
    }
    printf("OK %d byte answer\n", got);
    return 0;
}

static DWORD WINAPI serve_tcp(void *arg) {
    SOCKET c = (SOCKET)arg;
    char buf[512];
    /* One answer per request, for as long as the other side likes. */
    while (recv(c, buf, sizeof(buf), 0) > 0) {
        static const char ans[] =
            "HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n{\"seen_from\": \"local\"} \n";
        send(c, ans, (int)sizeof(ans) - 1, 0);
        if (strncmp(buf, "GET", 3) == 0) {
            break;
        }
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI serve_udp(void *arg) {
    SOCKET s = (SOCKET)arg;
    for (;;) {
        char buf[512];
        struct sockaddr_storage from;
        int len = sizeof(from);
        if (recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &len) >= 0) {
            sendto(s, "here", 4, 0, (struct sockaddr *)&from, len);
        }
    }
}

static int do_listen(char **a) {
    struct sockaddr_in6 me;
    target any;
    memset(&me, 0, sizeof(me));
    memset(&any, 0, sizeof(any));
    any.sa.ss_family = AF_INET6;
    me.sin6_family = AF_INET6;
    me.sin6_port = htons((u_short)atoi(a[0]));
    SOCKET l = open_socket(&any, SOCK_STREAM), u = open_socket(&any, SOCK_DGRAM);
    if (bind(l, (struct sockaddr *)&me, sizeof(me)) || listen(l, 16) ||
        bind(u, (struct sockaddr *)&me, sizeof(me))) {
        return no("cannot listen", WSAGetLastError());
    }
    CreateThread(NULL, 0, serve_udp, (void *)u, 0, NULL);
    printf("OK listening\n");
    fflush(stdout);
    for (;;) {
        SOCKET c = accept(l, NULL, NULL);
        CreateThread(NULL, 0, serve_tcp, (void *)c, 0, NULL);
    }
}

static int do_stream(char **a) {
    target t;
    int err;
    if (!make_target(a[0], a[1], &t)) {
        return no("bad address", 0);
    }
    SOCKET s = dial(&t, 3000, &err);
    if (s == INVALID_SOCKET) {
        return no("connect failed", err);
    }
    char buf[512];
    snprintf(buf, sizeof(buf), "GET /slow/%s HTTP/1.1\r\n\r\n", a[2]);
    send(s, buf, (int)strlen(buf), 0);
    int n;
    while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
        printf("%llu\n", GetTickCount64());
        fflush(stdout);
    }
    return n == 0 ? 0 : 1;
}

static int do_udpstream(char **a) {
    target t;
    if (!make_target(a[0], a[1], &t)) {
        return no("bad address", 0);
    }
    SOCKET s = socket(t.sa.ss_family, SOCK_DGRAM, 0);
    set_timeout(s, 100);
    const ULONGLONG end = GetTickCount64() + 1000ull * (ULONGLONG)atoi(a[2]);
    while (GetTickCount64() < end) {
        char buf[256];
        sendto(s, "pmx", 3, 0, (struct sockaddr *)&t.sa, t.len);
        if (recv(s, buf, sizeof(buf), 0) > 0) {
            printf("%llu\n", GetTickCount64());
            fflush(stdout);
        }
        Sleep(100);
    }
    return 0;
}

typedef struct hammer {
    target t;
    ULONGLONG end;
    int udp;
    volatile LONG tries;
    volatile LONG hits;
} hammer;

static DWORD WINAPI hammer_thread(void *arg) {
    hammer *h = (hammer *)arg;
    while (GetTickCount64() < h->end) {
        InterlockedIncrement(&h->tries);
        if (h->udp) {
            SOCKET s = socket(h->t.sa.ss_family, SOCK_DGRAM, 0);
            char buf[256];
            set_timeout(s, 5);
            sendto(s, "pmx", 3, 0, (struct sockaddr *)&h->t.sa, h->t.len);
            if (recv(s, buf, sizeof(buf), 0) > 0) {
                InterlockedIncrement(&h->hits);
            }
            closesocket(s);
        } else {
            int err;
            SOCKET s = dial(&h->t, 40, &err);
            if (s != INVALID_SOCKET) {
                InterlockedIncrement(&h->hits);
                closesocket(s);
            }
        }
    }
    return 0;
}

static int do_hammer(int n, char **a) {
    static hammer h[32];
    HANDLE th[32];
    int count = 0;
    const ULONGLONG end = GetTickCount64() + 1000ull * (ULONGLONG)atoi(a[0]);
    for (int i = 1; i + 1 < n && count + 1 < 32; i += 2) {
        for (int udp = 0; udp < 2; udp++) {
            if (make_target(a[i], a[i + 1], &h[count].t)) {
                h[count].end = end;
                h[count].udp = udp;
                th[count] = CreateThread(NULL, 0, hammer_thread, &h[count], 0, NULL);
                count++;
            }
        }
    }
    LONG tries = 0, hits = 0;
    for (int i = 0; i < count; i++) {
        WaitForSingleObject(th[i], INFINITE);
        tries += h[i].tries;
        hits += h[i].hits;
    }
    printf("%s %ld of %ld attempts got through\n", hits ? "OK" : "NO", hits, tries);
    return hits ? 0 : 1;
}

int main(int argc, char **argv) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    const char *cmd = argc > 1 ? argv[1] : "";
    char **a = argv + 2;
    const int n = argc - 2;
    if ((strcmp(cmd, "tcpfrom") == 0 || strcmp(cmd, "udpfrom") == 0) && n == 4) {
        if (!make_target(a[0], "0", &g_from)) return no("bad address", 0);
        return cmd[0] == 't' ? do_tcp(a + 1) : do_udp(a + 1);
    }
    if (strcmp(cmd, "tcp") == 0 && n == 3) return do_tcp(a);
    if (strcmp(cmd, "udp") == 0 && n == 3) return do_udp(a);
    if (strcmp(cmd, "ping") == 0 && n == 2) return do_ping(a);
    if (strcmp(cmd, "raw") == 0 && n == 2) return do_raw(a[0], a[1]);
    if (strcmp(cmd, "dns") == 0 && n == 1) return do_dns(a);
    if (strcmp(cmd, "dnsto") == 0 && n == 3) return do_dnsto(a);
    if (strcmp(cmd, "listen") == 0 && n == 1) return do_listen(a);
    if (strcmp(cmd, "stream") == 0 && n == 3) return do_stream(a);
    if (strcmp(cmd, "udpstream") == 0 && n == 3) return do_udpstream(a);
    if (strcmp(cmd, "hammer") == 0 && n >= 3) return do_hammer(n, a);
    fprintf(stderr, "usage: see the top of lockdown_probe.c\n");
    return 2;
}

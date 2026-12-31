/*
 * test_farm.h: a loopback server that takes any number of connections, plus the
 * raw socket calls the transport tests need to see things pmx_net hides (a FIN
 * is not a reset).
 *
 * Each connection gets its own thread and runs the farm's serve function, which
 * plays the proxy AND whatever is behind it. Everything here is deliberately
 * blocking and independent of the code under test.
 */
#ifndef PMX_TEST_FARM_H
#define PMX_TEST_FARM_H

#include "proximight/pmx_net.h"
#include "proximight/pmx_proxy.h"
#include "proximight/pmx_relay.h"
#include "proximight/pmx_thread.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#define TF_SOCK SOCKET
#define TF_SEND 0
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>
#define TF_SOCK int
#if defined(MSG_NOSIGNAL) /* a closed peer is an error, not a signal to die of */
#define TF_SEND MSG_NOSIGNAL
#else
#define TF_SEND 0
#endif
#endif

#define TF_TIMEOUT_MS 15000
#define TF_MAX_WORKERS 512

/* Threads of this process (0 where there is no cheap way to tell). */
static inline int tf_thread_count(void) {
    int n = 0;
#if defined(_WIN32)
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 t;
    t.dwSize = sizeof(t);
    for (BOOL ok = Thread32First(h, &t); ok; ok = Thread32Next(h, &t)) {
        n += t.th32OwnerProcessID == GetCurrentProcessId();
    }
    CloseHandle(h);
#endif
    return n;
}

/* ---- raw socket calls --------------------------------------------------- */

static inline void tf_timeouts(pmx_socket s, int ms) {
#if defined(_WIN32)
    DWORD v = (DWORD)ms;
#else
    struct timeval v;
    v.tv_sec = ms / 1000;
    v.tv_usec = (ms % 1000) * 1000;
#endif
    setsockopt((TF_SOCK)s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&v, sizeof(v));
    setsockopt((TF_SOCK)s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&v, sizeof(v));
}

/* > 0 bytes, 0 the peer finished cleanly, -1 reset, timeout or error. */
static inline int tf_recv(pmx_socket s, void *buf, size_t cap) {
    int n = (int)recv((TF_SOCK)s, (char *)buf, (int)cap, 0);
    return n < 0 ? -1 : n;
}

static inline int tf_recv_all(pmx_socket s, void *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = tf_recv(s, (char *)buf + got, len - got);
        if (n <= 0) {
            return 0;
        }
        got += (size_t)n;
    }
    return 1;
}

static inline int tf_send_all(pmx_socket s, const void *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = (int)send((TF_SOCK)s, (const char *)buf + sent, (int)(len - sent), TF_SEND);
        if (n <= 0) {
            return 0;
        }
        sent += (size_t)n;
    }
    return 1;
}

static inline int tf_send_str(pmx_socket s, const char *t) {
    return tf_send_all(s, t, strlen(t));
}

/* Send FIN, keep receiving. */
static inline void tf_finish_send(pmx_socket s) {
#if defined(_WIN32)
    shutdown((TF_SOCK)s, SD_SEND);
#else
    shutdown((TF_SOCK)s, SHUT_WR);
#endif
}

/* Read until the peer finishes. Returns 1 on a clean end, 0 on reset/timeout. */
static inline int tf_drain(pmx_socket s, size_t *total) {
    char buf[8192];
    for (;;) {
        int n = tf_recv(s, buf, sizeof(buf));
        if (n == 0) {
            return 1;
        }
        if (n < 0) {
            return 0;
        }
        if (total != NULL) {
            *total += (size_t)n;
        }
    }
}

/* ---- farm --------------------------------------------------------------- */

typedef void (*tf_serve_fn)(pmx_socket c, void *user);

typedef struct tf_farm {
    pmx_socket lis;
    pmx_port port;
    tf_serve_fn fn;
    void *user;
    pmx_thread *acceptor;
    pmx_thread *workers[TF_MAX_WORKERS];
    int count;
} tf_farm;

typedef struct tf_job {
    tf_serve_fn fn;
    void *user;
    pmx_socket c;
} tf_job;

static inline void tf_worker(void *arg) {
    tf_job *j = (tf_job *)arg;
    int on = 1;
    tf_timeouts(j->c, TF_TIMEOUT_MS);
    setsockopt((TF_SOCK)j->c, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
    j->fn(j->c, j->user);
    pmx_socket_close(j->c);
    free(j);
}

static inline void tf_acceptor(void *arg) {
    tf_farm *f = (tf_farm *)arg;
    while (f->count < TF_MAX_WORKERS) {
        pmx_socket c = PMX_INVALID_SOCKET;
        if (pmx_tcp_accept(f->lis, &c, NULL) != PMX_OK) {
            return;
        }
        tf_job *j = (tf_job *)calloc(1, sizeof(*j));
        if (j == NULL) {
            pmx_socket_close(c);
            return;
        }
        j->fn = f->fn;
        j->user = f->user;
        j->c = c;
        if (pmx_thread_start(tf_worker, j, &f->workers[f->count]) != PMX_OK) {
            pmx_socket_close(c);
            free(j);
            return;
        }
        f->count++;
    }
}

static inline int tf_start_on(tf_farm *f, const char *addr, tf_serve_fn fn, void *user) {
    memset(f, 0, sizeof(*f));
    f->fn = fn;
    f->user = user;
    f->lis = PMX_INVALID_SOCKET;
    if (pmx_tcp_listen(addr, 0, &f->lis, &f->port) != PMX_OK) {
        return 0;
    }
    /* The backlog under test is the relay's, not this one's. */
    listen((TF_SOCK)f->lis, SOMAXCONN);
    return pmx_thread_start(tf_acceptor, f, &f->acceptor) == PMX_OK;
}

static inline int tf_start(tf_farm *f, tf_serve_fn fn, void *user) {
    return tf_start_on(f, "127.0.0.1", fn, user);
}

static inline void tf_stop(tf_farm *f) {
    pmx_socket_close(f->lis);
    pmx_thread_join(f->acceptor);
    for (int i = 0; i < f->count; i++) {
        pmx_thread_join(f->workers[i]);
    }
}

/* ---- server side of the proxy protocols --------------------------------- */

/* No-auth SOCKS5 up to (not including) the final reply. */
static inline int tf_socks5_request(pmx_socket c, char *host, size_t cap, pmx_port *port) {
    unsigned char b[262];
    if (!tf_recv_all(c, b, 2) || b[0] != 5 || !tf_recv_all(c, b + 2, b[1]) ||
        !tf_send_all(c, "\x05\x00", 2) || !tf_recv_all(c, b, 4) || b[0] != 5 || b[1] != 1) {
        return 0;
    }
    if (b[3] == 1) {
        unsigned char ip[4];
        if (!tf_recv_all(c, ip, 4)) {
            return 0;
        }
        snprintf(host, cap, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    } else if (b[3] == 4) {
        unsigned char ip[16];
        if (!tf_recv_all(c, ip, 16) || inet_ntop(AF_INET6, ip, host, (int)cap) == NULL) {
            return 0;
        }
    } else if (b[3] == 3) {
        unsigned char l = 0;
        if (!tf_recv_all(c, &l, 1) || (size_t)l + 1 > cap || !tf_recv_all(c, host, l)) {
            return 0;
        }
        host[l] = '\0';
    } else {
        return 0;
    }
    if (!tf_recv_all(c, b, 2)) {
        return 0;
    }
    if (port != NULL) {
        *port = (pmx_port)((b[0] << 8) | b[1]);
    }
    return 1;
}

static inline int tf_socks5_reply(pmx_socket c, unsigned char rep) {
    unsigned char r[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    r[1] = rep;
    return tf_send_all(c, r, sizeof(r));
}

static inline int tf_socks5_accept(pmx_socket c) {
    char host[256];
    return tf_socks5_request(c, host, sizeof(host), NULL) && tf_socks5_reply(c, 0);
}

/* One header block, a byte at a time so nothing after it is consumed. */
static inline int tf_http_head(pmx_socket c, char *buf, size_t cap) {
    size_t n = 0;
    while (n + 1 < cap) {
        if (tf_recv(c, buf + n, 1) != 1) {
            return 0;
        }
        n++;
        buf[n] = '\0';
        if (n >= 4 && memcmp(buf + n - 4, "\r\n\r\n", 4) == 0) {
            return 1;
        }
    }
    return 0;
}

/* ---- forwarding hops ---------------------------------------------------- */

typedef struct tf_pipe {
    pmx_socket from, to;
} tf_pipe;

static inline void tf_pipe_run(void *arg) {
    tf_pipe *p = (tf_pipe *)arg;
    char buf[16384];
    for (;;) {
        int n = tf_recv(p->from, buf, sizeof(buf));
        if (n <= 0 || !tf_send_all(p->to, buf, (size_t)n)) {
            break;
        }
    }
    tf_finish_send(p->to);
}

/* Join two connections until both directions have ended. */
static inline void tf_bridge(pmx_socket a, pmx_socket b) {
    tf_pipe ab = {a, b}, ba = {b, a};
    pmx_thread *t = NULL;
    if (pmx_thread_start(tf_pipe_run, &ab, &t) == PMX_OK) {
        tf_pipe_run(&ba);
        pmx_thread_join(t);
    }
}

static inline pmx_socket tf_connect_local(pmx_port port) {
    pmx_socket s = PMX_INVALID_SOCKET;
    if (pmx_tcp_connect("127.0.0.1", port, 5000, &s) == PMX_OK) {
        tf_timeouts(s, TF_TIMEOUT_MS);
    }
    return s;
}

/* A SOCKS5 proxy that really connects, to the asked port on this machine. */
static inline void tf_serve_socks5_forward(pmx_socket c, void *user) {
    char host[256];
    pmx_port port = 0;
    (void)user;
    if (tf_socks5_request(c, host, sizeof(host), &port)) {
        pmx_socket t = tf_connect_local(port);
        tf_socks5_reply(c, t != PMX_INVALID_SOCKET ? 0 : 5);
        if (t != PMX_INVALID_SOCKET) {
            tf_bridge(c, t);
        }
        pmx_socket_close(t);
    }
}

/* The same for HTTP CONNECT. */
static inline void tf_serve_connect_forward(pmx_socket c, void *user) {
    char head[2048];
    (void)user;
    if (tf_http_head(c, head, sizeof(head))) {
        char *sp = strchr(head + 8, ' ');
        char *colon = NULL;
        for (char *p = head; sp != NULL && p < sp; p++) {
            colon = *p == ':' ? p : colon;
        }
        pmx_socket t = colon != NULL ? tf_connect_local((pmx_port)atoi(colon + 1))
                                     : PMX_INVALID_SOCKET;
        tf_send_str(c, t != PMX_INVALID_SOCKET ? "HTTP/1.1 200 OK\r\n\r\n"
                                               : "HTTP/1.1 502 Bad Gateway\r\n\r\n");
        if (t != PMX_INVALID_SOCKET) {
            tf_bridge(c, t);
        }
        pmx_socket_close(t);
    }
}

/* ---- client side: play the redirect layer and the application ------------ */

static inline pmx_proxy tf_proxy(pmx_proxy_type type, pmx_port port, const char *label) {
    pmx_proxy p;
    pmx_proxy_init(&p);
    p.type = type;
    p.port = port;
    pmx_strlcpy(p.host, "127.0.0.1", sizeof(p.host));
    pmx_strlcpy(p.label, label, sizeof(p.label));
    return p;
}

/* A bound but unconnected socket: its port is known, and really reserved, before
 * the registration that has to come first. */
static inline pmx_socket tf_reserve(int family, pmx_port *port) {
    TF_SOCK s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_storage a;
    memset(&a, 0, sizeof(a));
    socklen_t len = (socklen_t)(family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                   : sizeof(struct sockaddr_in));
    a.ss_family = (unsigned short)family;
    if (bind(s, (struct sockaddr *)&a, len) != 0 ||
        getsockname(s, (struct sockaddr *)&a, &len) != 0) {
        return PMX_INVALID_SOCKET;
    }
    *port = ntohs(family == AF_INET6 ? ((struct sockaddr_in6 *)&a)->sin6_port
                                     : ((struct sockaddr_in *)&a)->sin_port);
    tf_timeouts((pmx_socket)s, TF_TIMEOUT_MS);
    return (pmx_socket)s;
}

static inline int tf_connect(pmx_socket s, int family, pmx_port port) {
    struct sockaddr_storage a;
    memset(&a, 0, sizeof(a));
    a.ss_family = (unsigned short)family;
    if (family == AF_INET6) {
        ((struct sockaddr_in6 *)&a)->sin6_port = htons(port);
        ((struct sockaddr_in6 *)&a)->sin6_addr.s6_addr[15] = 1;
        return connect((TF_SOCK)s, (struct sockaddr *)&a, sizeof(struct sockaddr_in6)) == 0;
    }
    ((struct sockaddr_in *)&a)->sin_port = htons(port);
    ((struct sockaddr_in *)&a)->sin_addr.s_addr = htonl(0x7F000001);
    return connect((TF_SOCK)s, (struct sockaddr *)&a, sizeof(struct sockaddr_in)) == 0;
}

/* Register host:port for a fresh source port and connect from it. */
static inline pmx_socket tf_open(pmx_relay *r, const char *host, pmx_port port,
                                 const pmx_proxy *chain, size_t len, pmx_port *src) {
    pmx_port sp = 0;
    pmx_socket s = tf_reserve(AF_INET, &sp);
    if (src != NULL) {
        *src = sp;
    }
    if (s == PMX_INVALID_SOCKET || pmx_relay_register(r, sp, host, port, chain, len) != PMX_OK ||
        !tf_connect(s, AF_INET, pmx_relay_port(r))) {
        pmx_socket_close(s);
        return PMX_INVALID_SOCKET;
    }
    return s;
}

/* A thread that cancels whatever waits on the waker, in a moment. */
static inline void tf_wake_soon(void *waker) {
    pmx_sleep_ms(200);
    pmx_waker_wake((pmx_waker *)waker);
}

/* Wait until the relay carries exactly `want` connections. */
static inline int tf_wait_active(pmx_relay *r, size_t want, int ms) {
    uint64_t end = pmx_now_ms() + (uint64_t)ms;
    while (pmx_relay_active(r) != want) {
        if (pmx_now_ms() > end) {
            return 0;
        }
        pmx_sleep_ms(5);
    }
    return 1;
}

#endif /* PMX_TEST_FARM_H */

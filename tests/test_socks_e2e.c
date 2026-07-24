/*
 * test_socks_e2e.c — end-to-end proof that the SOCKS5 client actually works
 * over a real socket, not just that its encoders produce the right bytes.
 *
 * Topology (all loopback, no external dependencies):
 *
 *   test client --[pmx_proxy_handshake SOCKS5]--> minimal SOCKS5 server
 *                                                        |
 *                                                        v
 *                                                  echo server
 *
 * The client negotiates SOCKS5 with the in-test server, asks it to reach the
 * echo server, sends a payload, and must read the same bytes back.
 */
#include "pmx_test.h"
#include "proximight/pmx_proxy.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_thread.h"
#include "proximight/pmx_log.h"

#include <string.h>
#include <stdio.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>

typedef struct {
    SOCKET lis;
} worker_arg;

static SOCKET make_listener(unsigned short *out_port) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    bind(s, (struct sockaddr *)&a, sizeof(a));
    listen(s, 4);
    int al = sizeof(a);
    getsockname(s, (struct sockaddr *)&a, &al);
    *out_port = ntohs(a.sin_port);
    return s;
}

static void send_all_s(SOCKET s, const void *b, int n) {
    int o = 0;
    while (o < n) {
        int k = send(s, (const char *)b + o, n - o, 0);
        if (k <= 0) {
            return;
        }
        o += k;
    }
}

static int recv_exact_s(SOCKET s, void *b, int n) {
    int o = 0;
    while (o < n) {
        int k = recv(s, (char *)b + o, n - o, 0);
        if (k <= 0) {
            return 0;
        }
        o += k;
    }
    return 1;
}

/* Accepts one connection and echoes everything back until the peer closes. */
static void echo_worker(void *arg) {
    SOCKET lis = ((worker_arg *)arg)->lis;
    SOCKET c = accept(lis, NULL, NULL);
    if (c == INVALID_SOCKET) {
        return;
    }
    char buf[1024];
    for (;;) {
        int n = recv(c, buf, (int)sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        send_all_s(c, buf, n);
    }
    closesocket(c);
}

/* A minimal SOCKS5 server: no-auth, CONNECT only, then a bidirectional relay. */
static void socks_worker(void *arg) {
    SOCKET lis = ((worker_arg *)arg)->lis;
    SOCKET c = accept(lis, NULL, NULL);
    if (c == INVALID_SOCKET) {
        return;
    }
    unsigned char b[300];

    /* Greeting: VER, NMETHODS, methods... -> reply "no auth". */
    if (!recv_exact_s(c, b, 2) || b[0] != 0x05) {
        closesocket(c);
        return;
    }
    int nm = b[1];
    if (nm > 0 && !recv_exact_s(c, b, nm)) {
        closesocket(c);
        return;
    }
    unsigned char method_reply[2] = {0x05, 0x00};
    send_all_s(c, method_reply, 2);

    /* Request: VER, CMD, RSV, ATYP [+ addr] [+ port]. */
    if (!recv_exact_s(c, b, 4) || b[1] != 0x01) {
        closesocket(c);
        return;
    }
    char host[256];
    host[0] = '\0';
    if (b[3] == 0x01) { /* IPv4 */
        unsigned char ip[4];
        if (!recv_exact_s(c, ip, 4)) {
            closesocket(c);
            return;
        }
        snprintf(host, sizeof(host), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    } else if (b[3] == 0x03) { /* domain */
        unsigned char l = 0;
        if (!recv_exact_s(c, &l, 1) || !recv_exact_s(c, host, l)) {
            closesocket(c);
            return;
        }
        host[l] = '\0';
    } else {
        closesocket(c);
        return;
    }
    unsigned char pb[2];
    if (!recv_exact_s(c, pb, 2)) {
        closesocket(c);
        return;
    }
    unsigned short port = (unsigned short)((pb[0] << 8) | pb[1]);

    /* Connect onward to the requested target. */
    pmx_socket tgt = PMX_INVALID_SOCKET;
    pmx_status st = pmx_tcp_connect(host, port, 2000, &tgt);
    unsigned char rep[10] = {0x05, (unsigned char)(st == PMX_OK ? 0x00 : 0x01),
                             0x00, 0x01, 0, 0, 0, 0, 0, 0};
    send_all_s(c, rep, 10);
    if (st != PMX_OK) {
        closesocket(c);
        return;
    }

    /* Relay both directions until either side closes. */
    SOCKET t = (SOCKET)tgt;
    for (;;) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(c, &r);
        FD_SET(t, &r);
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        int n = select(0, &r, NULL, NULL, &tv);
        if (n <= 0) {
            break;
        }
        char buf[1024];
        if (FD_ISSET(c, &r)) {
            int k = recv(c, buf, (int)sizeof(buf), 0);
            if (k <= 0) {
                break;
            }
            send_all_s(t, buf, k);
        }
        if (FD_ISSET(t, &r)) {
            int k = recv(t, buf, (int)sizeof(buf), 0);
            if (k <= 0) {
                break;
            }
            send_all_s(c, buf, k);
        }
    }
    closesocket(c);
    pmx_socket_close(tgt);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();

    unsigned short echo_port = 0, socks_port = 0;
    SOCKET echo_lis = make_listener(&echo_port);
    SOCKET socks_lis = make_listener(&socks_port);
    CHECK(echo_lis != INVALID_SOCKET);
    CHECK(socks_lis != INVALID_SOCKET);

    worker_arg ea = {echo_lis}, sa = {socks_lis};
    pmx_thread *te = NULL, *ts = NULL;
    CHECK(pmx_thread_start(echo_worker, &ea, &te) == PMX_OK);
    CHECK(pmx_thread_start(socks_worker, &sa, &ts) == PMX_OK);

    /* Client: connect to the proxy, then negotiate through it to the echo. */
    pmx_socket cli = PMX_INVALID_SOCKET;
    CHECK(pmx_tcp_connect("127.0.0.1", socks_port, 2000, &cli) == PMX_OK);

    pmx_proxy px;
    pmx_proxy_init(&px);
    px.type = PMX_PROXY_SOCKS5;
    pmx_strlcpy(px.host, "127.0.0.1", sizeof(px.host));
    px.port = socks_port;
    px.use_auth = false;

    pmx_status st = pmx_proxy_handshake(cli, &px, "127.0.0.1", echo_port, 3000);
    CHECK(st == PMX_OK);

    const char *msg = "hello proximight";
    size_t mlen = strlen(msg);
    CHECK(pmx_send_all(cli, msg, mlen) == PMX_OK);

    char rb[64];
    memset(rb, 0, sizeof(rb));
    CHECK(pmx_recv_exact(cli, rb, mlen, 3000) == PMX_OK);
    rb[mlen] = '\0';
    CHECK_STR_EQ(rb, msg);

    /* Tear down: closing the client unwinds the relay, then the echo. */
    pmx_socket_close(cli);
    pmx_thread_join(ts);
    pmx_thread_join(te);
    closesocket(echo_lis);
    closesocket(socks_lis);
    pmx_net_shutdown();
    return pmx_test_report();
}

#else /* !_WIN32 */

int main(void) {
    printf("socks e2e: sockets server harness is Windows-only here; skipped\n");
    return pmx_test_report();
}

#endif

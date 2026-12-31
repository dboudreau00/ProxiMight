#include "pmx_test.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_procinfo.h"

#include <string.h>
#include <stdio.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

typedef struct port_seen {
    uint16_t port;
    int v4, v6, others;
} port_seen;

static void on_port(void *user, uint8_t family, uint16_t lport, uint32_t pid) {
    port_seen *s = (port_seen *)user;
    if (lport == s->port) {
        s->v4 += family == 4 && pid == GetCurrentProcessId();
        s->v6 += family == 6 && pid == GetCurrentProcessId();
        s->others += pid != GetCurrentProcessId();
    }
}

/* A UDP socket is listed for every family it can send as. */
static void test_udp_ports(void) {
    for (int both = 0; both < 2; both++) {
        struct sockaddr_in6 a;
        int size = both ? sizeof(a) : sizeof(struct sockaddr_in);
        DWORD off = 0;
        port_seen s = {0, 0, 0, 0};
        memset(&a, 0, sizeof(a));
        a.sin6_family = (ADDRESS_FAMILY)(both ? AF_INET6 : AF_INET);
        SOCKET u = socket(a.sin6_family, SOCK_DGRAM, 0);
        if (u == INVALID_SOCKET) {
            continue; /* no IPv6 here */
        }
        if (both) {
            setsockopt(u, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof(off));
        }
        CHECK(bind(u, (struct sockaddr *)&a, size) == 0);
        getsockname(u, (struct sockaddr *)&a, &size);
        s.port = ntohs(a.sin6_port); /* where it is in both */
        CHECK(pmx_procinfo_udp_ports(on_port, &s));
        CHECK_EQ_INT(s.v4, 1);
        CHECK_EQ_INT(s.v6, both);
        closesocket(u);
        s.v4 = s.v6 = 0;
        CHECK(pmx_procinfo_udp_ports(on_port, &s));
        CHECK_EQ_INT(s.v4 + s.v6, 0);
    }
}

int main(void) {
    pmx_net_init();
    test_udp_ports();

    /* A loopback listener on an ephemeral port. */
    SOCKET lis = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lis != INVALID_SOCKET);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    bind(lis, (struct sockaddr *)&a, sizeof(a));
    listen(lis, 1);
    int alen = sizeof(a);
    getsockname(lis, (struct sockaddr *)&a, &alen);
    unsigned short lport = ntohs(a.sin_port);

    /* Connect a client to it and complete the handshake. */
    pmx_socket cli = PMX_INVALID_SOCKET;
    CHECK(pmx_tcp_connect("127.0.0.1", lport, 2000, &cli) == PMX_OK);
    SOCKET srv = accept(lis, NULL, NULL);
    CHECK(srv != INVALID_SOCKET);

    struct sockaddr_in ca;
    int clen = sizeof(ca);
    getsockname((SOCKET)cli, (struct sockaddr *)&ca, &clen);
    unsigned short cport = ntohs(ca.sin_port);

    /* The client socket's local port must resolve back to THIS process. */
    pmx_proc_info info;
    pmx_status st = pmx_procinfo_by_local_port(cport, &info);
    CHECK(st == PMX_OK);
    CHECK_EQ_INT(info.pid, (long)GetCurrentProcessId());
    CHECK(strstr(info.name, "test_procinfo") != NULL);

    /* Precise 4-tuple match should also find us. */
    pmx_proc_info info2;
    st = pmx_procinfo_for_tcp(ntohl(ca.sin_addr.s_addr), cport,
                              ntohl(a.sin_addr.s_addr), lport, &info2);
    CHECK(st == PMX_OK);
    CHECK_EQ_INT(info2.pid, (long)GetCurrentProcessId());

    /* PID -> image path. */
    pmx_proc_info self;
    CHECK(pmx_procinfo_for_pid(GetCurrentProcessId(), &self) == PMX_OK);
    CHECK(self.path[0] != '\0');

    closesocket(srv);
    closesocket(lis);
    pmx_socket_close(cli);
    pmx_net_shutdown();
    return pmx_test_report();
}

#else /* !_WIN32 */

int main(void) {
    /* pmx_procinfo is Windows-only for now; make sure it returns UNSUPPORTED. */
    pmx_proc_info info;
    CHECK(pmx_procinfo_by_local_port(12345, &info) == PMX_ERR_UNSUPPORTED);
    printf("procinfo: Windows-only, skipped detailed checks\n");
    return pmx_test_report();
}

#endif

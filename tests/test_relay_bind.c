/*
 * test_relay_bind.c: the relay on every address a backend binds it to, and what
 * a caller nobody registered gets there: a reset, at once, without a thread.
 */
#include "pmx_test.h"
#include "test_farm.h"
#include "proximight/pmx_log.h"

static void serve_echo(pmx_socket c, void *user) {
    char b[256];
    (void)user;
    if (tf_socks5_accept(c)) {
        int n = tf_recv(c, b, sizeof(b));
        if (n > 0) {
            tf_send_all(c, b, (size_t)n);
        }
        tf_drain(c, NULL);
    }
}

static int round_trip(pmx_relay *r, int family, const pmx_proxy *via) {
    pmx_port sp = 0;
    char b[5] = {0};
    pmx_socket s = tf_reserve(family, &sp);
    int ok = s != PMX_INVALID_SOCKET &&
             pmx_relay_register(r, sp, "dest.test", 80, via, 1) == PMX_OK &&
             tf_connect(s, family, pmx_relay_port(r)) && tf_send_all(s, "ping", 4) &&
             tf_recv_all(s, b, 4) && strcmp(b, "ping") == 0;
    pmx_socket_close(s);
    return ok;
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    static tf_farm farm;
    CHECK(tf_start(&farm, serve_echo, NULL));
    pmx_proxy via = tf_proxy(PMX_PROXY_SOCKS5, farm.port, "p");

    static const struct {
        const char *addr;
        int family;
    } on[] = {{"127.0.0.1", AF_INET}, {"0.0.0.0", AF_INET}, {"::1", AF_INET6}, {"::", AF_INET6}};
    for (size_t i = 0; i < PMX_ARRAY_LEN(on); i++) {
        pmx_relay *r = NULL;
        CHECK(pmx_relay_start_on(&r, on[i].addr, 0) == PMX_OK);
        if (r == NULL) {
            continue;
        }
        CHECK(pmx_relay_port(r) != 0);
        CHECK(round_trip(r, on[i].family, &via));

        /* "::" is IPv6 only, so an IPv4 relay can have the same port. */
        if (on[i].family == AF_INET6) {
            pmx_port sp = 0;
            pmx_socket s = tf_reserve(AF_INET, &sp);
            CHECK(!tf_connect(s, AF_INET, pmx_relay_port(r)));
            pmx_socket_close(s);
        }
        pmx_relay_stop(r);
    }

    { /* The proxy itself can be reached over IPv6, brackets or not. */
        static tf_farm six;
        pmx_relay *r = NULL;
        CHECK(tf_start_on(&six, "::1", serve_echo, NULL));
        CHECK(pmx_relay_start(&r, 0) == PMX_OK);
        pmx_proxy p = tf_proxy(PMX_PROXY_SOCKS5, six.port, "six");
        pmx_strlcpy(p.host, "::1", sizeof(p.host));
        CHECK(round_trip(r, AF_INET, &p));
        pmx_strlcpy(p.host, "[::1]", sizeof(p.host));
        CHECK(round_trip(r, AF_INET, &p));
        pmx_relay_stop(r);
        tf_stop(&six);
    }

    /* A port that is taken is an error, not a relay somebody else answers. */
    pmx_relay *r = NULL, *second = NULL;
    CHECK(pmx_relay_start_on(&r, "0.0.0.0", 0) == PMX_OK);
    CHECK(pmx_relay_start_on(&second, "0.0.0.0", pmx_relay_port(r)) != PMX_OK);
    CHECK(pmx_relay_start_on(&second, "not an address", 0) != PMX_OK);
    CHECK(second == NULL);

    CHECK(round_trip(r, AF_INET, &via));
    CHECK(tf_wait_active(r, 0, 5000));
    int before = tf_thread_count();
    pmx_socket strays[100];
    for (int i = 0; i < 100; i++) {
        pmx_port sp = 0;
        strays[i] = tf_reserve(AF_INET, &sp);
        tf_connect(strays[i], AF_INET, pmx_relay_port(r));
    }
    uint64_t t0 = pmx_now_ms();
    int reset = 0;
    for (int i = 0; i < 100; i++) {
        char b;
        reset += tf_recv(strays[i], &b, 1) == -1;
    }
    CHECK_EQ_INT(reset, 100);
    CHECK(pmx_now_ms() - t0 < 1000);
    CHECK(tf_thread_count() <= before);
    CHECK_EQ_INT(pmx_relay_active(r), 0);
    uint64_t failed = 0;
    pmx_relay_stats(r, NULL, &failed);
    CHECK_EQ_INT(failed, 100);
    for (int i = 0; i < 100; i++) {
        pmx_socket_close(strays[i]);
    }
    /* None of that stopped real traffic. */
    CHECK(round_trip(r, AF_INET, &via));

    pmx_relay_stop(r);
    tf_stop(&farm);
    pmx_net_shutdown();
    return pmx_test_report();
}

/*
 * test_relay_load.c: a browser's worth of connections at once.
 *
 * 300 connections are open at the same time, each with its own payload, and
 * every byte is checked. Also the bounds: thousands of registrations fit, and
 * one past the limit is refused rather than evicting somebody.
 */
#include "pmx_test.h"
#include "test_farm.h"
#include "proximight/pmx_log.h"

#define CONNS 300
#define PAYLOAD 6000

static void serve_echo(pmx_socket c, void *user) {
    (void)user;
    if (!tf_socks5_accept(c)) {
        return;
    }
    char buf[4096];
    for (;;) {
        int n = tf_recv(c, buf, sizeof(buf));
        if (n <= 0 || !tf_send_all(c, buf, (size_t)n)) {
            return;
        }
    }
}

static void fill(unsigned char *b, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; i++) {
        seed = seed * 1103515245u + 12345u;
        b[i] = (unsigned char)(seed >> 16);
    }
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();

    static tf_farm farm;
    CHECK(tf_start(&farm, serve_echo, NULL));
    int threads = tf_thread_count();
    pmx_relay *relay = NULL;
    CHECK(pmx_relay_start(&relay, 0) == PMX_OK);
    pmx_proxy via = tf_proxy(PMX_PROXY_SOCKS5, farm.port, "farm");

    static pmx_socket s[CONNS];
    static unsigned char out[PAYLOAD], in[PAYLOAD];
    int opened = 0, sent = 0, correct = 0;
    for (int i = 0; i < CONNS; i++) {
        s[i] = tf_open(relay, "name.test", 443, &via, 1, NULL);
        opened += s[i] != PMX_INVALID_SOCKET;
    }
    CHECK_EQ_INT(opened, CONNS);
    for (int i = 0; i < CONNS; i++) {
        fill(out, sizeof(out), (unsigned)i);
        sent += tf_send_all(s[i], out, sizeof(out));
    }
    CHECK_EQ_INT(sent, CONNS);
    for (int i = 0; i < CONNS; i++) {
        fill(out, sizeof(out), (unsigned)i);
        correct += tf_recv_all(s[i], in, sizeof(in)) && memcmp(in, out, sizeof(in)) == 0;
    }
    CHECK_EQ_INT(correct, CONNS);
    CHECK_EQ_INT(pmx_relay_active(relay), CONNS);
    /* The threads that opened the paths go away again. What stays, besides the
     * farm's one for each connection, is a few that move the bytes. */
    uint64_t t0 = pmx_now_ms();
    while (tf_thread_count() > threads + CONNS + 34 && pmx_now_ms() - t0 < 3000) {
        pmx_sleep_ms(50);
    }
    CHECK(tf_thread_count() <= threads + CONNS + 34);
    CHECK(pmx_now_ms() - t0 < 2000);
    /* By reset: closed the normal way, 600 ports would be out of use for minutes. */
    for (int i = 0; i < CONNS; i++) {
        pmx_socket_reset(s[i]);
    }
    CHECK(tf_wait_active(relay, 0, 5000));

    uint64_t ok = 0, failed = 0;
    pmx_relay_stats(relay, &ok, &failed);
    CHECK_EQ_INT(ok, CONNS);
    CHECK_EQ_INT(failed, 0);

    /* Registrations: a deep chain with credentials, thousands of times. */
    pmx_proxy chain[PMX_MAX_CHAIN_HOPS];
    for (int i = 0; i < PMX_MAX_CHAIN_HOPS; i++) {
        chain[i] = via;
        chain[i].use_auth = true;
        pmx_strlcpy(chain[i].username, "u", sizeof(chain[i].username));
        pmx_strlcpy(chain[i].password, "p", sizeof(chain[i].password));
    }
    int fit = 0;
    pmx_status last = PMX_OK;
    for (unsigned p = 1; p <= 65535; p++) {
        last = pmx_relay_register(relay, (pmx_port)p, "a.test", 443, chain, PMX_MAX_CHAIN_HOPS);
        if (last != PMX_OK) {
            break;
        }
        fit++;
    }
    CHECK(fit >= 4000);
    CHECK(last == PMX_ERR_STATE); /* bounded: refused, nobody evicted */
    /* A port that is already registered can still be replaced when full. */
    CHECK(pmx_relay_register(relay, 1, "b.test", 443, &via, 1) == PMX_OK);

    t0 = pmx_now_ms();
    pmx_relay_stop(relay);
    CHECK(pmx_now_ms() - t0 < 2000);
    tf_stop(&farm);
    pmx_net_shutdown();
    return pmx_test_report();
}

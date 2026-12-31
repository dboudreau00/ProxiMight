/*
 * test_checker.c: the proxy checker is bounded, cancellable and discreet.
 * (HTTPS proxies: test_tls_proxy.c.)
 */
#include "pmx_test.h"
#include "test_farm.h"
#include "proximight/pmx_checker.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_netpath.h"

typedef struct counting {
    pmx_mutex *m;
    int connections;
    const char *answer; /* to an HTTP GET after the handshake */
    char asked[512];
} counting;

static void serve_proxy(pmx_socket c, void *user) {
    counting *k = (counting *)user;
    char head[512];
    pmx_mutex_lock(k->m);
    k->connections++;
    const char *answer = k->answer;
    pmx_mutex_unlock(k->m);
    if (tf_socks5_accept(c) && answer != NULL && tf_http_head(c, head, sizeof(head))) {
        pmx_mutex_lock(k->m);
        pmx_strlcpy(k->asked, head, sizeof(k->asked));
        pmx_mutex_unlock(k->m);
        tf_send_str(c, answer);
        tf_finish_send(c);
    }
    tf_drain(c, NULL);
}

/* Never finishes its reply, but is always about to. */
static void serve_dribble(pmx_socket c, void *user) {
    (void)user;
    if (tf_send_all(c, "\5\0\5\0\0\3\xff", 7)) {
        while (tf_send_all(c, "x", 1)) {
            pmx_sleep_ms(20);
        }
    }
}

static void serve_silent(pmx_socket c, void *user) {
    (void)user;
    tf_drain(c, NULL);
}

static void answer_with(counting *k, const char *answer) {
    pmx_mutex_lock(k->m);
    k->answer = answer;
    pmx_mutex_unlock(k->m);
}

static void check_egress(const pmx_proxy *p, counting *k, const char *answer, const char *want) {
    pmx_check_opts o;
    pmx_check_result r;
    pmx_check_opts_defaults(&o);
    o.measure_ping = false;
    o.measure_egress_ip = true;
    answer_with(k, answer);
    CHECK(pmx_check_proxy(p, &o, &r) == PMX_OK);
    CHECK_STR_EQ(r.egress_ip, want);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    static tf_farm good, dribble, silent;
    counting k;
    memset(&k, 0, sizeof(k));
    k.m = pmx_mutex_create();
    CHECK(tf_start(&good, serve_proxy, &k));
    CHECK(tf_start(&dribble, serve_dribble, NULL));
    CHECK(tf_start(&silent, serve_silent, NULL));
    pmx_proxy p = tf_proxy(PMX_PROXY_SOCKS5, good.port, "p");
    p.id = 7;
    pmx_check_opts o;
    pmx_check_result r;

    /* By default a check is one connection and nobody else hears about it. */
    pmx_check_opts_defaults(&o);
    CHECK(!o.measure_egress_ip);
    CHECK(pmx_check_proxy(&p, &o, &r) == PMX_OK);
    CHECK(r.reachable && r.handshake_ok);
    CHECK(r.latency_ms >= 0);
    CHECK_EQ_INT(r.proxy_id, 7);
    CHECK_STR_EQ(r.egress_ip, "");
    CHECK_EQ_INT(k.connections, 1);

    /* Asked for, it reads the address, and shows nothing that is not one. */
    check_egress(&p, &k, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0.113.77", "203.0.113.77");
    CHECK(strstr(k.asked, "GET / HTTP/1.1\r\nHost: api.ipify.org\r\n") == k.asked);
    check_egress(&p, &k, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n2001:db8::1\r\n0\r\n",
                 "2001:db8::1");
    check_egress(&p, &k, "HTTP/1.1 200 OK\r\n\r\nYour address is hidden, visit evil.test", "");
    check_egress(&p, &k, "HTTP/1.1 500 No\r\n\r\n203.0.113.77", "");
    answer_with(&k, NULL);

    /* The timeout is for the whole check. */
    p.port = dribble.port;
    o.timeout_ms = 400;
    o.measure_ping = false;
    uint64_t t0 = pmx_now_ms();
    CHECK(pmx_check_proxy(&p, &o, &r) == PMX_ERR_TIMEOUT);
    CHECK(pmx_now_ms() - t0 < 900);
    CHECK(r.reachable && !r.handshake_ok);

    /* Closing the program does not wait for a check, or for the queue. */
    o.timeout_ms = 20000;
    o.measure_ping = true;
    p.port = silent.port;
    int threads = tf_thread_count();
    for (int round = 0; round < 5; round++) {
        pmx_checker *c = pmx_checker_create(&o);
        CHECK(c != NULL);
        for (int i = 0; i < 6; i++) {
            CHECK(pmx_checker_submit(c, &p) == PMX_OK);
        }
        pmx_sleep_ms(60);
        CHECK(pmx_checker_pending(c) > 0);
        t0 = pmx_now_ms();
        pmx_checker_destroy(c);
        CHECK(pmx_now_ms() - t0 < 300);
    }
    CHECK(tf_thread_count() <= threads);
    pmx_waker *w = pmx_waker_create();
    pmx_ping_result pr;
    pmx_waker_wake(w);
    CHECK(pmx_ping_until("name.that.is.never.looked.up.invalid", 0, 5000, w, &pr) != PMX_OK);
    CHECK(pmx_check_proxy_until(&p, &o, w, &r) == PMX_ERR_STATE);
    pmx_waker_destroy(w);

    /* Results come back per hop. */
    p.port = good.port;
    pmx_proxy hops[2] = {p, p};
    hops[1].id = 8;
    pmx_chain ch;
    pmx_chain_init(&ch);
    pmx_chain_add_hop(&ch, 8);
    pmx_chain_add_hop(&ch, 7);
    pmx_checker *c = pmx_checker_create(&o);
    CHECK(pmx_checker_submit_chain(c, &ch, hops, 2) == PMX_OK);
    for (int hop = 0; hop < 2; hop++) {
        t0 = pmx_now_ms();
        while (!pmx_checker_poll(c, &r) && pmx_now_ms() - t0 < 5000) {
            pmx_sleep_ms(5);
        }
        CHECK_EQ_INT(r.hop_index, hop);
        CHECK_EQ_INT(r.proxy_id, 8 - hop);
        CHECK(r.status == PMX_OK);
    }
    CHECK_EQ_INT(pmx_checker_pending(c), 0);
    pmx_checker_destroy(c);

    tf_stop(&good);
    tf_stop(&dribble);
    tf_stop(&silent);
    pmx_mutex_destroy(k.m);
    pmx_net_shutdown();
    return pmx_test_report();
}

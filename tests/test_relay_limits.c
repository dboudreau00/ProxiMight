/*
 * test_relay_limits.c: what the relay does at each of its limits.
 *
 * Built together with a copy of pmx_relay.c that has tiny ones: 8 registrations
 * for 400 ms, 8 connections, 4 dialers, 900 ms to open a path, 300 ms in the queue
 * for a dialer, 300 ms of silence for a half-closed connection.
 */
#include "pmx_test.h"
#include "test_farm.h"
#include "proximight/pmx_log.h"

static void serve_echo(pmx_socket c, void *user) {
    char b[256];
    int n;
    (void)user;
    if (tf_socks5_accept(c)) {
        while ((n = tf_recv(c, b, sizeof(b))) > 0 && tf_send_all(c, b, (size_t)n)) {
        }
    }
}

/* Grants, then says nothing and never finishes. */
static void serve_mute(pmx_socket c, void *user) {
    char b[64];
    (void)user;
    if (tf_socks5_accept(c)) {
        tf_drain(c, NULL);
        tf_timeouts(c, 3000);
        tf_send_all(c, "x", 1);
        pmx_sleep_ms(1000);
        tf_recv(c, b, sizeof(b));
    }
}

static void serve_silent(pmx_socket c, void *user) {
    (void)user;
    tf_drain(c, NULL);
}

typedef struct tally {
    pmx_mutex *m;
    int ok, full, timeout, other, closed;
    bool blamed_echo;
} tally;

static void on_result(void *user, pmx_port src, pmx_status st, const char *hop) {
    tally *t = (tally *)user;
    (void)src;
    pmx_mutex_lock(t->m);
    t->blamed_echo |= st != PMX_OK && st != PMX_ERR_STATE && strcmp(hop, "echo") == 0;
    t->ok += st == PMX_OK;
    t->full += st == PMX_ERR_STATE;
    t->timeout += st == PMX_ERR_TIMEOUT;
    t->other += st != PMX_OK && st != PMX_ERR_STATE && st != PMX_ERR_TIMEOUT;
    pmx_mutex_unlock(t->m);
}

static void on_close(void *user, pmx_port src) {
    tally *t = (tally *)user;
    (void)src;
    pmx_mutex_lock(t->m);
    t->closed++;
    pmx_mutex_unlock(t->m);
}

static int ping(pmx_socket s) {
    char b[4];
    return tf_send_all(s, "ping", 4) && tf_recv_all(s, b, 4) && memcmp(b, "ping", 4) == 0;
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    static tf_farm echo, mute, silent, silent2;
    CHECK(tf_start(&echo, serve_echo, NULL));
    CHECK(tf_start(&mute, serve_mute, NULL));
    CHECK(tf_start(&silent, serve_silent, NULL));
    CHECK(tf_start(&silent2, serve_silent, NULL));
    pmx_proxy via = tf_proxy(PMX_PROXY_SOCKS5, echo.port, "echo");
    pmx_proxy quiet = tf_proxy(PMX_PROXY_SOCKS5, mute.port, "mute");
    pmx_proxy dead = tf_proxy(PMX_PROXY_SOCKS5, silent.port, "dead");
    tally t;
    memset(&t, 0, sizeof(t));
    t.m = pmx_mutex_create();
    pmx_relay *r = NULL;
    CHECK(pmx_relay_start(&r, 0) == PMX_OK);
    pmx_relay_set_result_cb(r, on_result, &t);
    pmx_relay_set_close_cb(r, on_close, &t);

    /* Eight connections fit. The ninth is reset, and the others do not notice. */
    pmx_socket s[9];
    for (int i = 0; i < 8; i++) {
        s[i] = tf_open(r, "dest.test", 80, &via, 1, NULL);
        CHECK(ping(s[i]));
    }
    s[8] = tf_open(r, "dest.test", 80, &via, 1, NULL);
    char b;
    CHECK_EQ_INT(tf_recv(s[8], &b, 1), -1);
    CHECK(tf_wait_active(r, 8, 2000));
    CHECK_EQ_INT(t.ok, 8);
    CHECK_EQ_INT(t.full, 1);
    CHECK_EQ_INT(t.closed, 1);
    for (int i = 0; i < 9; i++) {
        CHECK(i == 8 || ping(s[i]));
        pmx_socket_close(s[i]);
    }
    CHECK(tf_wait_active(r, 0, 2000));
    CHECK_EQ_INT(t.closed, 9);

    /* Registrations are refused when full, and expire when nobody came. */
    pmx_port first = 0;
    pmx_socket late = tf_reserve(AF_INET, &first);
    CHECK(pmx_relay_register(r, first, "dest.test", 80, &via, 1) == PMX_OK);
    for (int i = 1; i < 8; i++) {
        CHECK(pmx_relay_register(r, (pmx_port)i, "dest.test", 80, &via, 1) == PMX_OK);
    }
    CHECK(pmx_relay_register(r, 9, "dest.test", 80, &via, 1) == PMX_ERR_STATE);
    pmx_sleep_ms(450);
    CHECK(tf_connect(late, AF_INET, pmx_relay_port(r)));
    CHECK_EQ_INT(tf_recv(late, &b, 1), -1);
    CHECK(pmx_relay_register(r, 9, "dest.test", 80, &via, 1) == PMX_OK);
    pmx_socket_close(late);

    /* Two proxies that never answer, and more connections for them than there are
     * dialers. A third proxy still gets its connections through at once. */
    pmx_proxy dead2 = tf_proxy(PMX_PROXY_SOCKS5, silent2.port, "dead too");
    int full = t.full;
    uint64_t t0 = pmx_now_ms();
    for (int i = 0; i < 6; i++) {
        s[i] = tf_open(r, "dest.test", 80, i < 3 ? &dead : &dead2, 1, NULL);
    }
    pmx_sleep_ms(50);
    for (int i = 0; i < 5; i++) {
        uint64_t t1 = pmx_now_ms();
        s[6] = tf_open(r, "dest.test", 80, &via, 1, NULL);
        CHECK(ping(s[6]));
        CHECK(pmx_now_ms() - t1 < 150);
        pmx_socket_close(s[6]);
        CHECK(tf_wait_active(r, 6, 500));
    }
    /* Three were being tried (two and one: see gate_ready) and find that nobody
     * answers. The others never got that far, so the proxy is not to blame: that is
     * "busy", and it is known sooner. */
    for (int i = 0; i < 6; i++) {
        CHECK_EQ_INT(tf_recv(s[i], &b, 1), -1);
        pmx_socket_close(s[i]);
    }
    CHECK(pmx_now_ms() - t0 < 1800);
    CHECK(tf_wait_active(r, 0, 2000));
    CHECK_EQ_INT(t.timeout, 3);
    CHECK_EQ_INT(t.full, full + 3);
    CHECK_EQ_INT(t.other, 0);
    CHECK(!t.blamed_echo);

    /* An open but idle connection lives. One that is finished on one side and
     * silent on the other does not, and ends with an error. */
    s[0] = tf_open(r, "dest.test", 80, &via, 1, NULL);
    s[1] = tf_open(r, "dest.test", 80, &quiet, 1, NULL);
    CHECK(ping(s[0]));
    tf_finish_send(s[1]);
    t0 = pmx_now_ms();
    int n = tf_recv(s[1], &b, 1); /* the one byte it did send */
    n = n == 1 ? tf_recv(s[1], &b, 1) : 0;
    CHECK_EQ_INT(n, -1);
    CHECK(pmx_now_ms() - t0 >= 250);
    CHECK(pmx_now_ms() - t0 < 1000);
    CHECK(tf_wait_active(r, 1, 2000));
    CHECK(ping(s[0]));
    pmx_socket_close(s[0]);
    pmx_socket_close(s[1]);

    pmx_relay_stop(r);
    CHECK_EQ_INT(t.closed, t.ok + t.full + t.timeout);
    tf_stop(&echo);
    tf_stop(&mute);
    tf_stop(&silent);
    tf_stop(&silent2);
    pmx_mutex_destroy(t.m);
    pmx_net_shutdown();
    return pmx_test_report();
}

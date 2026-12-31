/*
 * test_relay_splice.c: what happens to the bytes once the tunnel is up.
 *
 *   - a half-closed connection still gets the whole response
 *   - bytes the proxy sends together with its reply reach the client
 *   - both directions run flat out while one reader is slow
 *   - a path that fails resets the client, and names the hop and the reason once
 *   - stop() during traffic ends everything promptly
 */
#include "pmx_test.h"
#include "test_farm.h"
#include "proximight/pmx_log.h"

/* ---- serve functions ---------------------------------------------------- */

#define RESPONSE (400 * 1024)
#define BULK (6 * 1024 * 1024)

/* Answer only after the request is finished, like a server reading to EOF. */
static void serve_after_eof(pmx_socket c, void *user) {
    (void)user;
    size_t got = 0;
    if (!tf_socks5_accept(c) || !tf_drain(c, &got)) {
        return;
    }
    static char block[8192];
    char head[32];
    snprintf(head, sizeof(head), "%08u", (unsigned)got);
    tf_send_all(c, head, 8);
    for (int i = 0; i < RESPONSE / (int)sizeof(block); i++) {
        if (!tf_send_all(c, block, sizeof(block))) {
            return;
        }
    }
}

/* CONNECT reply and the server's first bytes in the same segment. */
static void serve_early_http(pmx_socket c, void *user) {
    (void)user;
    char head[1024];
    if (tf_http_head(c, head, sizeof(head))) {
        tf_send_str(c, "HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\n220 early bird\r\n");
        tf_drain(c, NULL);
    }
}

static void serve_early_socks(pmx_socket c, void *user) {
    (void)user;
    char host[256];
    if (tf_socks5_request(c, host, sizeof(host), NULL)) {
        tf_send_all(c, "\x05\x00\x00\x01\0\0\0\0\0\0" "220 early bird\r\n", 26);
        tf_drain(c, NULL);
    }
}

/* Pump BULK bytes each way at the same time, checking the incoming pattern. */
typedef struct bulk {
    pmx_socket s;
    unsigned char seed;
    int slow_every; /* sleep 1 ms every n reads, 0 = never */
    int ok;
} bulk;

static void bulk_send(void *arg) {
    bulk *b = (bulk *)arg;
    unsigned char buf[16384];
    size_t done = 0;
    b->ok = 0;
    while (done < BULK) {
        for (size_t i = 0; i < sizeof(buf); i++) {
            buf[i] = (unsigned char)((done + i) * 7 + ((done + i) >> 12) + b->seed);
        }
        if (!tf_send_all(b->s, buf, sizeof(buf))) {
            return;
        }
        done += sizeof(buf);
    }
    tf_finish_send(b->s);
    b->ok = 1;
}

static void bulk_recv(void *arg) {
    bulk *b = (bulk *)arg;
    unsigned char buf[16384];
    size_t done = 0;
    int reads = 0;
    b->ok = 0;
    for (;;) {
        int n = tf_recv(b->s, buf, sizeof(buf));
        if (n < 0) {
            return;
        }
        if (n == 0) {
            break;
        }
        for (int i = 0; i < n; i++) {
            size_t at = done + (size_t)i;
            if (buf[i] != (unsigned char)(at * 7 + (at >> 12) + b->seed)) {
                return;
            }
        }
        done += (size_t)n;
        if (b->slow_every && ++reads % b->slow_every == 0) {
            pmx_sleep_ms(1);
        }
    }
    b->ok = done == BULK;
}

static void bulk_both(pmx_socket s, unsigned char tx, unsigned char rx, int slow, int *ok) {
    bulk out = {s, tx, 0, 0}, in = {s, rx, slow, 0};
    pmx_thread *t = NULL;
    if (pmx_thread_start(bulk_send, &out, &t) != PMX_OK) {
        return;
    }
    bulk_recv(&in);
    pmx_thread_join(t);
    *ok = out.ok && in.ok;
}

static void serve_bulk(pmx_socket c, void *user) {
    if (tf_socks5_accept(c)) {
        bulk_both(c, 2, 1, 0, (int *)user);
    }
}

/* Neither side reads until it has written everything: only a relay that keeps
 * each direction independent gets past the point where the buffers are full. */
static void serve_write_then_read(pmx_socket c, void *user) {
    bulk b = {c, 2, 0, 0};
    if (tf_socks5_accept(c)) {
        bulk_send(&b);
        b.seed = 1;
        bulk_recv(&b);
        *(int *)user = b.ok;
    }
}

static void serve_flood(pmx_socket c, void *user) {
    (void)user;
    static char block[16384];
    if (tf_socks5_accept(c)) {
        while (tf_send_all(c, block, sizeof(block))) {
        }
    }
}

/* Old programs (Telnet, FTP, rlogin) mark a byte as urgent. */
static void send_urgent(pmx_socket s, const char *before, char mark, const char *after) {
    tf_send_str(s, before);
#if defined(_WIN32)
    send((SOCKET)s, &mark, 1, MSG_OOB);
#else
    send((int)s, &mark, 1, MSG_OOB);
#endif
    tf_send_str(s, after);
}

static char g_urgent[8];
static void serve_urgent(pmx_socket c, void *user) {
    (void)user;
    if (tf_socks5_accept(c)) {
        send_urgent(c, "12", '3', "45");
        tf_recv_all(c, g_urgent, 5);
        tf_send_str(c, "!");
        tf_drain(c, NULL);
    }
}

static void serve_refuse(pmx_socket c, void *user) {
    char host[256];
    if (tf_socks5_request(c, host, sizeof(host), NULL)) {
        tf_socks5_reply(c, *(unsigned char *)user);
        tf_drain(c, NULL);
    }
}

static void serve_hangup(pmx_socket c, void *user) {
    (void)c;
    (void)user;
}

static void serve_silent(pmx_socket c, void *user) {
    (void)user;
    tf_drain(c, NULL);
}

/* Sends without end and takes an upload at the same time. */
#define UPLOAD (4 * 1024 * 1024)
static void pour(void *arg) {
    static char block[16384];
    while (tf_send_all(*(pmx_socket *)arg, block, sizeof(block))) {
    }
}
static void serve_pour_and_take(pmx_socket c, void *user) {
    char buf[16384];
    int n = 0, got = 0;
    pmx_thread *t = NULL;
    if (tf_socks5_accept(c) && pmx_thread_start(pour, &c, &t) == PMX_OK) {
        while (got < UPLOAD && (n = tf_recv(c, buf, sizeof(buf))) > 0) {
            got += n;
        }
        *(int *)user = got;
        tf_finish_send(c); /* ends pour() */
        pmx_thread_join(t);
    }
}

/* Send `bytes`, be silent for `ms`, break. */
typedef struct breaking {
    size_t bytes;
    int ms;
} breaking;
static void serve_and_break(pmx_socket c, void *user) {
    const breaking *b = (const breaking *)user;
    static char block[200000];
    if (tf_socks5_accept(c) && tf_send_all(c, block, b->bytes)) {
        pmx_sleep_ms(b->ms);
        pmx_socket_reset(c);
    }
}

/* First hop of a chain: grant, then behave like the farm behind `user`. */
static void serve_first_hop(pmx_socket c, void *user) {
    if (tf_socks5_accept(c)) {
        serve_refuse(c, user);
    }
}

/* ---- callbacks ---------------------------------------------------------- */

typedef struct seen {
    pmx_mutex *m;
    int results, closes;
    pmx_status st;
    char hop[PMX_MAX_LABEL];
    pmx_port src;
} seen;

static void on_result(void *user, pmx_port src, pmx_status st, const char *hop) {
    seen *e = (seen *)user;
    pmx_mutex_lock(e->m);
    e->results++;
    e->st = st;
    e->src = src;
    pmx_strlcpy(e->hop, hop, sizeof(e->hop));
    pmx_mutex_unlock(e->m);
}

static void on_close(void *user, pmx_port src) {
    seen *e = (seen *)user;
    (void)src;
    pmx_mutex_lock(e->m);
    e->closes++;
    pmx_mutex_unlock(e->m);
}

/* Drive one connection down a broken path. The application must see an error,
 * not a polite end of stream, and the callback fires once with the culprit. */
static void expect_failure(pmx_relay *r, seen *e, const pmx_proxy *chain, size_t len,
                           pmx_status want, const char *hop) {
    int results = e->results, closes = e->closes;
    pmx_port src = 0;
    pmx_socket s = tf_open(r, "dest.test", 443, chain, len, &src);
    CHECK(s != PMX_INVALID_SOCKET);
    char b[16];
    CHECK_EQ_INT(tf_recv(s, b, sizeof(b)), -1);
    CHECK(tf_wait_active(r, 0, 5000));
    pmx_socket_close(s);
    CHECK_EQ_INT(e->results, results + 1);
    CHECK_EQ_INT(e->closes, closes + 1);
    CHECK_STR_EQ(pmx_status_str(e->st), pmx_status_str(want));
    CHECK_STR_EQ(e->hop, hop);
    CHECK_EQ_INT(e->src, src);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    static tf_farm f[8];
    seen e;
    memset(&e, 0, sizeof(e));
    e.m = pmx_mutex_create();
    pmx_relay *r = NULL;
    CHECK(pmx_relay_start(&r, 0) == PMX_OK);
    pmx_relay_set_result_cb(r, on_result, &e);
    pmx_relay_set_close_cb(r, on_close, &e);
    pmx_proxy via;
    pmx_socket s;

    { /* half-close */
        CHECK(tf_start(&f[0], serve_after_eof, NULL));
        via = tf_proxy(PMX_PROXY_SOCKS5, f[0].port, "p");
        s = tf_open(r, "dest.test", 80, &via, 1, NULL);
        CHECK(tf_send_str(s, "request"));
        tf_finish_send(s);
        char head[9] = {0};
        CHECK(tf_recv_all(s, head, 8));
        CHECK_STR_EQ(head, "00000007");
        size_t body = 0;
        CHECK(tf_drain(s, &body)); /* ends with a FIN, not a reset */
        CHECK_EQ_INT(body, RESPONSE);
        pmx_socket_close(s);
        CHECK(tf_wait_active(r, 0, 5000));
        CHECK_EQ_INT(e.results, 1);
        CHECK_EQ_INT(e.closes, 1);
        CHECK(e.st == PMX_OK);
        CHECK_STR_EQ(e.hop, "p");
    }
    { /* a byte marked as urgent is still a byte of the stream, in its place */
        static tf_farm u;
        CHECK(tf_start(&u, serve_urgent, NULL));
        via = tf_proxy(PMX_PROXY_SOCKS5, u.port, "p");
        s = tf_open(r, "dest.test", 23, &via, 1, NULL);
        tf_timeouts(s, 3000);
        char back[8] = {0};
        CHECK(tf_recv_all(s, back, 5));
        CHECK_STR_EQ(back, "12345");
        /* Not as the very first thing: Windows gives it out of order when it comes before
         * the connection is accepted. For that see pmx_packet_not_urgent(). */
        send_urgent(s, "ab", 'c', "de");
        CHECK(tf_recv_all(s, back, 1));
        CHECK_STR_EQ(g_urgent, "abcde");
        pmx_socket_close(s);
        CHECK(tf_wait_active(r, 0, 5000));
        tf_stop(&u);
        memset(&e.results, 0, sizeof(e.results));
        memset(&e.closes, 0, sizeof(e.closes));
    }
    { /* early server bytes */
        CHECK(tf_start(&f[1], serve_early_http, NULL));
        CHECK(tf_start(&f[2], serve_early_socks, NULL));
        for (int i = 1; i <= 2; i++) {
            via = tf_proxy(i == 1 ? PMX_PROXY_HTTP : PMX_PROXY_SOCKS5, f[i].port, "p");
            s = tf_open(r, "mail.test", 25, &via, 1, NULL);
            tf_timeouts(s, 3000);
            char line[17] = {0};
            CHECK(tf_recv_all(s, line, 16));
            CHECK_STR_EQ(line, "220 early bird\r\n");
            pmx_socket_close(s);
        }
        CHECK(tf_wait_active(r, 0, 5000));
    }
    { /* bulk in both directions, slow reader on the application side */
        int far_ok = 0, near_ok = 0;
        CHECK(tf_start(&f[3], serve_bulk, &far_ok));
        via = tf_proxy(PMX_PROXY_SOCKS5, f[3].port, "p");
        s = tf_open(r, "dest.test", 80, &via, 1, NULL);
        bulk_both(s, 1, 2, 8, &near_ok);
        pmx_socket_close(s);
        CHECK(tf_wait_active(r, 0, 5000));
        tf_stop(&f[3]);
        CHECK(near_ok);
        CHECK(far_ok);
    }
    { /* the far side does not read until it has sent everything */
        int far_ok = 0;
        bulk in = {PMX_INVALID_SOCKET, 2, 0, 0}, out = {PMX_INVALID_SOCKET, 1, 0, 0};
        CHECK(tf_start(&f[4], serve_write_then_read, &far_ok));
        via = tf_proxy(PMX_PROXY_SOCKS5, f[4].port, "p");
        s = tf_open(r, "dest.test", 80, &via, 1, NULL);
        in.s = out.s = s;
        pmx_thread *t = NULL;
        CHECK(pmx_thread_start(bulk_send, &out, &t) == PMX_OK);
        pmx_sleep_ms(100); /* let the upload jam first */
        bulk_recv(&in);
        pmx_thread_join(t);
        pmx_socket_close(s);
        tf_stop(&f[4]);
        CHECK(in.ok);
        CHECK(out.ok);
        CHECK(far_ok);
        CHECK(tf_wait_active(r, 0, 5000));
    }
    { /* the application does not read at all, and still uploads */
        int got = 0;
        tf_farm a;
        static char block[16384];
        CHECK(tf_start(&a, serve_pour_and_take, &got));
        via = tf_proxy(PMX_PROXY_SOCKS5, a.port, "p");
        s = tf_open(r, "dest.test", 80, &via, 1, NULL);
        tf_timeouts(s, 3000);
        pmx_sleep_ms(200); /* the download is jammed by now */
        int sent = 0;
        while (sent < UPLOAD && tf_send_all(s, block, sizeof(block))) {
            sent += (int)sizeof(block);
        }
        CHECK_EQ_INT(sent, UPLOAD);
        CHECK(tf_drain(s, NULL)); /* the server stops when it has everything */
        pmx_socket_close(s);
        CHECK(tf_wait_active(r, 0, 5000));
        tf_stop(&a);
        CHECK_EQ_INT(got, UPLOAD);
    }
    { /* the proxy breaks off: what it sent is still there, also for an application
       * that is late or slow, and then comes the error */
        static const struct {
            breaking how;
            int late_ms, piece, pause_ms, told_ms;
        } on[] = {
            {{10, 100}, 300, 10, 0, 1500},
            {{100000, 100}, 300, 10000, 100, 3500}, /* what every Windows can hold: the
                       * break makes it throw away what the relay had no room for yet */
            {{10, 900}, 0, 10, 0, 1200}, /* idle before: no reason to wait */
        };
        for (size_t i = 0; i < PMX_ARRAY_LEN(on); i++) {
            tf_farm a;
            static char buf[100000];
            breaking how = on[i].how;
            size_t got = 0;
            int n = 0;
            CHECK(tf_start(&a, serve_and_break, &how));
            via = tf_proxy(PMX_PROXY_SOCKS5, a.port, "p");
            uint64_t t0 = pmx_now_ms();
            s = tf_open(r, "dest.test", 80, &via, 1, NULL);
            pmx_sleep_ms(on[i].late_ms);
            while (got < how.bytes && (n = tf_recv(s, buf, (size_t)on[i].piece)) > 0) {
                got += (size_t)n;
                pmx_sleep_ms(on[i].pause_ms);
            }
            CHECK_EQ_INT(got, how.bytes);
            CHECK_EQ_INT(tf_recv(s, buf, 1), -1);
            CHECK(pmx_now_ms() - t0 < (uint64_t)on[i].told_ms);
            pmx_socket_close(s);
            CHECK(tf_wait_active(r, 0, 5000));
            tf_stop(&a);
        }
    }
    { /* failures: who and why, exactly once, and a reset for the client */
        unsigned char not_allowed = 2, refused = 5;
        tf_farm a, b, c, d;
        CHECK(tf_start(&a, serve_refuse, &not_allowed));
        CHECK(tf_start(&b, serve_hangup, NULL));
        CHECK(tf_start(&c, serve_first_hop, &not_allowed));
        CHECK(tf_start(&d, serve_refuse, &refused));
        pmx_proxy chain[2];

        chain[0] = tf_proxy(PMX_PROXY_SOCKS5, a.port, "only");
        expect_failure(r, &e, chain, 1, PMX_ERR_PROXY_FORBIDS, "only");
        /* It forbids the next hop: that is no working path to anywhere. */
        chain[1] = tf_proxy(PMX_PROXY_SOCKS5, 1, "next");
        expect_failure(r, &e, chain, 2, PMX_ERR_PROXY_REFUSED, "only");
        chain[0] = tf_proxy(PMX_PROXY_SOCKS5, b.port, "only");
        expect_failure(r, &e, chain, 1, PMX_ERR_PROXY_HANDSHAKE, "only");
        /* Hop 1 works, hop 2 says no. */
        chain[0] = tf_proxy(PMX_PROXY_SOCKS5, c.port, "one");
        chain[1] = tf_proxy(PMX_PROXY_SOCKS5, 1, "two");
        expect_failure(r, &e, chain, 2, PMX_ERR_PROXY_FORBIDS, "two");
        /* Hop 1 works and reports that hop 2 is not there: hop 2 is the problem. */
        chain[0] = tf_proxy(PMX_PROXY_SOCKS5, d.port, "one");
        expect_failure(r, &e, chain, 2, PMX_ERR_CONN_REFUSED, "two");
        /* The same answer from the last hop is about the destination: the proxy
         * itself is fine, and must not look like it refused a connection. */
        expect_failure(r, &e, chain, 1, PMX_ERR_TARGET, "one");
        tf_stop(&a);
        tf_stop(&b);
        tf_stop(&c);
        tf_stop(&d);
        /* Nothing listens there any more, and that is known at once. */
        uint64_t t0 = pmx_now_ms();
        expect_failure(r, &e, chain, 1, PMX_ERR_CONN_REFUSED, "one");
        CHECK(pmx_now_ms() - t0 < 900);
    }
    pmx_relay_stop(r);

    { /* stop during traffic, with one path still in its handshake */
        CHECK(tf_start(&f[5], serve_flood, NULL));
        CHECK(tf_start(&f[6], serve_silent, NULL));
        CHECK(pmx_relay_start(&r, 0) == PMX_OK);
        memset(&e.results, 0, sizeof(int) * 2);
        pmx_relay_set_result_cb(r, on_result, &e);
        pmx_relay_set_close_cb(r, on_close, &e);
        pmx_socket busy[10];
        for (int i = 0; i < 10; i++) {
            via = tf_proxy(PMX_PROXY_SOCKS5, f[i < 8 ? 5 : 6].port, "p");
            busy[i] = tf_open(r, "dest.test", 80, &via, 1, NULL);
        }
        char b[4096];
        for (int i = 0; i < 8; i++) {
            CHECK(tf_recv_all(busy[i], b, sizeof(b)));
        }
        uint64_t t0 = pmx_now_ms();
        pmx_relay_stop(r);
        CHECK(pmx_now_ms() - t0 < 500);
        CHECK_EQ_INT(e.results, 10);
        CHECK_EQ_INT(e.closes, 10);
        for (int i = 0; i < 10; i++) {
            CHECK(!tf_drain(busy[i], NULL)); /* reset, not a clean end */
            pmx_socket_close(busy[i]);
        }
        tf_stop(&f[5]);
        tf_stop(&f[6]);
    }
    for (int i = 0; i < 3; i++) {
        tf_stop(&f[i]);
    }
    pmx_mutex_destroy(e.m);
    pmx_net_shutdown();
    return pmx_test_report();
}

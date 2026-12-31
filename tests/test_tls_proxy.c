/*
 * test_tls_proxy.c: HTTPS proxies end to end, against a real TLS server.
 *
 *   application -> relay -> TLS -> HTTP CONNECT proxy -> server
 *
 * Over TLS 1.2 and 1.3, alone and at both places in a chain. And the point of
 * TLS: a certificate that is for another name, expired, or from an unknown issuer
 * ends the connection before the proxy is told anything.
 */
#include "pmx_test.h"
#include "test_tls_server.h"
#include "pmx_tls_test.h"
#include "proximight/pmx_checker.h"
#include "proximight/pmx_hostwatch.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_tls.h"

/* ---- what stands behind the terminators ---------------------------------- */

static volatile LONG g_requests;
static char g_head[2048];

/* An HTTP proxy that is also the destination: answers after EOF. */
static void serve_after_eof(pmx_socket c, void *user) {
    (void)user;
    static char block[8192];
    size_t got = 0;
    if (tf_http_head(c, g_head, sizeof(g_head))) {
        InterlockedIncrement(&g_requests);
        tf_send_str(c, "HTTP/1.1 200 OK\r\n\r\nhello first\n");
        if (tf_drain(c, &got)) {
            char n[16];
            snprintf(n, sizeof(n), "%08u", (unsigned)got);
            tf_send_all(c, n, 8);
            for (int i = 0; i < 50; i++) {
                tf_send_all(c, block, sizeof(block));
            }
        }
    }
}

static void serve_echo(pmx_socket c, void *user) {
    (void)user;
    char buf[16384];
    int n;
    while ((n = tf_recv(c, buf, sizeof(buf))) > 0 && tf_send_all(c, buf, (size_t)n)) {
    }
}

static void serve_not_tls(pmx_socket c, void *user) {
    (void)user;
    char b[512];
    if (tf_recv(c, b, sizeof(b)) > 0) {
        tf_send_str(c, "HTTP/1.1 400 Bad Request\r\n\r\nthis port speaks plain HTTP");
        tf_drain(c, NULL);
    }
}

static void serve_silent(pmx_socket c, void *user) {
    (void)user;
    tf_drain(c, NULL);
}

/* ---- helpers -------------------------------------------------------------- */

#define ECHO_BYTES (3 * 1024 * 1024)

static void send_pattern(void *arg) {
    pmx_socket s = *(pmx_socket *)arg;
    static unsigned char buf[ECHO_BYTES];
    for (size_t i = 0; i < sizeof(buf); i++) {
        buf[i] = (unsigned char)(i * 13 + (i >> 11));
    }
    tf_send_all(s, buf, sizeof(buf));
    tf_finish_send(s);
}

/* Megabytes there and back at the same time, every byte checked. */
static int echo_works(pmx_relay *r, const pmx_proxy *chain, size_t len, pmx_port echo) {
    pmx_socket s = tf_open(r, "127.0.0.1", echo, chain, len, NULL);
    pmx_thread *t = NULL;
    static unsigned char buf[ECHO_BYTES];
    if (s == PMX_INVALID_SOCKET || pmx_thread_start(send_pattern, &s, &t) != PMX_OK) {
        return 0;
    }
    int ok = tf_recv_all(s, buf, sizeof(buf));
    for (size_t i = 0; ok && i < sizeof(buf); i++) {
        ok = buf[i] == (unsigned char)(i * 13 + (i >> 11));
    }
    char end;
    ok = ok && tf_recv(s, &end, 1) == 0;
    pmx_thread_join(t);
    pmx_socket_close(s);
    return ok;
}

static bool hello_contains(const ts_tls *t, const char *text) {
    size_t n = strlen(text);
    for (LONG i = 0; i + (LONG)n <= t->hello_len; i++) {
        if (memcmp(t->hello + i, text, n) == 0) {
            return true;
        }
    }
    return false;
}

typedef struct outcome {
    pmx_status st;
    char hop[PMX_MAX_LABEL];
    volatile LONG count;
} outcome;

static void on_result(void *user, pmx_port src, pmx_status st, const char *hop) {
    outcome *o = (outcome *)user;
    (void)src;
    o->st = st;
    pmx_strlcpy(o->hop, hop, sizeof(o->hop));
    InterlockedIncrement(&o->count);
}

static void expect_refused(pmx_relay *r, outcome *o, const pmx_proxy *p, pmx_status want) {
    LONG requests = g_requests, results = o->count;
    pmx_socket s = tf_open(r, "dest.test", 443, p, 1, NULL);
    char b;
    CHECK_EQ_INT(tf_recv(s, &b, 1), -1);
    pmx_socket_close(s);
    for (int i = 0; i < 500 && o->count == results; i++) {
        pmx_sleep_ms(5);
    }
    CHECK_EQ_INT(o->count, results + 1);
    CHECK_STR_EQ(pmx_status_str(o->st), pmx_status_str(want));
    CHECK_STR_EQ(o->hop, p->label);
    pmx_sleep_ms(50);
    CHECK_EQ_INT(g_requests, requests); /* it never got to ask, or to log in */
}

static pmx_proxy https(pmx_port port, const char *host, const char *label) {
    pmx_proxy p = tf_proxy(PMX_PROXY_HTTPS, port, label);
    pmx_strlcpy(p.host, host, sizeof(p.host));
    return p;
}

static void pin_to(const char *name, const char *ip) {
    pmx_hostpin *p = (pmx_hostpin *)calloc(1, sizeof(*p));
    pmx_strlcpy(p->name, name, sizeof(p->name));
    pmx_strlcpy(p->ip[0], ip, sizeof(p->ip[0]));
    p->count = ip != NULL;
    pmx_hostpin_replace(p, 1);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    CHECK(pmx_tls_available());
    CHECK(ts_keys_open());

    static ts_ca root, stranger;
    CHECK(ts_ca_make(&root, L"CN=pmx test root"));
    CHECK(ts_ca_make(&stranger, L"CN=pmx test stranger"));
    static const BYTE lo4[4] = {127, 0, 0, 1};
    static BYTE good[1024], other[1024], old[1024], early[1024], unknown[1024];
    DWORD good_n = ts_sign(&root, L"CN=whatever", ts_leaf_key, L"localhost", lo4, 0, -1, 2, good,
                           sizeof(good));
    DWORD other_n = ts_sign(&root, L"CN=localhost", ts_leaf_key, L"other.test", NULL, 0, -1, 2, other,
                            sizeof(other));
    DWORD old_n = ts_sign(&root, L"CN=whatever", ts_leaf_key, L"localhost", lo4, 0, -9, -1, old,
                          sizeof(old));
    DWORD early_n = ts_sign(&root, L"CN=whatever", ts_leaf_key, L"localhost", lo4, 0, 1, 2, early,
                            sizeof(early));
    DWORD unknown_n = ts_sign(&stranger, L"CN=whatever", ts_leaf_key, L"localhost", lo4, 0, -1, 2,
                              unknown, sizeof(unknown));
    CHECK(good_n && other_n && old_n && early_n && unknown_n);

    static tf_farm web, echo, connect_hop, socks_hop, plain, silent;
    CHECK(tf_start(&web, serve_after_eof, NULL));
    CHECK(tf_start(&echo, serve_echo, NULL));
    CHECK(tf_start(&connect_hop, tf_serve_connect_forward, NULL));
    CHECK(tf_start(&socks_hop, tf_serve_socks5_forward, NULL));
    CHECK(tf_start(&plain, serve_not_tls, NULL));
    CHECK(tf_start(&silent, serve_silent, NULL));

    outcome o;
    memset(&o, 0, sizeof(o));
    pmx_relay *r = NULL;
    CHECK(pmx_relay_start(&r, 0) == PMX_OK);
    pmx_relay_set_result_cb(r, on_result, &o);
    pmx_proxy p, chain[2];

    { /* The way the program runs: a private CA is a stranger to Windows. */
        static ts_tls t;
        CHECK(ts_tls_start(&t, good, good_n, SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER, web.port));
        p = https(t.farm.port, "localhost", "private");
        expect_refused(r, &o, &p, PMX_ERR_CERT_UNTRUSTED);
        ts_tls_stop(&t);
    }
    pmx_tls_test_trust(root.der, root.der_len);

    static const DWORD versions[] = {SP_PROT_TLS1_2_SERVER, SP_PROT_TLS1_3_SERVER};
    for (int v = 0; v < 2; v++) {
        static ts_tls to_web, to_connect;
        if (!ts_tls_start(&to_web, good, good_n, versions[v], web.port)) {
            CHECK(v == 1); /* no TLS 1.3 before Windows 11 */
            fprintf(stderr, "  note: TLS 1.3 is not available here\n");
            break;
        }
        CHECK(ts_tls_start(&to_connect, good, good_n, versions[v], connect_hop.port));

        /* By name, with credentials: early bytes, then a half-close. */
        p = https(to_web.farm.port, "localhost", "secure");
        p.use_auth = true;
        pmx_strlcpy(p.username, "u", sizeof(p.username));
        pmx_strlcpy(p.password, "p", sizeof(p.password));
        pmx_socket s = tf_open(r, "dest.test", 443, &p, 1, NULL);
        char line[13] = {0}, count[9] = {0};
        size_t body = 0;
        CHECK(tf_recv_all(s, line, 12));
        CHECK_STR_EQ(line, "hello first\n");
        CHECK(tf_send_all(s, "request", 7));
        tf_finish_send(s);
        CHECK(tf_recv_all(s, count, 8));
        CHECK_STR_EQ(count, "00000007");
        CHECK(tf_drain(s, &body));
        CHECK_EQ_INT(body, 50 * 8192);
        pmx_socket_close(s);
        CHECK(o.st == PMX_OK);
        CHECK_EQ_INT(to_web.protocol, versions[v]);
        CHECK(strstr(g_head, "CONNECT dest.test:443 HTTP/1.1\r\n") == g_head);
        CHECK(strstr(g_head, "Proxy-Authorization: Basic dTpw\r\n") != NULL);
        CHECK(hello_contains(&to_web, "localhost")); /* SNI */

        /* By address: found in the certificate, and not sent as a name. */
        p = https(to_connect.farm.port, "127.0.0.1", "by address");
        CHECK(echo_works(r, &p, 1, echo.port));
        CHECK(!hello_contains(&to_connect, "127.0.0.1"));

        /* Chains: TLS first, second, and TLS inside TLS. */
        chain[0] = https(to_connect.farm.port, "localhost", "one");
        chain[1] = tf_proxy(PMX_PROXY_SOCKS5, socks_hop.port, "two");
        CHECK(echo_works(r, chain, 2, echo.port));
        chain[0] = tf_proxy(PMX_PROXY_SOCKS5, socks_hop.port, "one");
        chain[1] = https(to_connect.farm.port, "localhost", "two");
        CHECK(echo_works(r, chain, 2, echo.port));
        chain[0] = https(to_connect.farm.port, "127.0.0.1", "one");
        CHECK(echo_works(r, chain, 2, echo.port));
        /* The outer proxy sends every byte in a record of its own, then is silent.
         * The inner TLS has to come back for bytes that wait inside the outer one,
         * because no socket will announce those. */
        static ts_tls in_bits;
        CHECK(ts_tls_start(&in_bits, good, good_n, versions[v], connect_hop.port));
        in_bits.chunk = 1;
        chain[0] = https(in_bits.farm.port, "127.0.0.1", "one");
        s = tf_open(r, "127.0.0.1", echo.port, chain, 2, NULL);
        tf_timeouts(s, 3000);
        for (int i = 0; i < 5; i++) {
            static char ask[300], answer[300];
            memset(ask, 'a' + i, sizeof(ask));
            CHECK(tf_send_all(s, ask, sizeof(ask)) && tf_recv_all(s, answer, sizeof(answer)));
            CHECK(memcmp(ask, answer, sizeof(ask)) == 0);
        }
        pmx_socket_close(s);
        CHECK(tf_wait_active(r, 0, 5000));
        ts_tls_stop(&in_bits);

        /* The checker treats it like any other proxy. */
        pmx_check_opts co;
        pmx_check_result cr;
        pmx_check_opts_defaults(&co);
        co.measure_ping = false;
        CHECK(pmx_proxy_validate(&p, NULL, 0) == PMX_OK);
        p = https(to_web.farm.port, "localhost", "secure");
        CHECK(pmx_check_proxy(&p, &co, &cr) == PMX_OK);
        CHECK(cr.reachable && cr.handshake_ok && cr.latency_ms >= 0);

        static const struct {
            const char *label, *host;
            int which;
            pmx_status want;
        } bad[] = {
            {"other name", "localhost", 0, PMX_ERR_CERT_NAME},
            {"address not listed", "127.0.0.1", 0, PMX_ERR_CERT_NAME},
            {"expired", "localhost", 1, PMX_ERR_CERT_EXPIRED},
            {"not valid yet", "localhost", 2, PMX_ERR_CERT_EXPIRED},
            {"unknown issuer", "localhost", 3, PMX_ERR_CERT_UNTRUSTED},
        };
        const BYTE *der[] = {other, old, early, unknown};
        const DWORD len[] = {other_n, old_n, early_n, unknown_n};
        for (size_t i = 0; i < PMX_ARRAY_LEN(bad); i++) {
            static ts_tls t;
            CHECK(ts_tls_start(&t, der[bad[i].which], len[bad[i].which], versions[v], web.port));
            p = https(t.farm.port, bad[i].host, bad[i].label);
            expect_refused(r, &o, &p, bad[i].want);
            CHECK(pmx_check_proxy(&p, &co, &cr) == bad[i].want);
            CHECK(cr.reachable && !cr.handshake_ok);
            ts_tls_stop(&t);
        }
        /* Dialled at an address the kill switch pinned, the certificate still has
         * to be for the NAME: "other.test" exists only as a pin. */
        static ts_tls named;
        CHECK(ts_tls_start(&named, other, other_n, versions[v], web.port));
        pin_to("other.test", "127.0.0.1");
        p = https(named.farm.port, "other.test", "pinned");
        CHECK(pmx_check_proxy(&p, &co, &cr) == PMX_OK);
        CHECK(hello_contains(&named, "other.test"));
        s = tf_open(r, "dest.test", 443, &p, 1, NULL);
        CHECK(tf_recv_all(s, line, 12));
        pmx_socket_close(s);
        p.port = to_web.farm.port; /* its certificate is for localhost */
        expect_refused(r, &o, &p, PMX_ERR_CERT_NAME);
        CHECK(pmx_check_proxy(&p, &co, &cr) == PMX_ERR_CERT_NAME);
        /* And no lookup when the pin has no address, though this name resolves. */
        pin_to("localhost", NULL);
        p = https(to_web.farm.port, "localhost", "nowhere");
        expect_refused(r, &o, &p, PMX_ERR_DNS);
        pmx_hostpin_replace(NULL, 0);
        CHECK(pmx_check_proxy(&p, &co, &cr) == PMX_OK);
        ts_tls_stop(&named);

        CHECK(tf_wait_active(r, 0, 5000));
        ts_tls_stop(&to_web);
        ts_tls_stop(&to_connect);
    }

    /* Not TLS at all, and nothing at all. */
    p = https(plain.port, "127.0.0.1", "plain");
    expect_refused(r, &o, &p, PMX_ERR_TLS);
    pmx_deadline dl = pmx_deadline_in(200, NULL);
    pmx_stream *st = pmx_stream_from_socket(tf_connect_local(silent.port));
    uint64_t t0 = pmx_now_ms();
    CHECK(pmx_tls_connect(&st, "127.0.0.1", &dl) == PMX_ERR_TIMEOUT);
    CHECK(pmx_now_ms() - t0 < 1000);
    pmx_stream_close(st, true);

    /* Stop while a TLS handshake is waiting. */
    p = https(silent.port, "127.0.0.1", "silent");
    pmx_socket s = tf_open(r, "dest.test", 443, &p, 1, NULL);
    pmx_sleep_ms(50);
    t0 = pmx_now_ms();
    pmx_relay_stop(r);
    CHECK(pmx_now_ms() - t0 < 500);
    CHECK(o.st == PMX_ERR_STATE);
    pmx_socket_close(s);

    tf_stop(&web);
    tf_stop(&echo);
    tf_stop(&connect_hop);
    tf_stop(&socks_hop);
    tf_stop(&plain);
    tf_stop(&silent);
    ts_keys_close();
    pmx_net_shutdown();
    return pmx_test_report();
}

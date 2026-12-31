/*
 * test_net_dial.c: finding and reaching a proxy.
 *
 *   - one that is down is reported as such at once, not after the timeout
 *   - every address of a name is tried
 *   - while the kill switch has pinned a name, only the pinned addresses count,
 *     on every way out: relay, checker and ping
 */
#include "pmx_test.h"
#include "test_farm.h"
#include "proximight/pmx_checker.h"
#include "proximight/pmx_hostwatch.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_netpath.h"

static void serve_ok(pmx_socket c, void *user) {
    (void)user;
    if (tf_socks5_accept(c)) {
        tf_send_all(c, "hi", 2);
    }
    tf_drain(c, NULL);
}

static void pin(const char *name, const char *const *ips, size_t count) {
    pmx_hostpin *p = (pmx_hostpin *)calloc(1, sizeof(*p));
    pmx_strlcpy(p->name, name, sizeof(p->name));
    for (size_t i = 0; i < count; i++) {
        pmx_strlcpy(p->ip[i], ips[i], sizeof(p->ip[i]));
    }
    p->count = count;
    pmx_hostpin_replace(p, 1);
}

static void on_result(void *user, pmx_port src, pmx_status st, const char *hop) {
    (void)src;
    (void)hop;
    *(pmx_status *)user = st;
}

static pmx_status dial(const char *host, pmx_port port, uint64_t *ms) {
    pmx_socket s = PMX_INVALID_SOCKET;
    uint64_t t0 = pmx_now_ms();
    pmx_deadline dl = pmx_deadline_in(5000, NULL);
    pmx_status st = pmx_tcp_dial(host, port, &dl, &s);
    *ms = pmx_now_ms() - t0;
    CHECK((st == PMX_OK) == (s != PMX_INVALID_SOCKET));
    pmx_socket_close(s);
    return st;
}

/* Every way the program connects to a proxy (TLS: test_tls_proxy.c). All of them
 * have to come to the same conclusion about where `p` is. */
static void expect_everywhere(pmx_relay *r, const pmx_proxy *p, pmx_status want) {
    char b[2];
    uint64_t ms = 0;
    CHECK(dial(p->host, p->port, &ms) == want);

    pmx_socket s = PMX_INVALID_SOCKET;
    CHECK(pmx_tcp_connect_from(p->host, p->port, 0, 5000, &s) == want);
    pmx_socket_close(s);

    pmx_check_opts o;
    pmx_check_result c;
    pmx_check_opts_defaults(&o);
    o.measure_ping = false;
    CHECK(pmx_check_proxy(p, &o, &c) == want);

    pmx_status got = PMX_STATUS__COUNT;
    pmx_relay_set_result_cb(r, on_result, &got);
    s = tf_open(r, "dest.test", 80, p, 1, NULL);
    CHECK((tf_recv_all(s, b, 2) && memcmp(b, "hi", 2) == 0) == (want == PMX_OK));
    pmx_socket_close(s);
    CHECK(tf_wait_active(r, 0, 5000));
    CHECK(got == want);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    static tf_farm farm;
    CHECK(tf_start(&farm, serve_ok, NULL));
    uint64_t ms = 0;

    /* A port that was just free: nobody is there. */
    pmx_port gone = 0;
    pmx_socket hold = tf_reserve(AF_INET, &gone); /* bound, not listening */
    CHECK(dial("127.0.0.1", gone, &ms) == PMX_ERR_CONN_REFUSED);
    CHECK(ms < 900);
    pmx_socket s = PMX_INVALID_SOCKET;
    uint64_t t0 = pmx_now_ms();
    CHECK(pmx_tcp_connect("127.0.0.1", gone, 5000, &s) == PMX_ERR_CONN_REFUSED);
    CHECK(pmx_now_ms() - t0 < 900);

    pmx_check_opts o;
    pmx_check_result r;
    pmx_check_opts_defaults(&o);
    o.measure_ping = false;
    pmx_proxy p = tf_proxy(PMX_PROXY_SOCKS5, gone, "p");
    t0 = pmx_now_ms();
    CHECK(pmx_check_proxy(&p, &o, &r) == PMX_ERR_CONN_REFUSED);
    CHECK(pmx_now_ms() - t0 < 900); /* what failover waits for */
    CHECK(!r.reachable);

    /* An unknown name says so, also when the lookup is cut short. */
    pmx_deadline dl = pmx_deadline_in(1, NULL);
    CHECK(pmx_tcp_dial("no-such-host.invalid", 1, &dl, &s) == PMX_ERR_DNS);

    /* The last of several addresses is as good as the first. */
    static const char *const several[] = {"::1", "127.0.0.2", "127.0.0.3", "127.0.0.1"};
    pin("proxy.test", several, 4);
    CHECK(dial("proxy.test", farm.port, &ms) == PMX_OK);
    CHECK(ms < 1500);

    /* Pinned: no lookup, on every path. Nothing but the pin knows this name, and
     * asking for it would take far longer. */
    pmx_relay *relay = NULL;
    CHECK(pmx_relay_start(&relay, 0) == PMX_OK);
    static const char *const here[] = {"127.0.0.1"}, *const elsewhere[] = {"127.0.0.2"};
    p.port = farm.port;
    pmx_strlcpy(p.host, "proxy.test", sizeof(p.host));
    pin("proxy.test", here, 1);
    t0 = pmx_now_ms();
    expect_everywhere(relay, &p, PMX_OK);
    CHECK(pmx_now_ms() - t0 < 1500);
#if defined(_WIN32)
    pmx_ping_result pr;
    CHECK(pmx_ping("proxy.test", 0, 1000, &pr) == PMX_OK);
    CHECK_STR_EQ(pr.addr, "127.0.0.1");
    /* And the path trace. */
    static pmx_mtr_result path;
    CHECK(pmx_mtr("proxy.test", NULL, &path) == PMX_OK);
    CHECK_STR_EQ(path.target_addr, "127.0.0.1");
    pin("localhost", NULL, 0);
    CHECK(pmx_mtr("localhost", NULL, &path) == PMX_ERR_DNS);
    pin("proxy.test", here, 1);
#endif

    /* A pin wins over what the name would resolve to, even when that works. */
    pmx_strlcpy(p.host, "localhost", sizeof(p.host));
    expect_everywhere(relay, &p, PMX_OK); /* somebody else is pinned: resolved */
    pin("localhost", elsewhere, 1);
    expect_everywhere(relay, &p, PMX_ERR_CONN_REFUSED);
    /* Pinned with no address: known to be unreachable, so do not go looking. */
    pin("localhost", NULL, 0);
    expect_everywhere(relay, &p, PMX_ERR_DNS);
    pmx_hostpin_replace(NULL, 0);
    expect_everywhere(relay, &p, PMX_OK);

    pmx_relay_stop(relay);
    pmx_socket_close(hold);
    tf_stop(&farm);
    pmx_net_shutdown();
    return pmx_test_report();
}

/*
 * test_vpn_direct.c: under "everything through the proxy" the tunnel itself must still
 * come up, so the engine marks the servers of the enabled VPNs. Nothing else may pass
 * for one: not another port or protocol, not a name from somebody's DNS answer, and
 * never against a Block rule.
 */
#include "pmx_test.h"
#include "proximight/pmx.h"
#include "proximight/pmx_hostwatch.h"

#include <string.h>

static pmx_status fake_start(pmx_backend *b, const pmx_backend_config *c) {
    (void)b;
    (void)c;
    return PMX_OK;
}
static pmx_status fake_stop(pmx_backend *b) {
    (void)b;
    return PMX_OK;
}
static bool fake_active(pmx_backend *b) {
    (void)b;
    return true;
}

/* What the kill switch is told about the name; Windows says 127.0.0.1. */
static pmx_status resolve_vpn(void *user, const char *host, bool (*cancelled)(void *),
                              void *ctx, pmx_ip_text *out, size_t max, size_t *count) {
    (void)user;
    (void)cancelled;
    (void)ctx;
    if (max == 0 || strcmp(host, "localhost") != 0) return PMX_ERR_DNS;
    pmx_strlcpy(out[0], "198.51.100.99", sizeof(out[0]));
    *count = 1;
    return PMX_OK;
}

static pmx_decision ask(pmx_engine *e, const char *ip, const char *name, int port, bool udp) {
    pmx_flow f;
    pmx_decision d;
    memset(&f, 0, sizeof(f));
    pmx_strlcpy(f.app_name, "System", sizeof(f.app_name));
    pmx_strlcpy(f.dst_ip, ip, sizeof(f.dst_ip));
    pmx_strlcpy(f.dst_host, name != NULL ? name : ip, sizeof(f.dst_host));
    f.dst_port = (pmx_port)port;
    f.udp = udp;
    f.pid = 4;
    pmx_engine_decide(e, &f, &d);
    return d;
}

static bool is_server(pmx_engine *e, const char *ip, int port, bool udp) {
    pmx_decision d = ask(e, ip, NULL, port, udp);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY); /* the rules said so, and that stays */
    return d.vpn_server;
}

static void endpoint(pmx_vpn *v, const char *host, int port, bool udp) {
    pmx_vpn_endpoint *p = &v->endpoints[v->endpoint_count++];
    pmx_strlcpy(p->host, host, sizeof(p->host));
    p->port = (pmx_port)port;
    p->udp = udp;
}

/* Lookups run on a thread of their own. */
static bool soon(pmx_engine *e, const char *ip, int port) {
    for (int i = 0; i < 300; i++) {
        pmx_engine_pump(e);
        if (is_server(e, ip, port, true)) return true;
        pmx_sleep_ms(10);
    }
    return false;
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_engine *e = pmx_engine_create();
    CHECK(e != NULL);
    if (e == NULL) return pmx_test_report();
    pmx_profile *pf = pmx_engine_profile(e);
    pf->rule_count = 0;
    pmx_proxy *p = &pf->proxies[0];
    p->enabled = true;
    pf->default_rule.action = PMX_ACTION_PROXY;
    pf->default_rule.target_kind = PMX_TARGET_PROXY;
    pf->default_rule.target_id = p->id;
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;

    pmx_vpn *v = pmx_profile_add_vpn(pf);
    CHECK(v != NULL);
    if (v == NULL) return pmx_test_report();
    v->enabled = true;
    endpoint(v, "198.51.100.7", 51820, true);
    endpoint(v, "198.51.100.8", 443, false);
    endpoint(v, "2001:db8::7", 51820, true);
    endpoint(v, "localhost", 1194, true); /* the one name that needs no network */

    /* The simulation asks nobody about names. */
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    pmx_engine_pump(e);
    pmx_sleep_ms(200);
    CHECK(!is_server(e, "127.0.0.1", 1194, true));
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);

    pmx_backend *b = pmx_backend_stub_create();
    b->name = "fake";
    b->caps.simulated = false;
    b->start = fake_start;
    b->stop = fake_stop;
    b->is_active = fake_active;
    CHECK_EQ_INT(pmx_engine_set_backend(e, b), PMX_OK);
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    pmx_engine_pump(e);

    /* Address, port and protocol, all three. */
    CHECK(is_server(e, "198.51.100.7", 51820, true));
    CHECK(is_server(e, "198.51.100.8", 443, false));
    CHECK(is_server(e, "2001:db8::7", 51820, true));
    CHECK(is_server(e, "2001:0db8:0:0::7", 51820, true)); /* the same, written out */
    CHECK(!is_server(e, "198.51.100.7", 51821, true));
    CHECK(!is_server(e, "198.51.100.7", 51820, false));
    CHECK(!is_server(e, "198.51.100.8", 443, true));
    CHECK(!is_server(e, "198.51.100.9", 51820, true));
    CHECK(!is_server(e, "", 51820, true));

    /* By name: the addresses that were looked up here. That some DNS answer gave an
     * address the server's name makes it no server. */
    CHECK(soon(e, "127.0.0.1", 1194));
    CHECK(!is_server(e, "127.0.0.2", 1194, true));
    CHECK(!ask(e, "203.0.113.66", "localhost", 1194, true).vpn_server);

    /* A Block rule wins, and where the rules say direct there is nothing to add. */
    pmx_rule *r = pmx_profile_add_rule(pf);
    CHECK(r != NULL);
    if (r != NULL) {
        r->enabled = true;
        pmx_strlcpy(r->host_pattern, "198.51.100.*", sizeof(r->host_pattern));
        r->action = PMX_ACTION_BLOCK;
        pmx_engine_pump(e);
        pmx_decision d = ask(e, "198.51.100.7", NULL, 51820, true);
        CHECK(d.verdict == PMX_VERDICT_BLOCK && !d.vpn_server);
        r->action = PMX_ACTION_DIRECT;
        pmx_engine_pump(e);
        d = ask(e, "198.51.100.7", NULL, 51820, true);
        CHECK(d.verdict == PMX_VERDICT_DIRECT && !d.vpn_server);
        r->enabled = false;
    }

    /* Only an enabled VPN counts, from the next pump on. */
    v = &pf->vpns[0];
    v->enabled = false;
    pmx_engine_pump(e);
    CHECK(!is_server(e, "198.51.100.7", 51820, true));
    CHECK(!is_server(e, "127.0.0.1", 1194, true));
    v->enabled = true;
    pmx_engine_pump(e);
    CHECK(is_server(e, "198.51.100.7", 51820, true));
    CHECK(soon(e, "127.0.0.1", 1194));

    /* After Stop the names are forgotten. */
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    CHECK(!is_server(e, "127.0.0.1", 1194, true));

    /* With the kill switch on, a name means what the kill switch lets out. */
    pmx_hostwatch_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.resolve = resolve_vpn;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pf->lockdown.block_until_verified = true;
    CHECK_EQ_INT(pmx_lockdown_set_resolver(pmx_engine_lockdown(e), &cfg), PMX_OK);
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    CHECK(soon(e, "198.51.100.99", 1194));
    CHECK(!is_server(e, "127.0.0.1", 1194, true));
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);

    pmx_engine_destroy(e);
    return pmx_test_report();
}

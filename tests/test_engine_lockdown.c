/* test_engine_lockdown.c: what the engine tells the kill switch, and what it tells
 * the backend about it. The firewall is a fake that only takes notes. */
#include "proximight/pmx.h"
#include "../src/core/pmx_firewall_hook.h"
#include "pmx_test.h"

#include <stdlib.h>
#include <string.h>

static pmx_fw_endpoint g_allow[16];
static size_t g_allow_count;
static bool g_engaged;
static bool g_asked_own;

static pmx_status nf_engage(pmx_firewall *f, const pmx_fw_endpoint *a, size_t n,
                            const pmx_lockdown_policy *p) {
    (void)f;
    (void)p;
    CHECK(n <= PMX_ARRAY_LEN(g_allow));
    if (n > 0) {
        memcpy(g_allow, a, n * sizeof(*a));
    }
    g_allow_count = n;
    g_engaged = true;
    return PMX_OK;
}
static pmx_status nf_disengage(pmx_firewall *f) {
    (void)f;
    g_engaged = false;
    return PMX_OK;
}
static bool nf_engaged(pmx_firewall *f) {
    (void)f;
    return g_engaged;
}
/* Port 53 of one server is open, and everything for ProxiMight. */
static bool nf_permits(pmx_firewall *f, const char *ip, pmx_port port, bool udp,
                       bool own) {
    (void)f;
    g_asked_own = own;
    return !g_engaged || own || (strcmp(ip, "10.0.0.53") == 0 && port == 53 && udp);
}
static pmx_fw_check g_found;
static pmx_fw_check nf_check(pmx_firewall *f) {
    (void)f;
    return g_found;
}
static bool nf_priv(pmx_firewall *f) {
    (void)f;
    return false;
}
static void nf_destroy(pmx_firewall *f) { free(f); }
static pmx_firewall *nf_create(void) {
    pmx_firewall *f = (pmx_firewall *)calloc(1, sizeof(*f));
    f->name = "notes";
    f->engage = nf_engage;
    f->disengage = nf_disengage;
    f->is_engaged = nf_engaged;
    f->permits = nf_permits;
    f->check = nf_check;
    f->requires_privilege = nf_priv;
    f->destroy = nf_destroy;
    return f;
}

/* The redirect starts behind closed doors and stops before they open again. */
static bool g_shut_at_start, g_shut_at_stop;
static pmx_status nb_start(pmx_backend *b, const pmx_backend_config *c) {
    (void)b;
    (void)c;
    g_shut_at_start = g_engaged;
    return PMX_OK;
}
static pmx_status nb_stop(pmx_backend *b) {
    (void)b;
    g_shut_at_stop = g_engaged;
    return PMX_OK;
}
static bool nb_active(pmx_backend *b) {
    (void)b;
    return true;
}
static void nb_destroy(pmx_backend *b) { free(b); }

static bool on_list(const char *host, pmx_port port) {
    for (size_t i = 0; i < g_allow_count; i++) {
        if (strcmp(g_allow[i].host, host) == 0 && g_allow[i].port == port) {
            return true;
        }
    }
    return false;
}

static bool dropped(pmx_engine *e, const char *ip, pmx_port port, bool udp,
                    uint32_t pid) {
    pmx_flow f;
    pmx_decision d;
    memset(&f, 0, sizeof(f));
    pmx_strlcpy(f.app_name, "app.exe", sizeof(f.app_name));
    pmx_strlcpy(f.dst_host, ip, sizeof(f.dst_host));
    pmx_strlcpy(f.dst_ip, ip, sizeof(f.dst_ip));
    f.dst_port = port;
    f.udp = udp;
    f.pid = pid;
    pmx_engine_decide(e, &f, &d);
    return d.direct_dropped;
}

static pmx_proxy *add_proxy(pmx_profile *pf, const char *host, bool enabled) {
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    p->type = PMX_PROXY_SOCKS5;
    pmx_strlcpy(p->host, host, sizeof(p->host));
    p->port = 1080;
    p->enabled = enabled;
    return p;
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_firewall_set_factory(nf_create);
    pmx_engine *e = pmx_engine_create();
    pmx_backend *nb = (pmx_backend *)calloc(1, sizeof(*nb));
    nb->name = "none"; /* not simulated, so the engine asks for a real firewall */
    nb->start = nb_start;
    nb->stop = nb_stop;
    nb->is_active = nb_active;
    nb->destroy = nb_destroy;
    CHECK_EQ_INT(pmx_engine_set_backend(e, nb), PMX_OK);
    CHECK_STR_EQ(pmx_lockdown_firewall_name(pmx_engine_lockdown(e)), "notes");

    pmx_profile *pf = pmx_engine_profile(e);
    while (pf->proxy_count > 0) pmx_profile_remove_proxy(pf, pf->proxies[0].id);
    while (pf->rule_count > 0) pmx_profile_remove_rule(pf, pf->rules[0].id);
    pmx_id main_id = add_proxy(pf, "10.0.0.1", true)->id;
    add_proxy(pf, "10.0.0.2", false);
    pmx_vpn *v = pmx_profile_add_vpn(pf);
    v->enabled = true;
    v->endpoint_count = 2;
    pmx_strlcpy(v->endpoints[0].host, "10.0.0.7", sizeof(v->endpoints[0].host));
    v->endpoints[0].port = 51820;
    v->endpoints[0].udp = true;
    pmx_strlcpy(v->endpoints[1].host, "10.0.0.8", sizeof(v->endpoints[1].host));
    v->endpoints[1].port = 1194;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pf->lockdown.health_interval_ms = 60000; /* the test speaks for the proxy */

    CHECK(!dropped(e, "203.0.113.10", 443, false, 1));
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    CHECK(g_shut_at_start);
    pmx_engine_pump(e);

    /* The tunnel's own servers must be reachable, or it could never come up. */
    CHECK_EQ_INT(g_allow_count, 3);
    CHECK(on_list("10.0.0.1", 1080));
    CHECK(on_list("10.0.0.7", 51820));
    CHECK(on_list("10.0.0.8", 1194));
    CHECK(!on_list("10.0.0.2", 1080)); /* switched off */
    v = &pf->vpns[0];
    v->enabled = false;
    pmx_engine_pump(e);
    CHECK_EQ_INT(g_allow_count, 1);
    CHECK(!on_list("10.0.0.7", 51820));
    v->enabled = true;
    pmx_engine_pump(e);
    CHECK_EQ_INT(g_allow_count, 3);

    /* What a direct packet would meet. */
    CHECK(dropped(e, "203.0.113.10", 443, false, 1));
    CHECK(!dropped(e, "10.0.0.53", 53, true, 1));
    CHECK(dropped(e, "10.0.0.53", 53, false, 1));
    CHECK(!g_asked_own);
    CHECK(!dropped(e, "203.0.113.10", 443, false, pmx_proc_self()));
    CHECK(g_asked_own);

    /* "Up" is about the proxy as it is configured now. */
    pmx_lockdown *ld = pmx_engine_lockdown(e);
    for (int i = 0; i < pf->lockdown.successes_before_restore; i++) {
        pmx_lockdown_on_health(ld, true, NULL);
    }
    pmx_engine_pump(e);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);
    pmx_profile_find_proxy(pf, main_id)->port = 1081;
    pmx_engine_pump(e);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_TRIPPED_BLOCKING);
    CHECK(on_list("10.0.0.1", 1081) && !on_list("10.0.0.1", 1080));
    for (int i = 0; i < pf->lockdown.successes_before_restore; i++) {
        pmx_lockdown_on_health(ld, true, NULL);
    }
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);
    /* The first one goes, so the second one becomes the main proxy. */
    pf->proxies[1].enabled = true;
    pmx_profile_find_proxy(pf, main_id)->enabled = false;
    pmx_engine_pump(e);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_TRIPPED_BLOCKING);
    CHECK(g_engaged);

    /* Doubt about the filters reaches the status, and ends with Stop. */
    pmx_engine_status st;
    g_found = PMX_FW_UNSURE;
    pmx_sleep_ms(1100);
    pmx_engine_pump(e);
    pmx_engine_get_status(e, &st);
    CHECK(st.lockdown_unchecked && st.lockdown_blocking);

    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    pmx_engine_get_status(e, &st);
    CHECK(!st.lockdown_unchecked && !st.lockdown_blocking);
    CHECK(g_shut_at_stop);
    CHECK(!g_engaged);
    CHECK(!dropped(e, "203.0.113.10", 443, false, 1));
    pmx_engine_destroy(e);
    return pmx_test_report();
}

/* test_engine_health.c: the engine probes real (local) proxies and routes a
 * redundancy chain by what it finds, whatever the kill switch is set to. */
#include "proximight/pmx.h"
#include "pmx_test.h"

#include <string.h>

/* A SOCKS5 proxy that says yes to everything, hangs up while `down`, or gives the
 * SOCKS5 reply code `says_no` while that is not 0. */
typedef struct tiny_proxy {
    pmx_socket listener;
    pmx_port port;
    pmx_thread *thread;
    pmx_mutex *m;
    bool down;
    int says_no;
    int served;
} tiny_proxy;

static void tiny_main(void *arg) {
    tiny_proxy *t = (tiny_proxy *)arg;
    pmx_socket s;
    while (pmx_tcp_accept(t->listener, &s, NULL) == PMX_OK) {
        pmx_mutex_lock(t->m);
        const bool down = t->down;
        const uint8_t reply[10] = {5, (uint8_t)t->says_no, 0, 1};
        t->served++;
        pmx_mutex_unlock(t->m);
        uint8_t b[300];
        if (!down && pmx_recv_exact(s, b, 2, 1000) == PMX_OK &&
            pmx_recv_exact(s, b + 2, b[1], 1000) == PMX_OK &&
            pmx_send_all(s, "\5\0", 2) == PMX_OK &&
            pmx_recv_exact(s, b, 5, 1000) == PMX_OK &&
            pmx_recv_exact(s, b + 5, (size_t)(b[3] == 3 ? b[4] + 2 : 5), 1000) == PMX_OK) {
            pmx_send_all(s, reply, sizeof(reply));
        }
        pmx_socket_close(s);
    }
}
static void tiny_start(tiny_proxy *t) {
    memset(t, 0, sizeof(*t));
    t->m = pmx_mutex_create();
    CHECK_EQ_INT(pmx_tcp_listen("127.0.0.1", 0, &t->listener, &t->port), PMX_OK);
    CHECK_EQ_INT(pmx_thread_start(tiny_main, t, &t->thread), PMX_OK);
}
static void tiny_down(tiny_proxy *t, bool down) {
    pmx_mutex_lock(t->m);
    t->down = down;
    pmx_mutex_unlock(t->m);
}
static void tiny_says_no(tiny_proxy *t, int code) {
    pmx_mutex_lock(t->m);
    t->says_no = code;
    pmx_mutex_unlock(t->m);
}
static int tiny_served(tiny_proxy *t) {
    pmx_mutex_lock(t->m);
    const int n = t->served;
    pmx_mutex_unlock(t->m);
    return n;
}
static void tiny_stop(tiny_proxy *t) {
    pmx_socket_close(t->listener);
    pmx_thread_join(t->thread);
    pmx_mutex_destroy(t->m);
}

/* Which proxy the next flow would go through. */
static const char *route(pmx_engine *e, pmx_decision *d) {
    pmx_flow f;
    memset(&f, 0, sizeof(f));
    pmx_strlcpy(f.app_name, "app.exe", sizeof(f.app_name));
    pmx_strlcpy(f.dst_host, "203.0.113.10", sizeof(f.dst_host));
    pmx_strlcpy(f.dst_ip, "203.0.113.10", sizeof(f.dst_ip));
    f.dst_port = 443;
    pmx_engine_decide(e, &f, d);
    return d->via_count == 1 ? d->via_chain[0].label : "none";
}
static bool routes_to(pmx_engine *e, const char *label, int ms) {
    pmx_decision d;
    const uint64_t t0 = pmx_now_ms();
    do {
        pmx_engine_pump(e);
        if (strcmp(route(e, &d), label) == 0) {
            return true;
        }
        pmx_sleep_ms(5);
    } while (pmx_now_ms() - t0 < (uint64_t)ms);
    return false;
}
static void pump_for(pmx_engine *e, int ms) {
    const uint64_t t0 = pmx_now_ms();
    while (pmx_now_ms() - t0 < (uint64_t)ms) {
        pmx_engine_pump(e);
        pmx_sleep_ms(5);
    }
}

/* A proxy that never reached the test site, as one that only knows the hosts behind it or
 * whose rules forbid the site, works. One that did reach it and does not any more is
 * broken. */
static void test_no_way_out(pmx_engine *e, tiny_proxy *a, pmx_id second, const char *site,
                            int code, pmx_status means) {
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_engine_status st;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_OPEN;
    tiny_says_no(a, code);
    pf->settings.check.probe_port = 443;
    pmx_strlcpy(pf->settings.check.probe_host, site,
                sizeof(pf->settings.check.probe_host));
    pump_for(e, 2500);
    pmx_engine_get_status(e, &st);
    CHECK(st.main_proxy_checked);
    CHECK_EQ_INT(st.main_proxy_status, means);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_WATCHING);
    pmx_decision d;
    CHECK_STR_EQ(route(e, &d), "A"); /* fail open must not walk past it */
    CHECK_EQ_INT(d.via_count, 1);
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pump_for(e, 1500);
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_ARMED_HEALTHY);

    tiny_says_no(a, 0); /* now it gets there once */
    pump_for(e, 1500);
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.main_proxy_status, PMX_OK);
    tiny_says_no(a, code);
    CHECK(routes_to(e, "B", 5000));
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.main_proxy_status, means);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_TRIPPED_BLOCKING);
    /* With no other proxy, fail open lets the flow out, as it says. */
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_OPEN;
    pmx_profile_find_proxy(pf, second)->enabled = false;
    pmx_engine_pump(e);
    pmx_engine_pump(e);
    route(e, &d);
    CHECK_EQ_INT(d.via_count, 0);
    CHECK(!d.block_if_unroutable);

    /* Another test site: what was learnt about the old one is void. */
    pf->settings.check.probe_port = 8443;
    CHECK(routes_to(e, "A", 5000));
    pump_for(e, 2000);
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.main_proxy_status, means);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_WATCHING);
    CHECK_STR_EQ(route(e, &d), "A");
    tiny_says_no(a, 0);
    pmx_profile_find_proxy(pf, second)->enabled = true;
}

/* "Failed", for whatever reason, is no sign of a working proxy. */
static void test_vague_no(pmx_engine *e, tiny_proxy *a) {
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_engine_status st;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pmx_strlcpy(pf->settings.check.probe_host, "vague.test",
                sizeof(pf->settings.check.probe_host));
    tiny_says_no(a, 1);
    CHECK(routes_to(e, "B", 5000));
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.main_proxy_status, PMX_ERR_PROXY_REFUSED);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_TRIPPED_BLOCKING);
    tiny_says_no(a, 0);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    tiny_proxy a, b;
    tiny_start(&a);
    tiny_start(&b);

    pmx_engine *e = pmx_engine_create(); /* simulated backend and firewall */
    pmx_profile *pf = pmx_engine_profile(e);
    while (pf->proxy_count > 0) pmx_profile_remove_proxy(pf, pf->proxies[0].id);
    while (pf->rule_count > 0) pmx_profile_remove_rule(pf, pf->rules[0].id);
    while (pf->chain_count > 0) pmx_profile_remove_chain(pf, pf->chains[0].id);
    pf->settings.demo_traffic = false;
    pmx_id ids[2];
    for (int i = 0; i < 2; i++) {
        pmx_proxy *p = pmx_profile_add_proxy(pf);
        ids[i] = p->id;
        p->type = PMX_PROXY_SOCKS5;
        p->enabled = true;
        p->use_auth = false;
        p->port = i ? b.port : a.port;
        pmx_strlcpy(p->host, "127.0.0.1", sizeof(p->host));
        pmx_strlcpy(p->label, i ? "B" : "A", sizeof(p->label));
    }
    pmx_chain *c = pmx_profile_add_chain(pf);
    c->mode = PMX_CHAIN_REDUNDANCY;
    c->enabled = true;
    pmx_chain_add_hop(c, ids[0]);
    pmx_chain_add_hop(c, ids[1]);
    pf->default_rule.action = PMX_ACTION_PROXY;
    pf->default_rule.target_kind = PMX_TARGET_CHAIN;
    pf->default_rule.target_id = c->id;
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    pf->lockdown.health_interval_ms = 500;
    pf->lockdown.failures_before_trip = 2;
    pf->lockdown.successes_before_restore = 2;

    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    CHECK(routes_to(e, "A", 100));

    /* A dies: with the kill switch off the chain still passes over it. */
    tiny_down(&a, true);
    CHECK(routes_to(e, "B", 5000));
    pmx_engine_status st;
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_INACTIVE);
    CHECK(!st.lockdown_blocking);

    /* Editing A voids the verdict on it: the new settings get their chance. */
    pmx_proxy *pa = pmx_profile_find_proxy(pf, ids[0]);
    const pmx_port old_port = pa->port;
    pa->port = b.port;
    CHECK(routes_to(e, "A", 5000));
    pa->port = old_port;
    CHECK(routes_to(e, "B", 5000));

    /* A comes back, and so do the flows. */
    tiny_down(&a, false);
    CHECK(routes_to(e, "A", 5000));

    /* With the kill switch on, state and route change together. */
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_BACKUP;
    pump_for(e, 2500);
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_ARMED_HEALTHY);
    CHECK(!st.lockdown_blocking); /* the simulation blocks nothing */
    CHECK_EQ_INT(st.lockdown_endpoints, 2);
    tiny_down(&a, true);
    int apart = 0, turns = 0;
    const uint64_t t0 = pmx_now_ms();
    bool restored = false;
    while (pmx_now_ms() - t0 < 5000) {
        pmx_decision d;
        pmx_engine_pump(e);
        pmx_engine_pump(e); /* the second one publishes what the first learnt */
        pmx_engine_get_status(e, &st);
        const bool via_b = strcmp(route(e, &d), "B") == 0;
        apart += via_b != (st.lockdown_state == PMX_LD_FAILING_OVER);
        turns += via_b;
        if (!restored && pmx_now_ms() - t0 > 2500) {
            restored = true;
            tiny_down(&a, false);
        }
        pmx_sleep_ms(5);
    }
    CHECK(turns > 0);
    CHECK_EQ_INT(apart, 0);
    CHECK_EQ_INT(st.lockdown_state, PMX_LD_ARMED_HEALTHY);

    test_no_way_out(e, &a, ids[1], "intranet.test", 4, PMX_ERR_TARGET);
    test_no_way_out(e, &a, ids[1], "forbidden.test", 2, PMX_ERR_PROXY_FORBIDS);
    test_vague_no(e, &a);

    /* The same question, the same answer, wherever it is asked. */
    CHECK(pmx_check_usable(PMX_OK, false) && pmx_check_usable(PMX_OK, true));
    CHECK(pmx_check_usable(PMX_ERR_TARGET, false));
    CHECK(!pmx_check_usable(PMX_ERR_TARGET, true));
    CHECK(pmx_check_usable(PMX_ERR_PROXY_FORBIDS, false));
    CHECK(!pmx_check_usable(PMX_ERR_PROXY_FORBIDS, true));
    CHECK(!pmx_check_usable(PMX_ERR_PROXY_REFUSED, false));
    CHECK(!pmx_check_usable(PMX_ERR_TIMEOUT, false));
    CHECK(!pmx_check_usable(PMX_ERR_PROXY_AUTH, false));

    /* No redundancy and no kill switch: nobody is contacted. */
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    c = pmx_profile_find_chain(pf, pf->default_rule.target_id);
    c->mode = PMX_CHAIN_SEQUENTIAL;
    pump_for(e, 700);
    const int before = tiny_served(&a) + tiny_served(&b);
    pump_for(e, 1200);
    CHECK_EQ_INT(tiny_served(&a) + tiny_served(&b), before);

    pmx_engine_stop(e);
    pmx_engine_destroy(e);
    tiny_stop(&a);
    tiny_stop(&b);
    pmx_net_shutdown();
    return pmx_test_report();
}

/* test_failover.c — health-driven failover.
 *
 * Two halves:
 *   1. Resolution: a REDUNDANCY chain must route around an alternative the
 *      health watcher has marked down, while a SEQUENTIAL chain must NOT —
 *      skipping a sick hop there would under-proxy, which this project treats
 *      as worse than not proxying.
 *   2. Lockdown: PMX_LOCKDOWN_FAIL_BACKUP reports FAILING_OVER when a healthy
 *      alternative exists and TRIPPED_BLOCKING when none does — and keeps the
 *      firewall engaged in BOTH cases, because failover is a routing change,
 *      not permission to open egress.
 */
#include "proximight/pmx.h"
#include "pmx_test.h"

#include <string.h>

/* ---- a firewall double that records what was asked of it ---------------- */

typedef struct fake_fw {
    bool engaged;
    int engage_calls;
    int disengage_calls;
    size_t last_allow_count;
    /* Lets a test arm successfully and only THEN start failing, which is the
     * only way to reach the trip branch's engage-failure path — arming with a
     * NULL firewall short-circuits to FAILED_OPEN before on_health runs. */
    bool fail_engage;
} fake_fw;

static pmx_status fake_engage(pmx_firewall *self, const pmx_fw_endpoint *allow,
                              size_t n, const pmx_lockdown_policy *p) {
    (void)allow;
    (void)p;
    fake_fw *f = (fake_fw *)self->impl;
    f->engage_calls++;
    if (f->fail_engage) {
        return PMX_ERR_PERMISSION; /* e.g. WFP without Administrator */
    }
    f->engaged = true;
    f->last_allow_count = n;
    return PMX_OK;
}
static pmx_status fake_disengage(pmx_firewall *self) {
    fake_fw *f = (fake_fw *)self->impl;
    f->engaged = false;
    f->disengage_calls++;
    return PMX_OK;
}
static bool fake_is_engaged(pmx_firewall *self) {
    return ((fake_fw *)self->impl)->engaged;
}
static bool fake_priv(pmx_firewall *self) {
    (void)self;
    return false;
}
static void fake_destroy(pmx_firewall *self) { (void)self; }

static void fake_fw_init(pmx_firewall *fw, fake_fw *impl) {
    memset(impl, 0, sizeof(*impl));
    memset(fw, 0, sizeof(*fw));
    fw->name = "fake";
    fw->impl = impl;
    fw->engage = fake_engage;
    fw->disengage = fake_disengage;
    fw->is_engaged = fake_is_engaged;
    fw->requires_privilege = fake_priv;
    fw->destroy = fake_destroy;
}

/* Two good probes: from here on the controller knows the proxy is up. */
static void proxy_is_up(pmx_lockdown *ld) {
    for (int i = 0; i < 2; i++) {
        pmx_lockdown_on_health(ld, true, NULL);
    }
}

/* ---- 1. redundancy routes around a dead alternative --------------------- */

static void test_redundancy_prefers_healthy(void) {
    pmx_profile pf;
    pmx_profile_init(&pf);

    pmx_proxy *a = pmx_profile_add_proxy(&pf);
    pmx_strlcpy(a->label, "A", sizeof(a->label));
    pmx_strlcpy(a->host, "10.0.0.1", sizeof(a->host));
    a->port = 1080;
    a->enabled = true;

    pmx_proxy *b = pmx_profile_add_proxy(&pf);
    pmx_strlcpy(b->label, "B", sizeof(b->label));
    pmx_strlcpy(b->host, "10.0.0.2", sizeof(b->host));
    b->port = 1080;
    b->enabled = true;

    pmx_chain *c = pmx_profile_add_chain(&pf);
    pmx_strlcpy(c->label, "Pair", sizeof(c->label));
    c->mode = PMX_CHAIN_REDUNDANCY;
    c->enabled = true;
    pmx_chain_add_hop(c, a->id);
    pmx_chain_add_hop(c, b->id);

    pmx_rule *r = pmx_profile_add_rule(&pf);
    pmx_strlcpy(r->name, "all via pair", sizeof(r->name));
    r->enabled = true;
    r->action = PMX_ACTION_PROXY;
    r->target_kind = PMX_TARGET_CHAIN;
    r->target_id = c->id;

    pmx_conn_query q;
    memset(&q, 0, sizeof(q));
    q.app_name = "app.exe";
    q.host = "example.com";
    q.port = 443;

    /* No health info: hop 0, exactly as before failover existed. */
    pmx_decision d = pmx_resolve_with_profile(&pf, &q);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 1);
    CHECK_STR_EQ(d.via_chain[0].label, "A");

    /* A is down -> B is used. That is the whole feature. */
    pmx_id down_a[] = {a->id};
    pmx_health_view hv = {down_a, 1};
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 1);
    CHECK_STR_EQ(d.via_chain[0].label, "B");

    /* B down instead -> back to A. */
    pmx_id down_b[] = {b->id};
    hv.down = down_b;
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_STR_EQ(d.via_chain[0].label, "A");

    /* BOTH down -> still routed (through the first enabled), never DIRECT.
     * The checker can be stale; the connection attempt is better evidence, and
     * either way it goes through a proxy. */
    pmx_id down_both[] = {a->id, b->id};
    hv.down = down_both;
    hv.down_count = 2;
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 1);
    CHECK_STR_EQ(d.via_chain[0].label, "A");

    /* Except with fail open, which promises "direct" for exactly this case: no
     * hop, and the permission to go without. One live alternative is enough to
     * stay on a proxy. */
    pf.lockdown.mode = PMX_LOCKDOWN_FAIL_OPEN;
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 0);
    CHECK(!d.block_if_unroutable);
    hv.down_count = 1; /* only A */
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.via_count, 1);
    CHECK_STR_EQ(d.via_chain[0].label, "B");
    pf.lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    hv.down_count = 2;
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.via_count, 1);
    CHECK(d.block_if_unroutable);

    /* A disabled proxy is skipped regardless of health. */
    a->enabled = false;
    hv.down = NULL;
    hv.down_count = 0;
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.via_count, 1);
    CHECK_STR_EQ(d.via_chain[0].label, "B");

    pmx_profile_free(&pf);
}

/* A sequential chain is a PATH: health must not reorder or skip it. */
static void test_sequential_ignores_health(void) {
    pmx_profile pf;
    pmx_profile_init(&pf);

    pmx_proxy *a = pmx_profile_add_proxy(&pf);
    pmx_strlcpy(a->label, "hop1", sizeof(a->label));
    pmx_strlcpy(a->host, "10.0.0.1", sizeof(a->host));
    a->port = 1080;
    a->enabled = true;
    pmx_proxy *b = pmx_profile_add_proxy(&pf);
    pmx_strlcpy(b->label, "hop2", sizeof(b->label));
    pmx_strlcpy(b->host, "10.0.0.2", sizeof(b->host));
    b->port = 1080;
    b->enabled = true;

    pmx_chain *c = pmx_profile_add_chain(&pf);
    c->mode = PMX_CHAIN_SEQUENTIAL;
    c->enabled = true;
    pmx_chain_add_hop(c, a->id);
    pmx_chain_add_hop(c, b->id);

    pmx_rule *r = pmx_profile_add_rule(&pf);
    r->enabled = true;
    r->action = PMX_ACTION_PROXY;
    r->target_kind = PMX_TARGET_CHAIN;
    r->target_id = c->id;

    pmx_conn_query q;
    memset(&q, 0, sizeof(q));
    q.app_name = "app.exe";
    q.host = "example.com";
    q.port = 443;

    /* hop1 unhealthy — the chain must STILL be both hops, in order. Dropping
     * to one hop here would silently deliver less protection than asked. */
    pmx_id down[] = {a->id};
    pmx_health_view hv = {down, 1};
    pmx_decision d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 2);
    CHECK_EQ_INT(d.via_hop_count, 2);
    CHECK_STR_EQ(d.via_chain[0].label, "hop1");
    CHECK_STR_EQ(d.via_chain[1].label, "hop2");

    /* Fail open: a path with a dead hop is no path, and never a shorter one. */
    pf.lockdown.mode = PMX_LOCKDOWN_FAIL_OPEN;
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.via_count, 0);
    CHECK(!d.block_if_unroutable);
    pf.lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;

    /* A disabled hop still fails the whole chain closed. */
    b->enabled = false;
    d = pmx_resolve_with_profile_health(&pf, &q, &hv);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 0); /* backend must fail closed */
    CHECK_EQ_INT(d.via_hop_count, 2);

    pmx_profile_free(&pf);
}

/* ---- 2. FAIL_BACKUP state machine --------------------------------------- */

static void test_fail_backup_states(void) {
    pmx_firewall fw;
    fake_fw impl;
    fake_fw_init(&fw, &impl);

    pmx_lockdown_policy pol;
    pmx_lockdown_policy_defaults(&pol);
    pol.mode = PMX_LOCKDOWN_FAIL_BACKUP;
    pol.failures_before_trip = 2;
    pol.successes_before_restore = 2;

    pmx_lockdown *ld = pmx_lockdown_create(&pol, &fw);
    CHECK(ld != NULL);
    CHECK_EQ_INT(pmx_lockdown_arm(ld), PMX_OK);
    proxy_is_up(ld);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);
    /* A kill switch is on the whole time it is armed. */
    CHECK(impl.engaged);

    /* With a healthy alternative, going down is a FAILOVER, not an outage. */
    pmx_lockdown_set_backup_available(ld, true);
    CHECK(pmx_lockdown_backup_available(ld));
    bool changed = false;
    pmx_lockdown_on_health(ld, false, &changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY); /* hysteresis */
    pmx_lockdown_on_health(ld, false, &changed);
    CHECK(changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_FAILING_OVER);
    /* CRITICAL: failing over must NOT open egress. */
    CHECK(impl.engaged);
    CHECK_EQ_INT(impl.disengage_calls, 0);

    /* Recovery returns to healthy, still engaged. */
    pmx_lockdown_on_health(ld, true, &changed);
    pmx_lockdown_on_health(ld, true, &changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);
    CHECK(impl.engaged);

    /* Now with NO backup: the same failure must BLOCK instead. */
    pmx_lockdown_set_backup_available(ld, false);
    pmx_lockdown_on_health(ld, false, &changed);
    pmx_lockdown_on_health(ld, false, &changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_TRIPPED_BLOCKING);
    CHECK(impl.engaged);
    CHECK_EQ_INT(impl.disengage_calls, 0);

    pmx_lockdown_destroy(ld);
}

/* A failed engage must never be reported as a blocking state. */
static void test_fail_backup_engage_failure_is_honest(void) {
    pmx_firewall fw;
    fake_fw impl;
    fake_fw_init(&fw, &impl);

    pmx_lockdown_policy pol;
    pmx_lockdown_policy_defaults(&pol);
    pol.mode = PMX_LOCKDOWN_FAIL_BACKUP;
    pol.failures_before_trip = 1;

    pmx_lockdown *ld = pmx_lockdown_create(&pol, &fw);
    CHECK(ld != NULL);
    /* Arm while the firewall still WORKS, so the trip branch below is the
     * thing actually under test rather than a short-circuit at arm time. */
    CHECK_EQ_INT(pmx_lockdown_arm(ld), PMX_OK);
    proxy_is_up(ld);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);
    CHECK(impl.engaged);

    /* Now enforcement breaks (elevation lost, BFE restarted) AND the firewall
     * reports itself disengaged, so the trip branch tries to engage and fails. */
    impl.fail_engage = true;
    impl.engaged = false;
    pmx_lockdown_set_backup_available(ld, false);
    bool changed = false;
    pmx_lockdown_on_health(ld, false, &changed);
    /* Must NOT claim TRIPPED_BLOCKING: nothing is actually blocked. */
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_FAILED_OPEN);
    CHECK(!impl.engaged);
    pmx_lockdown_destroy(ld);
}

/* FAILING_OVER is a claim about the present, so losing the last backup must
 * turn it into blocking rather than latching. */
static void test_failing_over_does_not_latch(void) {
    pmx_firewall fw;
    fake_fw impl;
    fake_fw_init(&fw, &impl);

    pmx_lockdown_policy pol;
    pmx_lockdown_policy_defaults(&pol);
    pol.mode = PMX_LOCKDOWN_FAIL_BACKUP;
    pol.block_until_verified = false;
    pol.failures_before_trip = 1;

    pmx_lockdown *ld = pmx_lockdown_create(&pol, &fw);
    pmx_lockdown_arm(ld);
    pmx_lockdown_set_backup_available(ld, true);

    bool changed = false;
    pmx_lockdown_on_health(ld, false, &changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_FAILING_OVER);

    /* The last alternative now dies too. */
    pmx_lockdown_set_backup_available(ld, false);
    pmx_lockdown_on_health(ld, false, &changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_TRIPPED_BLOCKING);
    CHECK(impl.engaged);

    pmx_lockdown_destroy(ld);
}

static void test_health_view_helper(void) {
    pmx_id ids[] = {7, 9};
    pmx_health_view hv = {ids, 2};
    CHECK(pmx_health_is_down(&hv, 7));
    CHECK(pmx_health_is_down(&hv, 9));
    CHECK(!pmx_health_is_down(&hv, 8));
    /* A NULL view means "no information", never "everything is down". */
    CHECK(!pmx_health_is_down(NULL, 7));
    /* PMX_ID_NONE is not a proxy and must never match. */
    pmx_id none[] = {PMX_ID_NONE};
    pmx_health_view hz = {none, 1};
    CHECK(!pmx_health_is_down(&hz, PMX_ID_NONE));
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    test_redundancy_prefers_healthy();
    test_sequential_ignores_health();
    test_fail_backup_states();
    test_fail_backup_engage_failure_is_honest();
    test_failing_over_does_not_latch();
    test_health_view_helper();
    return pmx_test_report();
}

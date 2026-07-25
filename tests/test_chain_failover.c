#include "pmx_test.h"
#include "proximight/pmx_chain.h"
#include "proximight/pmx_lockdown.h"
#include "proximight/pmx_log.h"

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);

    /* --- chain hop operations --- */
    pmx_chain c;
    pmx_chain_init(&c);
    CHECK(pmx_chain_add_hop(&c, 10) == PMX_OK);
    CHECK(pmx_chain_add_hop(&c, 20) == PMX_OK);
    CHECK(pmx_chain_add_hop(&c, 30) == PMX_OK);
    CHECK_EQ_INT(c.hop_count, 3);
    CHECK(pmx_chain_move_hop(&c, 2, 0) == PMX_OK); /* 30,10,20 */
    CHECK_EQ_INT(c.hops[0], 30);
    CHECK_EQ_INT(c.hops[1], 10);
    CHECK(pmx_chain_remove_hop(&c, 1) == PMX_OK); /* 30,20 */
    CHECK_EQ_INT(c.hop_count, 2);
    CHECK_EQ_INT(c.hops[1], 20);

    /* --- lockdown hysteresis: fail-closed --- */
    pmx_firewall *fw = pmx_firewall_stub_create();
    CHECK(fw != NULL);
    pmx_lockdown_policy pol;
    pmx_lockdown_policy_defaults(&pol);
    pol.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pol.block_until_verified = false; /* start optimistic (ARMED_HEALTHY) */
    pol.failures_before_trip = 2;
    pol.successes_before_restore = 2;

    pmx_lockdown *ld = pmx_lockdown_create(&pol, fw);
    CHECK(ld != NULL);
    CHECK(pmx_lockdown_arm(ld) == PMX_OK);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);
    CHECK(fw->is_engaged(fw)); /* kill switch engaged while armed */

    bool changed = false;
    pmx_lockdown_on_health(ld, false, &changed); /* 1 failure: not enough */
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);
    pmx_lockdown_on_health(ld, false, &changed); /* 2 failures: trip */
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_TRIPPED_BLOCKING);
    CHECK(changed);

    pmx_lockdown_on_health(ld, true, &changed);  /* 1 success */
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_TRIPPED_BLOCKING);
    pmx_lockdown_on_health(ld, true, &changed);  /* 2 successes: restore */
    CHECK_EQ_INT(pmx_lockdown_get_state(ld), PMX_LD_ARMED_HEALTHY);

    pmx_lockdown_disarm(ld);
    CHECK(!fw->is_engaged(fw));
    pmx_lockdown_destroy(ld);

    /* --- fail-open never engages the firewall --- */
    pol.mode = PMX_LOCKDOWN_FAIL_OPEN;
    pmx_lockdown *ld2 = pmx_lockdown_create(&pol, fw);
    pmx_lockdown_arm(ld2);
    CHECK(!fw->is_engaged(fw));
    pmx_lockdown_on_health(ld2, false, &changed);
    pmx_lockdown_on_health(ld2, false, &changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld2), PMX_LD_FAILED_OPEN);
    CHECK(!fw->is_engaged(fw)); /* still open */
    pmx_lockdown_destroy(ld2);

    /* --- changing the mode on an ARMED controller must re-apply enforcement ---
     * Regression: set_policy used to only memcpy the policy. Switching to a
     * blocking mode left the state at INACTIVE/FAILED_OPEN, and the trip branch
     * only fires from ARMED_HEALTHY — so the kill switch could never engage,
     * silently, for the rest of the session. */
    pol.mode = PMX_LOCKDOWN_OFF;
    pmx_lockdown *ld3 = pmx_lockdown_create(&pol, fw);
    CHECK(ld3 != NULL);
    CHECK(pmx_lockdown_arm(ld3) == PMX_OK);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld3), PMX_LD_INACTIVE);
    CHECK(!fw->is_engaged(fw));

    /* Off -> fail closed while armed: must engage NOW, not "never". */
    pol.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pol.block_until_verified = false;
    pmx_lockdown_set_policy(ld3, &pol);
    CHECK(fw->is_engaged(fw));
    CHECK_EQ_INT(pmx_lockdown_get_state(ld3), PMX_LD_ARMED_HEALTHY);
    /* ...and it must still be able to trip afterwards. */
    pmx_lockdown_on_health(ld3, false, &changed);
    pmx_lockdown_on_health(ld3, false, &changed);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld3), PMX_LD_TRIPPED_BLOCKING);

    /* fail closed -> Off while armed: must release the firewall, not strand it
     * engaged with a stale "blocking" label. */
    pol.mode = PMX_LOCKDOWN_OFF;
    pmx_lockdown_set_policy(ld3, &pol);
    CHECK(!fw->is_engaged(fw));
    CHECK_EQ_INT(pmx_lockdown_get_state(ld3), PMX_LD_INACTIVE);
    pmx_lockdown_destroy(ld3);

    /* --- an unrecognized mode must fail CLOSED, never silently "never block" --
     * pmx_profile.c casts the JSON int straight to the enum, so a corrupt or
     * hand-edited profile can carry an out-of-range mode. */
    pmx_lockdown_policy bogus;
    pmx_lockdown_policy_defaults(&bogus);
    bogus.mode = (pmx_lockdown_mode)999;
    bogus.block_until_verified = true;
    pmx_lockdown *ld4 = pmx_lockdown_create(&bogus, fw);
    CHECK(ld4 != NULL);
    CHECK(pmx_lockdown_arm(ld4) == PMX_OK);
    CHECK(fw->is_engaged(fw));
    CHECK_EQ_INT(pmx_lockdown_get_state(ld4), PMX_LD_TRIPPED_BLOCKING);
    pmx_lockdown_disarm(ld4);
    pmx_lockdown_destroy(ld4);

    /* --- a firewall that cannot engage must NOT report a blocking state ------
     * With no firewall object we cannot enforce; arming must say so rather than
     * showing a reassuring "Tripped — blocking" while nothing is blocked. */
    pmx_lockdown_policy fc;
    pmx_lockdown_policy_defaults(&fc);
    fc.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pmx_lockdown *ld5 = pmx_lockdown_create(&fc, NULL);
    CHECK(ld5 != NULL);
    CHECK(pmx_lockdown_arm(ld5) != PMX_OK);
    CHECK_EQ_INT(pmx_lockdown_get_state(ld5), PMX_LD_FAILED_OPEN);
    pmx_lockdown_destroy(ld5);

    fw->destroy(fw);
    return pmx_test_report();
}

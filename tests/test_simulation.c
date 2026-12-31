/* A demo must never arm the platform firewall, even in a WFP build.
 * Never start the engine unless both simulated components are present. */
#include "pmx_test.h"
#include "proximight/pmx.h"
#include <string.h>

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_engine *e = pmx_engine_create();
    CHECK(e != NULL);
    if (!e) return pmx_test_report();
    pmx_profile *pf = pmx_engine_profile(e);
    pf->settings.demo_traffic = false;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pmx_backend *other = pmx_backend_stub_create();
    CHECK(other != NULL);
    const char *fw = pmx_lockdown_firewall_name(pmx_engine_lockdown(e));
    CHECK_STR_EQ(fw, "stub");
    CHECK(pmx_engine_backend(e)->caps.simulated);
    if (other && pmx_engine_backend(e)->caps.simulated && strcmp(fw, "stub") == 0) {
        CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
        CHECK_EQ_INT(pmx_engine_set_backend(e, other), PMX_ERR_STATE);
        CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
        /* Exercise the swap without starting or arming the platform side. */
        other->caps.simulated = false;
        pmx_status st = pmx_engine_set_backend(e, other);
        CHECK_EQ_INT(st, PMX_OK);
        if (st == PMX_OK) {
            other = pmx_backend_stub_create();
            CHECK(other != NULL);
            if (other) {
                st = pmx_engine_set_backend(e, other);
                CHECK_EQ_INT(st, PMX_OK);
                if (st == PMX_OK) other = NULL;
            }
            CHECK_STR_EQ(pmx_lockdown_firewall_name(pmx_engine_lockdown(e)), "stub");
        }
    }
    if (other) other->destroy(other);
    pmx_engine_destroy(e);
    return pmx_test_report();
}

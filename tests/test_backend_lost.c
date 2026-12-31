/* test_backend_lost.c: interception that ends by itself, and the guard that keeps
 * every test away from the real firewall. */
#include "proximight/pmx.h"
#include "pmx_test.h"

#include <string.h>

static bool g_active;
static int g_starts, g_stops;
static pmx_status g_start_result = PMX_OK;

static pmx_status fake_start(pmx_backend *b, const pmx_backend_config *c) {
    (void)b;
    (void)c;
    g_starts++;
    g_active = g_start_result == PMX_OK;
    return g_start_result;
}
static pmx_status fake_stop(pmx_backend *b) {
    (void)b;
    g_stops++;
    g_active = false;
    return PMX_OK;
}
static bool fake_active(pmx_backend *b) {
    (void)b;
    return g_active;
}

static int g_lost_lines;
static void sink(void *user, pmx_log_level level, uint64_t ts, const char *line) {
    (void)user;
    (void)ts;
    if (level == PMX_LOG_ERROR && strstr(line, "stopped by itself") != NULL) g_lost_lines++;
}

int main(void) {
    /* First of all: no test gets the real thing, however it asks. */
    pmx_firewall *fw = pmx_firewall_platform_create();
    CHECK(fw != NULL);
    if (fw == NULL || strcmp(fw->name, "stub") != 0) {
        fprintf(stderr, "the platform firewall is within reach of the tests\n");
        return 1;
    }
    fw->destroy(fw);

    pmx_log_set_sink(sink, NULL);
    pmx_engine *e = pmx_engine_create();
    CHECK(e != NULL);
    if (e == NULL) return pmx_test_report();
    pmx_profile *pf = pmx_engine_profile(e);
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pf->lockdown.block_until_verified = true;
    pmx_backend *b = pmx_backend_stub_create();
    b->name = "fake";
    b->caps.simulated = false;
    b->start = fake_start;
    b->stop = fake_stop;
    b->is_active = fake_active;
    CHECK_EQ_INT(pmx_engine_set_backend(e, b), PMX_OK);
    CHECK_STR_EQ(pmx_lockdown_firewall_name(pmx_engine_lockdown(e)), "stub");

    pmx_engine_status st;
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    pmx_engine_pump(e);
    pmx_engine_get_status(e, &st);
    CHECK(st.running);
    CHECK(st.backend_active);
    CHECK(!st.backend_lost);
    CHECK(st.lockdown_blocking);

    /* It dies. The engine says so once, and the kill switch stays where it is. */
    g_active = false;
    for (int i = 0; i < 5; i++) pmx_engine_pump(e);
    pmx_engine_get_status(e, &st);
    CHECK(st.running);
    CHECK(st.backend_lost);
    CHECK(!st.backend_active);
    CHECK(st.lockdown_blocking);
    CHECK_EQ_INT(g_lost_lines, 1);

    /* Starting again replaces only the interception. The blocking never pauses:
     * a stop and start would let everything out in between. For the same reason the
     * backend is not stopped either, what is left of it keeps the PC closed. */
    g_start_result = PMX_ERR_BACKEND;
    CHECK_EQ_INT(pmx_engine_start(e), PMX_ERR_BACKEND);
    pmx_engine_pump(e);
    pmx_engine_get_status(e, &st);
    CHECK(st.running && st.backend_lost && st.lockdown_blocking);
    g_start_result = PMX_OK;
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    CHECK_EQ_INT(g_starts, 3);
    CHECK_EQ_INT(g_stops, 0);
    pmx_engine_pump(e);
    pmx_engine_get_status(e, &st);
    CHECK(st.running && st.backend_active && !st.backend_lost && st.lockdown_blocking);
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK); /* running fine: nothing to do */
    CHECK_EQ_INT(g_starts, 3);

    /* A second death is news again. Stop clears it. */
    g_active = false;
    pmx_engine_pump(e);
    CHECK_EQ_INT(g_lost_lines, 2);
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    pmx_engine_get_status(e, &st);
    CHECK(!st.running && !st.backend_lost && !st.lockdown_blocking);

    pmx_log_set_sink(NULL, NULL);
    pmx_engine_destroy(e);
    return pmx_test_report();
}

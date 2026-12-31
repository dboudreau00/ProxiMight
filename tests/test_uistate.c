/* test_uistate.c — the machine-local UI preferences file.
 *
 * The load path must be indestructible: this file is hand-editable JSON and it
 * loads before anything else has a say, so garbage, truncation and hostile
 * values may only ever degrade to defaults.
 */
#include "proximight/pmx.h"
#include "pmx_test.h"
#include "../src/core/pmx_fs.h"

#include <stdio.h>
#include <string.h>

static void test_defaults(void) {
    pmx_uistate st;
    pmx_uistate_defaults(&st);
    CHECK(st.dark);
    CHECK_EQ_INT(st.nav, 0);
    CHECK_EQ_INT(st.win_w, 1200);
    CHECK_EQ_INT(st.win_h, 780);
    CHECK_EQ_INT(st.win_x, PMX_UISTATE_POS_UNSET);
    CHECK_EQ_INT(st.win_y, PMX_UISTATE_POS_UNSET);
    CHECK(!st.maximized);
    CHECK(st.log_autoscroll);
    CHECK(!st.minimize_to_tray);
    CHECK(!st.real_reviewed);
    CHECK(!st.real_traffic); /* nobody gets real traffic without asking for it */
}

static void test_roundtrip(void) {
    pmx_uistate st;
    pmx_uistate_defaults(&st);
    st.dark = false;
    st.nav = 5;
    st.win_w = 1440;
    st.win_h = 900;
    st.win_x = 120;
    st.win_y = 64;
    st.maximized = true;
    st.log_autoscroll = false;
    st.minimize_to_tray = true;
    st.real_traffic = true;
    st.real_reviewed = true;

    char *json = NULL;
    CHECK_EQ_INT(pmx_uistate_to_json(&st, &json), PMX_OK);
    CHECK(json != NULL);

    pmx_uistate back;
    CHECK_EQ_INT(pmx_uistate_from_json(&back, json), PMX_OK);
    pmx_uistate_string_free(json);

    CHECK(!back.dark);
    CHECK_EQ_INT(back.nav, 5);
    CHECK_EQ_INT(back.win_w, 1440);
    CHECK_EQ_INT(back.win_h, 900);
    CHECK_EQ_INT(back.win_x, 120);
    CHECK_EQ_INT(back.win_y, 64);
    CHECK(back.maximized);
    CHECK(!back.log_autoscroll);
    CHECK(back.minimize_to_tray);
    CHECK(back.real_traffic);
    CHECK(back.real_reviewed);
}

static void test_unset_position_roundtrip(void) {
    pmx_uistate st;
    pmx_uistate_defaults(&st); /* position unset */
    char *json = NULL;
    CHECK_EQ_INT(pmx_uistate_to_json(&st, &json), PMX_OK);
    /* The sentinel must not be serialized as a number. */
    CHECK(strstr(json, "win_x") == NULL);
    pmx_uistate back;
    CHECK_EQ_INT(pmx_uistate_from_json(&back, json), PMX_OK);
    pmx_uistate_string_free(json);
    CHECK_EQ_INT(back.win_x, PMX_UISTATE_POS_UNSET);
    CHECK_EQ_INT(back.win_y, PMX_UISTATE_POS_UNSET);
}

static void test_lone_coordinate_ignored(void) {
    /* x without y would "restore" to a place the window never was. */
    pmx_uistate st;
    CHECK_EQ_INT(
        pmx_uistate_from_json(&st, "{\"format\":\"pmxui\",\"win_x\":300}"), PMX_OK);
    CHECK_EQ_INT(st.win_x, PMX_UISTATE_POS_UNSET);
    CHECK_EQ_INT(st.win_y, PMX_UISTATE_POS_UNSET);
}

static void test_garbage_degrades_to_defaults(void) {
    pmx_uistate st;
    memset(&st, 0xAB, sizeof(st));
    CHECK_EQ_INT(pmx_uistate_from_json(&st, "not json at all {{{"), PMX_ERR_PARSE);
    CHECK(st.dark); /* defaults were applied despite the parse error */
    CHECK_EQ_INT(st.win_w, 1200);

    memset(&st, 0xAB, sizeof(st));
    CHECK_EQ_INT(pmx_uistate_from_json(&st, "[1,2,3]"), PMX_ERR_PARSE);
    CHECK_EQ_INT(st.win_h, 780);
}

static void test_hostile_values_clamped(void) {
    pmx_uistate st;
    const char *json =
        "{\"format\":\"pmxui\",\"nav\":9999,\"win_w\":13,\"win_h\":9999999,"
        "\"win_x\":-30000,\"win_y\":20}";
    CHECK_EQ_INT(pmx_uistate_from_json(&st, json), PMX_OK);
    CHECK_EQ_INT(st.nav, PMX_UISTATE_MAX_NAV);
    CHECK_EQ_INT(st.win_w, PMX_UISTATE_MIN_W);
    CHECK_EQ_INT(st.win_h, PMX_UISTATE_MAX_DIM);
    /* Negative positions stay negative (a display left of the primary is
     * legal; the GUI validates against real monitors), but they are bounded so
     * a consumer's `x + w` cannot overflow on a hand-edited extreme. */
    CHECK_EQ_INT(st.win_x, -PMX_UISTATE_MAX_DIM);
    CHECK_EQ_INT(st.win_y, 20);

    /* A position well inside the range is preserved exactly, including a
     * negative one — the clamp must not "fix" legitimate coordinates. */
    CHECK_EQ_INT(pmx_uistate_from_json(
                     &st, "{\"format\":\"pmxui\",\"win_x\":-1440,\"win_y\":-200}"),
                 PMX_OK);
    CHECK_EQ_INT(st.win_x, -1440);
    CHECK_EQ_INT(st.win_y, -200);

    /* INT_MIN cannot reach the consumer's arithmetic. */
    CHECK_EQ_INT(pmx_uistate_from_json(
                     &st, "{\"format\":\"pmxui\",\"win_x\":-2147483648,"
                          "\"win_y\":2147483647}"),
                 PMX_OK);
    CHECK(st.win_x >= -PMX_UISTATE_MAX_DIM);
    CHECK(st.win_y <= PMX_UISTATE_MAX_DIM);

    /* Wrong types degrade to defaults, never crash. The values are chosen so
     * a naive coercion would NOT equal the default: "0"-ish dark would read
     * false, a numeric-string nav would read 7. */
    CHECK_EQ_INT(pmx_uistate_from_json(
                     &st, "{\"format\":\"pmxui\",\"dark\":0,\"nav\":\"7\"}"),
                 PMX_OK);
    CHECK(st.dark);
    CHECK_EQ_INT(st.nav, 0);

    /* Only a real "true" turns real traffic on. */
    CHECK_EQ_INT(pmx_uistate_from_json(
                     &st, "{\"format\":\"pmxui\",\"real_traffic\":1}"),
                 PMX_OK);
    CHECK(!st.real_traffic);

    /* Negative nav clamps up to 0. */
    CHECK_EQ_INT(pmx_uistate_from_json(&st, "{\"format\":\"pmxui\",\"nav\":-5}"),
                 PMX_OK);
    CHECK_EQ_INT(st.nav, 0);
}

static void test_file_roundtrip(void) {
    const char *path = "test_uistate_tmp.json";
    pmx_uistate st;
    pmx_uistate_defaults(&st);
    st.nav = 3;
    st.dark = false;
    CHECK_EQ_INT(pmx_uistate_save(&st, path), PMX_OK);

    pmx_uistate back;
    CHECK_EQ_INT(pmx_uistate_load(&back, path), PMX_OK);
    CHECK_EQ_INT(back.nav, 3);
    CHECK(!back.dark);
    remove(path);

    /* A user name outside the code page of this PC. */
    const char *utf8 = "test_uistate_\xE2\x98\x83_\xD0\x96.json";
    CHECK_EQ_INT(pmx_uistate_save(&st, utf8), PMX_OK);
    CHECK_EQ_INT(pmx_uistate_load(&back, utf8), PMX_OK);
    CHECK_EQ_INT(back.nav, 3);
    CHECK(pmx_fs_remove(utf8));

    /* Missing file: PMX_ERR_NOT_FOUND and defaults. */
    memset(&back, 0xCD, sizeof(back));
    CHECK_EQ_INT(pmx_uistate_load(&back, "definitely_missing_uistate.json"),
                 PMX_ERR_NOT_FOUND);
    CHECK(back.dark);
    CHECK_EQ_INT(back.win_w, 1200);
}

static void test_null_args(void) {
    pmx_uistate st;
    char *out = NULL;
    CHECK_EQ_INT(pmx_uistate_to_json(NULL, &out), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_uistate_to_json(&st, NULL), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_uistate_from_json(NULL, "{}"), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_uistate_from_json(&st, NULL), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_uistate_load(&st, NULL), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_uistate_save(NULL, "x"), PMX_ERR_INVALID_ARG);
}

int main(void) {
    test_defaults();
    test_roundtrip();
    test_unset_position_roundtrip();
    test_lone_coordinate_ignored();
    test_garbage_degrades_to_defaults();
    test_hostile_values_clamped();
    test_file_roundtrip();
    test_null_args();
    return pmx_test_report();
}

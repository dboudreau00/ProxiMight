/*
 * pmx_uistate.c: plain-JSON persistence for machine-local UI preferences.
 *
 * Unlike the profile this file is NOT sealed: it never holds a secret, and it
 * must stay loadable even when the profile can't be (the "profile unreadable,
 * running read-only" path still wants the user's theme and window back).
 */
#include "proximight/pmx_uistate.h"

#include "pmx_fs.h"
#include "pmx_json.h"

#include <stdlib.h>
#include <string.h>

static int clamp_int(int v, int lo, int hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

void pmx_uistate_defaults(pmx_uistate *st) {
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    st->dark = true;
    st->nav = 0;
    st->win_w = 1200;
    st->win_h = 780;
    st->win_x = PMX_UISTATE_POS_UNSET;
    st->win_y = PMX_UISTATE_POS_UNSET;
    st->maximized = false;
    st->log_autoscroll = true;
    st->minimize_to_tray = false;
}

pmx_status pmx_uistate_to_json(const pmx_uistate *st, char **out) {
    if (st == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    *out = NULL;
    cJSON *root = cJSON_CreateObject();
    if (root == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    cJSON_AddStringToObject(root, "format", "pmxui");
    cJSON_AddNumberToObject(root, "version", 1);
    cJSON_AddBoolToObject(root, "dark", st->dark);
    cJSON_AddNumberToObject(root, "nav", st->nav);
    cJSON_AddNumberToObject(root, "win_w", st->win_w);
    cJSON_AddNumberToObject(root, "win_h", st->win_h);
    /* An unset position is simply absent — INT32_MIN would round-trip through
     * cJSON's double and come back subtly different. */
    if (st->win_x != PMX_UISTATE_POS_UNSET && st->win_y != PMX_UISTATE_POS_UNSET) {
        cJSON_AddNumberToObject(root, "win_x", st->win_x);
        cJSON_AddNumberToObject(root, "win_y", st->win_y);
    }
    cJSON_AddBoolToObject(root, "maximized", st->maximized);
    cJSON_AddBoolToObject(root, "log_autoscroll", st->log_autoscroll);
    cJSON_AddBoolToObject(root, "minimize_to_tray", st->minimize_to_tray);
    cJSON_AddBoolToObject(root, "real_traffic", st->real_traffic);
    cJSON_AddBoolToObject(root, "real_reviewed", st->real_reviewed);

    char *text = cJSON_Print(root);
    cJSON_Delete(root);
    if (text == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    *out = text;
    return PMX_OK;
}

pmx_status pmx_uistate_from_json(pmx_uistate *st, const char *json) {
    if (st == NULL || json == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_uistate_defaults(st);
    cJSON *root = cJSON_Parse(json);
    if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return PMX_ERR_PARSE;
    }
    st->dark = pmx_json_bool(root, "dark", st->dark);
    st->nav = clamp_int(pmx_json_int(root, "nav", st->nav), 0, PMX_UISTATE_MAX_NAV);
    st->win_w = clamp_int(pmx_json_int(root, "win_w", st->win_w),
                          PMX_UISTATE_MIN_W, PMX_UISTATE_MAX_DIM);
    st->win_h = clamp_int(pmx_json_int(root, "win_h", st->win_h),
                          PMX_UISTATE_MIN_H, PMX_UISTATE_MAX_DIM);
    /* Both coordinates or neither: a lone x with a defaulted y would "restore"
     * to a place the window never was. */
    if (cJSON_HasObjectItem(root, "win_x") && cJSON_HasObjectItem(root, "win_y")) {
        /* Clamped, unlike the sizes, to a generous multi-monitor range rather
         * than to the desktop: negative coordinates are legal (a display left
         * of the primary), so the GUI validates against real monitors. The
         * clamp exists so the consumer's `x + w` arithmetic cannot overflow on
         * a hand-edited INT_MIN, which is undefined behaviour. */
        st->win_x = clamp_int(pmx_json_int(root, "win_x", 0),
                              -PMX_UISTATE_MAX_DIM, PMX_UISTATE_MAX_DIM);
        st->win_y = clamp_int(pmx_json_int(root, "win_y", 0),
                              -PMX_UISTATE_MAX_DIM, PMX_UISTATE_MAX_DIM);
    }
    st->maximized = pmx_json_bool(root, "maximized", st->maximized);
    st->log_autoscroll = pmx_json_bool(root, "log_autoscroll", st->log_autoscroll);
    st->minimize_to_tray =
        pmx_json_bool(root, "minimize_to_tray", st->minimize_to_tray);
    st->real_traffic = pmx_json_bool(root, "real_traffic", st->real_traffic);
    st->real_reviewed = pmx_json_bool(root, "real_reviewed", st->real_reviewed);
    cJSON_Delete(root);
    return PMX_OK;
}

void pmx_uistate_string_free(char *s) {
    if (s != NULL) {
        cJSON_free(s);
    }
}

/* A UI-state file is a few hundred bytes; anything past 1 MiB is not ours. */
#define PMX_UISTATE_MAX_BYTES (1024u * 1024u)

pmx_status pmx_uistate_load(pmx_uistate *st, const char *path) {
    if (st == NULL || path == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_uistate_defaults(st);
    char *buf = NULL;
    size_t len = 0;
    pmx_status s = pmx_fs_read(path, PMX_UISTATE_MAX_BYTES, &buf, &len);
    if (s == PMX_OK) {
        s = pmx_uistate_from_json(st, buf);
        free(buf);
    }
    return s;
}

pmx_status pmx_uistate_save(const pmx_uistate *st, const char *path) {
    if (st == NULL || path == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    char *text = NULL;
    pmx_status s = pmx_uistate_to_json(st, &text);
    if (s == PMX_OK) {
        s = pmx_fs_write_atomic(path, text, strlen(text));
        pmx_uistate_string_free(text);
    }
    return s;
}

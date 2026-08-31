#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Scratch for Copy/Export: the filtered rows, in display order. File-scope
 * static rather than a stack array — 512 events are ~270 KB, which does not
 * belong on the GUI thread's stack (the unfiltered evs[] there is plenty). */
static pmx_conn_event g_export_scratch[512];

static void verdict_color(const gui_theme *t, pmx_verdict v, const float **c) {
    switch (v) {
    case PMX_VERDICT_PROXY:  *c = t->accent; break;
    case PMX_VERDICT_DIRECT: *c = t->ok; break;
    case PMX_VERDICT_BLOCK:  *c = t->danger; break;
    default:                 *c = t->text_dim; break;
    }
}

/* Case-insensitive substring (strcasestr is not portable to MSVC). */
static bool ci_contains(const char *hay, const char *needle) {
    if (needle == NULL || needle[0] == '\0') {
        return true;
    }
    if (hay == NULL) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (; *hay != '\0'; hay++) {
        size_t i = 0;
        for (; i < nlen; i++) {
            char a = hay[i], b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a == '\0' || a != b) {
                break;
            }
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static bool event_matches(const gui_app *app, const pmx_conn_event *e) {
    if (app->conn_verdict != 0 && (int)e->verdict != app->conn_verdict - 1) {
        return false;
    }
    const char *f = app->conn_filter;
    if (f[0] == '\0') {
        return true;
    }
    char port[16];
    snprintf(port, sizeof(port), "%u", (unsigned)e->port);
    return ci_contains(e->app_name, f) || ci_contains(e->host, f) ||
           ci_contains(e->via_label, f) || ci_contains(e->rule_name, f) ||
           ci_contains(port, f);
}

/* Export destination: "<profile dir>\connections-YYYYmmdd-HHMMSS.csv". */
static void export_path(const gui_app *app, char *buf, size_t n) {
    char dir[PMX_MAX_PATH];
    pmx_strlcpy(dir, app->profile_path, sizeof(dir));
    char *slash = strrchr(dir, '\\');
    char *fslash = strrchr(dir, '/');
    if (fslash != NULL && (slash == NULL || fslash > slash)) {
        slash = fslash;
    }
    if (slash != NULL) {
        *slash = '\0';
    } else {
        pmx_strlcpy(dir, ".", sizeof(dir));
    }
    char stamp[32];
    time_t now = time(NULL);
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
#if defined(_WIN32)
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    strftime(stamp, sizeof(stamp), "%Y%m%d-%H%M%S", &tmv);
    snprintf(buf, n, "%s%cconnections-%s.csv", dir,
#if defined(_WIN32)
             '\\',
#else
             '/',
#endif
             stamp);
}

static void tab_connections(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    pmx_conn_event evs[512];
    size_t total = pmx_engine_recent_events(app->engine, evs, 512);

    /* Filter into an index list so Copy/Export sees exactly what the table
     * shows. */
    static size_t shown[512];
    size_t n = 0;
    for (size_t i = 0; i < total; i++) {
        if (event_matches(app, &evs[i])) {
            shown[n++] = i;
        }
    }

    /* Toolbar: filter box, verdict filter, then counts + actions. */
    igSetNextItemWidth(220 * s);
    igInputTextWithHint("##connfilter", "Filter app, host or rule",
                        app->conn_filter, sizeof(app->conn_filter), 0, NULL,
                        NULL);
    igSameLine(0, 8 * s);
    static const char *const kVerdicts[] = {"All verdicts", "Direct", "Proxy",
                                            "Block"};
    /* Combo order follows pmx_verdict (DIRECT=0, PROXY=1, BLOCK=2) + 1. */
    igSetNextItemWidth(130 * s);
    igCombo_Str_arr("##connverdict", &app->conn_verdict, kVerdicts, 4, -1);

    igSameLine(0, 12 * s);
    char cnt[64];
    if (n == total) {
        snprintf(cnt, sizeof(cnt), "%zu event%s", total, total == 1 ? "" : "s");
    } else {
        snprintf(cnt, sizeof(cnt), "%zu of %zu", n, total);
    }
    igTextDisabled("%s", cnt);

    igSameLine(0, 10 * s);
    {
        float aw = 0;
        guix_content_avail(&aw, NULL);
        float used = gui_button_width("Copy", true, 0) +
                     gui_button_width("Export CSV", true, 0) +
                     gui_button_width("Clear", true, 0) + 16 * s;
        if (aw > used) {
            igDummy(v2(aw - used, 1));
            igSameLine(0, 0);
        }
    }
    if (gui_ghost_button("Copy", GUI_ICON_LIST) && n > 0) {
        for (size_t i = 0; i < n; i++) {
            g_export_scratch[i] = evs[shown[i]];
        }
        char *csv = NULL;
        if (pmx_events_to_csv(g_export_scratch, n, pmx_now_ms(),
                              (int64_t)time(NULL), &csv) == PMX_OK) {
            igSetClipboardText(csv);
            pmx_export_string_free(csv);
            gui_app_status(app, "Copied the visible rows as CSV.");
        }
    }
    igSameLine(0, 4 * s);
    if (gui_ghost_button("Export CSV", GUI_ICON_DOWN) && n > 0) {
        for (size_t i = 0; i < n; i++) {
            g_export_scratch[i] = evs[shown[i]];
        }
        char path[PMX_MAX_PATH + 64];
        export_path(app, path, sizeof(path));
        if (pmx_events_csv_save(g_export_scratch, n, pmx_now_ms(),
                                (int64_t)time(NULL), path) == PMX_OK) {
            char msg[PMX_MAX_MSG];
            snprintf(msg, sizeof(msg), "Exported to %s", path);
            gui_app_status(app, msg);
            PMX_LOGI("connections exported: %s (%zu rows)", path, n);
        } else {
            gui_app_status(app, "Export failed (could not write the file).");
        }
    }
    igSameLine(0, 4 * s);
    if (gui_ghost_button("Clear", GUI_ICON_TRASH)) {
        pmx_engine_clear_events(app->engine);
    }
    gui_vspace(6 * s);

    float aw = 0, ah = 0;
    guix_content_avail(&aw, &ah);
    ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY |
                         ImGuiTableFlags_BordersInnerH |
                         ImGuiTableFlags_SizingStretchProp;
    if (total == 0) {
        igPushStyleColor_Vec4(ImGuiCol_Text,
                              v4(t->text_faint[0], t->text_faint[1], t->text_faint[2], 1));
        igTextWrapped("No connections captured yet. Start the engine (demo traffic "
                      "is on by default) to see flows classified here.");
        igPopStyleColor(1);
        return;
    }
    if (n == 0) {
        igPushStyleColor_Vec4(ImGuiCol_Text,
                              v4(t->text_faint[0], t->text_faint[1], t->text_faint[2], 1));
        igTextWrapped("Nothing matches the filter.");
        igPopStyleColor(1);
        return;
    }
    if (igBeginTable("##conns", 6, tf, v2(0, ah), 0)) {
        igTableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 74 * s, 0);
        igTableSetupColumn("App", ImGuiTableColumnFlags_WidthStretch, 0.20f, 0);
        igTableSetupColumn("Target", ImGuiTableColumnFlags_WidthStretch, 0.32f, 0);
        igTableSetupColumn("Verdict", ImGuiTableColumnFlags_WidthFixed, 90 * s, 0);
        igTableSetupColumn("Via", ImGuiTableColumnFlags_WidthStretch, 0.22f, 0);
        igTableSetupColumn("Rule", ImGuiTableColumnFlags_WidthStretch, 0.22f, 0);
        igTableSetupScrollFreeze(0, 1);
        igTableHeadersRow();
        for (size_t k = 0; k < n; k++) {
            pmx_conn_event *e = &evs[shown[k]];
            igTableNextRow(0, 0);
            igPushID_Int((int)k);
            const float rowh = 24.0f * s;

            /* Monospace for the machine-readable columns, so times, hosts and
             * ports line up down the table the way the design intends. */
            igTableSetColumnIndex(0);
            {
                char when[16];
                gui_event_clock(e->ts_ms, when, sizeof(when));
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_text_px(cx, cy, gui_theme_u32(t->text_faint), when,
                                  11.5f, true);
                igDummy(v2(1, rowh));
            }
            igTableSetColumnIndex(1);
            {
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_text_px(cx, cy, gui_theme_u32(t->text), e->app_name,
                                  12.5f, false);
                igDummy(v2(1, rowh));
            }
            igTableSetColumnIndex(2);
            {
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                float hw = 0;
                guix_calc_text_px(e->host, 12.0f, true, &hw, NULL);
                guix_draw_text_px(cx, cy, gui_theme_u32(t->text_dim), e->host,
                                  12.0f, true);
                char port[16];
                snprintf(port, sizeof(port), ":%u", (unsigned)e->port);
                guix_draw_text_px(cx + hw + 2.0f * s, cy,
                                  gui_theme_u32(t->text_mute), port, 11.0f,
                                  true);
                igDummy(v2(1, rowh));
            }
            igTableSetColumnIndex(3);
            {
                const float *vc = NULL;
                verdict_color(t, e->verdict, &vc);
                gui_verdict_chip(pmx_verdict_str(e->verdict), vc,
                                 e->verdict == PMX_VERDICT_PROXY);
            }
            igTableSetColumnIndex(4);
            {
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_text_px(cx, cy,
                                  e->verdict == PMX_VERDICT_BLOCK
                                      ? gui_theme_u32(t->text_mute)
                                      : gui_theme_u32(t->text_dim),
                                  e->via_label[0] ? e->via_label
                                                  : "\xE2\x80\x94",
                                  12.0f, false);
                igDummy(v2(1, rowh));
            }
            igTableSetColumnIndex(5);
            {
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_text_px(cx, cy, gui_theme_u32(t->text_dim),
                                  e->rule_name, 12.0f, false);
                igDummy(v2(1, rowh));
            }
            igPopID();
        }
        if (app->log_autoscroll) {
            igSetScrollHereY(1.0f);
        }
        igEndTable();
    }
}

static void tab_log(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    igTextUnformatted("Auto-scroll", NULL);
    igSameLine(0, 8 * s);
    gui_toggle("##logscroll", &app->log_autoscroll);
    igSameLine(0, 16 * s);
    if (gui_ghost_button("Copy log", GUI_ICON_LIST)) {
        /* Join the visible ring into one text blob for the clipboard. */
        size_t cap = 0;
        pmx_mutex_lock(app->log_mutex);
        for (size_t i = 0; i < app->log_len; i++) {
            size_t idx = (app->log_head + i) % GUI_LOG_CAP;
            const gui_log_entry *le = &app->log[idx];
            /* time + " [" + source + "] " + text + newline */
            cap += strlen(le->time) + strlen(le->source) + strlen(le->text) + 6;
        }
        char *blob = (char *)malloc(cap + 1);
        if (blob != NULL) {
            size_t off = 0;
            for (size_t i = 0; i < app->log_len; i++) {
                size_t idx = (app->log_head + i) % GUI_LOG_CAP;
                const gui_log_entry *le = &app->log[idx];
                int put = snprintf(blob + off, cap + 1 - off, "%s [%s] %s\n",
                                   le->time, le->source, le->text);
                if (put < 0 || (size_t)put >= cap + 1 - off) {
                    break;
                }
                off += (size_t)put;
            }
            blob[off] = '\0';
        }
        pmx_mutex_unlock(app->log_mutex);
        if (blob != NULL) {
            igSetClipboardText(blob);
            free(blob);
            gui_app_status(app, "Log copied to the clipboard.");
        }
    }
    igSameLine(0, 8 * s);
    if (gui_ghost_button("Clear log", GUI_ICON_TRASH)) {
        pmx_mutex_lock(app->log_mutex);
        app->log_len = 0;
        app->log_head = 0;
        pmx_mutex_unlock(app->log_mutex);
    }
    gui_vspace(6 * s);

    float aw = 0, ah = 0;
    guix_content_avail(&aw, &ah);
    if (igBeginChild_Str("##logview", v2(0, ah), ImGuiChildFlags_Borders, 0)) {
        pmx_mutex_lock(app->log_mutex);
        for (size_t i = 0; i < app->log_len; i++) {
            size_t idx = (app->log_head + i) % GUI_LOG_CAP;
            const gui_log_entry *le = &app->log[idx];
            const float *c = t->text_dim;
            if (le->level == PMX_LOG_ERROR) c = t->danger;
            else if (le->level == PMX_LOG_WARN) c = t->warn;
            else if (le->level >= PMX_LOG_INFO) c = t->text;
            /* The subsystem tag is stored separately now, so put it back for
             * the full view — this pane is the one people copy out of. */
            igPushStyleColor_Vec4(ImGuiCol_Text, v4(c[0], c[1], c[2], 1));
            igTextWrapped("%s  [%s]  %s", le->time, le->source, le->text);
            igPopStyleColor(1);
        }
        pmx_mutex_unlock(app->log_mutex);
        if (app->log_autoscroll) {
            igSetScrollHereY(1.0f);
        }
    }
    igEndChild();
}

void panel_connections(gui_app *app) {
    /* This card must FILL the remaining height, not auto-size: the scrolling
     * table inside sizes itself from the space left over, and an auto-resizing
     * parent would collapse it to nothing (rows clipped away). */
    const gui_theme *t = &app->theme;
    float availw = 0, availh = 0;
    guix_content_avail(&availw, &availh);
    if (gui_card_begin("##connscard", availh > 0 ? availh : 0)) {
        gui_section_header(GUI_ICON_ROUTE, "Connections & log", NULL);
        igSameLine(0, 10.0f * guix_dpi_scale());
        bool running = pmx_engine_is_running(app->engine);
        gui_status_pill_live(running ? "Streaming" : "Idle",
                             running ? t->accent : t->text_faint, running);
        gui_vspace(6.0f * guix_dpi_scale());
        if (igBeginTabBar("##conntabs", 0)) {
            if (igBeginTabItem("Live connections", NULL, 0)) {
                tab_connections(app);
                igEndTabItem();
            }
            if (igBeginTabItem("System log", NULL, 0)) {
                tab_log(app);
                igEndTabItem();
            }
            igEndTabBar();
        }
        gui_card_end();
    }
}

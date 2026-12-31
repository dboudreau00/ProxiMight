#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const float *verdict_color(const gui_theme *t, pmx_verdict v) {
    return v == PMX_VERDICT_PROXY ? t->accent : v == PMX_VERDICT_BLOCK ? t->danger : t->ok;
}

static const float *outcome_color(const gui_theme *t, pmx_outcome o) {
    switch (o) {
    case PMX_OUTCOME_TUNNELED: return t->accent;
    case PMX_OUTCOME_ALLOWED:  return t->ok;
    case PMX_OUTCOME_BLOCKED:
    case PMX_OUTCOME_FAILED:
    case PMX_OUTCOME_LEAKED:   return t->danger;
    case PMX_OUTCOME_PENDING:  return t->warn;
    default:                   return t->text_faint;
    }
}

/* What to print for "how it ended": the transport's word, or that there was no
 * transport. Empty when nothing was reported yet. A connection can be blocked
 * although its rule said Direct, and then the reason belongs beside it. */
static const char *result_text(const gui_app *app, const pmx_conn_event *e, char *buf,
                               size_t cap) {
    if (e->simulated) return app->events_mixed ? "Simulated" : "";
    if (e->outcome == PMX_OUTCOME_BLOCKED && e->verdict != PMX_VERDICT_BLOCK &&
        e->outcome_detail[0]) {
        snprintf(buf, cap, "Blocked, %c%s", (char)tolower((unsigned char)e->outcome_detail[0]),
                 e->outcome_detail + 1);
        return buf;
    }
    return pmx_outcome_str(e->outcome);
}

static bool was_blocked(const pmx_conn_event *e) {
    return e->verdict == PMX_VERDICT_BLOCK || e->outcome == PMX_OUTCOME_BLOCKED;
}

/* The engine writes a dash for "no route". */
static const char *via_text(const pmx_conn_event *e) {
    return e->verdict == PMX_VERDICT_PROXY ? e->via_label : "";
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
    if (app->conn_verdict == PMX_VERDICT_BLOCK + 1) {
        if (!was_blocked(e)) return false; /* by a rule or by the kill switch */
    } else if (app->conn_verdict != 0 && (int)e->verdict != app->conn_verdict - 1) {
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
           ci_contains(e->host_ip, f) || ci_contains(pmx_outcome_str(e->outcome), f) ||
           ci_contains(e->outcome_detail, f) ||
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

/* The dashboard and full event viewer share one table. Narrow windows get fewer
 * columns; the details of a row always have everything. */
static void app_cell(const gui_theme *t, const char *name) {
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    unsigned initial = (unsigned char)name[0];
    if (initial >= 'a' && initial <= 'z') initial -= 32;
    const char letter[] = {initial >= 32 && initial < 127 ? (char)initial : '?', 0};
    const float *colors[] = {t->accent, t->ok, t->warn, t->text_dim};
    unsigned hash = 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; ++p)
        hash = hash * 31u + *p;
    const float *color = colors[(hash >> 4) % 4];
    guix_draw_rect_filled(x, y, x + 24 * s, y + 24 * s,
                          gui_theme_u32a(color, 0.13f), 6 * s);
    float tw;
    guix_calc_text_px(letter, 16, GUIX_BODY, &tw, NULL);
    guix_draw_text_px(x + 12 * s - tw / 2, y + 4 * s, gui_theme_u32(color),
                      letter, 16, GUIX_BODY);
    igIndent(33 * s);
    gui_cell(name[0] ? name : "Unknown app", t->text, GUIX_BODY);
    igUnindent(33 * s);
}

static void dest_cell(const gui_theme *t, const pmx_conn_event *e) {
    const float s = guix_dpi_scale();
    char dest[PMX_MAX_HOST + 10];
    snprintf(dest, sizeof(dest), "%s:%u", e->host, (unsigned)e->port);
    if (!e->udp) {
        gui_cell(dest, t->text_dim, GUIX_MONO);
        return;
    }
    float x, y, w, tw, uw;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_calc_text_px(dest, 15, GUIX_MONO, &tw, NULL);
    guix_calc_text_px("UDP", 12, GUIX_BODY, &uw, NULL);
    const float tag = uw + 9 * s, room = w - tag - 7 * s;
    const bool cut = guix_draw_text_fit(x, y + 5 * s, gui_theme_u32(t->text_dim), dest,
                                        15, GUIX_MONO, room);
    const float tx = x + (tw < room ? tw : room) + 7 * s;
    guix_draw_rect(tx, y + 5 * s, tx + tag, y + 20 * s, gui_theme_u32a(t->text_faint, 0.6f),
                   4 * s, 1);
    guix_draw_text_px(tx + 4.5f * s, y + 6 * s, gui_theme_u32(t->text_dim), "UDP", 12,
                      GUIX_BODY);
    igDummy(v2(w > 1 ? w : 1, 24 * s));
    if (cut) gui_item_tooltip(dest);
}

static void result_cell(gui_app *app, const pmx_conn_event *e) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    char buf[PMX_MAX_MSG + 16];
    const char *text = result_text(app, e, buf, sizeof(buf));
    const float *c = e->simulated ? t->text_faint : outcome_color(t, e->outcome);
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    if (text[0]) {
        const bool bad = !e->simulated && (e->outcome == PMX_OUTCOME_FAILED ||
                                           e->outcome == PMX_OUTCOME_LEAKED);
        float tx = x;
        if (bad) {
            gui_icon(GUI_ICON_ALERT, x, y + 4 * s, 16 * s, gui_theme_u32(c));
            tx += 21 * s;
        }
        guix_draw_text_fit(tx, y + 3 * s, gui_theme_u32(c), text, 16,
                           bad ? GUIX_BOLD : GUIX_BODY, x + w - tx);
    }
    igDummy(v2(w > 1 ? w : 1, 24 * s));
    if (!e->simulated && e->outcome_detail[0]) gui_item_tooltip(e->outcome_detail);
}

static bool same_row(const pmx_conn_event *a, const pmx_conn_event *b) {
    return a->seq == b->seq;
}

void gui_event_table(gui_app *app, const size_t *indices, size_t n, bool newest_first) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float w, h;
    guix_content_avail(&w, &h);
    /* The result column only appears once there is something to say in it. */
    bool results = app->events_mixed;
    for (size_t i = 0; i < app->event_count && !results; i++)
        results = !app->events[i].simulated;
    const float room = w - (results ? 148 * s : 0);
    const bool rule = room >= 610 * s, via = room >= 790 * s;
    const int cols = 4 + results + rule + via;
    const ImGuiTableFlags flags = ImGuiTableFlags_ScrollY |
        ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp;
    if (h < 1 || !gui_table_begin("##events", cols, flags, h)) return;
    igTableSetupColumn("Time", ImGuiTableColumnFlags_WidthFixed, 72 * s, 0);
    igTableSetupColumn("App", ImGuiTableColumnFlags_WidthStretch, 0.24f, 0);
    igTableSetupColumn("Destination", ImGuiTableColumnFlags_WidthStretch, 0.34f, 0);
    igTableSetupColumn("Verdict", ImGuiTableColumnFlags_WidthFixed, 74 * s, 0);
    if (results) igTableSetupColumn("Result", ImGuiTableColumnFlags_WidthFixed, 148 * s, 0);
    if (rule) igTableSetupColumn("Rule", ImGuiTableColumnFlags_WidthStretch, 0.22f, 0);
    if (via) igTableSetupColumn("Through", ImGuiTableColumnFlags_WidthStretch, 0.20f, 0);
    igTableSetupScrollFreeze(0, 1);
    gui_table_headers();
    ImGuiListClipper clip;
    memset(&clip, 0, sizeof(clip));
    ImGuiListClipper_Begin(&clip, (int)n, 24 * s + 2 * igGetStyle()->CellPadding.y);
    while (ImGuiListClipper_Step(&clip)) {
        for (int k = clip.DisplayStart; k < clip.DisplayEnd; k++) {
            const size_t i = newest_first ? n - 1 - (size_t)k : (size_t)k;
            const pmx_conn_event *e = &app->events[indices ? indices[i] : i];
            const bool leaked = !e->simulated && e->outcome == PMX_OUTCOME_LEAKED;
            igTableNextRow(0, 24 * s + 2 * igGetStyle()->CellPadding.y);
            igPushID_Int((int)e->seq);
            igTableNextColumn();
            char when[16];
            gui_event_clock(e->ts_ms, when, sizeof(when));
            float x, y;
            guix_cursor_screen(&x, &y);
            if (igSelectable_Bool("##row", app->sel_event_valid && same_row(&app->sel_event, e),
                                  ImGuiSelectableFlags_SpanAllColumns |
                                  ImGuiSelectableFlags_AllowOverlap, v2(0, 24 * s))) {
                app->sel_event = *e;
                app->sel_event_valid = true;
                if (app->nav == GUI_NAV_DASHBOARD) {
                    app->conn_filter[0] = '\0';
                    app->conn_verdict = 0;
                    app->open_conn_tab = 1;
                    app->nav = GUI_NAV_CONNECTIONS;
                }
            }
            if (leaked)
                igTableSetBgColor(ImGuiTableBgTarget_RowBg0, gui_theme_u32a(t->danger, 0.14f), -1);
            igSetCursorScreenPos(v2(x, y));
            gui_cell(when, t->text_faint, GUIX_MONO);
            igTableNextColumn();
            app_cell(t, e->app_name);
            igTableNextColumn();
            dest_cell(t, e);
            igTableNextColumn();
            gui_verdict_chip(pmx_verdict_str(e->verdict), verdict_color(t, e->verdict));
            if (results) {
                igTableNextColumn();
                result_cell(app, e);
            }
            if (rule) {
                igTableNextColumn();
                gui_cell(e->rule_name, t->text_dim, GUIX_BODY);
            }
            if (via) {
                igTableNextColumn();
                gui_cell(via_text(e), t->text_dim, GUIX_BODY);
            }
            igPopID();
        }
    }
    ImGuiListClipper_End(&clip);
    if (!newest_first && app->log_autoscroll) igSetScrollHereY(1);
    igEndTable();
}

/* ---- one connection in full ---------------------------------------------- */

static void fact(const gui_theme *t, const char *name, const char *value,
                 const float *color) {
    if (value == NULL || value[0] == '\0') return;
    const float s = guix_dpi_scale();
    igTableNextRow(0, 0);
    igTableNextColumn();
    igPushStyleColor_Vec4(ImGuiCol_Text, v4(t->text_dim[0], t->text_dim[1], t->text_dim[2], 1));
    igTextUnformatted(name, NULL);
    igPopStyleColor(1);
    igTableNextColumn();
    const float *c = color ? color : t->text;
    igPushStyleColor_Vec4(ImGuiCol_Text, v4(c[0], c[1], c[2], 1));
    /* Paths and addresses have no spaces to break at. */
    float w, tw;
    guix_content_avail(&w, NULL);
    guix_calc_text(value, &tw, NULL);
    if (tw > w && strchr(value, ' ') == NULL) {
        igPopStyleColor(1);
        gui_cell(value, c, GUIX_BODY);
    } else {
        igTextWrapped("%s", value);
        igPopStyleColor(1);
    }
    (void)s;
}

static void event_details(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_conn_event *e = &app->sel_event;
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_draw_text_fit(x, y + 4 * s, gui_theme_u32(t->text),
                       e->app_name[0] ? e->app_name : "Unknown app", 19, GUIX_BOLD, w - 40 * s);
    igDummy(v2(w - 30 * s, 30 * s));
    igSameLine(0, 0);
    if (gui_icon_button("##close", GUI_ICON_CROSS, "Close details", GUI_BTN_GHOST))
        app->sel_event_valid = false;

    const float foot = (w > 420 * s ? 44 : 78) * s; /* the buttons, in one row or in two */
    float h;
    guix_content_avail(NULL, &h);
    igBeginChild_Str("##facts", v2(0, h > foot + 60 * s ? h - foot : 0),
                     ImGuiChildFlags_NavFlattened, 0);
    if (igBeginTable("##kv", 2, ImGuiTableFlags_NoPadOuterX |
                                ImGuiTableFlags_SizingStretchProp, v2(0, 0), 0)) {
        char b[PMX_MAX_HOST + 32];
        igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 76 * s, 0);
        igTableSetupColumn("", ImGuiTableColumnFlags_WidthStretch, 1, 0);
        fact(t, "File", e->app_path, NULL);
        fact(t, "To", e->host, NULL);
        fact(t, "Address", e->host_ip, NULL);
        snprintf(b, sizeof(b), "%u %s", (unsigned)e->port, e->udp ? "UDP" : "TCP");
        fact(t, "Port", b, NULL);
        fact(t, "Verdict", pmx_verdict_str(e->verdict), verdict_color(t, e->verdict));
        if (e->simulated) {
            fact(t, "Result", "Simulated, nothing was sent", t->text_dim);
        } else {
            fact(t, "Result", e->outcome == PMX_OUTCOME_NONE ? "Not reported"
                                                             : pmx_outcome_str(e->outcome),
                 outcome_color(t, e->outcome));
            fact(t, "Reason", e->outcome_detail, NULL);
        }
        fact(t, "Rule", e->rule_name, NULL);
        fact(t, "Through", via_text(e), NULL);
        gui_event_clock(e->ts_ms, b, sizeof(b));
        fact(t, "Time", b, NULL);
        igEndTable();
    }
    igEndChild();
    if (gui_primary_button("Create rule", GUI_ICON_PLUS)) gui_draft_from_event(app, e);
    const pmx_rule *made = NULL;
    for (size_t i = 0; i < pf->rule_count && made == NULL; i++)
        if (strcmp(pf->rules[i].name, e->rule_name) == 0) made = &pf->rules[i];
    if (made != NULL) {
        gui_flow(gui_button_width("Show rule", true, 0));
        if (gui_secondary_button("Show rule", GUI_ICON_FILTER)) {
            app->sel_rule = app->scroll_rule = made->id;
            app->rule_filter[0] = '\0';
            app->nav = GUI_NAV_RULES;
        }
    }
}

/* Copy or export the visible rows. */
static pmx_conn_event *visible_rows(const gui_app *app, const size_t *shown, size_t n) {
    pmx_conn_event *rows = (pmx_conn_event *)malloc(n * sizeof(*rows));
    for (size_t i = 0; rows != NULL && i < n; i++) rows[i] = app->events[shown[i]];
    return rows;
}

static void tab_connections(gui_app *app) {
    const float s = guix_dpi_scale();
    const size_t total = app->event_count;
    size_t shown[GUI_EVENT_CAP];
    size_t n = 0;
    float width, height;
    guix_content_avail(&width, &height);

    /* A result can arrive after the row was selected. */
    for (size_t i = 0; i < total && app->sel_event_valid; i++)
        if (same_row(&app->events[i], &app->sel_event)) app->sel_event = app->events[i];

    const bool roomy = width > 720 * s;
    gui_search_input("##connfilter", "Filter", app->conn_filter, sizeof(app->conn_filter),
                     (roomy ? 220 : 150) * s);
    igSameLine(0, 8 * s);
    /* Order follows pmx_verdict (DIRECT=0, PROXY=1, BLOCK=2) + 1. */
    static const char *const kVerdicts[] = {"All", "Direct", "Proxy", "Blocked"};
    gui_combo("##connverdict", &app->conn_verdict, kVerdicts, 4, 132 * s);

    for (size_t i = 0; i < total; i++)
        if (event_matches(app, &app->events[i])) shown[n++] = i;
    igSameLine(0, 12 * s);
    igAlignTextToFramePadding();
    if (n == total) igTextDisabled("%zu", total);
    else igTextDisabled("%zu of %zu", n, total);
    if (app->es.flows_dropped > 0 && roomy) {
        /* The list fell behind. What was enforced did not. */
        igSameLine(0, 10 * s);
        igTextDisabled("%llu missing", (unsigned long long)app->es.flows_dropped);
        gui_item_tooltip("Connections came in faster than this list could take them. The rules "
                         "were applied to them all the same.");
    }

    const float used = roomy ? gui_button_width("Copy", true, 0) +
                               gui_button_width("Export CSV", true, 0) +
                               gui_button_width("Clear", true, 0) + 8 * s
                             : 98 * s;
    float x, y;
    guix_cursor_screen(&x, &y);
    igSameLine(0, 0);
    float cy;
    guix_cursor_screen(NULL, &cy);
    igSetCursorScreenPos(v2(x + width - used, cy));
    igBeginDisabled(n == 0);
    const bool copy = roomy ? gui_ghost_button("Copy", GUI_ICON_COPY)
                            : gui_icon_button("##copy", GUI_ICON_COPY, "Copy", GUI_BTN_GHOST);
    igSameLine(0, 4 * s);
    const bool save = roomy ? gui_ghost_button("Export CSV", GUI_ICON_EXPORT)
                            : gui_icon_button("##csv", GUI_ICON_EXPORT, "Export CSV", GUI_BTN_GHOST);
    igEndDisabled();
    igSameLine(0, 4 * s);
    igBeginDisabled(total == 0);
    if (roomy ? gui_ghost_button("Clear", GUI_ICON_TRASH)
              : gui_icon_button("##clear", GUI_ICON_TRASH, "Clear", GUI_BTN_GHOST))
        igOpenPopup_Str("##clear_history", 0);
    igEndDisabled();
    if (igBeginPopup("##clear_history", 0)) {
        igTextUnformatted("Clear the whole history?", NULL);
        gui_vspace(2 * s);
        if (gui_danger_button("Clear", GUI_ICON_TRASH)) {
            pmx_engine_clear_events(app->engine);
            app->event_count = 0;
            app->sel_event_valid = false;
            n = 0;
            igCloseCurrentPopup();
        }
        igSameLine(0, 8 * s);
        if (gui_secondary_button("Cancel", GUI_ICON_CROSS)) igCloseCurrentPopup();
        igEndPopup();
    }
    if ((copy || save) && n > 0) {
        pmx_conn_event *rows = visible_rows(app, shown, n);
        char *csv = NULL;
        char path[PMX_MAX_PATH + 64], msg[PMX_MAX_PATH + 80];
        export_path(app, path, sizeof(path));
        if (rows == NULL) {
            gui_app_error(app, "Out of memory.");
        } else if (copy) {
            if (pmx_events_to_csv(rows, n, pmx_now_ms(), (int64_t)time(NULL), &csv) == PMX_OK) {
                igSetClipboardText(csv);
                pmx_export_string_free(csv);
                gui_app_status(app, "The visible rows are on the clipboard.");
            }
        } else if (pmx_events_csv_save(rows, n, pmx_now_ms(), (int64_t)time(NULL), path) ==
                   PMX_OK) {
            snprintf(msg, sizeof(msg), "Saved as %s", path);
            gui_app_status(app, msg);
        } else {
            gui_app_error(app, "The file could not be written.");
        }
        free(rows);
    }
    gui_vspace(1 * s);
    if (app->event_count == 0) {
        gui_empty(GUI_ICON_ACTIVITY,
                  !app->es.running ? "Start the engine to see connections here."
                  : app->es.backend_lost ? "Interception stopped. No new connections are shown."
                  : app->real_mode || pmx_engine_profile(app->engine)->settings.demo_traffic
                      ? "Waiting for the first connection."
                      : "Sample connections are turned off in Settings.", NULL);
        return;
    }
    guix_content_avail(&width, &height);
    const bool detail = app->sel_event_valid;
    const bool side = width > 800 * s;
    const float dw = 300 * s, dh = 214 * s;
    if (detail) {
        igBeginChild_Str("##rows", side ? v2(width - dw - 16 * s, 0)
                                        : v2(0, height - dh - 10 * s),
                         ImGuiChildFlags_NavFlattened, 0);
    }
    if (n == 0) gui_empty(GUI_ICON_SEARCH, "Nothing matches the filter.", NULL);
    else gui_event_table(app, shown, n, false);
    if (!detail) return;
    igEndChild();
    float lx, ly;
    if (side) igSameLine(0, 16 * s);
    guix_cursor_screen(&lx, &ly);
    if (side) guix_draw_line(lx - 8 * s, ly, lx - 8 * s, ly + height, gui_theme_u32(app->theme.border), 1);
    else guix_draw_line(lx, ly - 4 * s, lx + width, ly - 4 * s, gui_theme_u32(app->theme.border), 1);
    igBeginChild_Str("##detail", v2(0, 0), ImGuiChildFlags_NavFlattened, 0);
    event_details(app);
    igEndChild();
}

static void tab_log(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    igAlignTextToFramePadding();
    igTextUnformatted("Follow new lines", NULL);
    igSameLine(0, 9 * s);
    if (gui_toggle("##logscroll", &app->log_autoscroll)) app->ui_dirty = true;
    igSameLine(0, 16 * s);
    if (gui_ghost_button("Copy log", GUI_ICON_COPY)) {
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
            gui_app_status(app, "The log is on the clipboard.");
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

    igPushStyleColor_Vec4(ImGuiCol_ChildBg, v4(t->bg[0], t->bg[1], t->bg[2], 1));
    igBeginChild_Str("##logview", v2(0, 0), ImGuiChildFlags_Borders, 0);
    igPopStyleColor(1);
    guix_push_mono_px(15);
    pmx_mutex_lock(app->log_mutex);
    for (size_t i = 0; i < app->log_len; i++) {
        const gui_log_entry *le = &app->log[(app->log_head + i) % GUI_LOG_CAP];
        const float *c = le->level == PMX_LOG_ERROR ? t->danger
                       : le->level == PMX_LOG_WARN ? t->warn : t->text_dim;
        igPushStyleColor_Vec4(ImGuiCol_Text, v4(c[0], c[1], c[2], 1));
        igTextWrapped("%s  [%s]  %s", le->time, le->source, le->text);
        igPopStyleColor(1);
    }
    pmx_mutex_unlock(app->log_mutex);
    guix_pop_font();
    if (app->log_autoscroll) igSetScrollHereY(1.0f);
    igEndChild();
}

void panel_connections(gui_app *app) {
    /* The card fills the remaining height: the scrolling table inside takes what is
     * left over, and an auto-sized parent would collapse it to nothing. */
    static const char *const kTabs[] = {"Connections", "System log"};
    const float s = guix_dpi_scale();
    float w, h;
    guix_content_avail(&w, &h);
    gui_card_begin("##connscard", 0, h);
    if (app->open_conn_tab != 0) {
        app->conn_tab = app->open_conn_tab - 1;
        app->open_conn_tab = 0;
    }
    gui_segmented("##tab", kTabs, 2, &app->conn_tab, NULL, 236 * s);
    gui_vspace(1 * s);
    igPushID_Int(app->conn_tab);
    if (app->conn_tab == 0) tab_connections(app);
    else tab_log(app);
    igPopID();
    gui_card_end();
}

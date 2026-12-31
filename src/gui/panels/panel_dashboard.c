#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>
#include <math.h>

/* Thousands-separated count, as the reference sets its figures ("18,402"). */
static void u64s(char *buf, size_t n, uint64_t v) {
    char raw[32];
    snprintf(raw, sizeof(raw), "%llu", (unsigned long long)v);
    size_t len = strlen(raw);
    size_t out = 0;
    for (size_t i = 0; i < len && out + 2 < n; i++) {
        if (i > 0 && ((len - i) % 3) == 0) {
            buf[out++] = ',';
        }
        buf[out++] = raw[i];
    }
    buf[out] = '\0';
}

typedef struct flow_group {
    const char *name;
    pmx_verdict verdict;
    const float *color;
    uint64_t count;
    const float *samples;
} flow_group;

static void open_events(gui_app *app, int filter) {
    app->conn_filter[0] = '\0';
    app->conn_verdict = filter;
    app->open_conn_tab = 1;
    app->nav = GUI_NAV_CONNECTIONS;
}

static void chevron(float x, float y, unsigned color) {
    float s = guix_dpi_scale();
    guix_draw_line(x, y - 4 * s, x + 4 * s, y, color, 1.5f * s);
    guix_draw_line(x + 4 * s, y, x, y + 4 * s, color, 1.5f * s);
}

/* Each strand represents a share of the session's decisions. Keep empty
 * routes visible as fine guides, with no filled band or implied activity. */
static void flow_map(const gui_theme *t, const flow_group groups[3], uint64_t total,
                     float x, float y, float w, float step) {
    const float s = guix_dpi_scale();
    for (float px = x + 10 * s; px < x + w - 5 * s; px += 16 * s)
        for (float py = y - 1.3f * step; py <= y + 1.3f * step; py += 16 * s)
            guix_draw_circle_filled(px, py, s, gui_theme_u32a(t->text_faint, 0.18f), 6);

    const float span = step * 1.05f;
    float start = y - span * 0.5f;
    for (int i = 0; i < 3; i++) {
        const flow_group *g = &groups[i];
        float share = total ? (float)((double)g->count / (double)total) : 0;
        float width = span * share;
        float end = y + (i - 1) * step;
        if (g->count == 0) {
            guix_draw_route(x, total ? start : y, x + w, end, 0.55f,
                            gui_theme_u32a(g->color, 0.40f), 1.5f * s);
        } else {
            int strands = 2 + (int)(share * 30);
            for (int k = 0; k < strands; k++) {
                float u = (float)k / (float)(strands - 1);
                float sy = start + width * u;
                float ey = end + width * 0.65f * (u - 0.5f);
                guix_draw_route(x, sy, x + w, ey, 0.55f + u * 0.25f,
                                gui_theme_u32a(g->color, 0.22f), 2.6f * s);
                if (k % 3 == 0 || k == strands - 1)
                    guix_draw_route(x, sy, x + w, ey, 0.55f + u * 0.25f,
                                    gui_theme_u32a(g->color, 0.78f), 1.1f * s);
            }
            start += width;
        }
        float half = fmaxf(width * 0.35f, 4 * s);
        guix_draw_rect_filled(x + w - 2 * s, end - half, x + w + 2 * s, end + half,
                              gui_theme_u32(g->color), 2 * s);
    }
    guix_draw_rect_filled(x - 2.5f * s, y - span / 2 - 3 * s,
                          x + 2.5f * s, y + span / 2 + 3 * s,
                          gui_theme_u32(t->text_dim), 2 * s);
}

static void timeline(gui_app *app, const flow_group groups[3],
                     float x, float y, float w, float step) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const int slots = GUI_HIST_CAP;
    const int first = app->hist_len - slots;
    float peak = 1;
    for (int i = first > 0 ? first : 0; i < app->hist_len; ++i)
        peak = fmaxf(peak, app->hist_total[i]);
    float base = y + step;
    float delta = w / slots;
    for (int j = 0; j <= 4; ++j)
        guix_draw_line(x, base - j * step / 2, x + w, base - j * step / 2,
                       gui_theme_u32(t->border), 1);
    for (int j = 0; j < slots; ++j) {
        int i = first + j;
        if (i < 0) continue;
        float top = base, bx = x + j * delta;
        for (int k = 0; k < 3; ++k) {
            float h = groups[k].samples[i] * 2 * step / peak;
            if (h > 0) {
                guix_draw_rect_filled(bx, top - h, bx + delta * 0.76f, top,
                                      gui_theme_u32(groups[k].color), 0);
                top -= h;
            }
        }
        if (igIsMouseHoveringRect(v2(bx, base - 2 * step), v2(bx + delta, base), true))
            igSetTooltip("%.0f flows\n%.0f proxy   %.0f direct   %.0f blocked",
                         app->hist_total[i], groups[0].samples[i],
                         groups[1].samples[i], groups[2].samples[i]);
    }
    guix_draw_text_px(x, base + 4 * s, gui_theme_u32(t->text_faint),
                      "Flows per second", 14, GUIX_BODY);
    guix_draw_text_px(x + w - 31 * s, base + 4 * s, gui_theme_u32(t->text_faint),
                      "Now", 14, GUIX_BODY);
}

/* What became of the connections, on one line. The one that matters most comes first.
 * Without the room for all of it, the kill switch gets one word, and what still does
 * not fit is in the tooltip. */
static void results_line(const gui_app *app, float x, float y, float w) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const struct { int flow; const char *name, *brief; const float *color; bool always; } parts[] = {
        {6, "leaked direct", "leaked direct", t->danger, false},
        {5, "failed", "failed", t->danger, false},
        {7, "stopped by the kill switch", "stopped", t->text_dim, false},
        {4, "tunneled", "tunneled", t->text_dim, true},
    };
    char text[2][PMX_ARRAY_LEN(parts)][64], all[224] = "";
    float width[2][PMX_ARRAY_LEN(parts)], total = 0;
    const float gap = 18 * s;
    size_t used = 0;
    for (size_t i = 0; i < PMX_ARRAY_LEN(parts); i++) {
        const uint64_t n = app->flows[parts[i].flow];
        text[0][i][0] = text[1][i][0] = '\0';
        if (n == 0 && !parts[i].always) continue;
        for (int k = 0; k < 2; k++) {
            snprintf(text[k][i], sizeof(text[k][i]), "%llu %s", (unsigned long long)n,
                     k ? parts[i].brief : parts[i].name);
            guix_calc_text_px(text[k][i], 15, GUIX_BODY, &width[k][i], NULL);
        }
        total += width[0][i] + gap;
        used += (size_t)snprintf(all + used, sizeof(all) - used, "%s%s", used ? "\n" : "",
                                 text[0][i]);
    }
    const int k = total - gap > w;
    float rx = x;
    for (size_t i = 0; i < PMX_ARRAY_LEN(parts); i++) {
        if (!text[k][i][0]) continue;
        if (rx + width[k][i] > x + w) break;
        guix_draw_text_px(rx, y + 9 * s, gui_theme_u32(parts[i].color), text[k][i], 15, GUIX_BODY);
        rx += width[k][i] + gap;
    }
    if (k && igIsWindowHovered(0) &&
        igIsMouseHoveringRect(v2(x, y + 4 * s), v2(x + w, y + 30 * s), true))
        igSetTooltip("%s", all);
}

static void overview(gui_app *app, float height) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const flow_group groups[] = {
        {"Proxy", PMX_VERDICT_PROXY, t->accent, app->flows[1], app->hist_proxied},
        {"Direct", PMX_VERDICT_DIRECT, t->ok, app->flows[2], app->hist_direct},
        {"Block", PMX_VERDICT_BLOCK, t->danger, app->flows[3], app->hist_blocked}
    };
    static const char *const kViews[] = {"Flow map", "Timeline"};
    gui_card_begin("##overview", 0, height);
    float x, y, w, h;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, &h);
    guix_draw_text_sized(x + 6 * s, y + 4 * s, gui_theme_u32(t->text),
                         "Routing overview", 22 * s);
    /* The figures below are what the rules said. What became of it is another
     * matter, so it is kept apart: the kill switch and dead proxies have a say. */
    if (app->real_mode && app->flows[0] > 0) {
        results_line(app, x + 184 * s, y, w - 380 * s);
    }
    igSetCursorScreenPos(v2(x + w - 184 * s, y));
    int view = app->timeline;
    if (gui_segmented("##view", kViews, 2, &view, NULL, 184 * s)) app->timeline = view != 0;
    float step = (h - 49 * s) / 3;
    float cy = y + 46 * s + 1.5f * step;
    float left = x + 9 * s;
    float chart = left + (w < 700 * s ? 112 : 157) * s;
    float split = x + w - (w < 700 * s ? 246 : 260) * s;
    char value[40];
    u64s(value, sizeof(value), app->flows[0]);
    guix_draw_text_px(left, cy - 52 * s, gui_theme_u32(t->text_dim), "Rule decisions", 17, GUIX_BODY);
    guix_push_clip(left, cy - 30 * s, chart - 6 * s, cy + 30 * s, true);
    char display[40];
    if (app->flows[0] >= 1000000)
        snprintf(display, sizeof(display), "%.3g", (double)app->flows[0]);
    else
        pmx_strlcpy(display, value, sizeof(display));
    guix_draw_text_sized(left, cy - 30 * s, gui_theme_u32(t->text), display,
                         (strlen(display) > 5 ? 26 : 49) * s);
    guix_pop_clip();
    if (igIsMouseHoveringRect(v2(left, cy - step), v2(chart, cy + step), true))
        igSetTooltip("%s %sconnections since %s", value, app->real_mode ? "" : "simulated ",
                     app->real_mode ? "real traffic was chosen" : "simulation was chosen");
    float rate = 0;
    int seconds = app->hist_len > 5 ? 5 : app->hist_len;
    for (int j = 0; j < seconds; j++) rate += app->hist_total[app->hist_len - j - 1];
    snprintf(value, sizeof(value), "%.1f / sec", seconds ? rate / seconds : 0);
    guix_draw_text_px(left, cy + 26 * s, gui_theme_u32(t->text_dim), value, 16, GUIX_BODY);
    if (!app->timeline && app->hist_len >= 2 && w > 700 * s && rate < 500) {
        const int n = app->hist_len > 24 ? 24 : app->hist_len;
        guix_draw_sparkline(left + 64 * s, cy + 23 * s, 66 * s, 21 * s,
                            app->hist_total + app->hist_len - n, n,
                            gui_theme_u32(t->accent), gui_theme_u32a(t->accent, 0.13f));
    }
    float cw = split - chart - 22 * s;
    if (cw > 40 * s) {
        if (app->timeline) timeline(app, groups, chart, cy, cw, step);
        else flow_map(t, groups, app->flows[0], chart, cy, cw, step);
    }
    for (int i = 0; i < 3; ++i) {
        const flow_group *g = &groups[i];
        float mid = cy + (i - 1) * step;
        float right = x + w;
        igSetCursorScreenPos(v2(split, mid - step / 2));
        if (igInvisibleButton(g->name, v2(right - split, step), ImGuiButtonFlags_EnableNav))
            open_events(app, (int)g->verdict + 1);
        bool hover = igIsItemHovered(0);
        u64s(value, sizeof(value), g->count);
        if (hover) {
            igSetMouseCursor(ImGuiMouseCursor_Hand);
            igSetItemTooltip("%s. Show the recent ones.", value);
            guix_draw_rect_filled(split, mid - step / 2, right, mid + step / 2,
                                  gui_theme_u32a(g->color, 0.08f), 6 * s);
        }
        guix_draw_circle_filled(split + 12 * s, mid, 4 * s, gui_theme_u32(g->color), 16);
        guix_draw_text_px(split + 26 * s, mid - 9 * s, gui_theme_u32(t->text),
                          g->name, 18, GUIX_BODY);
        float tw;
        if (g->count >= 1000000)
            snprintf(value, sizeof(value), "%.3g", (double)g->count);
        float font = strlen(value) > 5 ? 14.0f : 18.0f;
        guix_calc_text_px(value, font, GUIX_MONO, &tw, NULL);
        guix_push_clip(split + 87 * s, mid - step / 2, right, mid + step / 2, true);
        guix_draw_text_px(right - 86 * s - tw, mid - font * s / 2,
                          gui_theme_u32(t->text), value, font, GUIX_MONO);
        guix_pop_clip();
        char pct[16] = "";
        if (app->flows[0])
            snprintf(pct, sizeof(pct), "%.1f%%", 100.0 * (double)g->count / (double)app->flows[0]);
        guix_calc_text_px(pct, 15, GUIX_BODY, &tw, NULL);
        guix_draw_text_px(right - 26 * s - tw, mid - 8 * s,
                          gui_theme_u32(g->color), pct, 15, GUIX_BODY);
        chevron(right - 12 * s, mid, gui_theme_u32(hover ? g->color : t->text_faint));
        if (i != 2)
            guix_draw_line(split + 6 * s, mid + step / 2, right - 6 * s,
                           mid + step / 2, gui_theme_u32(t->border), 1);
    }
    gui_card_end();
}

/* One line of the way from a fresh profile to a working one. */
static bool step_row(gui_app *app, int number, const char *title, const char *button,
                     gui_icon_id icon, bool done, bool current) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float x, y, w, tw;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    const float h = 46 * s, cy = y + h * 0.5f, cx = x + 16 * s;
    const float *c = done ? t->ok : current ? t->accent : t->text_faint;
    guix_draw_circle_filled(cx, cy, 13 * s, gui_theme_u32a(c, 0.14f), 24);
    guix_draw_circle(cx, cy, 13 * s, gui_theme_u32(c), 1.4f * s, 24);
    if (done) {
        gui_icon(GUI_ICON_CHECK, cx - 8 * s, cy - 8 * s, 16 * s, gui_theme_u32(c));
    } else {
        const char num[2] = {(char)('0' + number), 0};
        guix_calc_text_px(num, 15, GUIX_BODY, &tw, NULL);
        guix_draw_text_px(cx - tw * 0.5f, cy - 8 * s, gui_theme_u32(c), num, 15, GUIX_BODY);
    }
    const float bw = gui_button_width(button, true, 0);
    guix_draw_text_fit(x + 42 * s, cy - 9 * s,
                       gui_theme_u32(done || !current ? t->text_dim : t->text), title, 17,
                       GUIX_BODY, w - bw - 54 * s);
    igSetCursorScreenPos(v2(x + w - bw, y + 6 * s));
    const bool pressed = gui_button(button, icon, true, button,
                                    current ? GUI_BTN_PRIMARY : GUI_BTN_SECONDARY, 0);
    igSetCursorScreenPos(v2(x, y + h));
    igDummy(v2(w, 1));
    return pressed;
}

/* Shown until a proxy is on and a rule uses it. False when there is nothing left
 * to set up. */
static bool first_steps(gui_app *app) {
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    bool proxy = false, rule = false;
    for (size_t i = 0; i < pf->proxy_count && !proxy; i++)
        proxy = gui_target_problem(pf, PMX_TARGET_PROXY, pf->proxies[i].id) == NULL;
    for (size_t i = 0; i < pf->rule_count && !rule; i++)
        rule = pf->rules[i].enabled && pf->rules[i].action == PMX_ACTION_PROXY &&
               gui_target_problem(pf, pf->rules[i].target_kind, pf->rules[i].target_id) == NULL;
    rule |= pf->default_rule.action == PMX_ACTION_PROXY &&
            gui_target_problem(pf, pf->default_rule.target_kind, pf->default_rule.target_id) == NULL;
    if (proxy && rule) return false;
    const float s = guix_dpi_scale();
    float x, y, w, h;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, &h);
    const float cw = w < 560 * s ? w : 560 * s, need = 150 * s;
    igSetCursorScreenPos(v2(x + (w - cw) * 0.5f, y + (h > need ? (h - need) * 0.4f : 0)));
    igBeginChild_Str("##steps", v2(cw, 0), ImGuiChildFlags_NavFlattened, 0);
    igPushStyleVar_Vec2(ImGuiStyleVar_ItemSpacing, v2(8 * s, 3 * s));
    if (step_row(app, 1, "Enter your proxy server and turn it on", "Proxy servers",
                 GUI_ICON_SERVER, proxy, !proxy))
        app->nav = GUI_NAV_PROXIES;
    if (step_row(app, 2, "Drop an app here, or turn on a rule", "Rules", GUI_ICON_FILTER, rule,
                 proxy && !rule))
        app->nav = GUI_NAV_RULES;
    if (step_row(app, 3, app->real_mode ? "Start the engine" : "Try it in simulation",
                 "Start", GUI_ICON_PLAY, false, false))
        gui_engine_start(app);
    igPopStyleVar(1);
    igEndChild();
    return true;
}

static void recent(gui_app *app, float height) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    gui_card_begin("##recent", 0, height);
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_draw_text_sized(x + 4 * s, y + 1 * s, gui_theme_u32(t->text),
                         "Recent connections", 22 * s);
    const bool lost = app->es.running && app->es.backend_lost;
    const bool running = app->es.running && !lost;
    const float *led = lost ? t->danger : running ? t->ok : t->text_faint;
    guix_draw_circle_filled(x + 199 * s, y + 14 * s, 3.5f * s, gui_theme_u32(led), 12);
    guix_draw_text_px(x + 209 * s, y + 5 * s, gui_theme_u32(led),
                      running ? "Live" : "Stopped", 15, GUIX_BODY);
    igSetCursorScreenPos(v2(x + w - 85 * s, y));
    if (igInvisibleButton("##all", v2(85 * s, 26 * s), ImGuiButtonFlags_EnableNav))
        open_events(app, 0);
    bool hover = igIsItemHovered(0);
    if (hover) igSetMouseCursor(ImGuiMouseCursor_Hand);
    unsigned fg = gui_theme_u32(hover ? t->text : t->accent);
    guix_draw_text_px(x + w - 73 * s, y + 4 * s, fg, "View all", 16, GUIX_BODY);
    chevron(x + w - 15 * s, y + 13 * s, fg);
    igSetCursorScreenPos(v2(x, y + 40 * s));
    const size_t n = app->event_count;
    if (n > 0) {
        gui_event_table(app, NULL, n, true);
    } else if (app->es.running || !first_steps(app)) {
        gui_empty(GUI_ICON_ACTIVITY,
                  lost ? "Interception stopped. No new connections are shown."
                  : running ? (app->real_mode ||
                             pmx_engine_profile(app->engine)->settings.demo_traffic
                                 ? "Waiting for the first connection."
                                 : "Sample connections are turned off in Settings.")
                  : app->real_mode ? "Start the engine to send your apps through the rules."
                                   : "Start the simulation to see what your rules do.", NULL);
    }
    gui_card_end();
}

static void log_preview(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    if (igInvisibleButton("##latest", v2(w, 48 * s), ImGuiButtonFlags_EnableNav)) {
        app->open_conn_tab = 2;
        app->nav = GUI_NAV_CONNECTIONS;
    }
    if (igIsItemHovered(0)) igSetMouseCursor(ImGuiMouseCursor_Hand);
    guix_draw_rect_filled(x, y, x + w, y + 48 * s, gui_theme_u32(t->surface), 9 * s);
    guix_draw_rect(x, y, x + w, y + 48 * s,
                   gui_theme_u32(igIsItemHovered(0) ? t->accent : t->border), 9 * s, 1);
    gui_icon(GUI_ICON_TERMINAL, x + 18 * s, y + 15 * s, 18 * s, gui_theme_u32(t->accent));
    guix_draw_text_sized(x + 47 * s, y + 15 * s, gui_theme_u32(t->text), "System log", 17 * s);
    gui_log_entry last = {0};
    pmx_mutex_lock(app->log_mutex);
    if (app->log_len) last = app->log[(app->log_head + app->log_len - 1) % GUI_LOG_CAP];
    pmx_mutex_unlock(app->log_mutex);
    if (last.time[0]) {
        const float *fg = last.level == PMX_LOG_ERROR ? t->danger
                        : last.level == PMX_LOG_WARN ? t->warn : t->text_dim;
        char line[256];
        snprintf(line, sizeof(line), "%s   [%s]  %s", last.time, last.source, last.text);
        guix_push_clip(x, y, x + w - 42 * s, y + 48 * s, true);
        guix_draw_text_px(x + 146 * s, y + 17 * s, gui_theme_u32(fg), line, 14, GUIX_MONO);
        guix_pop_clip();
    }
    chevron(x + w - 23 * s, y + 24 * s, gui_theme_u32(t->text_dim));
}

void panel_dashboard(gui_app *app) {
    const float s = guix_dpi_scale();
    float h;
    guix_content_avail(NULL, &h);
    igPushStyleVarY(ImGuiStyleVar_ItemSpacing, 14 * s);
    overview(app, (h < 580 * s ? 207 : 239) * s);
    guix_content_avail(NULL, &h);
    recent(app, fmaxf(180 * s, h - 62 * s));
    log_preview(app);
    igPopStyleVar(1);
}

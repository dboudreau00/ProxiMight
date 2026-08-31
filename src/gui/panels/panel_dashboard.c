#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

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

static void verdict_colors(const gui_theme *t, pmx_verdict v, const float **col) {
    switch (v) {
    case PMX_VERDICT_PROXY:  *col = t->accent; break;
    case PMX_VERDICT_DIRECT: *col = t->ok; break;
    case PMX_VERDICT_BLOCK:  *col = t->danger; break;
    default:                 *col = t->text_dim; break;
    }
}

/* Percentage of `whole` that `part` makes up, as "65.1% of all flows". */
static void pct_caption(char *buf, size_t n, uint64_t part, uint64_t whole,
                        const char *suffix) {
    if (whole == 0) {
        snprintf(buf, n, "no flows yet");
        return;
    }
    double p = (double)part * 100.0 / (double)whole;
    snprintf(buf, n, "%.1f%% %s", p, suffix);
}

/* Sum of the last `n` samples — the per-minute rate the captions quote. */
static float recent_sum(const float *series, int len, int n) {
    float acc = 0.0f;
    for (int i = len - n; i < len; i++) {
        if (i >= 0) {
            acc += series[i];
        }
    }
    return acc;
}

/* ---- the live-connections card ----------------------------------------- */

static void dashboard_connections(gui_app *app, float height) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const bool running = pmx_engine_is_running(app->engine);

    if (!gui_card_begin("##dashconns", height)) {
        gui_card_end();
        return;
    }

    /* Header: title, streaming chip, then the row count on the right. */
    float hx = 0, hy = 0;
    guix_cursor_screen(&hx, &hy);
    guix_draw_text_px(hx, hy + 2.0f * s, gui_theme_u32(t->text),
                      "Live connections", 13.0f, false);
    float tw = 0;
    guix_calc_text_px("Live connections", 13.0f, false, &tw, NULL);
    igDummy(v2(tw + 10.0f * s, 20.0f * s));
    igSameLine(0, 0);
    gui_verdict_chip(running ? "Streaming" : "Paused",
                     running ? t->accent : t->text_faint, running);

    pmx_conn_event evs[64];
    size_t n = pmx_engine_recent_events(app->engine, evs, 64);
    {
        char cnt[48];
        snprintf(cnt, sizeof(cnt), "%zu event%s", n, n == 1 ? "" : "s");
        float cw = 0;
        guix_calc_text_px(cnt, 11.0f, false, &cw, NULL);
        float aw = 0;
        guix_content_avail(&aw, NULL);
        igSameLine(0, 0);
        if (aw > cw + 12.0f * s) {
            igDummy(v2(aw - cw - 4.0f * s, 1));
            igSameLine(0, 0);
        }
        float qx = 0, qy = 0;
        guix_cursor_screen(&qx, &qy);
        guix_draw_text_px(qx, qy + 4.0f * s, gui_theme_u32(t->text_faint), cnt,
                          11.0f, false);
        igDummy(v2(cw, 20.0f * s));
    }
    gui_vspace(6.0f * s);

    if (n == 0) {
        igPushStyleColor_Vec4(ImGuiCol_Text, v4(t->text_faint[0],
                                                t->text_faint[1],
                                                t->text_faint[2], 1));
        igTextWrapped("No connections yet. Press Start to begin.");
        igPopStyleColor(1);
        gui_card_end();
        return;
    }

    float aw = 0, ah = 0;
    guix_content_avail(&aw, &ah);
    ImGuiTableFlags tf = ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH |
                         ImGuiTableFlags_SizingStretchProp;
    if (igBeginTable("##dashtbl", 6, tf, v2(0, ah), 0)) {
        igTableSetupColumn("TIME", ImGuiTableColumnFlags_WidthFixed, 76 * s, 0);
        igTableSetupColumn("APP", ImGuiTableColumnFlags_WidthStretch, 0.20f, 0);
        igTableSetupColumn("TARGET", ImGuiTableColumnFlags_WidthStretch, 0.30f, 0);
        igTableSetupColumn("VERDICT", ImGuiTableColumnFlags_WidthFixed, 84 * s, 0);
        igTableSetupColumn("VIA", ImGuiTableColumnFlags_WidthStretch, 0.22f, 0);
        igTableSetupColumn("RULE", ImGuiTableColumnFlags_WidthStretch, 0.22f, 0);
        igTableSetupScrollFreeze(0, 1);
        igTableHeadersRow();

        /* Newest first, like the reference. */
        for (size_t k = n; k-- > 0;) {
            pmx_conn_event *e = &evs[k];
            igTableNextRow(0, 0);
            igPushID_Int((int)k);

            igTableSetColumnIndex(0);
            {
                char when[16];
                gui_event_clock(e->ts_ms, when, sizeof(when));
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_text_px(cx, cy, gui_theme_u32(t->text_faint), when,
                                  11.5f, true);
                igDummy(v2(1, 26.0f * s));
            }

            igTableSetColumnIndex(1);
            {
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_text_px(cx, cy, gui_theme_u32(t->text), e->app_name,
                                  12.5f, false);
                igDummy(v2(1, 26.0f * s));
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
                igDummy(v2(1, 26.0f * s));
            }

            igTableSetColumnIndex(3);
            {
                const float *vc = NULL;
                verdict_colors(t, e->verdict, &vc);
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
                                  e->via_label[0] ? e->via_label : "\xE2\x80\x94",
                                  12.0f, false);
                igDummy(v2(1, 26.0f * s));
            }

            igTableSetColumnIndex(5);
            {
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_text_px(cx, cy, gui_theme_u32(t->text_dim),
                                  e->rule_name, 12.0f, false);
                igDummy(v2(1, 26.0f * s));
            }
            igPopID();
        }
        /* No autoscroll here: this table is newest-FIRST, so scrolling to the
         * bottom would park the view on the oldest rows. */
        igEndTable();
    }
    gui_card_end();
}

/* ---- the system-log strip ----------------------------------------------- */

static void dashboard_log(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    /* Darker than a normal card, like the reference's bg-black/25. */
    igPushStyleColor_Vec4(ImGuiCol_ChildBg,
                          t->dark ? v4(0, 0, 0, 0.25f)
                                  : v4(t->surface[0], t->surface[1],
                                       t->surface[2], 1));
    igPushStyleColor_Vec4(ImGuiCol_Border,
                          v4(t->border[0], t->border[1], t->border[2],
                             t->border[3]));
    igBeginChild_Str("##dashlog", v2(0, 104.0f * s),
                     ImGuiChildFlags_Borders |
                         ImGuiChildFlags_AlwaysUseWindowPadding,
                     0);

    float hx = 0, hy = 0;
    guix_cursor_screen(&hx, &hy);
    gui_icon(GUI_ICON_TERMINAL, hx, hy, 13.0f * s,
             gui_theme_u32(t->text_faint));
    guix_draw_text_tracked(hx + 20.0f * s, hy + 1.0f * s,
                           gui_theme_u32(t->text_dim), "SYSTEM LOG", 10.5f,
                           1.3f);
    {
        float lw = guix_calc_text_tracked_w("SYSTEM LOG", 10.5f, 1.3f);
        guix_draw_text_px(hx + 20.0f * s + lw + 10.0f * s, hy + 1.0f * s,
                          gui_theme_u32(t->text_mute), "tail -f proximight.log",
                          10.5f, true);
    }
    igDummy(v2(1, 20.0f * s));

    /* The newest few lines from the same ring the Connections panel shows. */
    pmx_mutex_lock(app->log_mutex);
    size_t total = app->log_len;
    size_t show = total < 3 ? total : 3;
    for (size_t i = total - show; i < total; i++) {
        size_t idx = (app->log_head + i) % GUI_LOG_CAP;
        const gui_log_entry *le = &app->log[idx];
        const float *c = t->text_faint;
        if (le->level == PMX_LOG_ERROR) c = t->danger;
        else if (le->level == PMX_LOG_WARN) c = t->warn;
        else if (le->level == PMX_LOG_INFO) c = t->ok;
        gui_log_row(le->time, le->source, c, le->text);
    }
    pmx_mutex_unlock(app->log_mutex);
    if (show == 0) {
        igPushStyleColor_Vec4(ImGuiCol_Text, v4(t->text_mute[0], t->text_mute[1],
                                                t->text_mute[2], 1));
        igTextUnformatted("(no log output yet)", NULL);
        igPopStyleColor(1);
    }

    igEndChild();
    igPopStyleColor(2);
}

/* ---- panel -------------------------------------------------------------- */

void panel_dashboard(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_engine_status es;
    pmx_engine_get_status(app->engine, &es);

    /* Stat cards. */
    float availw = 0, availh = 0;
    guix_content_avail(&availw, &availh);
    const float gap = 12.0f * s;
    const float tilew = (availw - gap * 3.0f) / 4.0f;
    char val[40], cap[64], delta[24];

    u64s(val, sizeof(val), es.flows_total);
    snprintf(cap, sizeof(cap), "%.0f/min recent",
             recent_sum(app->hist_total, app->hist_len, 60));
    snprintf(delta, sizeof(delta), "%.0f/s",
             recent_sum(app->hist_total, app->hist_len, 5) / 5.0f);
    gui_stat_card("TOTAL FLOWS", val, delta, true, cap, t->accent, tilew,
                  app->hist_total, app->hist_len, true);
    igSameLine(0, gap);

    u64s(val, sizeof(val), es.flows_proxied);
    pct_caption(cap, sizeof(cap), es.flows_proxied, es.flows_total,
                "of all flows");
    snprintf(delta, sizeof(delta), "%.0f/s",
             recent_sum(app->hist_proxied, app->hist_len, 5) / 5.0f);
    gui_stat_card("PROXIED", val, delta, true, cap, t->accent, tilew,
                  app->hist_proxied, app->hist_len, false);
    igSameLine(0, gap);

    u64s(val, sizeof(val), es.flows_direct);
    pct_caption(cap, sizeof(cap), es.flows_direct, es.flows_total,
                "bypassed rules");
    snprintf(delta, sizeof(delta), "%.0f/s",
             recent_sum(app->hist_direct, app->hist_len, 5) / 5.0f);
    gui_stat_card("DIRECT", val, delta, false, cap, t->ok, tilew,
                  app->hist_direct, app->hist_len, false);
    igSameLine(0, gap);

    u64s(val, sizeof(val), es.flows_blocked);
    snprintf(cap, sizeof(cap), "%llu dropped by rules",
             (unsigned long long)es.flows_blocked);
    snprintf(delta, sizeof(delta), "%.0f/s",
             recent_sum(app->hist_blocked, app->hist_len, 5) / 5.0f);
    gui_stat_card("BLOCKED", val, delta, true, cap, t->danger, tilew,
                  app->hist_blocked, app->hist_len, false);

    gui_vspace(12.0f * s);

    /* The honesty banner. Two different truths, and conflating them misleads
     * in opposite directions: backend_real tracks whether PROXY redirection has
     * been proven on the wire and is false even on the WinDivert backend, which
     * sees and blocks real connections for real. */
    if (!es.backend_real) {
        if (es.backend_can_block) {
            gui_note(GUI_ICON_ROUTE,
                     "Real connections, unproven proxying. These are actual "
                     "per-app connections and Block rules genuinely drop them. "
                     "What is NOT proven is redirection to a proxy: the rewrite "
                     "has never been observed on the wire, so a Proxy verdict "
                     "fails closed rather than leaking out unproxied.",
                     t->warn);
        } else {
            gui_note(GUI_ICON_ROUTE,
                     "Simulated backend. ProxiMight is running on the stub "
                     "backend: it exercises the full rule/chain/lockdown "
                     "pipeline against demo traffic but does not touch real OS "
                     "connections. Wire up the WinDivert backend to proxify "
                     "actual apps.",
                     t->warn);
        }
        gui_vspace(10.0f * s);
    }

    /* Connections fill what's left above the log strip. The reservation has to
     * include the gui_vspace between the two AND the ItemSpacing imgui inserts
     * after every item — leaving that out overflows the panel and clips the
     * last log line, exactly as it once clipped the sidebar's bottom pill. */
    guix_content_avail(&availw, &availh);
    const float logh = 104.0f * s      /* the strip itself   */
                       + 12.0f * s     /* explicit gap       */
                       + 22.0f * s;    /* two ItemSpacing.y  */
    float connh = availh - logh;
    if (connh < 140.0f * s) {
        connh = 140.0f * s;
    }
    dashboard_connections(app, connh);
    gui_vspace(12.0f * s);
    dashboard_log(app);
}

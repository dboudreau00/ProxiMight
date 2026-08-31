#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *kNavLabels[GUI_NAV__COUNT] = {
    "Dashboard", "Proxy servers", "Rules",         "Chains",
    "VPN tunnels", "Connections", "Proxy checker", "Lockdown",
    "Settings",
};
/* Icons mirror the reference design's nav set. */
static const gui_icon_id kNavIcons[GUI_NAV__COUNT] = {
    GUI_ICON_GRID,     /* Dashboard     */
    GUI_ICON_SERVER,   /* Proxy servers */
    GUI_ICON_FILTER,   /* Rules         */
    GUI_ICON_CHAIN,    /* Chains        */
    GUI_ICON_SHIELD,   /* VPN tunnels   */
    GUI_ICON_ACTIVITY, /* Connections   */
    GUI_ICON_GAUGE,    /* Proxy checker */
    GUI_ICON_LOCK,     /* Lockdown      */
    GUI_ICON_GEAR,     /* Settings      */
};

/* ---- log sink (thread-safe) ------------------------------------------- */

static void log_sink(void *user, pmx_log_level level, uint64_t ts_ms,
                     const char *line) {
    (void)ts_ms; /* monotonic; the wall clock below is what a reader wants */
    gui_app *app = (gui_app *)user;
    if (app == NULL || app->log_mutex == NULL) {
        return;
    }
    pmx_mutex_lock(app->log_mutex);
    size_t idx;
    if (app->log_len < GUI_LOG_CAP) {
        idx = (app->log_head + app->log_len) % GUI_LOG_CAP;
        app->log_len++;
    } else {
        idx = app->log_head;
        app->log_head = (app->log_head + 1) % GUI_LOG_CAP;
    }
    gui_log_entry *le = &app->log[idx];
    le->level = (int)level;

    /* Stamp it here: the sink is called as the line is emitted, and the log
     * strip wants a wall clock the file's own header does not reach. */
    {
        time_t now = time(NULL);
        struct tm tmv;
        memset(&tmv, 0, sizeof(tmv));
#if defined(_WIN32)
        localtime_s(&tmv, &now);
#else
        localtime_r(&now, &tmv);
#endif
        strftime(le->time, sizeof(le->time), "%H:%M:%S", &tmv);
    }

    /* Engine lines lead with a "[subsystem]" tag; lift it into its own column
     * so the strip reads like the reference's, and keep the rest as the
     * message. Lines without one get a generic source. */
    le->source[0] = '\0';
    const char *msg = line;
    if (line != NULL && line[0] == '[') {
        const char *close = strchr(line, ']');
        if (close != NULL && close - line < (long)sizeof(le->source)) {
            size_t n = (size_t)(close - line - 1);
            if (n >= sizeof(le->source)) {
                n = sizeof(le->source) - 1;
            }
            memcpy(le->source, line + 1, n);
            le->source[n] = '\0';
            /* Keep only the last path component: "backend:windivert" is wider
             * than the column, and "windivert" is the informative half. */
            char *colon = strrchr(le->source, ':');
            if (colon != NULL) {
                memmove(le->source, colon + 1, strlen(colon + 1) + 1);
            }
            msg = close + 1;
            while (*msg == ' ') {
                msg++;
            }
        }
    }
    if (le->source[0] == '\0') {
        pmx_strlcpy(le->source,
                    level == PMX_LOG_ERROR  ? "error"
                    : level == PMX_LOG_WARN ? "warn"
                                            : "engine",
                    sizeof(le->source));
    }
    pmx_strlcpy(le->text, msg, sizeof(le->text));
    pmx_mutex_unlock(app->log_mutex);
}

/* ---- lifecycle --------------------------------------------------------- */

static void default_profile_path(char *buf, size_t n) {
    const char *base = NULL;
#if defined(_WIN32)
    base = getenv("APPDATA");
    if (base != NULL) {
        snprintf(buf, n, "%s\\ProxiMight\\profile.pmxprofile", base);
        return;
    }
#else
    base = getenv("HOME");
    if (base != NULL) {
        snprintf(buf, n, "%s/.config/proximight/profile.pmxprofile", base);
        return;
    }
#endif
    pmx_strlcpy(buf, "profile.pmxprofile", n);
}

gui_app *gui_app_create(pmx_engine *engine) {
    gui_app *app = (gui_app *)calloc(1, sizeof(*app));
    if (app == NULL) {
        return NULL;
    }
    app->engine = engine;
    app->dark = true;
    gui_theme_dark(&app->theme);
    app->nav = GUI_NAV_DASHBOARD;
    app->log_autoscroll = true;
    app->test_port = 443;
    app->log_mutex = pmx_mutex_create();

    default_profile_path(app->profile_path, sizeof(app->profile_path));

    pmx_log_set_sink(log_sink, app);

    /* Load a saved profile if present; otherwise keep the seeded defaults. */
    pmx_status load_st = pmx_engine_load_profile(engine, app->profile_path);
    if (load_st == PMX_OK) {
        PMX_LOGI("Loaded working profile from %s", app->profile_path);
    } else if (load_st == PMX_ERR_IO) {
        PMX_LOGI("No saved profile; using seeded defaults.");
    } else {
        /* The file exists but couldn't be read (sealed for another user/machine,
         * or corrupt). The engine has locked saving so we won't clobber it. */
        PMX_LOGE("Existing profile at %s could not be read (%s). Running with "
                 "defaults; it will not be overwritten. Remove or fix the file "
                 "to start fresh.",
                 app->profile_path, pmx_status_str(load_st));
        gui_app_status(app, "Existing profile couldn't be read — running read-only.");
    }

    pmx_profile *pf = pmx_engine_profile(engine);
    if (pf != NULL && pf->proxy_count > 0) {
        app->sel_proxy = pf->proxies[0].id;
    }
    if (pf != NULL && pf->chain_count > 0) {
        app->sel_chain = pf->chains[0].id;
    }
    return app;
}

void gui_app_destroy(gui_app *app) {
    if (app == NULL) {
        return;
    }
    pmx_log_set_sink(NULL, NULL);
    if (app->mtr_job != NULL) {
        pmx_mtr_free(app->mtr_job);
    }
    pmx_mutex_destroy(app->log_mutex);
    free(app);
}

void gui_app_apply_theme(gui_app *app) {
    if (app == NULL) {
        return;
    }
    gui_theme_apply(&app->theme);
    gui_widgets_use_theme(&app->theme);

    /* The OS draws its own title bar, so it has to be told about the theme too —
     * otherwise a light caption sits directly on top of the dark UI. Tint it to
     * the app background rather than plain black so the caption and the window
     * body read as one surface. Both callers of this function (start-up and the
     * Settings toggle) therefore switch the caption as well. */
    const gui_theme *t = &app->theme;
    guix_set_titlebar_theme(t->dark, gui_theme_u32(t->bg), gui_theme_u32(t->text),
                            gui_theme_u32(t->border));
}

void gui_app_bg(gui_app *app, float *r, float *g, float *b) {
    if (app == NULL) {
        return;
    }
    if (r) *r = app->theme.bg[0];
    if (g) *g = app->theme.bg[1];
    if (b) *b = app->theme.bg[2];
}

void gui_app_status(gui_app *app, const char *msg) {
    if (app == NULL) {
        return;
    }
    pmx_strlcpy(app->status_msg, msg ? msg : "", sizeof(app->status_msg));
    app->status_msg_until = pmx_now_ms() + 4000;
}

void gui_app_save(gui_app *app) {
    if (app == NULL) {
        return;
    }
    pmx_status st = pmx_engine_save_profile(app->engine, app->profile_path);
    gui_app_status(app, st == PMX_OK ? "Profile saved." : "Save failed.");
}

/* ---- check cache ------------------------------------------------------- */

void gui_app_store_check(gui_app *app, const pmx_check_result *r) {
    for (size_t i = 0; i < app->check_count; i++) {
        if (app->checks[i].proxy_id == r->proxy_id &&
            app->checks[i].hop_index == r->hop_index) {
            app->checks[i] = *r;
            return;
        }
    }
    if (app->check_count < PMX_ARRAY_LEN(app->checks)) {
        app->checks[app->check_count++] = *r;
    }
}

const pmx_check_result *gui_app_find_check(gui_app *app, pmx_id proxy_id,
                                           int hop_index) {
    for (size_t i = 0; i < app->check_count; i++) {
        if (app->checks[i].proxy_id == proxy_id &&
            app->checks[i].hop_index == hop_index) {
            return &app->checks[i];
        }
    }
    return NULL;
}

void gui_app_start_path_scan(gui_app *app, const char *host) {
    if (app == NULL || host == NULL || host[0] == '\0') {
        return;
    }
    if (app->mtr_job != NULL) {
        pmx_mtr_free(app->mtr_job);
        app->mtr_job = NULL;
    }
    pmx_strlcpy(app->mtr_target, host, sizeof(app->mtr_target));
    app->mtr_have_result = false;
    memset(&app->mtr_result, 0, sizeof(app->mtr_result));

    pmx_path_opts o;
    pmx_path_opts_defaults(&o);
    o.cycles = 2;      /* keep the UI responsive */
    o.timeout_ms = 800;
    app->mtr_job = pmx_mtr_start(host, &o);
    if (app->mtr_job == NULL) {
        gui_app_status(app, "Could not start the path scan.");
        return;
    }
    app->nav = GUI_NAV_CHECKER;
    gui_app_status(app, "Tracing network path…");
}

void gui_event_clock(uint64_t ts_ms, char *buf, size_t n) {
    uint64_t age_ms = pmx_now_ms();
    age_ms = age_ms > ts_ms ? age_ms - ts_ms : 0;
    time_t wall = time(NULL) - (time_t)(age_ms / 1000u);
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
#if defined(_WIN32)
    localtime_s(&tmv, &wall);
#else
    localtime_r(&wall, &tmv);
#endif
    strftime(buf, n, "%H:%M:%S", &tmv);
}

void gui_app_request_delete(gui_app *app, int kind, pmx_id id,
                            const char *label) {
    app->confirm_open = true;
    app->confirm_kind = kind;
    app->confirm_id = id;
    pmx_strlcpy(app->confirm_label, label ? label : "", sizeof(app->confirm_label));
}

/* ---- sidebar ----------------------------------------------------------- */

/* One sidebar row. `badge` is an optional right-aligned count (NULL = none). */
static bool nav_item(gui_app *app, gui_icon_id icon, const char *label, int nav,
                     const char *badge) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float availw = 0, availh = 0;
    guix_content_avail(&availw, &availh);
    float h = 34.0f * s;

    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);
    char id[64];
    snprintf(id, sizeof(id), "##nav%d", nav);
    bool pressed = igInvisibleButton(id, v2(availw, h), 0);
    bool hovered = igIsItemHovered(0);
    bool selected = (app->nav == nav);
    /* Hover fades in and out; the selected glow breathes in the same way. */
    float m = guix_anim_toward(id, (hovered || selected) ? 1.0f : 0.0f, 14.0f);

    const float r = 10.0f * s;
    if (selected) {
        guix_draw_rect_filled(x0, y0, x0 + availw, y0 + h,
                              gui_theme_u32a(t->accent, t->dark ? 0.11f : 0.10f),
                              r);
        /* Inner accent ring + a soft glow bleeding off the item. */
        guix_draw_rect(x0, y0, x0 + availw, y0 + h,
                       gui_theme_u32a(t->accent, 0.28f), r, 1.0f * s);
        if (t->dark) {
            guix_draw_glow_rect(x0 + 2 * s, y0 + 2 * s, x0 + availw - 2 * s,
                                y0 + h - 2 * s,
                                gui_theme_u32a(t->accent, 0.10f), r, 6.0f * s);
        }
        /* The 2px capsule hugging the left edge. */
        guix_draw_rect_filled(x0, y0 + (h - 16.0f * s) * 0.5f, x0 + 2.0f * s,
                              y0 + (h + 16.0f * s) * 0.5f,
                              gui_theme_u32(t->accent), 1.0f * s);
    } else if (m > 0.01f) {
        guix_draw_rect_filled(x0, y0, x0 + availw, y0 + h,
                              gui_theme_u32a(t->surface2, 0.04f * m), r);
        guix_draw_rect(x0, y0, x0 + availw, y0 + h,
                       guix_rgbaf(1, 1, 1, 0.07f * m), r, 1.0f);
    }

    unsigned icon_fg = selected ? gui_theme_u32(t->accent)
                                : (hovered ? gui_theme_u32(t->text_dim)
                                           : gui_theme_u32(t->text_faint));
    unsigned text_fg = selected ? gui_theme_u32(t->text)
                                : (hovered ? gui_theme_u32(t->text)
                                           : gui_theme_u32(t->text_dim));
    const float iconsz = 15.0f * s;
    const float pad = 12.0f * s;
    gui_icon(icon, x0 + pad, y0 + (h - iconsz) * 0.5f, iconsz, icon_fg);

    float tw = 0, th = 0;
    guix_calc_text_px(label, 13.0f, false, &tw, &th);
    guix_draw_text_px(x0 + pad + iconsz + 10.0f * s, y0 + (h - th) * 0.5f,
                      text_fg, label, 13.0f, false);

    if (badge != NULL && badge[0] != '\0') {
        float bw = gui_count_badge_width(badge);
        gui_count_badge(badge, t->accent, selected, x0 + availw - pad - bw,
                        y0 + h * 0.5f);
    }
    if (pressed) {
        app->nav = nav;
    }
    return pressed;
}

static void build_sidebar(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    /* Brand block: the mark inside a rounded accent badge, then the wordmark
     * over a tracked uppercase version line. */
    float bx = 0, by = 0;
    guix_cursor_screen(&bx, &by);
    const float badge = 34.0f * s;
    const float bx0 = bx + 4.0f * s, by0 = by + 6.0f * s;
    if (t->dark) {
        guix_draw_glow_rect(bx0, by0, bx0 + badge, by0 + badge,
                            gui_theme_u32a(t->accent, 0.28f), 10.0f * s,
                            9.0f * s);
    }
    guix_draw_rect_filled(bx0, by0, bx0 + badge, by0 + badge,
                          gui_theme_u32a(t->accent, 0.10f), 10.0f * s);
    guix_draw_rect(bx0, by0, bx0 + badge, by0 + badge,
                   gui_theme_u32a(t->accent, 0.25f), 10.0f * s, 1.0f);
    guix_draw_chain_mark(bx0 + badge * 0.5f, by0 + badge * 0.5f, 0.60f * s,
                         gui_theme_u32(t->accent),
                         gui_theme_u32a(t->accent, 0.55f), 0.0f);

    const float tx = bx0 + badge + 10.0f * s;
    guix_draw_text_px(tx, by0 + 2.0f * s, gui_theme_u32(t->text), "ProxiMight",
                      15.0f, false);
    {
        /* "V2.0.0 · PROXIFIER" — the design's small tracked caps line. */
        char sub[48];
        snprintf(sub, sizeof(sub), "V%s \xC2\xB7 PROXIFIER", PMX_VERSION_STRING);
        guix_draw_text_tracked(tx, by0 + 20.0f * s,
                               gui_theme_u32(t->text_faint), sub, 9.5f, 1.2f);
    }
    igDummy(v2(0, 50.0f * s));
    gui_vspace(4.0f * s);

    /* Live counts, so the nav carries the same information density as the
     * reference. Empty string = no badge for that row. */
    pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_engine_status nav_es;
    pmx_engine_get_status(app->engine, &nav_es);
    char badges[GUI_NAV__COUNT][16];
    for (int i = 0; i < GUI_NAV__COUNT; i++) {
        badges[i][0] = '\0';
    }
    if (pf != NULL) {
        if (pf->proxy_count > 0)
            snprintf(badges[GUI_NAV_PROXIES], 16, "%zu", pf->proxy_count);
        if (pf->rule_count > 0)
            snprintf(badges[GUI_NAV_RULES], 16, "%zu", pf->rule_count);
        if (pf->chain_count > 0)
            snprintf(badges[GUI_NAV_CHAINS], 16, "%zu", pf->chain_count);
        if (pf->vpn_count > 0)
            snprintf(badges[GUI_NAV_VPN], 16, "%zu", pf->vpn_count);
    }
    if (nav_es.flows_total > 0) {
        snprintf(badges[GUI_NAV_CONNECTIONS], 16, "%llu",
                 (unsigned long long)nav_es.flows_total);
    }

    for (int i = 0; i < GUI_NAV__COUNT; i++) {
        nav_item(app, kNavIcons[i], kNavLabels[i], i, badges[i]);
        gui_vspace(1.0f * s);
    }

    /* Push the control block to the bottom. The reservation must cover the
     * separator, the button and the pill row, plus the ItemSpacing imgui adds
     * after each — undershooting clips the pills behind a scrollbar. */
    float availw = 0, availh = 0;
    guix_content_avail(&availw, &availh);
    float bottom_h = 116.0f * s;
    if (availh > bottom_h) {
        igDummy(v2(0, availh - bottom_h));
    }

    guix_cursor_screen(&bx, &by);
    guix_draw_line(bx, by, bx + availw, by, gui_theme_u32(t->border), 1.0f);
    gui_vspace(8.0f * s);

    bool running = pmx_engine_is_running(app->engine);
    if (running) {
        if (gui_button("##stopbtn", GUI_ICON_STOP, true, "Stop proxifying",
                       GUI_BTN_SECONDARY, availw)) {
            pmx_engine_stop(app->engine);
            gui_app_status(app, "Stopped.");
        }
    } else {
        if (gui_button("##startbtn", GUI_ICON_PLAY, true, "Start proxifying",
                       GUI_BTN_PRIMARY, availw)) {
            pmx_status st = pmx_engine_start(app->engine);
            gui_app_status(app, st == PMX_OK ? "Proxifying started."
                                             : "Failed to start.");
        }
    }

    /* Two pills sharing one row, as in the reference. Drawn directly rather
     * than through gui_status_pill so each can be given an exact half-width. */
    pmx_engine_status es;
    pmx_engine_get_status(app->engine, &es);
    {
        const float *lc = t->text_faint;
        switch (es.lockdown_state) {
        case PMX_LD_ARMED_HEALTHY: lc = t->ok; break;
        case PMX_LD_TRIPPED_BLOCKING: lc = t->danger; break;
        case PMX_LD_FAILING_OVER: lc = t->warn; break;
        case PMX_LD_FAILED_OPEN: lc = t->warn; break;
        default: lc = t->text_faint; break;
        }
        const float gap = 6.0f * s;
        const float pw = (availw - gap) * 0.5f;
        const float ph = 22.0f * s;
        float px0 = 0, py0 = 0;
        guix_cursor_screen(&px0, &py0);

        gui_fixed_pill(px0, py0, pw, ph,
                       running ? "Engine running" : "Engine idle",
                       running ? t->ok : t->text_faint, running);
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "Lockdown: %s",
                 pmx_lockdown_state_str(es.lockdown_state));
        gui_fixed_pill(px0 + pw + gap, py0, pw, ph, lbl, lc, false);
        igDummy(v2(availw, ph));
    }
}

/* ---- top bar ----------------------------------------------------------- */

static void build_topbar(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    /* The row's full width, measured before anything is on this line. Used for
     * the separator underneath — NOT for right-aligning the button (see below). */
    float availw = 0, availh = 0;
    guix_content_avail(&availw, &availh);

    /* Title over a dim status line, as in the reference. Both are drawn
     * directly so the two sit 3px apart rather than a whole text line. */
    float hx = 0, hy = 0;
    guix_cursor_screen(&hx, &hy);
    guix_draw_text_px(hx, hy, gui_theme_u32(t->text), kNavLabels[app->nav],
                      16.0f, false);
    {
        pmx_engine_status es;
        pmx_engine_get_status(app->engine, &es);
        pmx_profile *pf = pmx_engine_profile(app->engine);
        char sub[192];
        if (es.running) {
            snprintf(sub, sizeof(sub),
                     "%llu flows \xC2\xB7 %llu proxied \xC2\xB7 profile \"%s\"",
                     (unsigned long long)es.flows_total,
                     (unsigned long long)es.flows_proxied,
                     pf ? pf->label : "");
        } else {
            snprintf(sub, sizeof(sub), "Engine stopped \xC2\xB7 profile \"%s\"",
                     pf ? pf->label : "");
        }
        guix_draw_text_px(hx, hy + 19.0f * s, gui_theme_u32(t->text_faint), sub,
                          11.5f, false);
    }
    igDummy(v2(1, 34.0f * s));

    /* Right-aligned actions.
     *
     * guix_content_avail() is measured from the CURRENT cursor, so it has to be
     * re-read after igSameLine() has put the cursor back beside the heading.
     * This used to pad by the pre-heading width, which overshot the right edge by
     * exactly the heading's own width and pushed "Save profile" off screen — the
     * wider the panel name, the more of the button disappeared. The width also
     * has to come from gui_button_width() rather than a guessed constant,
     * because the button sizes itself to its label and font. */
    const float gap = 8.0f * s;
    igSameLine(0, gap);
    float restw = 0, resth = 0;
    guix_content_avail(&restw, &resth);
    const float btnw = gui_button_width("Save profile", true, 0.0f);
    /* A throughput chip mirroring the reference's, to the left of the button. */
    const float chipw = 132.0f * s;
    const float pad = restw - btnw - chipw - gap;
    if (pad > 0.0f) {
        igDummy(v2(pad, 1));
        igSameLine(0, 0);
    }
    {
        pmx_engine_status es;
        pmx_engine_get_status(app->engine, &es);
        float cx0 = 0, cy0 = 0;
        guix_cursor_screen(&cx0, &cy0);
        const float chiph = 30.0f * s;
        guix_draw_rect_filled(cx0, cy0, cx0 + chipw, cy0 + chiph,
                              gui_theme_u32a(t->surface2, t->dark ? 0.03f : 0.04f),
                              8.0f * s);
        guix_draw_rect(cx0, cy0, cx0 + chipw, cy0 + chiph,
                       gui_theme_u32(t->border), 8.0f * s, 1.0f);
        gui_icon(GUI_ICON_SWAP, cx0 + 8.0f * s, cy0 + (chiph - 13.0f * s) * 0.5f,
                 13.0f * s, gui_theme_u32(t->accent));
        char nums[64];
        snprintf(nums, sizeof(nums), "%llu",
                 (unsigned long long)es.flows_proxied);
        float nw = 0, nh = 0;
        guix_calc_text_px(nums, 11.5f, true, &nw, &nh);
        float tx = cx0 + 26.0f * s;
        guix_draw_text_px(tx, cy0 + (chiph - nh) * 0.5f,
                          gui_theme_u32(t->text_dim), nums, 11.5f, true);
        tx += nw + 4.0f * s;
        guix_draw_text_px(tx, cy0 + (chiph - nh) * 0.5f,
                          gui_theme_u32(t->text_mute), "proxied", 11.0f, false);
        igDummy(v2(chipw, chiph));
        igSameLine(0, gap);
    }
    if (gui_secondary_button("Save profile", GUI_ICON_CHECK)) {
        gui_app_save(app);
    }

    if (app->status_msg[0] != '\0' && pmx_now_ms() < app->status_msg_until) {
        igPushStyleColor_Vec4(ImGuiCol_Text,
                              v4(t->text_dim[0], t->text_dim[1], t->text_dim[2], 1));
        igTextUnformatted(app->status_msg, NULL);
        igPopStyleColor(1);
    } else {
        gui_vspace(igGetTextLineHeight());
    }

    float lx = 0, ly = 0;
    guix_cursor_screen(&lx, &ly);
    guix_draw_line(lx, ly, lx + availw, ly, gui_theme_u32(t->border), 1.0f);
    gui_vspace(10.0f * s);
}

/* ---- delete confirmation ---------------------------------------------- */

static void render_confirm(gui_app *app) {
    if (app->confirm_open) {
        igOpenPopup_Str("##confirmdel", 0);
        app->confirm_open = false;
    }
    ImGuiViewport *vp = igGetMainViewport();
    igSetNextWindowPos(v2(vp->Pos.x + vp->Size.x * 0.5f,
                          vp->Pos.y + vp->Size.y * 0.5f),
                       ImGuiCond_Always, v2(0.5f, 0.5f));
    if (igBeginPopupModal("##confirmdel", NULL,
                          ImGuiWindowFlags_AlwaysAutoResize |
                              ImGuiWindowFlags_NoTitleBar)) {
        gui_section_header(GUI_ICON_TRASH, "Delete?", NULL);
        gui_vspace(4.0f);
        char msg[256];
        const char *kind = app->confirm_kind == 0   ? "proxy"
                           : app->confirm_kind == 1 ? "rule"
                           : app->confirm_kind == 3 ? "VPN tunnel"
                                                    : "chain";
        snprintf(msg, sizeof(msg), "Remove the %s \"%s\"? This cannot be undone.",
                 kind, app->confirm_label);
        igTextWrapped("%s", msg);
        gui_vspace(10.0f);

        if (gui_secondary_button("Cancel", GUI_ICON_CROSS)) {
            igCloseCurrentPopup();
        }
        igSameLine(0, 8.0f);
        if (gui_danger_button("Delete", GUI_ICON_TRASH)) {
            pmx_profile *pf = pmx_engine_profile(app->engine);
            if (app->confirm_kind == 0) {
                pmx_profile_remove_proxy(pf, app->confirm_id);
            } else if (app->confirm_kind == 1) {
                pmx_profile_remove_rule(pf, app->confirm_id);
            } else if (app->confirm_kind == 3) {
                pmx_profile_remove_vpn(pf, app->confirm_id);
            } else {
                pmx_profile_remove_chain(pf, app->confirm_id);
            }
            gui_app_status(app, "Deleted.");
            igCloseCurrentPopup();
        }
        igEndPopup();
    }
}

/* ---- frame ------------------------------------------------------------- */

/* One flow-rate sample per second per series feeds the dashboard sparklines. */
static void sample_flow_history(gui_app *app) {
    uint64_t now = pmx_now_ms();
    if (app->hist_next_ms != 0 && now < app->hist_next_ms) {
        return;
    }
    app->hist_next_ms = now + 1000;

    pmx_engine_status es;
    pmx_engine_get_status(app->engine, &es);
    uint64_t cur[4] = {es.flows_total, es.flows_proxied, es.flows_direct,
                       es.flows_blocked};
    if (!app->hist_primed) {
        memcpy(app->hist_prev, cur, sizeof(cur));
        app->hist_primed = true;
        return;
    }
    float *series[4] = {app->hist_total, app->hist_proxied, app->hist_direct,
                        app->hist_blocked};
    if (app->hist_len == GUI_HIST_CAP) {
        for (int i = 0; i < 4; i++) {
            memmove(series[i], series[i] + 1,
                    (GUI_HIST_CAP - 1) * sizeof(float));
        }
        app->hist_len--;
    }
    for (int i = 0; i < 4; i++) {
        /* Counters only grow; Clear/restart still shouldn't produce a
         * negative-rate spike, so clamp instead of trusting the delta. */
        uint64_t d = cur[i] >= app->hist_prev[i] ? cur[i] - app->hist_prev[i] : 0;
        series[i][app->hist_len] = (float)d;
        app->hist_prev[i] = cur[i];
    }
    app->hist_len++;
}

/* Global keyboard shortcuts. Ctrl+S always saves; the rest stay quiet while a
 * text field is being typed into. */
static void handle_shortcuts(gui_app *app) {
    ImGuiIO *io = igGetIO_Nil();
    if (io == NULL || !io->KeyCtrl) {
        return;
    }
    if (igIsKeyPressed_Bool(ImGuiKey_S, false)) {
        gui_app_save(app);
    }
    if (io->WantTextInput) {
        return;
    }
    for (int i = 0; i < GUI_NAV__COUNT && i < 9; i++) {
        if (igIsKeyPressed_Bool((ImGuiKey)(ImGuiKey_1 + i), false)) {
            app->nav = i;
        }
    }
    if (igIsKeyPressed_Bool(ImGuiKey_P, false)) {
        if (pmx_engine_is_running(app->engine)) {
            pmx_engine_stop(app->engine);
            gui_app_status(app, "Stopped. (Ctrl+P)");
        } else {
            pmx_status st = pmx_engine_start(app->engine);
            gui_app_status(app, st == PMX_OK ? "Proxifying started. (Ctrl+P)"
                                             : "Failed to start.");
        }
    }
    if (igIsKeyPressed_Bool(ImGuiKey_Q, false)) {
        guix_request_close();
    }
}

void gui_app_frame(gui_app *app) {
    if (app == NULL) {
        return;
    }
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    /* Drain interactive checker results into the cache every frame. */
    pmx_checker *chk = pmx_engine_checker(app->engine);
    pmx_check_result cr;
    while (pmx_checker_poll(chk, &cr)) {
        gui_app_store_check(app, &cr);
    }

    sample_flow_history(app);
    handle_shortcuts(app);

    /* Collect a finished path scan. */
    if (app->mtr_job != NULL && !app->mtr_have_result) {
        if (pmx_mtr_done(app->mtr_job, &app->mtr_result)) {
            app->mtr_have_result = true;
        }
    }

    ImGuiViewport *vp = igGetMainViewport();
    igSetNextWindowPos(vp->Pos, ImGuiCond_Always, v2(0, 0));
    igSetNextWindowSize(vp->Size, ImGuiCond_Always);

    igPushStyleVar_Float(ImGuiStyleVar_WindowRounding, 0.0f);
    igPushStyleVar_Float(ImGuiStyleVar_WindowBorderSize, 0.0f);
    igPushStyleVar_Vec2(ImGuiStyleVar_WindowPadding, v2(0, 0));
    ImGuiWindowFlags rootflags =
        ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
        ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
        ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus |
        ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;
    igBegin("##root", NULL, rootflags);
    igPopStyleVar(3);

    /* The background gradient everything glassy sits on. The reference has
     * THREE stops (0%, 42%, 100%), so it is drawn as two bands meeting at the
     * middle stop rather than one linear fade. */
    {
        const float gx0 = vp->Pos.x, gx1 = vp->Pos.x + vp->Size.x;
        const float gy0 = vp->Pos.y, gy1 = vp->Pos.y + vp->Size.y;
        const float mid = gy0 + (gy1 - gy0) * 0.42f;
        guix_draw_rect_gradient_v(gx0, gy0, gx1, mid, gui_theme_u32(t->bg_top),
                                  gui_theme_u32(t->bg_mid));
        guix_draw_rect_gradient_v(gx0, mid, gx1, gy1, gui_theme_u32(t->bg_mid),
                                  gui_theme_u32(t->bg));
    }

    /* Sidebar — a faint wash over the gradient in dark, solid in light. */
    float sw = 236.0f * s;
    igPushStyleColor_Vec4(ImGuiCol_ChildBg,
                          t->dark ? v4(1, 1, 1, 0.015f)
                                  : v4(t->surface[0], t->surface[1],
                                       t->surface[2], 1));
    igBeginChild_Str("##sidebar", v2(sw, 0), ImGuiChildFlags_AlwaysUseWindowPadding,
                     0);
    build_sidebar(app);
    igEndChild();
    igPopStyleColor(1);

    /* Right-edge divider of the sidebar. */
    {
        float wx = 0, wy = 0, ww = 0, wh = 0;
        guix_window_pos(&wx, &wy);
        guix_window_size(&ww, &wh);
        guix_draw_line(wx + sw, wy, wx + sw, wy + wh, gui_theme_u32(t->border),
                       1.0f);
    }

    igSameLine(0, 0);

    igBeginChild_Str("##content", v2(0, 0), ImGuiChildFlags_AlwaysUseWindowPadding,
                     0);
    build_topbar(app);
    switch (app->nav) {
    case GUI_NAV_DASHBOARD:   panel_dashboard(app); break;
    case GUI_NAV_PROXIES:     panel_proxies(app); break;
    case GUI_NAV_RULES:       panel_rules(app); break;
    case GUI_NAV_CHAINS:      panel_chains(app); break;
    case GUI_NAV_VPN:         panel_vpn(app); break;
    case GUI_NAV_CONNECTIONS: panel_connections(app); break;
    case GUI_NAV_CHECKER:     panel_checker(app); break;
    case GUI_NAV_LOCKDOWN:    panel_lockdown(app); break;
    case GUI_NAV_SETTINGS:    panel_settings(app); break;
    default: break;
    }
    igEndChild();

    render_confirm(app);

    igEnd();

    if (app->show_demo) {
        igShowDemoWindow(&app->show_demo);
    }
}

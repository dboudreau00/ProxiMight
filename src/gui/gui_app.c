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

gui_app *gui_app_create(pmx_engine *engine, const char *data_dir) {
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

    app->job.app = app->vpn_job.app = app;
    app->job.mutex = pmx_mutex_create();
    app->vpn_job.mutex = pmx_mutex_create();
    app->probe = pmx_backend_platform_probe;
    app->make_platform = pmx_backend_platform_create;
    app->elevate = guix_restart_elevated;
    if (app->log_mutex == NULL || app->job.mutex == NULL || app->vpn_job.mutex == NULL) {
        pmx_mutex_destroy(app->log_mutex);
        pmx_mutex_destroy(app->job.mutex);
        pmx_mutex_destroy(app->vpn_job.mutex);
        free(app);
        return NULL;
    }

    snprintf(app->profile_path, sizeof(app->profile_path), "%s%cprofile.pmxprofile",
             data_dir,
#if defined(_WIN32)
             '\\'
#else
             '/'
#endif
    );

    pmx_log_set_sink(log_sink, app);

    /* Load a saved profile if present; otherwise keep the seeded defaults. */
    pmx_status load_st = pmx_engine_load_profile(engine, app->profile_path);
    if (load_st == PMX_OK) {
        PMX_LOGI("Loaded working profile from %s", app->profile_path);
    } else if (load_st == PMX_ERR_NOT_FOUND) {
        PMX_LOGI("No saved profile; using seeded defaults.");
    } else {
        /* The file exists but could not be read (sealed for another user or PC,
         * or corrupt). The engine refuses to save, so it is never overwritten. */
        PMX_LOGE("The profile at %s could not be read (%s). Working with an "
                 "example profile; the file will not be overwritten.",
                 app->profile_path, pmx_status_str(load_st));
        app->profile_locked = true;
    }
    gui_edit_init(app);
    gui_app_pump(app);

    pmx_profile *pf = pmx_engine_profile(engine);
    if (pf->proxy_count > 0) app->sel_proxy = pf->proxies[0].id;
    if (pf->rule_count > 0) app->sel_rule = pf->rules[0].id;
    if (pf->chain_count > 0) app->sel_chain = pf->chains[0].id;
    if (pf->vpn_count > 0) app->sel_vpn = pf->vpns[0].id;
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
    gui_edit_free(app);
    free(app->draft_paths);
    pmx_mutex_destroy(app->job.mutex);
    pmx_mutex_destroy(app->vpn_job.mutex);
    pmx_mutex_destroy(app->log_mutex);
    free(app);
}

void gui_app_apply_theme(gui_app *app) {
    if (app == NULL) {
        return;
    }
    gui_theme_apply(&app->theme);
    gui_widgets_use_theme(&app->theme);
    app->theme_scale = guix_dpi_scale();

    /* The OS draws its own title bar, so it has to be told about the theme too.
     * Tint it to the app background so caption and window read as one surface. */
    const gui_theme *t = &app->theme;
    guix_set_titlebar_theme(t->dark, gui_theme_u32(t->bg), gui_theme_u32(t->text),
                            gui_theme_u32(t->border));
}

void gui_app_set_dark(gui_app *app, bool dark) {
    app->dark = dark;
    if (dark) gui_theme_dark(&app->theme);
    else gui_theme_light(&app->theme);
    gui_app_apply_theme(app);
}

void gui_app_bg(gui_app *app, float *r, float *g, float *b) {
    if (app == NULL) {
        return;
    }
    if (r) *r = app->theme.bg[0];
    if (g) *g = app->theme.bg[1];
    if (b) *b = app->theme.bg[2];
}

static void set_status(gui_app *app, const char *msg, bool bad, int ms) {
    gui_copy(app->status_msg, msg ? msg : "", sizeof(app->status_msg));
    app->status_msg_until = pmx_now_ms() + (uint64_t)ms;
    app->status_bad = bad;
    app->status_undo = false;
}
void gui_app_status(gui_app *app, const char *msg) {
    set_status(app, msg, false, 5000);
}
void gui_app_error(gui_app *app, const char *msg) {
    set_status(app, msg, true, 12000);
}

void gui_flow_counters(const pmx_engine_status *es, uint64_t out[GUI_FLOWS]) {
    out[0] = es->flows_total;
    out[1] = es->flows_proxied;
    out[2] = es->flows_direct;
    out[3] = es->flows_blocked;
    out[4] = es->flows_tunneled;
    out[5] = es->flows_failed;
    out[6] = es->flows_leaked;
    out[7] = es->flows_stopped;
}

static void take_check(gui_app *app, const pmx_check_result *r);

void gui_app_pump(gui_app *app) {
    gui_job_poll(app);
    pmx_check_result cr;
    while (pmx_checker_poll(pmx_engine_checker(app->engine), &cr)) {
        take_check(app, &cr);
    }
    gui_review_poll(app);
    if (gui_busy(app)) return; /* the engine belongs to the worker right now */
    pmx_engine_pump(app->engine);
    pmx_engine_get_status(app->engine, &app->es);
    /* Nobody looks at a hidden window, and from now on no rule is applied. */
    if (app->es.backend_lost && !app->lost_seen) app->want_window = true;
    app->lost_seen = app->es.backend_lost;
    if (app->vpn_next != GUI_JOB_NONE) gui_vpn_request(app, app->vpn_next, app->vpn_next_id);
    pmx_lockdown *ld = pmx_engine_lockdown(app->engine);
    pmx_strlcpy(app->ld_firewall, pmx_lockdown_firewall_name(ld),
                sizeof(app->ld_firewall));
    app->ld_failures = pmx_lockdown_consecutive_failures(ld);
    app->ld_successes = pmx_lockdown_consecutive_successes(ld);
    app->ld_backup = pmx_lockdown_backup_available(ld);

    uint64_t now[GUI_FLOWS];
    gui_flow_counters(&app->es, now);
    for (int i = 0; i < GUI_FLOWS; i++) {
        if (now[i] < app->flow_base[i]) app->flow_base[i] = 0; /* engine reset */
        app->flows[i] = now[i] - app->flow_base[i];
    }
}

/* ---- check cache ------------------------------------------------------- */

/* Everything about a proxy that a test depends on. */
static uint32_t proxy_print(const pmx_proxy *p) {
    if (p == NULL) return 0;
    char head[64];
    snprintf(head, sizeof(head), "%d/%u/%d/", (int)p->type, (unsigned)p->port, p->use_auth);
    const char *parts[] = {head, p->host, "/", p->use_auth ? p->username : "", "/",
                           p->use_auth ? p->password : ""};
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < PMX_ARRAY_LEN(parts); i++)
        for (const unsigned char *c = (const unsigned char *)parts[i]; *c; ++c)
            h = (h ^ *c) * 16777619u;
    return h ? h : 1;
}

/* And the address it was asked to reach, because the result names it. */
static uint32_t asked_print(gui_app *app, const pmx_proxy *p) {
    if (p == NULL) return 0;
    const pmx_check_opts *opts = &pmx_engine_profile(app->engine)->settings.check;
    uint32_t h = (proxy_print(p) ^ opts->probe_port) * 16777619u;
    for (const unsigned char *c = (const unsigned char *)opts->probe_host; *c; ++c)
        h = (h ^ *c) * 16777619u;
    return h ? h : 1;
}

static uint32_t print_of(gui_app *app, pmx_id id) {
    return asked_print(app, pmx_profile_find_proxy(pmx_engine_profile(app->engine), id));
}

static void keep_checks(gui_app *app, size_t i, size_t *n) {
    app->checks[*n] = app->checks[i];
    app->check_prints[*n] = app->check_prints[i];
    ++*n;
}

void gui_app_drop_stale_checks(gui_app *app) {
    size_t n = 0;
    for (size_t i = 0; i < app->check_count; i++)
        if (app->check_prints[i] == print_of(app, app->checks[i].proxy_id))
            keep_checks(app, i, &n);
    app->check_count = n;
}

void gui_app_forget_check(gui_app *app, pmx_id proxy_id) {
    size_t n = 0;
    for (size_t i = 0; i < app->check_count; i++)
        if (app->checks[i].proxy_id != proxy_id) keep_checks(app, i, &n);
    app->check_count = n;
}

static void note_asked(gui_app *app, const pmx_proxy *p, int hop) {
    if (app->asked_count == PMX_ARRAY_LEN(app->asked)) {
        app->asked_count--;
        memmove(app->asked, app->asked + 1, app->asked_count * sizeof(app->asked[0]));
    }
    app->asked[app->asked_count++] = (gui_asked){p->id, hop, asked_print(app, p)};
}

/* The checker answers in the order it was asked, so the first question that fits is
 * the one this answers. If the proxy was edited in between, it answers nothing. */
static void take_check(gui_app *app, const pmx_check_result *r) {
    for (size_t i = 0; i < app->asked_count; i++) {
        if (app->asked[i].id != r->proxy_id || app->asked[i].hop != r->hop_index) continue;
        const uint32_t print = app->asked[i].print;
        app->asked_count--;
        memmove(app->asked + i, app->asked + i + 1,
                (app->asked_count - i) * sizeof(app->asked[0]));
        if (print == print_of(app, r->proxy_id)) gui_app_store_check(app, r);
        return;
    }
}

bool gui_app_ask(gui_app *app, const pmx_proxy *p) {
    if (pmx_checker_submit(pmx_engine_checker(app->engine), p) != PMX_OK) return false;
    note_asked(app, p, -1);
    return true;
}

bool gui_app_test_proxy(gui_app *app, const pmx_proxy *p) {
    pmx_checker_set_opts(pmx_engine_checker(app->engine),
                         &pmx_engine_profile(app->engine)->settings.check);
    return gui_app_ask(app, p);
}

bool gui_app_test_chain(gui_app *app, const pmx_chain *c) {
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_checker *chk = pmx_engine_checker(app->engine);
    pmx_checker_set_opts(chk, &pf->settings.check);
    if (pmx_checker_submit_chain(chk, c, pf->proxies, pf->proxy_count) != PMX_OK) return false;
    for (size_t h = 0; h < c->hop_count; h++) {
        const pmx_proxy *p = pmx_profile_find_proxy_c(pf, c->hops[h]);
        if (p != NULL) note_asked(app, p, (int)h);
    }
    return true;
}

void gui_app_store_check(gui_app *app, const pmx_check_result *r) {
    for (size_t i = 0; i < app->check_count; i++) {
        if (app->checks[i].proxy_id == r->proxy_id &&
            app->checks[i].hop_index == r->hop_index) {
            app->checks[i] = *r;
            app->check_prints[i] = print_of(app, r->proxy_id);
            return;
        }
    }
    if (app->check_count < PMX_ARRAY_LEN(app->checks)) {
        app->check_prints[app->check_count] = print_of(app, r->proxy_id);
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

const float *gui_check_color(const gui_theme *t, const pmx_check_result *r) {
    if (r == NULL) return t->text_faint;
    return r->status == PMX_OK ? t->ok : gui_answers_but(r->status) ? t->warn : t->danger;
}

bool gui_answers_but(pmx_status st) {
    return st != PMX_OK && pmx_check_usable(st, false);
}

const char *gui_proxy_fault(const gui_app *app, pmx_status st, char *buf, size_t cap) {
    const pmx_check_opts *opts = &pmx_engine_profile(app->engine)->settings.check;
    char target[64];
    gui_copy(target, opts->probe_host, sizeof(target));
    const char *text = "does not answer";
    switch (st) {
    case PMX_ERR_TARGET:
        snprintf(buf, cap, "cannot reach %s:%u", target, (unsigned)opts->probe_port);
        return buf;
    case PMX_ERR_PROXY_FORBIDS:
        snprintf(buf, cap, "does not allow %s:%u", target, (unsigned)opts->probe_port);
        return buf;
    case PMX_ERR_PROXY_REFUSED:
        snprintf(buf, cap, "refuses connections to %s:%u", target, (unsigned)opts->probe_port);
        return buf;
    case PMX_ERR_NET:
    case PMX_ERR_TIMEOUT:
    case PMX_ERR_CONN_REFUSED:    break;
    case PMX_ERR_DNS:             text = "has a name that cannot be looked up"; break;
    case PMX_ERR_PROXY_HANDSHAKE: text = "does not answer like a proxy"; break;
    case PMX_ERR_PROXY_AUTH:      text = "refused the login"; break;
    case PMX_ERR_TLS:             text = "makes no secure connection"; break;
    case PMX_ERR_CERT_UNTRUSTED:  text = "has a certificate that is not trusted"; break;
    case PMX_ERR_CERT_NAME:       text = "has a certificate for another name"; break;
    case PMX_ERR_CERT_EXPIRED:    text = "has a certificate that is out of date"; break;
    default:
        snprintf(buf, cap, "could not be checked (%s)", pmx_status_str(st));
        return buf;
    }
    pmx_strlcpy(buf, text, cap);
    return buf;
}

const char *gui_check_text(const gui_app *app, const pmx_check_result *r, char *buf, size_t cap) {
    char fault[PMX_MAX_MSG];
    if (r->status == PMX_OK) {
        if (r->latency_ms >= 0) snprintf(buf, cap, "Answers, %d ms", r->latency_ms);
        else pmx_strlcpy(buf, "Answers", cap);
        return buf;
    }
    gui_proxy_fault(app, r->status, fault, sizeof(fault));
    if (gui_answers_but(r->status)) {
        snprintf(buf, cap, "Answers, but %s", fault);
        return buf;
    }
    pmx_strlcpy(buf, fault, cap);
    if (buf[0] >= 'a' && buf[0] <= 'z') buf[0] = (char)(buf[0] - 'a' + 'A');
    return buf;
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
        gui_app_error(app, "Could not start the path scan.");
        return;
    }
    app->nav = GUI_NAV_CHECKER;
}

void gui_event_clock(uint64_t ts_ms, char *buf, size_t n) {
    /* When the program's own clock was at zero. Kept, or rounding would move a row back
     * and forth by a second; taken anew only when the PC's clock was set. */
    static int64_t zero_ms;
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) == TIME_UTC) {
        int64_t z = (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000 - (int64_t)pmx_now_ms();
        if (z - zero_ms > 1500 || zero_ms - z > 1500) zero_ms = z;
    }
    time_t wall = (time_t)((zero_ms + (int64_t)ts_ms) / 1000);
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
#if defined(_WIN32)
    localtime_s(&tmv, &wall);
#else
    localtime_r(&wall, &tmv);
#endif
    strftime(buf, n, "%H:%M:%S", &tmv);
}

void gui_app_request_delete(gui_app *app, gui_act act, pmx_id id,
                            const char *label) {
    app->confirm_open = true;
    app->confirm_act = act;
    app->confirm_id = id;
    gui_copy(app->confirm_label, label ? label : "", sizeof(app->confirm_label));
}

/* ---- sidebar ----------------------------------------------------------- */

static void nav_item(gui_app *app, int nav, size_t count, bool compact, float h) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    igPushID_Int(nav);
    if (igInvisibleButton("##nav", v2(w, h), ImGuiButtonFlags_EnableNav))
        app->nav = nav;
    const bool hover = igIsItemHovered(0);
    const bool active = app->nav == nav;
    if (hover) {
        igSetMouseCursor(ImGuiMouseCursor_Hand);
        /* Beside a label it would say nothing new and cover the next entries. */
        if (compact) igSetItemTooltip("%s   Ctrl+%d", kNavLabels[nav], nav + 1);
    }
    if (active || hover)
        guix_draw_rect_filled(x, y, x + w, y + h,
                              active ? gui_theme_u32a(t->accent, 0.15f)
                                     : gui_theme_u32(t->surface2), 7 * s);
    const float *fg = active ? t->accent : hover ? t->text : t->text_dim;
    gui_icon(kNavIcons[nav], x + (compact ? w / 2 - 10 * s : 12 * s),
             y + h / 2 - 10 * s, 20 * s, gui_theme_u32(fg));
    if (!compact) {
        guix_draw_text_px(x + 44 * s, y + h / 2 - 9 * s,
                          gui_theme_u32(fg), kNavLabels[nav], 18, GUIX_BODY);
        if (count) {
            char badge[16];
            snprintf(badge, sizeof(badge), "%zu", count);
            gui_count_badge(badge, t->accent, active,
                            x + w - 10 * s - gui_count_badge_width(badge), y + h / 2);
        }
    }
    igPopID();
}

static void build_sidebar(gui_app *app, bool compact) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float x, y, w, h;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, &h);
    const bool short_view = h < 690 * s;
    const float row = (h < 520 * s ? 29 : short_view ? 33 : 40) * s;
    const float cx = x + (compact ? w / 2 : 25 * s);
    const float cy = y + 22 * s;
    guix_draw_chain_mark(cx, cy, 1.32f * s, gui_theme_u32(t->accent),
                         gui_theme_u32(t->ok), 0);
    if (!compact) {
        guix_draw_text_sized(x + 52 * s, cy - 13 * s, gui_theme_u32(t->text),
                             "ProxiMight", 25 * s);
        guix_draw_text_px(x + 157 * s, cy - 6 * s, gui_theme_u32(t->text_faint),
                          "v" PMX_VERSION_STRING, 14, GUIX_BODY);
    }
    igPushStyleVar_Vec2(ImGuiStyleVar_ItemSpacing, v2(0, 3 * s));
    igDummy(v2(1, (short_view ? 42 : 59) * s));

    /* Group by task, keeping saved panel IDs and Ctrl+number bindings stable. */
    static const int order[] = {GUI_NAV_DASHBOARD, GUI_NAV_CONNECTIONS,
                                GUI_NAV_PROXIES, GUI_NAV_RULES, GUI_NAV_CHAINS,
                                GUI_NAV_VPN, GUI_NAV_CHECKER, GUI_NAV_LOCKDOWN,
                                GUI_NAV_SETTINGS};
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    size_t counts[GUI_NAV__COUNT] = {0};
    counts[GUI_NAV_PROXIES] = pf->proxy_count;
    counts[GUI_NAV_RULES] = pf->rule_count;
    counts[GUI_NAV_CHAINS] = pf->chain_count;
    counts[GUI_NAV_VPN] = pf->vpn_count;
    for (int i = 0; i < GUI_NAV__COUNT; ++i) {
        const char *group = i == 0 ? "MONITOR" : i == 2 ? "ROUTING"
                            : i == 6 ? "SYSTEM" : NULL;
        if (group) {
            guix_cursor_screen(&x, &y);
            float gap = (i && !short_view ? 17 : 3) * s;
            if (compact) {
                guix_draw_line(x + 6 * s, y + gap, x + w - 6 * s, y + gap,
                               gui_theme_u32(t->border), 1);
                igDummy(v2(1, gap + 5 * s));
            } else {
                guix_draw_text_tracked(x + 14 * s, y + gap,
                                       gui_theme_u32(t->text_faint), group, 13, 1.5f);
                igDummy(v2(1, gap + 20 * s));
            }
        }
        nav_item(app, order[i], counts[order[i]], compact, row);
    }
    guix_content_avail(&w, &h);
    const bool busy = gui_busy(app), running = app->es.running;
    const bool lost = running && app->es.backend_lost;
    const float footer = (compact ? 84 : 119) * s;
    if (h > footer) igDummy(v2(1, h - footer));
    guix_cursor_screen(&x, &y);
    guix_draw_line(x, y, x + w, y, gui_theme_u32(t->border), 1);
    const float *led = busy ? t->warn : lost ? t->danger : running ? t->ok : t->text_faint;
    const char *engine = busy ? gui_busy_text(app) : lost ? "Interception stopped"
                       : running ? "Engine running" : "Engine stopped";
    const float *lc;
    const char *state = gui_lockdown_text(app, &lc);
    if (compact) {
        /* Not even a narrow window hides whether anything is blocked. */
        guix_draw_circle_filled(x + w * 0.5f - 13 * s, y + 21 * s, 4.5f * s,
                                gui_theme_u32(led), 16);
        gui_icon(GUI_ICON_LOCK, x + w * 0.5f - 1 * s, y + 11 * s, 20 * s, gui_theme_u32(lc));
    } else {
        guix_draw_circle_filled(x + 13 * s, y + 24 * s, 4 * s, gui_theme_u32(led), 16);
        guix_draw_text_fit(x + 30 * s, y + 15 * s, gui_theme_u32(lost ? t->danger : t->text),
                           engine, 17, GUIX_BODY, w - 30 * s);
        gui_icon(GUI_ICON_LOCK, x + 4 * s, y + 42 * s, 18 * s, gui_theme_u32(lc));
        guix_draw_text_fit(x + 30 * s, y + 42 * s, gui_theme_u32(lc), state, 17,
                           GUIX_BODY, w - 30 * s);
    }
    igSetCursorScreenPos(v2(x, y + (compact ? 7 : 39) * s));
    if (igInvisibleButton("##lockdown", v2(w, (compact ? 29 : 24) * s), ImGuiButtonFlags_EnableNav))
        app->nav = GUI_NAV_LOCKDOWN;
    if (igIsItemHovered(0)) {
        igSetMouseCursor(ImGuiMouseCursor_Hand);
        if (compact) igSetItemTooltip("%s\n%s", engine, state);
    }
    igSetCursorScreenPos(v2(x, y));
    igDummy(v2(1, (compact ? 40 : 72) * s));
    const char *label = app->real_mode ? (running ? "Stop engine" : "Start engine")
                                       : (running ? "Stop simulation" : "Start simulation");
    if (gui_button("##engine", running ? GUI_ICON_STOP : GUI_ICON_PLAY, true,
                   compact ? "" : label,
                   running ? GUI_BTN_SECONDARY : GUI_BTN_PRIMARY, w)) {
        gui_engine_toggle(app);
    }
    if (igIsItemHovered(0)) igSetItemTooltip("%s   Ctrl+P", label);
    igPopStyleVar(1);
}

/* The line under the title: what happens to traffic now. A click changes it. */
static void mode_line(gui_app *app, float x, float y, float max_w) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const float *color;
    char text[PMX_MAX_MSG + 32];
    gui_mode_text(app, &color, text, sizeof(text));
    float tw;
    guix_calc_text_px(text, 16, GUIX_BODY, &tw, NULL);
    const float w = tw + 42 * s < max_w ? tw + 42 * s : max_w, h = 24 * s;
    igSetCursorScreenPos(v2(x - 6 * s, y));
    if (igInvisibleButton("##mode", v2(w, h), ImGuiButtonFlags_EnableNav))
        app->open_traffic = true;
    const bool hover = igIsItemHovered(0);
    if (hover) {
        igSetMouseCursor(ImGuiMouseCursor_Hand);
        igSetItemTooltip("%s\nChoose simulation or real traffic.", text);
        guix_draw_rect_filled(x - 6 * s, y, x - 6 * s + w, y + h,
                              gui_theme_u32(t->surface2), 6 * s);
    }
    guix_draw_circle_filled(x + 4 * s, y + h / 2, 3.5f * s, gui_theme_u32(color), 16);
    guix_draw_text_fit(x + 16 * s, y + 3 * s, gui_theme_u32(color), text, 16,
                       GUIX_BODY, w - 40 * s);
    const float cx = x + w - 18 * s, cy = y + h / 2;
    const unsigned c = gui_theme_u32(hover ? t->text : t->text_faint);
    guix_draw_line(cx - 3.5f * s, cy - 2 * s, cx, cy + 2 * s, c, 1.5f * s);
    guix_draw_line(cx, cy + 2 * s, cx + 3.5f * s, cy - 2 * s, c, 1.5f * s);
}

static void build_topbar(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    const bool narrow = w < 800 * s;

    const char *browse = narrow ? "Add app" : "Drop .exe or browse";
    const char *save = narrow ? "Save" : "Save profile";
    const float save_w = gui_button_width(save, true, 0);
    const float browse_w = gui_button_width(browse, true, 0);
    const float icons = 62 * s;
    const float buttons = save_w + browse_w + icons + 16 * s;

    const float title_w = w - buttons - 12 * s;
    guix_push_clip(x, y, x + title_w, y + 40 * s, true);
    guix_draw_text_sized(x, y, gui_theme_u32(t->text), kNavLabels[app->nav], 32 * s);
    guix_pop_clip();
    mode_line(app, x, y + 36 * s, w);

    if (!narrow) {
        const char *name = pmx_engine_profile(app->engine)->label;
        if (!*name) name = "Untitled profile";
        float tw, th;
        guix_calc_text_px(name, 17, GUIX_BODY, &tw, NULL);
        guix_calc_text_px("Unsaved changes", 14, GUIX_BODY, &th, NULL);
        const float room = 190 * s;
        if (tw > room) tw = room;
        const float block = app->dirty && th > tw ? th : tw;
        const float end = x + w - buttons - 14 * s, start = end - block;
        const float ny = y + (app->dirty ? 9 : 18) * s;
        gui_icon(GUI_ICON_LIST, start - 26 * s, y + 17 * s, 19 * s,
                 gui_theme_u32(t->text_faint));
        guix_draw_text_fit(start, ny, gui_theme_u32(t->text_dim), name, 17,
                           GUIX_BODY, room);
        if (app->dirty)
            guix_draw_text_px(start, y + 28 * s, gui_theme_u32(t->warn),
                              "Unsaved changes", 14, GUIX_BODY);
        if (igIsMouseHoveringRect(v2(start - 26 * s, y), v2(end, y + 50 * s), true))
            igSetTooltip("Profile: %s", name);
    }

    igSetCursorScreenPos(v2(x + w - buttons, y + 12 * s));
    const bool undo = pmx_history_can_undo(app->history);
    const bool redo = pmx_history_can_redo(app->history);
    char tip[PMX_MAX_MSG];
    igBeginDisabled(!undo);
    snprintf(tip, sizeof(tip), "Undo: %s   Ctrl+Z", pmx_history_undo_label(app->history));
    if (gui_icon_button("##undo", GUI_ICON_UNDO, tip, GUI_BTN_GHOST))
        gui_act_queue(app, GUI_ACT_UNDO, PMX_ID_NONE);
    igEndDisabled();
    igSameLine(0, 0);
    igBeginDisabled(!redo);
    snprintf(tip, sizeof(tip), "Redo: %s   Ctrl+Y", pmx_history_redo_label(app->history));
    if (gui_icon_button("##redo", GUI_ICON_REDO, tip, GUI_BTN_GHOST))
        gui_act_queue(app, GUI_ACT_REDO, PMX_ID_NONE);
    igEndDisabled();

    igSetCursorScreenPos(v2(x + w - save_w - browse_w - 8 * s, y + 10 * s));
    if (gui_primary_button(browse, GUI_ICON_PLUS))
        gui_act_queue(app, GUI_ACT_BROWSE_APP, PMX_ID_NONE);
    igSetItemTooltip("Create a rule for an app. You can also drop .exe files or "
                     "shortcuts anywhere in this window.");
    igSameLine(0, 8 * s);
    float bx, by;
    guix_cursor_screen(&bx, &by);
    if (gui_secondary_button(save, GUI_ICON_CHECK))
        gui_act_queue(app, GUI_ACT_SAVE, PMX_ID_NONE);
    igSetItemTooltip(app->dirty ? "Save the unsaved changes   Ctrl+S"
                                : "Everything is saved   Ctrl+S");
    if (app->dirty)
        guix_draw_circle_filled(bx + save_w - 3 * s, by + 3 * s, 4.5f * s,
                                gui_theme_u32(t->warn), 16);
    igSetCursorScreenPos(v2(x, y + 68 * s));
    igDummy(v2(1, 1));
}

/* Conditions that must stay visible until they are dealt with. */
static void build_banners(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    bool any = false;
    if (app->profile_locked) {
        if (gui_note_button(GUI_ICON_ALERT,
                            "The profile file could not be read, so saving is off. "
                            "What you see is an example.",
                            "Keep the old file and start a new profile", t->danger))
            gui_act_queue(app, GUI_ACT_SET_ASIDE, PMX_ID_NONE);
        any = true;
    }
    if (app->es.running && app->es.backend_lost) {
        /* The backend keeps the PC closed, unless the user chose to fail open. */
        const bool open = pmx_engine_profile(app->engine)->lockdown.mode ==
                          PMX_LOCKDOWN_FAIL_OPEN;
        if (gui_note_button(GUI_ICON_ALERT, app->es.lockdown_blocking
                                ? "Interception stopped by itself. Rules are not applied. "
                                  "Lockdown is still blocking."
                            : open
                                ? "Interception stopped by itself. Rules are not applied, and "
                                  "apps connect directly."
                                : "Interception stopped by itself. Connections may be blocked "
                                  "until you start it again or stop.",
                            "Start again", t->danger))
            gui_engine_start(app);
        any = true;
    }
    if (app->real_mode && !app->es.running && !gui_busy(app) && !gui_real_ready(app) &&
        app->nav != GUI_NAV_SETTINGS) {
        if (gui_note_button(GUI_ICON_ALERT,
                            app->platform == PMX_PLATFORM_NOT_ADMIN
                                ? "Real traffic is off. ProxiMight needs administrator rights to start it."
                            : app->platform == PMX_PLATFORM_UNSUPPORTED
                                ? "Real traffic is not available on this system."
                            : app->platform == PMX_PLATFORM_OTHER_DRIVER
                                ? "Real traffic is off. Another program is running a different WinDivert version."
                                : "Real traffic is off. The WinDivert driver files are missing or not usable.",
                            "Set up", t->warn))
            app->open_traffic = true;
        any = true;
    }
    if (any) gui_vspace(4 * s);
}

/* ---- message at the bottom ----------------------------------------------- */

static void build_toast(gui_app *app) {
    const uint64_t now = pmx_now_ms();
    if (!app->status_msg[0] || now >= app->status_msg_until) return;
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const ImGuiViewport *vp = igGetMainViewport();
    const float max_w = vp->Size.x - 40 * s < 620 * s ? vp->Size.x - 40 * s : 620 * s;
    const float *c = app->status_bad ? t->danger : t->accent;
    igSetNextWindowPos(v2(vp->Pos.x + vp->Size.x * 0.5f, vp->Pos.y + vp->Size.y - 18 * s),
                       ImGuiCond_Always, v2(0.5f, 1.0f));
    igSetNextWindowSizeConstraints(v2(0, 0), v2(max_w, vp->Size.y), NULL, NULL);
    igPushStyleColor_Vec4(ImGuiCol_WindowBg, v4(t->surface[0], t->surface[1], t->surface[2], 1));
    igPushStyleColor_Vec4(ImGuiCol_Border, v4(c[0], c[1], c[2], 0.6f));
    igPushStyleVar_Vec2(ImGuiStyleVar_WindowPadding, v2(14 * s, 9 * s));
    if (igBegin("##toast", NULL,
                ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings |
                ImGuiWindowFlags_NoFocusOnAppearing | ImGuiWindowFlags_AlwaysAutoResize |
                ImGuiWindowFlags_NoScrollbar)) {
        igBringWindowToDisplayFront(igGetCurrentWindow());
        const bool undo = app->status_undo && pmx_history_can_undo(app->history);
        float tw;
        guix_calc_text(app->status_msg, &tw, NULL);
        const float room = max_w - 28 * s - 30 * s - (undo ? 100 * s : 0);
        gui_icon_inline(app->status_bad ? GUI_ICON_ALERT : GUI_ICON_CHECK, 19 * s,
                        gui_theme_u32(c));
        igSameLine(0, 10 * s);
        igPushTextWrapPos(igGetCursorPosX() + (tw < room ? tw + 1 : room));
        igTextUnformatted(app->status_msg, NULL);
        igPopTextWrapPos();
        if (undo) {
            igSameLine(0, 14 * s);
            if (gui_ghost_button("Undo", GUI_ICON_UNDO)) {
                gui_act_queue(app, GUI_ACT_UNDO, PMX_ID_NONE);
                app->status_msg_until = 0;
            }
        }
        /* Stay while it is being read. */
        if (igIsWindowHovered(0) && app->status_msg_until < now + 1500)
            app->status_msg_until = now + 1500;
    }
    igEnd();
    igPopStyleVar(1);
    igPopStyleColor(2);
}

/* ---- delete confirmation ------------------------------------------------- */

void gui_dialog_next(float width) {
    const float s = guix_dpi_scale();
    const ImGuiViewport *vp = igGetMainViewport();
    const float w = width * s < vp->Size.x - 24 * s ? width * s : vp->Size.x - 24 * s;
    igSetNextWindowPos(v2(vp->Pos.x + vp->Size.x * 0.5f, vp->Pos.y + vp->Size.y * 0.5f),
                       ImGuiCond_Always, v2(0.5f, 0.5f));
    igSetNextWindowSizeConstraints(v2(w, 0), v2(w, vp->Size.y - 24 * s), NULL, NULL);
}

size_t gui_count_uses(const pmx_profile *pf, pmx_target_kind kind, pmx_id id,
                      size_t *chains) {
    size_t rules = 0;
    *chains = 0;
    for (size_t i = 0; i < pf->rule_count; i++)
        rules += pf->rules[i].action == PMX_ACTION_PROXY &&
                 pf->rules[i].target_kind == kind && pf->rules[i].target_id == id;
    if (kind == PMX_TARGET_PROXY)
        for (size_t i = 0; i < pf->chain_count; i++)
            for (size_t h = 0; h < pf->chains[i].hop_count; h++)
                if (pf->chains[i].hops[h] == id) {
                    ++*chains;
                    break;
                }
    return rules;
}

static void render_confirm(gui_app *app) {
    if (app->confirm_open) {
        igOpenPopup_Str("##confirmdel", 0);
        app->confirm_open = false;
    }
    gui_dialog_next(430);
    if (!igBeginPopupModal("##confirmdel", NULL, ImGuiWindowFlags_AlwaysAutoResize |
                                                 ImGuiWindowFlags_NoTitleBar))
        return;
    const float s = guix_dpi_scale();
    const char *kind = app->confirm_act == GUI_ACT_DEL_PROXY ? "proxy"
                     : app->confirm_act == GUI_ACT_DEL_RULE ? "rule"
                     : app->confirm_act == GUI_ACT_DEL_VPN ? "tunnel" : "chain";
    char msg[PMX_MAX_NAME + 160];
    snprintf(msg, sizeof(msg), "Delete this %s?", kind);
    gui_dialog_title(GUI_ICON_TRASH, msg);
    igTextWrapped("%s", app->confirm_label[0] ? app->confirm_label : "(unnamed)");

    size_t chains = 0, rules = 0;
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    if (app->confirm_act == GUI_ACT_DEL_PROXY)
        rules = gui_count_uses(pf, PMX_TARGET_PROXY, app->confirm_id, &chains);
    else if (app->confirm_act == GUI_ACT_DEL_CHAIN)
        rules = gui_count_uses(pf, PMX_TARGET_CHAIN, app->confirm_id, &chains);
    if (rules || chains) {
        char used[96];
        if (rules && chains)
            snprintf(used, sizeof(used), "%zu rule%s and %zu chain%s", rules,
                     rules == 1 ? "" : "s", chains, chains == 1 ? "" : "s");
        else
            snprintf(used, sizeof(used), "%zu %s%s", rules ? rules : chains,
                     rules ? "rule" : "chain", (rules ? rules : chains) == 1 ? "" : "s");
        snprintf(msg, sizeof(msg), "Used by %s. Connections that need it are %s until "
                 "you choose another route.", used,
                 pf->lockdown.mode == PMX_LOCKDOWN_FAIL_OPEN ? "let out directly" : "refused");
        gui_note(GUI_ICON_ALERT, msg, app->theme.warn);
    }
    gui_vspace(8 * s);
    const bool del = gui_danger_button("Delete", GUI_ICON_TRASH);
    igSetItemDefaultFocus();
    if (del || gui_dialog_accept()) {
        gui_act_queue(app, app->confirm_act, app->confirm_id);
        igCloseCurrentPopup();
    }
    igSameLine(0, 8 * s);
    if (gui_secondary_button("Cancel", GUI_ICON_CROSS) || gui_dialog_cancel())
        igCloseCurrentPopup();
    igEndPopup();
}

/* ---- frame ------------------------------------------------------------- */

/* One flow-rate sample per second per series feeds the dashboard timeline. */
static void sample_flow_history(gui_app *app) {
    uint64_t now = pmx_now_ms();
    if (app->hist_next_ms != 0 && now < app->hist_next_ms) {
        return;
    }
    if (!app->hist_primed || now - app->hist_next_ms > 1000) {
        app->hist_len = 0;
        app->hist_primed = false;
    }
    app->hist_next_ms = now + 1000;

    const uint64_t *cur = app->flows;
    if (!app->hist_primed) {
        memcpy(app->hist_prev, cur, sizeof(app->hist_prev));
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

/* Global keyboard shortcuts. They stay quiet while a dialog is open, and all but
 * saving and quitting also while a text field is being typed into: Ctrl+Z there
 * belongs to the field. */
static void handle_shortcuts(gui_app *app) {
    const ImGuiIO *io = igGetIO_Nil();
    if (!io->KeyCtrl || io->KeyAlt || gui_busy(app) ||
        igIsPopupOpen_Str("", ImGuiPopupFlags_AnyPopup)) {
        return;
    }
    if (igIsKeyPressed_Bool(ImGuiKey_S, false)) {
        igClearActiveID(); /* the field commits while the panels are drawn */
        gui_act_queue(app, GUI_ACT_SAVE, PMX_ID_NONE);
    }
    if (igIsKeyPressed_Bool(ImGuiKey_Q, false)) {
        gui_app_request_exit(app, GUI_EXIT_QUIT);
    }
    if (io->WantTextInput) {
        return;
    }
    if (igIsKeyPressed_Bool(ImGuiKey_Z, true)) {
        gui_act_queue(app, io->KeyShift ? GUI_ACT_REDO : GUI_ACT_UNDO, PMX_ID_NONE);
    }
    if (igIsKeyPressed_Bool(ImGuiKey_Y, true)) {
        gui_act_queue(app, GUI_ACT_REDO, PMX_ID_NONE);
    }
    for (int i = 0; i < GUI_NAV__COUNT && i < 9; i++) {
        if (igIsKeyPressed_Bool((ImGuiKey)(ImGuiKey_1 + i), false)) {
            app->nav = i;
        }
    }
    if (igIsKeyPressed_Bool(ImGuiKey_P, false)) {
        gui_engine_toggle(app);
    }
}

void gui_app_frame(gui_app *app) {
    if (app == NULL) {
        return;
    }
    if (app->theme_scale != guix_dpi_scale()) {
        gui_app_apply_theme(app); /* moved to a monitor with another scale */
    }
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();

    sample_flow_history(app);
    handle_shortcuts(app);

    /* Collect a finished path scan. */
    if (app->mtr_job != NULL && !app->mtr_have_result) {
        if (pmx_mtr_done(app->mtr_job, &app->mtr_result)) {
            app->mtr_have_result = true;
        }
    }
    if (app->nav != GUI_NAV_PROXIES) app->reveal_id = 0; /* a password shown once */
    if (app->nav == GUI_NAV_DASHBOARD || app->nav == GUI_NAV_CONNECTIONS) {
        app->event_count = pmx_engine_recent_events(app->engine, app->events,
                                                    GUI_EVENT_CAP);
        bool sim = false, real = false;
        for (size_t i = 0; i < app->event_count; i++) {
            if (app->events[i].simulated) sim = true;
            else real = true;
        }
        app->events_mixed = sim && real;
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
    const bool busy = gui_busy(app);
    igBeginDisabled(busy);

    /* Two subtle background gradients meet at 42% of the window height. */
    {
        const float gx0 = vp->Pos.x, gx1 = vp->Pos.x + vp->Size.x;
        const float gy0 = vp->Pos.y, gy1 = vp->Pos.y + vp->Size.y;
        const float mid = gy0 + (gy1 - gy0) * 0.42f;
        guix_draw_rect_gradient_v(gx0, gy0, gx1, mid, gui_theme_u32(t->bg_top),
                                  gui_theme_u32(t->bg_mid));
        guix_draw_rect_gradient_v(gx0, mid, gx1, gy1, gui_theme_u32(t->bg_mid),
                                  gui_theme_u32(t->bg));
    }

    const bool compact = vp->Size.x < 940 * s || vp->Size.y < 620 * s;
    float sw = (compact ? 72 : 228) * s;
    igPushStyleVar_Vec2(ImGuiStyleVar_WindowPadding, v2(12 * s, 14 * s));
    igPushStyleColor_Vec4(ImGuiCol_ChildBg, v4(t->surface[0], t->surface[1],
                                                t->surface[2], 1));
    igBeginChild_Str("##sidebar", v2(sw, 0), ImGuiChildFlags_AlwaysUseWindowPadding |
                     ImGuiChildFlags_NavFlattened, 0);
    igPopStyleVar(1);
    build_sidebar(app, compact);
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

    igPushStyleVar_Vec2(ImGuiStyleVar_WindowPadding, v2(22 * s, 18 * s));
    igBeginChild_Str("##content", v2(0, 0), ImGuiChildFlags_AlwaysUseWindowPadding |
                     ImGuiChildFlags_NavFlattened, 0);
    igPopStyleVar(1);
    build_topbar(app);
    build_banners(app);
    /* The header stays put, and each panel remembers its own scroll position. */
    igPushID_Int(app->nav);
    igBeginChild_Str("##panel", v2(0, 0), ImGuiChildFlags_NavFlattened, 0);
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
    igPopID();
    igEndChild();

    gui_traffic_dialog(app);
    gui_review_dialog(app);
    render_confirm(app);
    gui_rule_draft(app);
    gui_recovery_dialog(app);
    gui_exit_dialog(app);
    igEndDisabled();
    igEnd();
    build_toast(app);
    /* Nothing below this line points into the profile any more. */
    gui_act_run(app);
}

void gui_app_post_frame(gui_app *app) {
    const gui_act kind = app->action.kind;
    if (kind != GUI_ACT_BROWSE_APP && kind != GUI_ACT_BROWSE_VPN) return;
    char path[PMX_MAX_PATH] = "";
    if (kind == GUI_ACT_BROWSE_APP) {
        if (guix_choose_app(path, sizeof(path))) {
            const char *one = path;
            gui_drop_apps(app, 1, &one);
        }
    } else if (guix_open_file_dialog("Import a VPN configuration", "VPN configs",
                                     "*.ovpn;*.conf", path, sizeof(path)) &&
               !gui_busy(app)) {
        gui_import_vpn(app, path);
    }
    /* Cleared last: frames drawn behind the dialog must not open another. */
    memset(&app->action, 0, sizeof(app->action));
}

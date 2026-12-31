/*
 * gui_review.c: a look at the facts before real traffic starts.
 *
 * Starting for real can leave the PC without a connection: rules may point at a
 * proxy that is gone, and lockdown allows nothing but the proxies. So the first
 * real start of a profile shows what will happen, with every proxy asked just
 * now. After that it only comes back when lockdown is on and no proxy answers.
 */
#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

/* Long enough for a working proxy on a slow line, short enough to wait for. */
#define REVIEW_ASK_MS 2500
#define REVIEW_MAX_MS 7000
/* A confirmed profile starts without a word if a proxy answers this fast. */
#define REVIEW_QUIET_MS 700

static bool lockdown_blocks(const pmx_profile *pf) {
    return gui_lockdown_blocks(&pf->lockdown);
}

/* A proxy that works, only not for the test site, did answer. */
static bool answered_ok(const pmx_check_result *r) {
    return r != NULL && pmx_check_usable(r->status, false);
}

static bool any_answered(gui_app *app) {
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    for (size_t i = 0; i < pf->proxy_count; i++) {
        const pmx_check_result *r = gui_app_find_check(app, pf->proxies[i].id, -1);
        if (pf->proxies[i].enabled && answered_ok(r)) return true;
    }
    return false;
}

/* With lockdown on, a proxy that is gone means a PC without a connection, so the
 * proxies are asked every time. An answer from an hour ago proves nothing. */
bool gui_review_needed(gui_app *app) {
    return !app->real_reviewed || lockdown_blocks(pmx_engine_profile(app->engine));
}

static bool uses(const pmx_profile *pf, const pmx_rule *r, pmx_id proxy) {
    if (r->action != PMX_ACTION_PROXY) return false;
    if (r->target_kind == PMX_TARGET_PROXY) return r->target_id == proxy;
    const pmx_chain *c = pmx_profile_find_chain_c(pf, r->target_id);
    for (size_t h = 0; c != NULL && h < c->hop_count; h++)
        if (c->hops[h] == proxy) return true;
    return false;
}

static bool in_use(const pmx_profile *pf, pmx_id proxy) {
    for (size_t i = 0; i < pf->rule_count; i++)
        if (pf->rules[i].enabled && uses(pf, &pf->rules[i], proxy)) return true;
    return uses(pf, &pf->default_rule, proxy);
}

void gui_review_begin(gui_app *app) {
    pmx_profile *pf = pmx_engine_profile(app->engine);
    gui_review *rv = &app->review;
    if (rv->active) {
        rv->open = true;
        return;
    }
    memset(rv, 0, sizeof(*rv));
    rv->active = true;
    rv->quiet = app->real_reviewed;
    rv->open = !rv->quiet;
    rv->since_ms = pmx_now_ms();

    pmx_check_opts quick = pf->settings.check;
    if (quick.timeout_ms > REVIEW_ASK_MS) quick.timeout_ms = REVIEW_ASK_MS;
    quick.measure_ping = false;
    quick.measure_egress_ip = false;
    pmx_checker *chk = pmx_engine_checker(app->engine);
    pmx_checker_set_opts(chk, &quick);
    /* The ones rules depend on first; with lockdown on, any other will do too. */
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < pf->proxy_count; i++) {
            const pmx_proxy *p = &pf->proxies[i];
            const bool used = in_use(pf, p->id);
            if (used != (pass == 0) || (!used && (!p->enabled || !lockdown_blocks(pf))))
                continue;
            if (rv->count == PMX_ARRAY_LEN(rv->ids)) break;
            rv->ids[rv->count++] = p->id;
            gui_app_forget_check(app, p->id);
            if (p->enabled) gui_app_ask(app, p);
        }
    }
}

static void review_end(gui_app *app) {
    app->review.active = false;
    app->review.open = false;
    pmx_checker_set_opts(pmx_engine_checker(app->engine),
                         &pmx_engine_profile(app->engine)->settings.check);
}

void gui_review_cancel(gui_app *app) {
    if (app->review.active) review_end(app);
}

static void confirm(gui_app *app) {
    review_end(app);
    if (!app->real_reviewed) {
        app->real_reviewed = true;
        app->ui_dirty = true;
    }
    gui_job_begin(app, GUI_JOB_START, NULL, NULL);
}

/* Every proxy has answered, failed, or used up the time. */
static bool finished(gui_app *app) {
    const gui_review *rv = &app->review;
    if (pmx_now_ms() - rv->since_ms > REVIEW_MAX_MS) return true;
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    for (size_t i = 0; i < rv->count; i++) {
        const pmx_proxy *p = pmx_profile_find_proxy_c(pf, rv->ids[i]);
        if (p != NULL && p->enabled && gui_app_find_check(app, p->id, -1) == NULL)
            return false;
    }
    return true;
}

void gui_review_poll(gui_app *app) {
    gui_review *rv = &app->review;
    if (!rv->active || gui_busy(app)) return;
    if (!gui_real_ready(app) || app->es.running || app->exit_kind != GUI_EXIT_NONE) {
        review_end(app);
        return;
    }
    if (rv->quiet && !rv->shown && any_answered(app)) {
        confirm(app);
    } else if (rv->quiet && !rv->shown && !rv->open &&
               (finished(app) || pmx_now_ms() - rv->since_ms > REVIEW_QUIET_MS)) {
        rv->open = true;
        app->want_window = true;
    } else if (rv->open && !rv->quiet) {
        app->want_window = true;
    }
}

static void proxy_line(gui_app *app, pmx_id id, bool done) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_proxy *p = pmx_profile_find_proxy_c(pmx_engine_profile(app->engine), id);
    if (p == NULL) return;
    const pmx_check_result *r = gui_app_find_check(app, id, -1);
    char state[PMX_MAX_MSG];
    const float *c = t->text_faint;
    if (!p->enabled) {
        pmx_strlcpy(state, "Turned off", sizeof(state));
        c = t->warn;
    } else if (r == NULL) {
        pmx_strlcpy(state, done ? "No answer yet" : "Asking", sizeof(state));
        if (done) c = t->danger;
    } else {
        gui_check_text(app, r, state, sizeof(state));
        c = gui_check_color(t, r);
    }
    float x, y, w, tw;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_calc_text_px(state, 16, GUIX_BODY, &tw, NULL);
    if (tw > w * 0.75f) tw = w * 0.75f;
    guix_draw_circle_filled(x + 6 * s, y + 11 * s, 4 * s, gui_theme_u32(c), 16);
    guix_draw_text_fit(x + 20 * s, y + 1 * s, gui_theme_u32(t->text),
                       p->label[0] ? p->label : p->host, 17, GUIX_BODY, w - tw - 36 * s);
    const bool cut = guix_draw_text_fit(x + w - tw, y + 2 * s, gui_theme_u32(c), state, 16,
                                        GUIX_BODY, tw + 1);
    igDummy(v2(w, 22 * s));
    if (cut) gui_item_tooltip(state);
}

void gui_review_dialog(gui_app *app) {
    gui_review *rv = &app->review;
    if (rv->open) {
        rv->open = false;
        rv->shown = true;
        igOpenPopup_Str("##review", 0);
    }
    gui_dialog_next(500);
    if (!igBeginPopupModal("##review", NULL, ImGuiWindowFlags_NoTitleBar |
                                             ImGuiWindowFlags_AlwaysAutoResize))
        return;
    if (!rv->active) { /* a proxy answered after all, or the mode changed */
        igCloseCurrentPopup();
        igEndPopup();
        return;
    }
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    const bool done = finished(app), answered = any_answered(app);
    size_t rules = 0, broken = 0;
    for (size_t i = 0; i < pf->rule_count; i++) {
        const pmx_rule *r = &pf->rules[i];
        if (!r->enabled || r->action != PMX_ACTION_PROXY) continue;
        rules++;
        broken += gui_target_problem(pf, r->target_kind, r->target_id) != NULL;
    }
    char line[256];
    gui_dialog_title(GUI_ICON_ROUTE, "Start with real traffic?");
    if (rules == 0)
        pmx_strlcpy(line, pf->default_rule.action == PMX_ACTION_PROXY
                    ? "Default sends every app to a proxy." : "No rule sends an app to a proxy.",
                    sizeof(line));
    else
        snprintf(line, sizeof(line), "%zu rule%s send%s apps to a proxy.", rules,
                 rules == 1 ? "" : "s", rules == 1 ? "s" : "");
    igTextWrapped("%s", line);
    if (rv->count > 0) {
        gui_vspace(1 * s);
        gui_rule();
        const size_t show = rv->count > 7 ? 6 : rv->count;
        for (size_t i = 0; i < show; i++) proxy_line(app, rv->ids[i], done);
        if (rv->count > show) igTextDisabled("and %zu more", rv->count - show);
        gui_rule();
    }
    if (broken > 0) {
        snprintf(line, sizeof(line), "%zu rule%s a proxy that is missing or turned off. %s",
                 broken, broken == 1 ? " needs" : "s need",
                 pf->lockdown.mode == PMX_LOCKDOWN_FAIL_OPEN
                     ? "Those apps connect directly." : "Those apps get no connection.");
        gui_note(GUI_ICON_ALERT, line, t->warn);
    }
    if (pf->default_rule.action == PMX_ACTION_PROXY &&
        gui_target_problem(pf, pf->default_rule.target_kind, pf->default_rule.target_id) != NULL)
        gui_note(GUI_ICON_ALERT, pf->lockdown.mode == PMX_LOCKDOWN_FAIL_OPEN
                 ? "Default needs a proxy that is missing or turned off. Apps without a rule "
                   "connect directly."
                 : "Default needs a proxy that is missing or turned off. Apps without a rule "
                   "get no connection.", t->danger);
    const bool offline = lockdown_blocks(pf) && done && !answered;
    if (lockdown_blocks(pf) && gui_lockdown_endpoints(pf) == 0)
        gui_note(GUI_ICON_LOCK, "No proxy is turned on, so lockdown blocks everything until "
                 "you stop the engine.", t->danger);
    else if (offline)
        gui_note(GUI_ICON_LOCK, "Lockdown allows only your proxies and VPN servers. No proxy "
                 "works, so this PC will have no connection until you stop the engine.",
                 t->danger);
    else if (lockdown_blocks(pf))
        gui_note(GUI_ICON_LOCK, "Lockdown allows only your proxies and VPN servers. Other "
                 "connections of this PC are blocked while the engine runs.", t->accent);
    else if (pf->lockdown.mode == PMX_LOCKDOWN_FAIL_OPEN)
        gui_note(GUI_ICON_LOCK, "Lockdown blocks nothing. If a proxy fails, its apps connect "
                 "directly.", t->warn);
    else
        gui_note(GUI_ICON_LOCK, "Lockdown is off and blocks nothing.", t->text_dim);
    /* 2.1 turned this on by default without it doing anything. Now it does. */
    const pmx_lookup_effect lookups = pmx_lockdown_lookup_effect(&pf->lockdown);
    if (lookups == PMX_LOOKUPS_STOPPED)
        gui_note(GUI_ICON_ALERT, "Lockdown also blocks DNS lookups, so other programs cannot "
                 "find any site by name. You can turn that off in Lockdown.", t->warn);
    else if (lookups == PMX_LOOKUPS_OPEN)
        gui_paragraph("DNS lookups by other programs are still allowed.");
    gui_vspace(6 * s);
    const bool go = gui_button("Start", GUI_ICON_PLAY, true, "Start",
                               offline ? GUI_BTN_SECONDARY : GUI_BTN_PRIMARY, 0);
    if (!offline) igSetItemDefaultFocus();
    if (go || (!offline && gui_dialog_accept())) {
        igCloseCurrentPopup();
        confirm(app);
    }
    igSameLine(0, 8 * s);
    const bool stop = gui_button("Cancel", GUI_ICON_CROSS, true, "Cancel",
                                 offline ? GUI_BTN_PRIMARY : GUI_BTN_SECONDARY, 0);
    if (stop || gui_dialog_cancel()) {
        igCloseCurrentPopup();
        gui_review_cancel(app);
    }
    igEndPopup();
}

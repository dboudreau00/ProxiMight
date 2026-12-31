#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

typedef struct mode_row {
    pmx_lockdown_mode mode;
    const char *name;
    const char *text;
} mode_row;

static const mode_row kModes[] = {
    {PMX_LOCKDOWN_FAIL_CLOSED, "Only through proxies",
     "While the engine runs, this PC reaches your proxies and VPN servers, also when a proxy "
     "fails. DNS lookups are a separate choice."},
    {PMX_LOCKDOWN_FAIL_OPEN, "Direct when a proxy fails",
     "Blocks nothing. When the proxy fails, apps connect directly and your own address "
     "is visible."},
    {PMX_LOCKDOWN_OFF, "Off",
     "Blocks nothing. Connections meant for a proxy are still refused when it fails."},
};

static bool mode_option(gui_app *app, const mode_row *m, bool selected) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const float *c = m->mode == PMX_LOCKDOWN_FAIL_OPEN ? t->warn : t->accent;
    float x, y, w, th;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    const float wrap = w - 58 * s;
    guix_push_font_px(15);
    guix_calc_text_wrapped(m->text, wrap, NULL, &th);
    guix_pop_font();
    const float h = th + 42 * s;
    const bool pressed = igInvisibleButton(m->name, v2(w, h), ImGuiButtonFlags_EnableNav);
    const bool hover = igIsItemHovered(0);
    if (hover) igSetMouseCursor(ImGuiMouseCursor_Hand);
    guix_draw_rect_filled(x, y, x + w, y + h,
                          selected ? gui_theme_u32a(c, 0.11f)
                          : hover ? gui_theme_u32(t->surface2) : 0, 9 * s);
    guix_draw_rect(x, y, x + w, y + h,
                   selected ? gui_theme_u32a(c, 0.65f) : gui_theme_u32(t->border), 9 * s,
                   (selected ? 1.5f : 1.0f) * s);
    guix_draw_circle(x + 24 * s, y + 21 * s, 7.5f * s,
                     gui_theme_u32(selected ? c : t->text_faint), 1.6f * s, 24);
    if (selected)
        guix_draw_circle_filled(x + 24 * s, y + 21 * s, 3.8f * s, gui_theme_u32(c), 16);
    guix_draw_text_fit(x + 44 * s, y + 11 * s, gui_theme_u32(t->text), m->name, 17,
                       GUIX_BODY, wrap);
    igSetCursorScreenPos(v2(x + 44 * s, y + 33 * s));
    igPushTextWrapPos(igGetCursorPosX() + wrap);
    guix_push_font_px(15);
    igPushStyleColor_Vec4(ImGuiCol_Text, v4(t->text_dim[0], t->text_dim[1],
                                            t->text_dim[2], 1));
    igTextUnformatted(m->text, NULL);
    igPopStyleColor(1);
    guix_pop_font();
    igPopTextWrapPos();
    igSetCursorScreenPos(v2(x, y + h));
    igDummy(v2(w, 1));
    return pressed;
}

/* A fact under the state, in plain sight. */
static void state_line(const gui_theme *t, const char *text, const float *color) {
    const float s = guix_dpi_scale();
    float x, y, w, th;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_calc_text_wrapped(text, w - 60 * s, NULL, &th);
    gui_icon(GUI_ICON_ALERT, x + 14 * s, y + 1 * s, 18 * s, gui_theme_u32(color));
    igSetCursorScreenPos(v2(x + 60 * s, y));
    igPushTextWrapPos(igGetCursorPosX() + w - 60 * s + 1);
    igTextUnformatted(text, NULL);
    igPopTextWrapPos();
    igSetCursorScreenPos(v2(x, y));
    igDummy(v2(w, th + 2 * s));
    (void)t;
}

static const char *blocking_text(const gui_app *app, char *buf, size_t cap) {
    char fault[PMX_MAX_MSG];
    pmx_status st;
    if (app->es.lockdown_endpoints == 0) return "No proxy is turned on, so there is no way out.";
    if (app->es.lockdown_unchecked) return "It was blocking when it was last checked.";
    if (!gui_main_proxy(app, &st))
        return "Only your proxies can be reached. Waiting for the first one to answer.";
    if (st == PMX_OK) return "Only your proxies can be reached. The first one answers.";
    gui_proxy_fault(app, st, fault, sizeof(fault));
    snprintf(buf, cap, gui_on_backup(app)
                 ? "Only your proxies can be reached. The first one %s. Another one works."
             : gui_answers_but(st)
                 ? "Only your proxies can be reached. The first one answers, but %s."
                 : "Only your proxies can be reached, and the first one %s.", fault);
    return buf;
}

/* The mode that lets apps out directly when the proxy fails. */
static const char *open_text(const gui_app *app, char *buf, size_t cap) {
    const bool out = app->es.lockdown_state != PMX_LD_WATCHING;
    char fault[PMX_MAX_MSG];
    pmx_status st;
    if (!gui_main_proxy(app, &st))
        return out ? "No proxy is turned on. Apps connect directly."
                   : "Waiting for the first proxy check. If the proxy fails, apps connect directly.";
    if (st == PMX_OK)
        return out ? "The proxy answers again. Until more checks work, apps connect directly."
                   : "The proxy works. If it fails, apps connect directly.";
    gui_proxy_fault(app, st, fault, sizeof(fault));
    snprintf(buf, cap, out ? "The proxy %s. Apps connect directly."
                     : gui_answers_but(st)
                         ? "The proxy answers, but %s. If it fails, apps connect directly."
                         : "The proxy %s. If that goes on, apps connect directly.", fault);
    return buf;
}

static void state_card(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    const pmx_lockdown_policy *pol = &pf->lockdown;
    const pmx_engine_status *es = &app->es;
    const bool wants = gui_lockdown_blocks(pol);
    const float *color;
    const char *title = gui_lockdown_text(app, &color);
    const char *text;
    char words[PMX_MAX_MSG + 96];
    if (pol->mode == PMX_LOCKDOWN_OFF) {
        text = "Nothing is blocked.";
    } else if (!app->real_mode) {
        text = "Simulation never blocks anything on this PC.";
    } else if (!es->running) {
        text = "It starts and stops with the engine.";
    } else if (es->lockdown_blocking) {
        text = blocking_text(app, words, sizeof(words));
    } else if (!wants) {
        text = open_text(app, words, sizeof(words));
    } else if (es->lockdown_state == PMX_LD_WATCHING) {
        text = "Blocking begins with the first proxy check.";
    } else {
        text = "Windows did not accept the block, so apps can connect directly.";
    }
    char watch[96] = "";
    if (es->running && pol->mode != PMX_LOCKDOWN_OFF)
        snprintf(watch, sizeof(watch), "Checks in a row: %d failed, %d worked",
                 app->ld_failures, app->ld_successes);

    gui_card_begin("##state", 0, 0);
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_draw_rect_filled(x, y, x + 46 * s, y + 46 * s, gui_theme_u32a(color, 0.13f), 10 * s);
    gui_icon(color == t->danger && !es->lockdown_blocking ? GUI_ICON_ALERT : GUI_ICON_LOCK,
             x + 10 * s, y + 10 * s, 26 * s, gui_theme_u32(color));
    guix_draw_text_fit(x + 60 * s, y + 1 * s, gui_theme_u32(color == t->text_dim ? t->text : color),
                       title, 21, GUIX_BOLD, w - 60 * s);
    float ww = 0;
    if (watch[0] && w > 760 * s) {
        guix_calc_text_px(watch, 15, GUIX_BODY, &ww, NULL);
        guix_draw_text_px(x + w - ww, y + 27 * s, gui_theme_u32(t->text_dim), watch, 15,
                          GUIX_BODY);
        ww += 16 * s;
    }
    const bool cut = guix_draw_text_fit(x + 60 * s, y + 26 * s, gui_theme_u32(t->text_dim), text,
                                        17, GUIX_BODY, w - 60 * s - ww);
    igDummy(v2(w, 46 * s));
    if (cut) gui_item_tooltip(text);

    char line[160];
    if (es->running && app->real_mode && es->lockdown_error != PMX_OK) {
        snprintf(line, sizeof(line), es->lockdown_blocking
                     ? "The last change was not accepted (%s). The filters from before still block."
                     : "Windows did not accept the filters (%s).",
                 pmx_status_str(es->lockdown_error));
        state_line(t, line, t->danger);
    }
    if (es->lockdown_unchecked)
        state_line(t, "Another program holds the Windows firewall. The filters cannot be checked "
                      "until it lets go.", t->warn);
    if (es->lockdown_blocking && es->lockdown_lookups == PMX_LOOKUPS_OPEN)
        state_line(t, "DNS lookups by other programs are still allowed.", t->warn);
    if (es->lockdown_blocking && es->lockdown_lookups == PMX_LOOKUPS_STOPPED)
        state_line(t, "Other programs cannot look up any name.", t->warn);
    if (es->lockdown_unresolved > 0) {
        snprintf(line, sizeof(line), "%zu proxy or VPN server%s no known address yet and "
                 "cannot be reached.", es->lockdown_unresolved,
                 es->lockdown_unresolved == 1 ? " has" : "s have");
        state_line(t, line, t->warn);
    }
    if (es->lockdown_dropped > 0) {
        snprintf(line, sizeof(line), "%zu servers are over the limit and stay blocked.",
                 es->lockdown_dropped);
        state_line(t, line, t->danger);
    }
    if (!es->running && wants && gui_lockdown_endpoints(pf) == 0)
        state_line(t, "No proxy is turned on. With real traffic, starting the engine now blocks "
                   "everything.", t->warn);
    gui_card_end();
}

void panel_lockdown(gui_app *app) {
    const float s = guix_dpi_scale();
    pmx_lockdown_policy *pol = &pmx_engine_profile(app->engine)->lockdown;
    const char *changed = NULL;

    state_card(app);
    gui_vspace(2 * s);

    float w;
    guix_content_avail(&w, NULL);
    const bool stacked = w < 700 * s;
    const float gap = 14 * s, cw = stacked ? w : (w - gap) * 0.5f;

    igBeginGroup();
    gui_card_begin("##mode", cw, 0);
    gui_card_title("Kill switch: what may leave this PC", 0);
    for (size_t i = 0; i < PMX_ARRAY_LEN(kModes); i++) {
        /* The backup mode blocks the same and only reports more, so it has no choice of
         * its own. A profile keeps it until another one is picked. */
        const bool chosen = pol->mode == kModes[i].mode ||
                            (kModes[i].mode == PMX_LOCKDOWN_FAIL_CLOSED && gui_lockdown_blocks(pol));
        if (mode_option(app, &kModes[i], chosen) && !chosen) {
            pol->mode = kModes[i].mode;
            changed = "Change lockdown mode";
        }
    }
    gui_card_end();
    igEndGroup();
    if (stacked) gui_vspace(2 * s);
    else igSameLine(0, gap);

    igBeginGroup();
    gui_card_begin("##leaks", cw, 0);
    gui_card_title("While blocking", 0);
    igBeginDisabled(!gui_lockdown_blocks(pol)); /* they do nothing in the other modes */
    if (gui_toggle_row("##verify", "Block from the first moment",
                       "Otherwise blocking begins with the first proxy check.",
                       &pol->block_until_verified))
        changed = "Change lockdown";
    gui_rule();
    if (gui_toggle_row("##dns", "Block DNS lookups by other programs",
                       "When on, they cannot find any site by name themselves.",
                       &pol->block_dns_leak))
        changed = "Change DNS protection";
    gui_rule();
    if (gui_toggle_row("##v6", "Block IPv6 egress", "No IPv6 leaves, not even to a proxy.",
                       &pol->block_ipv6))
        changed = "Change IPv6 protection";
    igEndDisabled();
    gui_card_end();
    gui_vspace(2 * s);

    gui_card_begin("##watch", cw, 0);
    gui_card_title("Proxy checks", 0);
    static const float three[] = {1, 1, 1};
    if (gui_grid_begin("##nums", 3, three)) {
        gui_grid_next();
        gui_field_label("Every (ms)");
        if (gui_number(app, "##every", &pol->health_interval_ms, 500, 60000))
            changed = "Change proxy checks";
        gui_grid_next();
        gui_field_label("Failed after");
        if (gui_number(app, "##fail", &pol->failures_before_trip, 1, 20))
            changed = "Change proxy checks";
        gui_grid_next();
        gui_field_label("Working after");
        if (gui_number(app, "##ok", &pol->successes_before_restore, 1, 20))
            changed = "Change proxy checks";
        gui_grid_end();
    }
    gui_card_end();
    igEndGroup();

    /* The engine picks a changed policy up in its next pump. */
    if (changed != NULL) gui_commit(app, changed);
}

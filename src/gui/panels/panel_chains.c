#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

static const char *const kModes[] = {"Through every hop", "First one that works"};

static void chain_row(gui_app *app, const pmx_chain *c) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const float h = 52 * s;
    const bool selected = app->sel_chain == c->id;
    float x, y, w;
    igPushID_Int((int)c->id);
    if (gui_list_row("##row", selected, h, &x, &y, &w)) app->sel_chain = c->id;
    gui_icon(GUI_ICON_CHAIN, x + 10 * s, y + 15 * s, 22 * s,
             gui_theme_u32(selected ? t->accent : t->text_dim));
    float rw = 0;
    if (!c->enabled) {
        guix_calc_text_px("Off", 14, GUIX_BODY, &rw, NULL);
        guix_draw_text_px(x + w - rw - 12 * s, y + 9 * s, gui_theme_u32(t->text_faint),
                          "Off", 14, GUIX_BODY);
    }
    if (guix_draw_text_fit(x + 42 * s, y + 7 * s, gui_theme_u32(t->text),
                           c->label[0] ? c->label : "(unnamed)", 17, GUIX_BODY,
                           w - 60 * s - rw))
        igSetItemTooltip("%s", c->label);
    char sub[96];
    snprintf(sub, sizeof(sub), "%zu hop%s   %s", c->hop_count,
             c->hop_count == 1 ? "" : "s", kModes[c->mode == PMX_CHAIN_REDUNDANCY]);
    guix_draw_text_fit(x + 42 * s, y + 28 * s, gui_theme_u32(t->text_dim), sub, 14,
                       GUIX_BODY, w - 54 * s);
    igPopID();
}

/* The hops as links on one line of travel. A sequence is joined by a solid line;
 * alternatives hang off a dashed one, because only one of them is used. */
static void hop_list(gui_app *app, pmx_chain *c) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    const bool sequence = c->mode == PMX_CHAIN_SEQUENTIAL;
    int remove_hop = -1, from = -1, to = -1;
    const float h = 46 * s;
    for (size_t i = 0; i < c->hop_count; i++) {
        igPushID_Int((int)i);
        const pmx_proxy *p = pmx_profile_find_proxy_c(pf, c->hops[i]);
        const bool usable = p != NULL && p->enabled;
        float x, y, w;
        guix_cursor_screen(&x, &y);
        guix_content_avail(&w, NULL);
        const float cx = x + 15 * s, cy = y + h * 0.5f;
        if (i + 1 < c->hop_count) {
            if (sequence) {
                guix_draw_line(cx, cy + 12 * s, cx, cy + h - 12 * s + 3 * s,
                               gui_theme_u32(t->accent), 2 * s);
            } else {
                for (float yy = cy + 14 * s; yy < cy + h - 12 * s; yy += 6 * s)
                    guix_draw_line(cx, yy, cx, yy + 3 * s, gui_theme_u32(t->text_faint),
                                   1.5f * s);
            }
        }
        const pmx_check_result *r = gui_app_find_check(app, c->hops[i], (int)i);
        const float *ring = !usable ? t->danger : r ? gui_check_color(t, r) : t->accent;
        guix_draw_circle_filled(cx, cy, 12 * s, gui_theme_u32a(ring, 0.16f), 24);
        guix_draw_circle(cx, cy, 12 * s, gui_theme_u32(ring), 1.5f * s, 24);
        char num[8];
        snprintf(num, sizeof(num), "%zu", i + 1);
        float nw;
        guix_calc_text_px(num, 14, GUIX_BODY, &nw, NULL);
        guix_draw_text_px(cx - nw / 2, cy - 8 * s, gui_theme_u32(t->text), num, 14,
                          GUIX_BODY);
        const float buttons = 94 * s, room = w - 40 * s - buttons;
        guix_draw_text_fit(x + 38 * s, y + 5 * s,
                           gui_theme_u32(usable ? t->text : t->danger),
                           p ? p->label : "Missing proxy", 17, GUIX_BODY, room);
        char sub[PMX_MAX_HOST + PMX_MAX_MSG];
        if (p == NULL) pmx_strlcpy(sub, "Remove this hop or add another proxy", sizeof(sub));
        else if (!p->enabled) pmx_strlcpy(sub, "This proxy is turned off", sizeof(sub));
        else if (r != NULL) gui_check_text(app, r, sub, sizeof(sub));
        else snprintf(sub, sizeof(sub), "%s   %s:%u", pmx_proxy_type_str(p->type),
                      p->host, (unsigned)p->port);
        guix_draw_text_fit(x + 38 * s, y + 25 * s, gui_theme_u32(t->text_dim), sub, 14,
                           GUIX_BODY, room);
        igSetCursorScreenPos(v2(x + w - buttons, y + 8 * s));
        igBeginDisabled(i == 0);
        if (gui_icon_button("##up", GUI_ICON_UP, "Move up", GUI_BTN_GHOST)) {
            from = (int)i;
            to = from - 1;
        }
        igEndDisabled();
        igSameLine(0, 2 * s);
        igBeginDisabled(i + 1 == c->hop_count);
        if (gui_icon_button("##down", GUI_ICON_DOWN, "Move down", GUI_BTN_GHOST)) {
            from = (int)i;
            to = from + 1;
        }
        igEndDisabled();
        igSameLine(0, 2 * s);
        if (gui_icon_button("##rm", GUI_ICON_CROSS, "Remove hop", GUI_BTN_DANGER))
            remove_hop = (int)i;
        igSetCursorScreenPos(v2(x, y + h));
        igDummy(v2(w, 1));
        igPopID();
    }
    if (from >= 0 && pmx_chain_move_hop(c, (size_t)from, (size_t)to) == PMX_OK)
        gui_commit(app, "Move hop");
    if (remove_hop >= 0 && pmx_chain_remove_hop(c, (size_t)remove_hop) == PMX_OK)
        gui_commit(app, "Remove hop");
}

static void chain_editor(gui_app *app, pmx_chain *c) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    igPushID_Int((int)c->id);
    gui_card_title(c->label[0] ? c->label : "Chain", 0);
    gui_field_label("Name");
    if (gui_text(app, "##label", "Two hops abroad", c->label, sizeof(c->label)))
        gui_commit(app, "Rename chain");
    gui_field_label("Connections go");
    int mode = c->mode == PMX_CHAIN_REDUNDANCY;
    if (gui_segmented("##mode", kModes, 2, &mode, NULL, 0)) {
        c->mode = mode ? PMX_CHAIN_REDUNDANCY : PMX_CHAIN_SEQUENTIAL;
        gui_commit(app, "Change chain mode");
    }
    gui_vspace(2 * s);
    gui_rule();
    if (gui_toggle_row("##on", "Use this chain", NULL, &c->enabled))
        gui_commit(app, c->enabled ? "Turn on chain" : "Turn off chain");
    gui_rule();
    gui_subtitle("Hops");
    hop_list(app, c);
    if (c->hop_count == 0)
        gui_note(GUI_ICON_ALERT, "A chain needs at least one proxy before rules can use it.",
                 t->warn);
    if (c->hop_count >= PMX_MAX_CHAIN_HOPS) {
        char full[64];
        snprintf(full, sizeof(full), "A chain can have up to %d hops.", PMX_MAX_CHAIN_HOPS);
        gui_paragraph(full);
    } else if (pf->proxy_count == 0) {
        gui_paragraph("Add a proxy server first.");
    } else if (gui_combo_begin("##add", "Add a hop", 240 * s)) {
        for (size_t i = 0; i < pf->proxy_count; i++) {
            igPushID_Int((int)pf->proxies[i].id);
            if (igSelectable_Bool(pf->proxies[i].label[0] ? pf->proxies[i].label
                                                          : "(unnamed)", false, 0, v2(0, 0)) &&
                pmx_chain_add_hop(c, pf->proxies[i].id) == PMX_OK)
                gui_commit(app, "Add hop");
            igPopID();
        }
        gui_combo_end();
    }
    gui_vspace(2 * s);
    gui_rule();
    gui_vspace(2 * s);
    igBeginDisabled(c->hop_count == 0);
    if (gui_primary_button("Test", GUI_ICON_REFRESH)) {
        if (gui_app_test_chain(app, c)) gui_app_status(app, "Testing each hop…");
    }
    igEndDisabled();
    gui_flow(gui_button_width("Duplicate", true, 0));
    if (gui_secondary_button("Duplicate", GUI_ICON_PLUS))
        gui_act_queue(app, GUI_ACT_DUP_CHAIN, c->id);
    gui_flow(gui_button_width("Delete", true, 0));
    if (gui_danger_button("Delete", GUI_ICON_TRASH))
        gui_app_request_delete(app, GUI_ACT_DEL_CHAIN, c->id, c->label);
    igPopID();
}

void panel_chains(gui_app *app) {
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    const gui_split sp = gui_split_layout(pf->chain_count);

    gui_card_begin("##list", sp.list_w, sp.list_h);
    gui_card_title("Chains", gui_button_width("Add", true, 0));
    if (gui_primary_button("Add", GUI_ICON_PLUS))
        gui_act_queue(app, GUI_ACT_ADD_CHAIN, PMX_ID_NONE);
    gui_vspace(1 * s);
    igBeginChild_Str("##rows", v2(0, 0), ImGuiChildFlags_NavFlattened, 0);
    igPushStyleVar_Vec2(ImGuiStyleVar_ItemSpacing, v2(0, 2 * s));
    if (pf->chain_count == 0) gui_empty(GUI_ICON_CHAIN, "No chains yet.", NULL);
    for (size_t i = 0; i < pf->chain_count; i++) chain_row(app, &pf->chains[i]);
    igPopStyleVar(1);
    igEndChild();
    gui_card_end();
    gui_split_next(&sp);

    gui_card_begin("##edit", 0, sp.edit_h);
    pmx_chain *sel = pmx_profile_find_chain(pf, app->sel_chain);
    if (sel != NULL) {
        chain_editor(app, sel);
    } else if (gui_empty(GUI_ICON_CHAIN,
                         pf->chain_count
                             ? "Choose a chain to edit it."
                             : "A chain sends connections through several proxies in a row, "
                               "or through the first one that works.",
                         pf->chain_count ? NULL : "Add chain")) {
        gui_act_queue(app, GUI_ACT_ADD_CHAIN, PMX_ID_NONE);
    }
    gui_card_end();
}

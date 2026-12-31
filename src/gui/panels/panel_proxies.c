#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

static const char *const kProxyTypes[] = {"SOCKS5", "SOCKS4", "SOCKS4a", "HTTP",
                                           "HTTPS"};

static void proxy_row(gui_app *app, const pmx_proxy *p) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const float h = 52 * s;
    float x, y, w;
    igPushID_Int((int)p->id);
    if (gui_list_row("##row", app->sel_proxy == p->id, h, &x, &y, &w)) {
        app->sel_proxy = p->id;
        app->reveal_id = 0;
    }
    const pmx_check_result *r = gui_app_find_check(app, p->id, -1);
    char right[24] = "";
    if (!p->enabled) pmx_strlcpy(right, "Off", sizeof(right));
    else if (r != NULL && r->status != PMX_OK && !gui_answers_but(r->status))
        pmx_strlcpy(right, "Failed", sizeof(right));
    else if (r != NULL && r->latency_ms >= 0) /* amber when it cannot reach the target */
        snprintf(right, sizeof(right), "%d ms", r->latency_ms);
    float rw = 0;
    if (right[0]) guix_calc_text_px(right, 14, GUIX_BODY, &rw, NULL);
    const float *dot = p->enabled ? gui_check_color(t, r) : t->text_faint;
    guix_draw_circle_filled(x + 17 * s, y + h * 0.5f, 4.5f * s, gui_theme_u32(dot), 16);
    guix_draw_text_px(x + w - rw - 12 * s, y + 9 * s,
                      gui_theme_u32(p->enabled ? dot : t->text_faint), right, 14,
                      GUIX_BODY);
    bool cut = guix_draw_text_fit(x + 32 * s, y + 7 * s,
                                  gui_theme_u32(p->enabled ? t->text : t->text_dim),
                                  p->label[0] ? p->label : "(unnamed)", 17, GUIX_BODY,
                                  w - 52 * s - rw);
    char sub[PMX_MAX_HOST + 32];
    snprintf(sub, sizeof(sub), "%s   %s:%u", pmx_proxy_type_str(p->type),
             p->host[0] ? p->host : "no address", (unsigned)p->port);
    cut |= guix_draw_text_fit(x + 32 * s, y + 28 * s, gui_theme_u32(t->text_dim), sub,
                              14, GUIX_BODY, w - 44 * s);
    if (cut) igSetItemTooltip("%s\n%s", p->label, sub);
    igPopID();
}

static void proxy_editor(gui_app *app, pmx_proxy *p) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    igPushID_Int((int)p->id);
    gui_card_title(p->label[0] ? p->label : "Proxy", 0);

    static const float two[] = {1, 1}, wide[] = {2.4f, 1};
    if (gui_grid_begin("##g1", 2, two)) {
        gui_grid_next();
        gui_field_label("Name");
        if (gui_text(app, "##label", "Office proxy", p->label, sizeof(p->label)))
            gui_commit(app, "Rename proxy");
        gui_grid_next();
        gui_field_label("Type");
        int type = (int)p->type;
        if (gui_combo("##type", &type, kProxyTypes, 5, 0)) {
            /* Follow the usual port of the new type, unless it was changed. */
            if (p->port == pmx_proxy_type_default_port(p->type))
                p->port = pmx_proxy_type_default_port((pmx_proxy_type)type);
            p->type = (pmx_proxy_type)type;
            gui_commit(app, "Change proxy type");
        }
        gui_grid_end();
    }
    if (gui_grid_begin("##g2", 2, wide)) {
        gui_grid_next();
        gui_field_label("Host name or address");
        if (gui_text(app, "##host", "proxy.example.com", p->host, sizeof(p->host)))
            gui_commit(app, "Change proxy address");
        gui_grid_next();
        gui_field_label("Port");
        int port = (int)p->port;
        if (gui_number(app, "##port", &port, 1, 65535)) {
            p->port = (pmx_port)port;
            gui_commit(app, "Change proxy port");
        }
        gui_grid_end();
    }
    gui_vspace(4 * s);
    gui_rule();
    if (gui_toggle_row("##on", "Use this proxy", NULL, &p->enabled))
        gui_commit(app, p->enabled ? "Turn on proxy" : "Turn off proxy");
    if (gui_toggle_row("##auth", "Sign in", NULL, &p->use_auth))
        gui_commit(app, "Change proxy sign-in");
    if (p->use_auth && gui_grid_begin("##g3", 2, two)) {
        gui_grid_next();
        gui_field_label("User name");
        if (gui_text(app, "##user", NULL, p->username, sizeof(p->username)))
            gui_commit(app, "Change proxy user name");
        gui_grid_next();
        gui_field_label("Password");
        if (gui_password(app, "##pass", p->password, sizeof(p->password)))
            gui_commit(app, "Change proxy password");
        gui_grid_end();
    }
    gui_rule();
    gui_vspace(2 * s);

    char why[160] = "";
    if (pmx_proxy_validate(p, why, sizeof(why)) != PMX_OK && why[0]) {
        char say[170];
        gui_sentence(say, sizeof(say), why);
        gui_note(GUI_ICON_ALERT, say, t->warn);
        gui_vspace(2 * s);
    }

    if (gui_primary_button("Test", GUI_ICON_REFRESH)) {
        if (gui_app_test_proxy(app, p)) gui_app_status(app, "Testing the proxy…");
    }
    gui_flow(gui_button_width("Duplicate", true, 0));
    if (gui_secondary_button("Duplicate", GUI_ICON_PLUS))
        gui_act_queue(app, GUI_ACT_DUP_PROXY, p->id);
    gui_flow(gui_button_width("Delete", true, 0));
    if (gui_danger_button("Delete", GUI_ICON_TRASH))
        gui_app_request_delete(app, GUI_ACT_DEL_PROXY, p->id, p->label);

    const pmx_check_result *r = gui_app_find_check(app, p->id, -1);
    if (r != NULL) {
        gui_vspace(4 * s);
        char msg[PMX_MAX_MSG + PMX_MAX_IP + 32];
        gui_check_text(app, r, msg, PMX_MAX_MSG);
        const size_t n = strlen(msg);
        if (r->egress_ip[0])
            snprintf(msg + n, sizeof(msg) - n, "   Seen from outside as %s.", r->egress_ip);
        gui_note(r->status == PMX_OK ? GUI_ICON_CHECK : GUI_ICON_ALERT, msg,
                 gui_check_color(t, r));
    }
    igPopID();
}

void panel_proxies(gui_app *app) {
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    const gui_split sp = gui_split_layout(pf->proxy_count);

    gui_card_begin("##list", sp.list_w, sp.list_h);
    gui_card_title("Servers", gui_button_width("Add", true, 0));
    if (gui_primary_button("Add", GUI_ICON_PLUS))
        gui_act_queue(app, GUI_ACT_ADD_PROXY, PMX_ID_NONE);
    gui_vspace(1 * s);
    igBeginChild_Str("##rows", v2(0, 0), ImGuiChildFlags_NavFlattened, 0);
    igPushStyleVar_Vec2(ImGuiStyleVar_ItemSpacing, v2(0, 2 * s));
    if (pf->proxy_count == 0)
        gui_empty(GUI_ICON_SERVER, "No proxy servers yet.", NULL);
    for (size_t i = 0; i < pf->proxy_count; i++) proxy_row(app, &pf->proxies[i]);
    igPopStyleVar(1);
    igEndChild();
    gui_card_end();
    gui_split_next(&sp);

    gui_card_begin("##edit", 0, sp.edit_h);
    pmx_proxy *sel = pmx_profile_find_proxy(pf, app->sel_proxy);
    if (sel != NULL) {
        proxy_editor(app, sel);
    } else if (gui_empty(GUI_ICON_SERVER,
                         pf->proxy_count ? "Choose a proxy to edit it."
                                         : "Add the proxy server your apps should use.",
                         pf->proxy_count ? NULL : "Add proxy")) {
        gui_act_queue(app, GUI_ACT_ADD_PROXY, PMX_ID_NONE);
    }
    gui_card_end();
}

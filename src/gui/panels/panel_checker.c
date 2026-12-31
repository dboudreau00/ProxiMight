#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

/* Center a switch on a line of framed text. */
static void nudge(float dy) {
    float x, y;
    guix_cursor_screen(&x, &y);
    igSetCursorScreenPos(v2(x, y + dy));
}

static void ms_cell(const gui_theme *t, int ms) {
    char b[24];
    if (ms < 0) {
        gui_cell("", t->text_faint, GUIX_BODY);
        return;
    }
    snprintf(b, sizeof(b), "%d ms", ms);
    gui_cell(b, t->text, GUIX_BODY);
}

static void check_table(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    float w, h;
    guix_content_avail(&w, &h);
    const bool wide = w > 720 * s;
    if (!gui_table_begin("##checks", wide ? 6 : 5, ImGuiTableFlags_BordersInnerH |
                         ImGuiTableFlags_SizingStretchProp | ImGuiTableFlags_ScrollY, h))
        return;
    igTableSetupColumn("Proxy", ImGuiTableColumnFlags_WidthStretch, 0.26f, 0);
    if (wide) igTableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch, 0.26f, 0);
    igTableSetupColumn("Ping", ImGuiTableColumnFlags_WidthFixed, 68 * s, 0);
    igTableSetupColumn("Handshake", ImGuiTableColumnFlags_WidthFixed, 82 * s, 0);
    igTableSetupColumn("Result", ImGuiTableColumnFlags_WidthStretch, 0.40f, 0);
    igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 32 * s, 0);
    igTableSetupScrollFreeze(0, 1);
    gui_table_headers();
    for (size_t i = 0; i < pf->proxy_count; i++) {
        const pmx_proxy *p = &pf->proxies[i];
        const pmx_check_result *r = gui_app_find_check(app, p->id, -1);
        igTableNextRow(0, 0);
        igPushID_Int((int)p->id);
        igTableNextColumn();
        float x, y;
        guix_cursor_screen(&x, &y);
        guix_draw_circle_filled(x + 5 * s, y + 12 * s, 4.5f * s,
                                gui_theme_u32(gui_check_color(t, r)), 16);
        igIndent(20 * s);
        gui_cell(p->label[0] ? p->label : "(unnamed)", p->enabled ? t->text : t->text_dim,
                 GUIX_BODY);
        igUnindent(20 * s);
        if (wide) {
            char ep[PMX_MAX_HOST + 16];
            snprintf(ep, sizeof(ep), "%s:%u", p->host, (unsigned)p->port);
            igTableNextColumn();
            gui_cell(ep, t->text_dim, GUIX_MONO);
        }
        igTableNextColumn();
        ms_cell(t, r ? r->ping_ms : -1);
        igTableNextColumn();
        ms_cell(t, r ? r->latency_ms : -1);
        igTableNextColumn();
        char res[PMX_MAX_MSG + PMX_MAX_IP + 24];
        if (r == NULL)
            pmx_strlcpy(res, p->enabled ? "Not tested" : "Turned off", sizeof(res));
        else {
            gui_check_text(app, r, res, PMX_MAX_MSG);
            const size_t n = strlen(res);
            if (r->egress_ip[0])
                snprintf(res + n, sizeof(res) - n, "   Seen as %s", r->egress_ip);
        }
        gui_cell(res, r ? gui_check_color(t, r) : t->text_faint, GUIX_BODY);
        igTableNextColumn();
        if (gui_icon_button("##test", GUI_ICON_REFRESH, "Test this proxy", GUI_BTN_GHOST)) {
            gui_app_test_proxy(app, p);
        }
        igPopID();
    }
    igEndTable();
}

static void path_table(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_mtr_result *m = &app->mtr_result;
    float w, h;
    guix_content_avail(&w, &h);
    if (h < 130 * s) h = 0;
    const bool wide = w > 620 * s;
    if (!gui_table_begin("##hops", wide ? 7 : 4, ImGuiTableFlags_BordersInnerH |
                         ImGuiTableFlags_SizingStretchProp |
                         (h > 0 ? ImGuiTableFlags_ScrollY : 0), h))
        return;
    igTableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 26 * s, 0);
    igTableSetupColumn("Host", ImGuiTableColumnFlags_WidthStretch, 1, 0);
    igTableSetupColumn("Loss", ImGuiTableColumnFlags_WidthFixed, 56 * s, 0);
    if (wide) igTableSetupColumn("Sent", ImGuiTableColumnFlags_WidthFixed, 48 * s, 0);
    if (wide) igTableSetupColumn("Best", ImGuiTableColumnFlags_WidthFixed, 66 * s, 0);
    igTableSetupColumn("Average", ImGuiTableColumnFlags_WidthFixed, 72 * s, 0);
    if (wide) igTableSetupColumn("Worst", ImGuiTableColumnFlags_WidthFixed, 66 * s, 0);
    igTableSetupScrollFreeze(0, 1);
    gui_table_headers();
    for (size_t i = 0; i < m->hop_count; i++) {
        const pmx_hop *hop = &m->hops[i];
        char b[PMX_MAX_HOST + PMX_MAX_IP + 24];
        igTableNextRow(0, 0);
        igPushID_Int((int)i);
        igTableNextColumn();
        snprintf(b, sizeof(b), "%d", hop->ttl);
        gui_cell(b, t->text_dim, GUIX_BODY);
        igTableNextColumn();
        if (hop->addr[0] == '\0') pmx_strlcpy(b, "No reply", sizeof(b));
        else if (hop->name[0]) snprintf(b, sizeof(b), "%s   %s", hop->name, hop->addr);
        else pmx_strlcpy(b, hop->addr, sizeof(b));
        gui_cell(b, hop->is_dest ? t->ok : hop->addr[0] ? t->text : t->text_faint,
                 hop->addr[0] && !hop->name[0] ? GUIX_MONO : GUIX_BODY);
        igTableNextColumn();
        snprintf(b, sizeof(b), "%.0f%%", hop->loss_pct);
        gui_cell(b, hop->loss_pct >= 50.0 ? t->danger : hop->loss_pct > 0.0 ? t->warn
                                                                            : t->text_dim,
                 GUIX_BODY);
        if (wide) {
            igTableNextColumn();
            snprintf(b, sizeof(b), "%d", hop->sent);
            gui_cell(b, t->text_dim, GUIX_BODY);
            igTableNextColumn();
            ms_cell(t, hop->best_ms);
        }
        igTableNextColumn();
        if (hop->recv > 0) snprintf(b, sizeof(b), "%.1f ms", hop->avg_ms);
        else b[0] = '\0';
        gui_cell(b, t->text, GUIX_BODY);
        if (wide) {
            igTableNextColumn();
            ms_cell(t, hop->worst_ms);
        }
        igPopID();
    }
    igEndTable();
}

void panel_checker(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_checker *chk = pmx_engine_checker(app->engine);
    float w, h;
    guix_content_avail(&w, &h);
    const bool stacked = h < 520 * s;
    const float egress_h = pf->settings.check.measure_egress_ip ? 62 * s : 0;
    float top = 158 * s + egress_h + (float)(pf->proxy_count < 1 ? 1 : pf->proxy_count) * 37 * s;
    const float most = stacked ? 360 * s : h * 0.55f;
    if (top > most) top = most;
    if (top < 220 * s + egress_h) top = 220 * s + egress_h;

    gui_card_begin("##checks", 0, top);
    gui_card_title("Proxy servers", gui_button_width("Test all", true, 0));
    igBeginDisabled(pf->proxy_count == 0);
    if (gui_primary_button("Test all", GUI_ICON_REFRESH)) {
        size_t n = 0;
        for (size_t i = 0; i < pf->proxy_count; i++)
            if (pf->proxies[i].enabled && gui_app_test_proxy(app, &pf->proxies[i])) n++;
        if (n == 0) gui_app_error(app, "Every proxy is turned off.");
    }
    igEndDisabled();
    igAlignTextToFramePadding();
    igTextUnformatted("Ping", NULL);
    igSameLine(0, 9 * s);
    nudge(5 * s);
    if (gui_toggle("##ping", &pf->settings.check.measure_ping)) {
        pmx_checker_set_opts(chk, &pf->settings.check);
        gui_commit(app, "Change proxy test");
    }
    igSameLine(0, 22 * s);
    igAlignTextToFramePadding();
    igTextUnformatted("Find the outside address", NULL);
    igSameLine(0, 9 * s);
    nudge(5 * s);
    if (gui_toggle("##egress", &pf->settings.check.measure_egress_ip)) {
        pmx_checker_set_opts(chk, &pf->settings.check);
        gui_commit(app, "Change proxy test");
    }
    const size_t pending = pmx_checker_pending(chk);
    if (pending > 0) {
        igSameLine(0, 22 * s);
        igAlignTextToFramePadding();
        igTextDisabled("%zu running", pending);
    }
    if (pf->settings.check.measure_egress_ip) {
        char msg[PMX_MAX_HOST + 96];
        snprintf(msg, sizeof(msg), "Each test asks %s for the address, through the proxy. "
                 "That service sees the request.", pf->settings.check.egress_service);
        gui_note(GUI_ICON_GLOBE, msg, t->warn);
    }
    if (pf->proxy_count == 0) gui_empty(GUI_ICON_GAUGE, "Add a proxy server first.", NULL);
    else check_table(app);
    gui_card_end();
    gui_vspace(4 * s);

    const bool running = app->mtr_job != NULL && !app->mtr_have_result;
    guix_content_avail(NULL, &h);
    gui_card_begin("##path", 0, stacked || h < 200 * s ? 0 : h);
    gui_card_title("Network path", 0);
    const float bw = gui_button_width("Trace", true, 0);
    guix_content_avail(&w, NULL);
    const float field = w - bw - 8 * s < 340 * s ? w - bw - 8 * s : 340 * s;
    igSetNextItemWidth(field);
    bool go = igInputTextWithHint("##target", "Host name or address", app->mtr_target,
                                  sizeof(app->mtr_target),
                                  ImGuiInputTextFlags_EnterReturnsTrue, NULL, NULL);
    igSameLine(0, 8 * s);
    igBeginDisabled(running || app->mtr_target[0] == '\0');
    go |= gui_primary_button("Trace", GUI_ICON_ROUTE);
    igEndDisabled();
    if (go && !running && app->mtr_target[0]) {
        char host[PMX_MAX_HOST];
        pmx_strlcpy(host, app->mtr_target, sizeof(host));
        gui_app_start_path_scan(app, host);
    }
    if (running) {
        igSameLine(0, 14 * s);
        igAlignTextToFramePadding();
        igTextDisabled("Hop %d", pmx_mtr_progress(app->mtr_job));
    }
    gui_paragraph("From this PC directly to the host, not through a proxy.");
    if (app->mtr_have_result) {
        const pmx_mtr_result *m = &app->mtr_result;
        char head[PMX_MAX_HOST + PMX_MAX_IP + 64];
        const bool named = strcmp(m->target, m->target_addr) != 0;
        snprintf(head, sizeof(head), "%s%s%s   %zu hop%s%s", m->target, named ? "   " : "",
                 named ? m->target_addr : "", m->hop_count, m->hop_count == 1 ? "" : "s",
                 m->reached ? "" : ", the host did not answer");
        gui_note(m->reached ? GUI_ICON_CHECK : GUI_ICON_ALERT, head, m->reached ? t->ok : t->warn);
        if (m->hop_count > 0) path_table(app);
    }
    gui_card_end();
}

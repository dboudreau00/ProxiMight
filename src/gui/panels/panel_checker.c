#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

void panel_checker(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_checker *chk = pmx_engine_checker(app->engine);

    if (gui_card_begin("##checkcard", 0)) {
        gui_section_header(GUI_ICON_REFRESH, "Proxy checker",
                           "Reachability, handshake and latency for each proxy.");
        gui_vspace(8 * s);

        if (gui_primary_button("Check all enabled", GUI_ICON_REFRESH)) {
            pmx_checker_set_opts(chk, &pf->settings.check);
            for (size_t i = 0; i < pf->proxy_count; i++) {
                if (pf->proxies[i].enabled) {
                    pmx_checker_submit(chk, &pf->proxies[i]);
                }
            }
            gui_app_status(app, "Checking all enabled proxies…");
        }
        igSameLine(0, 16 * s);
        igTextUnformatted("Measure egress IP", NULL);
        igSameLine(0, 8 * s);
        if (gui_toggle("##egress", &pf->settings.check.measure_egress_ip)) {
            pmx_checker_set_opts(chk, &pf->settings.check);
        }
        igSameLine(0, 16 * s);
        {
            size_t pend = pmx_checker_pending(chk);
            if (pend > 0) {
                char pb[48];
                snprintf(pb, sizeof(pb), "%zu in progress…", pend);
                igTextDisabled("%s", pb);
            }
        }
        gui_vspace(8 * s);

        if (pf->settings.check.measure_egress_ip) {
            gui_note(GUI_ICON_GLOBE,
                     "Egress-IP measurement makes a real outbound request through "
                     "each proxy to a third-party IP-echo service. That reveals "
                     "your use of the proxy to that service — off by default.",
                     t->warn);
            gui_vspace(8 * s);
        }

        ImGuiTableFlags tf = ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                             ImGuiTableFlags_SizingStretchProp;
        if (igBeginTable("##checktbl", 6, tf, v2(0, 0), 0)) {
            igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 20 * s, 0);
            igTableSetupColumn("Proxy", ImGuiTableColumnFlags_WidthStretch, 0.26f, 0);
            igTableSetupColumn("Endpoint", ImGuiTableColumnFlags_WidthStretch, 0.24f, 0);
            igTableSetupColumn("Latency", ImGuiTableColumnFlags_WidthFixed, 80 * s, 0);
            igTableSetupColumn("Result", ImGuiTableColumnFlags_WidthStretch, 0.34f, 0);
            igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 44 * s, 0);
            igTableHeadersRow();

            for (size_t i = 0; i < pf->proxy_count; i++) {
                pmx_proxy *p = &pf->proxies[i];
                const pmx_check_result *r = gui_app_find_check(app, p->id, -1);
                igTableNextRow(0, 0);
                igPushID_Int((int)i + 1);

                igTableSetColumnIndex(0);
                const float *dc = t->text_faint;
                if (r != NULL) {
                    dc = (r->status == PMX_OK) ? t->ok
                         : r->reachable        ? t->warn
                                               : t->danger;
                }
                float cx = 0, cy = 0;
                guix_cursor_screen(&cx, &cy);
                guix_draw_circle_filled(cx + 6 * s, cy + igGetTextLineHeight() * 0.5f,
                                        5 * s, gui_theme_u32(dc), 16);
                igDummy(v2(14 * s, igGetTextLineHeight()));

                igTableSetColumnIndex(1);
                igTextUnformatted(p->label, NULL);
                igTableSetColumnIndex(2);
                char ep[300];
                snprintf(ep, sizeof(ep), "%s:%u", p->host, (unsigned)p->port);
                igTextUnformatted(ep, NULL);

                igTableSetColumnIndex(3);
                if (r != NULL && r->latency_ms >= 0) {
                    char lb[24];
                    snprintf(lb, sizeof(lb), "%d ms", r->latency_ms);
                    igTextUnformatted(lb, NULL);
                } else {
                    igTextDisabled("—");
                }

                igTableSetColumnIndex(4);
                if (r != NULL) {
                    igTextUnformatted(r->message, NULL);
                    if (r->egress_ip[0]) {
                        igSameLine(0, 6 * s);
                        char eg[80];
                        snprintf(eg, sizeof(eg), "(%s)", r->egress_ip);
                        igTextDisabled("%s", eg);
                    }
                } else {
                    igTextDisabled("not tested");
                }

                igTableSetColumnIndex(5);
                if (gui_icon_button("##test", GUI_ICON_PLAY, "Test this proxy",
                                    GUI_BTN_GHOST)) {
                    pmx_checker_set_opts(chk, &pf->settings.check);
                    pmx_checker_submit(chk, p);
                }
                igPopID();
            }
            igEndTable();
        }

        if (pf->proxy_count == 0) {
            igPushStyleColor_Vec4(ImGuiCol_Text,
                                  v4(t->text_faint[0], t->text_faint[1], t->text_faint[2], 1));
            igTextWrapped("Add proxies first, then check them here.");
            igPopStyleColor(1);
        }
        gui_card_end();
    }
}

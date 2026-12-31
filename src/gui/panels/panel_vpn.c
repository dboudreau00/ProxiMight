#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

static const char *client_name(pmx_vpn_kind k) {
    return k == PMX_VPN_WIREGUARD ? "WireGuard" : "OpenVPN";
}

/* Looking for the clients touches the disk, so not on every frame. */
static void refresh_clients(gui_app *app) {
    const uint64_t now = pmx_now_ms();
    if (now < app->vpn_clients_next_ms) return;
    app->vpn_clients_next_ms = now + 2000;
    const pmx_profile_settings *st = &pmx_engine_profile(app->engine)->settings;
    pmx_vpn_client_detect(PMX_VPN_WIREGUARD, st->wireguard_path,
                          &app->vpn_clients[PMX_VPN_WIREGUARD]);
    pmx_vpn_client_detect(PMX_VPN_OPENVPN, st->openvpn_path,
                          &app->vpn_clients[PMX_VPN_OPENVPN]);
}

void gui_import_vpn(gui_app *app, const char *path) {
    pmx_vpn *v = NULL;
    if (pmx_profile_import_vpn(pmx_engine_profile(app->engine), path, &v) != PMX_OK ||
        v == NULL) {
        gui_app_error(app, "That file is not a usable OpenVPN or WireGuard configuration.");
        return;
    }
    app->sel_vpn = v->id;
    char msg[PMX_MAX_LABEL + 32];
    snprintf(msg, sizeof(msg), "Imported \"%s\".", v->label);
    gui_commit(app, "Import tunnel");
    gui_app_status(app, msg);
}

static void vpn_row(gui_app *app, const pmx_vpn *v) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const float h = 52 * s;
    float x, y, w;
    const bool selected = app->sel_vpn == v->id;
    igPushID_Int((int)v->id);
    if (gui_list_row("##row", selected, h, &x, &y, &w)) app->sel_vpn = v->id;
    gui_icon(GUI_ICON_SHIELD, x + 10 * s, y + 15 * s, 22 * s,
             gui_theme_u32(selected ? t->accent : t->text_dim));
    bool cut = guix_draw_text_fit(x + 42 * s, y + 7 * s, gui_theme_u32(t->text),
                                  v->label[0] ? v->label : "(unnamed)", 17, GUIX_BODY,
                                  w - 54 * s);
    char sub[PMX_MAX_HOST + 48];
    if (v->endpoint_count > 0)
        snprintf(sub, sizeof(sub), "%s   %s:%u", client_name(v->kind),
                 v->endpoints[0].host, (unsigned)v->endpoints[0].port);
    else
        snprintf(sub, sizeof(sub), "%s   no server", client_name(v->kind));
    cut |= guix_draw_text_fit(x + 42 * s, y + 28 * s, gui_theme_u32(t->text_dim), sub, 14,
                              GUIX_BODY, w - 54 * s);
    if (cut) igSetItemTooltip("%s\n%s", v->label, sub);
    igPopID();
}

static void detail(const gui_theme *t, const char *name, const char *value) {
    if (value == NULL || value[0] == '\0') return;
    igTableNextRow(0, 0);
    igTableNextColumn();
    igPushStyleColor_Vec4(ImGuiCol_Text, v4(t->text_dim[0], t->text_dim[1],
                                            t->text_dim[2], 1));
    igTextUnformatted(name, NULL);
    igPopStyleColor(1);
    igTableNextColumn();
    igTextWrapped("%s", value);
}

static void tunnel_control(gui_app *app, const pmx_vpn *v) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_vpn_runner *runner = pmx_engine_vpn_runner(app->engine);
    const pmx_vpn_client *client = &app->vpn_clients[v->kind];
    const gui_job *job = &app->vpn_job;
    const bool working = job->kind == GUI_JOB_VPN_UP || job->kind == GUI_JOB_VPN_DOWN ||
                         app->vpn_next != GUI_JOB_NONE;
    const bool mine = working && (app->vpn_next != GUI_JOB_NONE ? app->vpn_next_id
                                                                : job->vpn.id) == v->id;
    const pmx_vpn_state st = pmx_vpn_runner_state(runner, v->id);
    const char *msg = pmx_vpn_runner_message(runner, v->id);

    if (st == PMX_VPN_RUNNING && job->kind == GUI_JOB_NONE &&
        (!app->vpn_status_valid || app->vpn_status_id != v->id ||
         pmx_now_ms() >= app->vpn_status_next_ms))
        gui_job_begin(app, GUI_JOB_VPN_QUERY, v, client);
    const pmx_vpn_status *vs =
        app->vpn_status_valid && app->vpn_status_id == v->id && st == PMX_VPN_RUNNING
            ? &app->vpn_status : NULL;

    const char *label = "Not connected";
    const float *color = t->text_dim;
    if (mine && (job->kind == GUI_JOB_VPN_DOWN || app->vpn_next == GUI_JOB_VPN_DOWN)) {
        label = "Disconnecting";
        color = t->warn;
    }
    else if (mine || st == PMX_VPN_STARTING) { label = "Connecting"; color = t->warn; }
    else if (st == PMX_VPN_FAILED) { label = "Failed"; color = t->danger; }
    else if (st == PMX_VPN_RUNNING) {
        label = "Client running, tunnel not confirmed";
        color = t->warn;
        if (vs != NULL && vs->verified && vs->connected) {
            label = "Connected";
            color = t->ok;
        }
    }
    const bool up = st == PMX_VPN_RUNNING || st == PMX_VPN_STARTING;
    gui_job_kind vpn_updown = GUI_JOB_NONE;
    const char *button = up ? "Disconnect" : "Connect";
    const float bw = gui_button_width(button, true, 0);
    char more[PMX_MAX_MSG + 2];
    gui_sentence(more, sizeof(more), vs != NULL && vs->detail[0] ? vs->detail
                                     : st != PMX_VPN_DOWN ? msg : "");
    igPushStyleColor_Vec4(ImGuiCol_Text, v4(color[0], color[1], color[2], 1));
    /* The label takes the state's color; the detail below it is dimmed anyway. */
    gui_row_begin(label, more, bw, 33 * s);
    igPopStyleColor(1);
    igBeginDisabled(working || (!up && !client->found));
    if (gui_button("##updown", up ? GUI_ICON_STOP : GUI_ICON_PLAY, true, button,
                   up ? GUI_BTN_DANGER : GUI_BTN_PRIMARY, 0))
        vpn_updown = up ? GUI_JOB_VPN_DOWN : GUI_JOB_VPN_UP;
    igEndDisabled();
    gui_row_end();
    if (vpn_updown != GUI_JOB_NONE) gui_vpn_request(app, vpn_updown, v->id);
    if (!client->found) {
        char need[96];
        snprintf(need, sizeof(need), "%s is not installed on this PC.", client_name(v->kind));
        gui_note(GUI_ICON_ALERT, need, t->warn);
    } else if (!up && v->kind == PMX_VPN_WIREGUARD && !pmx_proc_is_elevated()) {
        gui_note(GUI_ICON_SHIELD, "WireGuard needs ProxiMight to run as administrator.",
                 t->warn);
    } else if (!up) {
        gui_paragraph(v->full_tunnel
            ? "Connecting sends all traffic of this PC through the tunnel."
            : "Connecting sends part of this PC's traffic through the tunnel.");
    }
}

static void vpn_editor(gui_app *app, pmx_vpn *v) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    igPushID_Int((int)v->id);
    gui_card_title(v->label[0] ? v->label : "Tunnel", 0);
    tunnel_control(app, v);
    gui_vspace(2 * s);
    gui_rule();
    gui_field_label("Name");
    if (gui_text(app, "##label", "Tunnel name", v->label, sizeof(v->label)))
        gui_commit(app, "Rename tunnel");
    gui_vspace(2 * s);
    if (gui_toggle_row("##on", "Allow its servers during lockdown", NULL, &v->enabled))
        gui_commit(app, "Change tunnel");
    gui_rule();

    gui_subtitle("Servers");
    if (igBeginTable("##eps", 3, ImGuiTableFlags_BordersInnerH |
                                 ImGuiTableFlags_NoPadOuterX |
                                 ImGuiTableFlags_SizingStretchProp, v2(0, 0), 0)) {
        igTableSetupColumn("Host", ImGuiTableColumnFlags_WidthStretch, 1, 0);
        igTableSetupColumn("Port", ImGuiTableColumnFlags_WidthFixed, 84 * s, 0);
        igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 32 * s, 0);
        for (size_t i = 0; i < v->endpoint_count; i++) {
            char port[24];
            snprintf(port, sizeof(port), "%u %s", (unsigned)v->endpoints[i].port,
                     v->endpoints[i].udp ? "UDP" : "TCP");
            igTableNextRow(0, 0);
            igPushID_Int((int)i);
            igTableNextColumn();
            gui_cell(v->endpoints[i].host, t->text, GUIX_MONO);
            igTableNextColumn();
            gui_cell(port, t->text_dim, GUIX_BODY);
            igTableNextColumn();
            if (gui_icon_button("##trace", GUI_ICON_ROUTE, "Trace the network path",
                                GUI_BTN_GHOST))
                gui_app_start_path_scan(app, v->endpoints[i].host);
            igPopID();
        }
        igEndTable();
    }
    /* Only the listed servers are allowed during lockdown, so a client that moves
     * on to one that was dropped here gets blocked by our own kill switch. */
    if (v->endpoints_truncated)
        gui_note(GUI_ICON_ALERT, "This configuration has more servers than can be listed. "
                 "Lockdown blocks the ones that are missing here.", t->warn);
    char why[160] = "";
    if (pmx_vpn_validate(v, why, sizeof(why)) != PMX_OK && why[0]) {
        char say[170];
        gui_sentence(say, sizeof(say), why);
        gui_note(GUI_ICON_ALERT, say, t->warn);
    }

    gui_vspace(2 * s);
    gui_subtitle("Configuration");
    if (igBeginTable("##kv", 2, ImGuiTableFlags_NoPadOuterX |
                                ImGuiTableFlags_SizingStretchProp, v2(0, 0), 0)) {
        igTableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 130 * s, 0);
        igTableSetupColumn("", ImGuiTableColumnFlags_WidthStretch, 1, 0);
        detail(t, "Type", client_name(v->kind));
        detail(t, "File", v->config_path);
        detail(t, "Routes", v->full_tunnel ? "All traffic" : "Only some addresses");
        if (v->kind == PMX_VPN_WIREGUARD) {
            detail(t, "Address", v->address);
            detail(t, "Allowed IPs", v->allowed_ips);
            detail(t, "Peer key", v->peer_public_key);
        } else {
            detail(t, "Device", v->dev);
            detail(t, "Cipher", v->cipher);
            detail(t, "Digest", v->auth_digest);
        }
        detail(t, "DNS", v->dns);
        char mtu[16] = "";
        if (v->mtu > 0) snprintf(mtu, sizeof(mtu), "%d", v->mtu);
        detail(t, "MTU", mtu);
        char has[96];
        snprintf(has, sizeof(has), "%s%s%s%s", v->has_private_key ? "Private key   " : "",
                 v->has_preshared_key ? "Preshared key   " : "",
                 v->has_inline_secrets ? "Inline keys   " : "",
                 v->requires_user_pass ? "Asks for a sign-in" : "");
        detail(t, "Secrets", has[0] ? has : "None");
        char cmd[PMX_MAX_PATH * 2 + 160];
        if (app->vpn_clients[v->kind].found &&
            pmx_vpn_bringup_command(v, &app->vpn_clients[v->kind], cmd, sizeof(cmd)) == PMX_OK)
            detail(t, "Command", cmd);
        igEndTable();
    }
    gui_paragraph("Keys stay in that file. ProxiMight does not copy them.");
    gui_vspace(4 * s);
    /* A running tunnel would keep running with nothing left here to stop it. */
    const pmx_vpn_state st = pmx_vpn_runner_state(pmx_engine_vpn_runner(app->engine), v->id);
    const bool up = st == PMX_VPN_RUNNING || st == PMX_VPN_STARTING;
    igBeginDisabled(up);
    if (gui_danger_button("Remove tunnel", GUI_ICON_TRASH))
        gui_app_request_delete(app, GUI_ACT_DEL_VPN, v->id, v->label);
    igEndDisabled();
    if (up && igIsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        igSetTooltip("Disconnect the tunnel first.");
    igPopID();
}

static void clients_card(gui_app *app, float w, float h) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_profile_settings *st = &pmx_engine_profile(app->engine)->settings;
    gui_card_begin("##clients", w, h);
    gui_card_title("VPN programs", 0);
    for (int k = 0; k < 2; k++) {
        const pmx_vpn_client *c = &app->vpn_clients[k];
        char *path = k == PMX_VPN_WIREGUARD ? st->wireguard_path : st->openvpn_path;
        igPushID_Int(k);
        float x, y, cw, tw;
        guix_cursor_screen(&x, &y);
        guix_content_avail(&cw, NULL);
        const char *state = c->found ? "Installed" : "Not installed";
        const float *color = c->found ? t->ok : t->text_faint;
        guix_calc_text_px(state, 15, GUIX_BODY, &tw, NULL);
        guix_draw_text_px(x, y, gui_theme_u32(t->text), client_name((pmx_vpn_kind)k), 17,
                          GUIX_BODY);
        guix_draw_text_px(x + cw - tw, y + 1 * s, gui_theme_u32(color), state, 15,
                          GUIX_BODY);
        igDummy(v2(1, 20 * s));
        if (gui_text(app, "##path", c->found ? c->path : "Path to the program", path,
                     PMX_MAX_PATH)) {
            app->vpn_clients_next_ms = 0;
            gui_commit(app, "Change VPN program path");
        }
        igPopID();
        gui_vspace(2 * s);
    }
    gui_card_end();
}

void panel_vpn(gui_app *app) {
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    gui_split sp = gui_split_layout(pf->vpn_count);
    const float clients_h = 214 * s;
    /* On a low window the two cards of the left column cannot share the height. */
    const bool tight = !sp.stacked && sp.list_h < clients_h + 200 * s;
    refresh_clients(app);

    const bool column = !sp.stacked;
    if (column) {
        igBeginChild_Str("##left", v2(sp.list_w, sp.list_h), ImGuiChildFlags_NavFlattened, 0);
    }
    gui_card_begin("##list", 0, sp.stacked ? sp.list_h
                              : tight ? 200 * s : sp.list_h - clients_h - 14 * s);
    gui_card_title("Tunnels", gui_button_width("Import", true, 0));
    if (gui_primary_button("Import", GUI_ICON_PLUS))
        gui_act_queue(app, GUI_ACT_BROWSE_VPN, PMX_ID_NONE);
    gui_vspace(1 * s);
    igBeginChild_Str("##rows", v2(0, 0), ImGuiChildFlags_NavFlattened, 0);
    igPushStyleVar_Vec2(ImGuiStyleVar_ItemSpacing, v2(0, 2 * s));
    if (pf->vpn_count == 0) gui_empty(GUI_ICON_SHIELD, "No tunnels yet.", NULL);
    for (size_t i = 0; i < pf->vpn_count; i++) vpn_row(app, &pf->vpns[i]);
    igPopStyleVar(1);
    igEndChild();
    gui_card_end();
    if (column) {
        gui_vspace(0);
        clients_card(app, 0, clients_h);
        igEndChild();
    }
    gui_split_next(&sp);

    gui_card_begin("##edit", 0, sp.edit_h);
    pmx_vpn *sel = pmx_profile_find_vpn(pf, app->sel_vpn);
    if (sel != NULL) {
        vpn_editor(app, sel);
    } else if (gui_empty(GUI_ICON_SHIELD,
                         pf->vpn_count ? "Choose a tunnel to see it."
                                       : "Import an OpenVPN (.ovpn) or WireGuard (.conf) file. "
                                         "Proxy rules then work inside the tunnel.",
                         pf->vpn_count ? NULL : "Import tunnel")) {
        gui_act_queue(app, GUI_ACT_BROWSE_VPN, PMX_ID_NONE);
    }
    gui_card_end();
    if (sp.stacked) {
        gui_vspace(4 * s);
        clients_card(app, 0, 0);
    }
}

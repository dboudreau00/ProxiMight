#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

static void open_data_folder(const gui_app *app, const char *inside) {
    char dir[PMX_MAX_PATH];
    pmx_strlcpy(dir, app->profile_path, sizeof(dir));
    char *bs = strrchr(dir, '\\');
    char *fs = strrchr(dir, '/');
    char *cut = (fs != NULL && (bs == NULL || fs > bs)) ? fs : bs;
    if (cut != NULL) {
        cut[1] = '\0';
        snprintf(cut + 1, sizeof(dir) - (size_t)(cut + 1 - dir), "%s", inside);
        guix_open_folder(dir);
    }
}

static void profile_card(gui_app *app, float w) {
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    gui_card_begin("##profile", w, 0);
    gui_card_title("Profile", 0);
    gui_field_label("Name");
    if (gui_text(app, "##label", "Untitled profile", pf->label, sizeof(pf->label)))
        gui_commit(app, "Rename profile");
    gui_field_label("File");
    float cw;
    guix_content_avail(&cw, NULL);
    gui_cell(app->profile_path, app->theme.text_dim, GUIX_MONO);
    gui_vspace(2 * s);
    igBeginDisabled(!app->dirty);
    if (gui_primary_button("Save", GUI_ICON_CHECK))
        gui_act_queue(app, GUI_ACT_SAVE, PMX_ID_NONE);
    igEndDisabled();
    gui_flow(gui_button_width("Go back to saved", true, 0));
    igBeginDisabled(app->es.running);
    if (gui_secondary_button("Go back to saved", GUI_ICON_UNDO))
        gui_act_queue(app, GUI_ACT_RELOAD, PMX_ID_NONE);
    igEndDisabled();
    if (app->es.running && igIsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        igSetTooltip("Stop the engine first.");
    gui_flow(gui_button_width("Open folder", true, 0));
    if (gui_secondary_button("Open folder", GUI_ICON_FOLDER)) open_data_folder(app, "");
    gui_card_end();
}

static void general_card(gui_app *app, float w) {
    static const char *const themes[] = {"Dark", "Light"};
    const float s = guix_dpi_scale();
    pmx_profile_settings *st = &pmx_engine_profile(app->engine)->settings;
    gui_card_begin("##general", w, 0);
    gui_card_title("General", 0);
    int theme = app->dark ? 0 : 1;
    gui_row_begin("Appearance", NULL, 170 * s, gui_segmented_height());
    if (gui_segmented("##theme", themes, 2, &theme, NULL, 170 * s))
        gui_app_set_dark(app, theme == 0);
    gui_row_end();
    gui_rule();
    if (gui_toggle_row("##auto", "Start the engine when ProxiMight opens", NULL,
                       &st->autostart))
        gui_commit(app, "Change autostart");
    gui_rule();
    if (gui_toggle_row("##tray", "Minimize to the notification area", NULL,
                       &app->minimize_to_tray))
        app->ui_dirty = true;
    gui_card_end();
}

static void simulation_card(gui_app *app, float w) {
    const float s = guix_dpi_scale();
    pmx_profile_settings *st = &pmx_engine_profile(app->engine)->settings;
    gui_card_begin("##simulation", w, 0);
    gui_card_title("Simulation", 0);
    if (gui_toggle_row("##demo", "Make up sample connections", NULL,
                       &st->demo_traffic))
        gui_commit(app, "Change simulation");
    gui_rule();
    gui_row_begin("Time between samples (ms)",
                  app->es.running && !app->real_mode ? "Used from the next start" : NULL,
                  110 * s, 32 * s);
    igBeginChild_Str("##ms", v2(110 * s, 34 * s), ImGuiChildFlags_NavFlattened, 0);
    if (gui_number(app, "##demoint", &st->demo_interval_ms, 200, 10000))
        gui_commit(app, "Change simulation");
    igEndChild();
    gui_row_end();
    gui_card_end();
}

static void checker_card(gui_app *app, float w) {
    static const float wide[] = {2.2f, 1};
    pmx_check_opts *ck = &pmx_engine_profile(app->engine)->settings.check;
    bool changed = false;
    gui_card_begin("##checker", w, 0);
    gui_card_title("Proxy tests", 0);
    if (gui_grid_begin("##g1", 2, wide)) {
        gui_grid_next();
        gui_field_label("Connect through the proxy to");
        changed |= gui_text(app, "##host", "example.com", ck->probe_host,
                            sizeof(ck->probe_host));
        gui_grid_next();
        gui_field_label("Port");
        int port = (int)ck->probe_port;
        if (gui_number(app, "##port", &port, 1, 65535)) {
            ck->probe_port = (pmx_port)port;
            changed = true;
        }
        gui_grid_next();
        gui_field_label("Outside address service");
        changed |= gui_text(app, "##echo", "api.ipify.org", ck->egress_service,
                            sizeof(ck->egress_service));
        gui_grid_next();
        gui_field_label("Time limit (ms)");
        changed |= gui_number(app, "##tmo", &ck->timeout_ms, 500, 30000);
        gui_grid_end();
    }
    if (changed) {
        pmx_checker_set_opts(pmx_engine_checker(app->engine), ck);
        gui_commit(app, "Change proxy tests");
    }
    gui_card_end();
}

static void keys_card(gui_app *app, float w) {
    static const char *const keys[][2] = {
        {"Ctrl+S", "Save the profile"},    {"Ctrl+Z", "Undo"},
        {"Ctrl+Y", "Redo"},                {"Ctrl+P", "Start or stop the engine"},
        {"Ctrl+1 to 9", "Go to a section"}, {"Ctrl+Q", "Quit"},
    };
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    gui_card_begin("##keys", w, 0);
    gui_card_title("Keyboard", 0);
    for (size_t i = 0; i < PMX_ARRAY_LEN(keys); i++) {
        float x, y, cw;
        guix_cursor_screen(&x, &y);
        guix_content_avail(&cw, NULL);
        guix_draw_text_px(x, y + 2 * s, gui_theme_u32(t->accent), keys[i][0], 15, GUIX_MONO);
        guix_draw_text_fit(x + 128 * s, y, gui_theme_u32(t->text), keys[i][1], 17,
                           GUIX_BODY, cw - 128 * s);
        igDummy(v2(1, 21 * s));
    }
    gui_card_end();
}

static void about_card(gui_app *app, float w) {
    const float s = guix_dpi_scale();
    gui_card_begin("##about", w, 0);
    gui_card_title("ProxiMight " PMX_VERSION_STRING, 0);
    gui_paragraph("A proxy hides your address from the sites you visit. It does not encrypt "
                  "traffic by itself, and whoever runs the proxy can see where you connect.");
    gui_vspace(2 * s);
    if (gui_secondary_button("Open log folder", GUI_ICON_TERMINAL)) open_data_folder(app, "logs");
    gui_card_end();
}

void panel_settings(gui_app *app) {
    const float s = guix_dpi_scale();
    float w;
    guix_content_avail(&w, NULL);
    const bool stacked = w < 700 * s;
    const float gap = 14 * s, cw = stacked ? 0 : (w - gap) * 0.5f;

    gui_card_begin("##traffic", 0, 0);
    gui_card_title("Traffic", 0);
    gui_traffic_setup(app);
    gui_card_end();
    gui_vspace(2 * s);

    igBeginGroup();
    general_card(app, cw);
    gui_vspace(2 * s);
    profile_card(app, cw);
    gui_vspace(2 * s);
    keys_card(app, cw);
    igEndGroup();
    if (stacked) gui_vspace(2 * s);
    else igSameLine(0, gap);
    igBeginGroup();
    simulation_card(app, cw);
    gui_vspace(2 * s);
    checker_card(app, cw);
    gui_vspace(2 * s);
    about_card(app, cw);
    igEndGroup();
}

/*
 * gui_traffic.c: simulation or real traffic, and the jobs that take a while.
 *
 * Real mode is a choice the user made, so it stays chosen when it cannot start.
 * The simulated backend is never started in its place: the header says what is
 * missing and the setup below walks through it.
 */
#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <string.h>

/* ---- jobs --------------------------------------------------------------- */

static void job_worker(void *arg) {
    gui_job *j = (gui_job *)arg;
    gui_app *app = j->app;
    pmx_status st = PMX_OK;
    int elevate = GUIX_ELEVATE_FAILED;
    pmx_vpn_runner *runner = pmx_engine_vpn_runner(app->engine);
    switch (j->kind) {
    case GUI_JOB_START:     st = pmx_engine_start(app->engine); break;
    case GUI_JOB_STOP:      st = pmx_engine_stop(app->engine); break;
    case GUI_JOB_VPN_UP:    st = pmx_vpn_up(runner, &j->vpn, &j->client); break;
    case GUI_JOB_VPN_DOWN:  st = pmx_vpn_down(runner, &j->vpn, &j->client); break;
    case GUI_JOB_VPN_QUERY:
        st = pmx_vpn_query_status(runner, &j->vpn, &j->client, &j->vpn_status);
        break;
    case GUI_JOB_ELEVATE: {
        char args[2048];
        if (gui_restart_args(app->argc, app->argv, args, sizeof(args)))
            elevate = app->elevate(args);
        break;
    }
    default: break;
    }
    pmx_mutex_lock(j->mutex);
    j->result = st;
    j->elevate_result = elevate;
    j->done = true;
    pmx_mutex_unlock(j->mutex);
}

static bool job_done(gui_job *j) {
    pmx_mutex_lock(j->mutex);
    bool done = j->done;
    pmx_mutex_unlock(j->mutex);
    return done;
}

bool gui_busy(const gui_app *app) {
    return app->job.kind != GUI_JOB_NONE;
}

const char *gui_busy_text(const gui_app *app) {
    switch (app->job.kind) {
    case GUI_JOB_START:    return "Starting";
    case GUI_JOB_STOP:     return "Stopping";
    case GUI_JOB_ELEVATE:  return "Waiting for Windows";
    default:               return "";
    }
}

static void refresh_status(gui_app *app) {
    pmx_engine_get_status(app->engine, &app->es);
    pmx_lockdown *ld = pmx_engine_lockdown(app->engine);
    pmx_strlcpy(app->ld_firewall, pmx_lockdown_firewall_name(ld),
                sizeof(app->ld_firewall));
    app->ld_failures = pmx_lockdown_consecutive_failures(ld);
    app->ld_successes = pmx_lockdown_consecutive_successes(ld);
    app->ld_backup = pmx_lockdown_backup_available(ld);
}

static void reset_flows(gui_app *app) {
    gui_flow_counters(&app->es, app->flow_base);
    memset(app->flows, 0, sizeof(app->flows));
    app->hist_len = 0;
    app->hist_primed = false;
}

/* The engine is stopped and nothing else is running. */
static bool use_backend(gui_app *app, bool real) {
    pmx_backend *now = pmx_engine_backend(app->engine);
    if (now->caps.simulated == !real) return true;
    pmx_backend *next = real ? app->make_platform() : pmx_backend_stub_create();
    /* The platform factory may hand back the simulation when it has nothing
     * better. That is a refusal here, never a substitute. */
    if (next == NULL || next->caps.simulated == real ||
        pmx_engine_set_backend(app->engine, next) != PMX_OK) {
        if (next != NULL) next->destroy(next);
        return false;
    }
    refresh_status(app);
    reset_flows(app);
    return true;
}

static void job_collect(gui_app *app, gui_job *j) {
    pmx_thread_join(j->thread);
    const gui_job_kind kind = j->kind;
    const pmx_status st = j->result;
    j->kind = GUI_JOB_NONE;
    j->thread = NULL;
    j->done = false;
    if (j == &app->job) refresh_status(app);

    switch (kind) {
    case GUI_JOB_START:
        if (st == PMX_OK) {
            app->start_error[0] = '\0';
        } else {
            snprintf(app->start_error, sizeof(app->start_error),
                     "Did not start: %s", pmx_status_str(st));
            PMX_LOGE("Engine did not start: %s", pmx_status_str(st));
            gui_app_error(app, app->start_error);
            app->want_window = true;
        }
        break;
    case GUI_JOB_STOP:
        if (pmx_engine_backend(app->engine)->caps.simulated == app->real_mode) {
            /* Stopped in order to change the mode. */
            if (app->real_mode) gui_check_platform(app);
            else use_backend(app, false);
        }
        break;
    case GUI_JOB_VPN_UP:
        app->vpn_status_valid = false;
        app->vpn_status_next_ms = 0;
        if (st == PMX_OK) gui_app_status(app, "Tunnel started.");
        else gui_app_error(app, st == PMX_ERR_PERMISSION
            ? "WireGuard needs ProxiMight to run as administrator."
            : "The tunnel did not start. The system log has the reason.");
        break;
    case GUI_JOB_VPN_DOWN:
        app->vpn_status_valid = false;
        if (st == PMX_OK) gui_app_status(app, "Tunnel stopped.");
        else gui_app_error(app, "The tunnel could not be stopped.");
        break;
    case GUI_JOB_VPN_QUERY:
        app->vpn_status = j->vpn_status;
        app->vpn_status_id = j->vpn.id;
        app->vpn_status_valid = true;
        app->vpn_status_next_ms = pmx_now_ms() + 5000;
        break;
    case GUI_JOB_ELEVATE:
        if (j->elevate_result == GUIX_ELEVATE_STARTED) {
            /* The new copy is up and waits for this one to let go of the data
             * folder. If the save fails now, keep the edits for it to offer. */
            if (app->exit_save && !gui_app_save(app)) gui_app_session_end(app);
            app->exit_now = true;
        } else {
            app->exit_kind = GUI_EXIT_NONE;
            app->exit_save = false;
            gui_app_error(app, j->elevate_result == GUIX_ELEVATE_DECLINED
                ? "Administrator rights were not granted. Nothing changed."
                : "Windows could not restart ProxiMight as administrator.");
        }
        break;
    default: break;
    }
}

bool gui_job_begin(gui_app *app, gui_job_kind kind, const pmx_vpn *v,
                   const pmx_vpn_client *client) {
    gui_job *j = kind >= GUI_JOB_VPN_UP ? &app->vpn_job : &app->job;
    if (j->kind != GUI_JOB_NONE) return false;
    memset(&j->vpn_status, 0, sizeof(j->vpn_status));
    if (v != NULL) j->vpn = *v;
    if (client != NULL) j->client = *client;
    j->done = false;
    j->since_ms = pmx_now_ms();
    j->kind = kind;
    if (pmx_thread_start(job_worker, j, &j->thread) != PMX_OK) {
        j->kind = GUI_JOB_NONE;
        gui_app_error(app, "Could not start a worker thread.");
        return false;
    }
    /* Starting or stopping usually takes a few milliseconds. Waiting that long
     * here keeps the window from flashing disabled for a frame or two. */
    for (int i = 0; i < 25 && kind <= GUI_JOB_STOP; i++) {
        if (job_done(j)) {
            job_collect(app, j);
            break;
        }
        pmx_sleep_ms(4);
    }
    return true;
}

void gui_job_poll(gui_app *app) {
    if (app->job.kind != GUI_JOB_NONE && job_done(&app->job)) job_collect(app, &app->job);
    if (app->vpn_job.kind != GUI_JOB_NONE && job_done(&app->vpn_job))
        job_collect(app, &app->vpn_job);
}

void gui_job_finish(gui_app *app) {
    /* Collecting one can begin the next: a stop that was part of a mode change. */
    while (app->job.kind != GUI_JOB_NONE || app->vpn_job.kind != GUI_JOB_NONE) {
        gui_job_poll(app);
        pmx_sleep_ms(4);
    }
}

bool gui_restart_args(int argc, char **argv, char *out, size_t cap) {
    static const char *const keep[] = {"--panel=", "--theme=", "--size=", "--scale=", "--log=",
                                       "--test-conn=", "--autostart", "--backend="};
    size_t used = 0;
    out[0] = '\0';
    for (int i = 1; i < argc; i++) {
        bool ok = strpbrk(argv[i], "\"\r\n") == NULL;
        if (ok) {
            ok = false;
            for (size_t k = 0; k < PMX_ARRAY_LEN(keep) && !ok; k++)
                ok = strncmp(argv[i], keep[k], strlen(keep[k])) == 0;
        }
        const size_t n = strlen(argv[i]);
        if (!ok || argv[i][n - 1] == '\\') continue; /* a last backslash would eat the quote */
        if (used + n + 4 > cap) return false;
        used += (size_t)snprintf(out + used, cap - used, "\"%s\" ", argv[i]);
    }
    /* Tells the new copy to wait until this one lets go of the data folder. */
    if (used + 12 > cap) return false;
    snprintf(out + used, cap - used, "--restarted");
    return true;
}

void gui_vpn_request(gui_app *app, gui_job_kind kind, pmx_id id) {
    app->vpn_next = kind;
    app->vpn_next_id = id;
    if (app->vpn_job.kind != GUI_JOB_NONE) return; /* asked again from the pump */
    app->vpn_next = GUI_JOB_NONE;
    const pmx_vpn *v = pmx_profile_find_vpn(pmx_engine_profile(app->engine), id);
    if (v != NULL) gui_job_begin(app, kind, v, &app->vpn_clients[v->kind]);
}

/* ---- the mode ------------------------------------------------------------ */

bool gui_real_ready(const gui_app *app) {
    return app->real_mode && app->platform == PMX_PLATFORM_READY &&
           !pmx_engine_backend(app->engine)->caps.simulated;
}

void gui_check_platform(gui_app *app) {
    app->platform_detail[0] = '\0';
    app->platform = app->probe(app->platform_detail, sizeof(app->platform_detail));
    char script[PMX_MAX_PATH + 24];
    app->has_fetch_script = false;
    if (guix_program_dir(script, PMX_MAX_PATH)) {
        const size_t n = strlen(script);
        snprintf(script + n, sizeof(script) - n, "/get-windivert.ps1");
        app->has_fetch_script = guix_path_kind(script) == GUIX_PATH_FILE;
    }
    if (app->real_mode && app->platform == PMX_PLATFORM_READY && !app->es.running &&
        !gui_busy(app) && !use_backend(app, true)) {
        app->platform = PMX_PLATFORM_BAD_DRIVER;
        pmx_strlcpy(app->platform_detail, "The driver files are there but could not be loaded.",
                    sizeof(app->platform_detail));
    }
    PMX_LOGI("Real traffic: %s", app->platform == PMX_PLATFORM_READY
             ? "ready" : app->platform_detail[0] ? app->platform_detail : "not ready");
}

void gui_set_real_mode(gui_app *app, bool real) {
    if (gui_busy(app) || app->real_mode == real) return;
    gui_review_cancel(app);
    app->real_mode = real;
    app->ui_dirty = true;
    app->start_error[0] = '\0';
    app->setup_step = 0;
    if (app->es.running) {
        /* job_collect swaps the backend once it has stopped. */
        gui_job_begin(app, GUI_JOB_STOP, NULL, NULL);
    } else if (real) {
        gui_check_platform(app);
    } else if (!use_backend(app, false)) {
        gui_app_error(app, "Could not switch to simulation.");
    }
}

void gui_engine_start(gui_app *app) {
    if (gui_busy(app) || (app->es.running && !app->es.backend_lost)) return;
    if (app->exit_kind != GUI_EXIT_NONE) {
        app->want_window = true; /* the question about leaving comes first */
        return;
    }
    if (app->es.running) {
        gui_job_begin(app, GUI_JOB_START, NULL, NULL);
        return;
    }
    app->start_error[0] = '\0';
    if (!app->real_mode && !use_backend(app, false)) {
        gui_app_error(app, "Could not switch to simulation.");
        return;
    }
    if (app->real_mode) {
        gui_check_platform(app);
        if (!gui_real_ready(app)) {
            app->open_traffic = true;
            app->want_window = true;
            return;
        }
        if (gui_review_needed(app)) {
            gui_review_begin(app);
            return;
        }
    }
    gui_job_begin(app, GUI_JOB_START, NULL, NULL);
}

void gui_engine_stop(gui_app *app) {
    if (!gui_busy(app) && app->es.running) gui_job_begin(app, GUI_JOB_STOP, NULL, NULL);
}

void gui_engine_toggle(gui_app *app) {
    if (app->es.running) gui_engine_stop(app);
    else gui_engine_start(app);
}

/* ---- wording ------------------------------------------------------------- */

static const char *missing_short(pmx_platform_state p) {
    switch (p) {
    case PMX_PLATFORM_NO_DRIVER:   return "driver files missing";
    case PMX_PLATFORM_BAD_DRIVER:  return "driver files not usable";
    case PMX_PLATFORM_OTHER_DRIVER: return "another WinDivert version is running";
    case PMX_PLATFORM_NOT_ADMIN:   return "needs administrator rights";
    case PMX_PLATFORM_UNSUPPORTED: return "not available on this system";
    default:                       return "not ready";
    }
}

bool gui_main_proxy(const gui_app *app, pmx_status *st) {
    *st = app->es.main_proxy_status;
    return app->es.main_proxy_checked;
}

/* Only the backup mode has a state for this. Both blocking modes do the same with the
 * traffic, so both say it. */
bool gui_on_backup(const gui_app *app) {
    return app->es.lockdown_state == PMX_LD_FAILING_OVER ||
           (app->es.lockdown_state == PMX_LD_TRIPPED_BLOCKING && app->ld_failures > 0 &&
            app->ld_backup);
}

const char *gui_mode_text(const gui_app *app, const float **color, char *buf,
                          size_t cap) {
    const gui_theme *t = &app->theme;
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    char fault[PMX_MAX_MSG] = "is down";
    pmx_status st;
    if (gui_main_proxy(app, &st) && st != PMX_OK) gui_proxy_fault(app, st, fault, sizeof(fault));
    if (gui_busy(app)) {
        *color = t->warn;
        snprintf(buf, cap, "%s", gui_busy_text(app));
    } else if (app->es.running && app->es.backend_lost) {
        *color = t->danger;
        snprintf(buf, cap, "%s   /   Interception stopped, rules are not applied",
                 app->real_mode ? "Real traffic" : "Simulation");
    } else if (!app->real_mode) {
        *color = t->warn;
        pmx_strlcpy(buf, "Simulation   /   Your apps are not affected", cap);
    } else if (!app->es.running && !gui_real_ready(app)) {
        *color = t->danger;
        snprintf(buf, cap, "Real traffic   /   Off, %s", missing_short(app->platform));
    } else if (app->start_error[0]) {
        *color = t->danger;
        snprintf(buf, cap, "Real traffic   /   %s", app->start_error);
    } else if (!app->es.running) {
        *color = t->text_faint;
        pmx_strlcpy(buf, "Real traffic   /   Off, apps connect directly", cap);
    } else if (app->es.lockdown_blocking && app->es.lockdown_endpoints == 0) {
        *color = t->danger;
        pmx_strlcpy(buf, "Real traffic   /   No proxy is on, everything is blocked", cap);
    } else if (app->es.lockdown_state == PMX_LD_FAILED_OPEN) {
        *color = t->danger;
        if (gui_lockdown_blocks(&pf->lockdown))
            pmx_strlcpy(buf, "Real traffic   /   Lockdown is not blocking", cap);
        else
            snprintf(buf, cap, "Real traffic   /   Proxy %s, apps connect directly", fault);
    } else if (app->es.lockdown_unchecked) {
        /* Before all that says "blocking": nobody knows that now. */
        *color = t->warn;
        pmx_strlcpy(buf, "Real traffic   /   Lockdown cannot be checked right now", cap);
    } else if (gui_on_backup(app)) {
        *color = t->warn;
        snprintf(buf, cap, "Real traffic   /   First proxy %s, another one works", fault);
    } else if (app->es.lockdown_state == PMX_LD_TRIPPED_BLOCKING && app->ld_failures > 0) {
        *color = t->danger;
        snprintf(buf, cap, "Real traffic   /   Proxy %s, lockdown is blocking", fault);
    } else if (app->es.lockdown_blocking && app->es.lockdown_error != PMX_OK) {
        *color = t->danger;
        pmx_strlcpy(buf, "Real traffic   /   Lockdown could not be updated", cap);
    } else if (app->es.lockdown_lookups == PMX_LOOKUPS_OPEN) {
        *color = t->warn;
        pmx_strlcpy(buf, "Real traffic   /   Rules are in force, DNS lookups stay open", cap);
    } else {
        *color = t->ok;
        pmx_strlcpy(buf, "Real traffic   /   Rules are in force", cap);
    }
    return buf;
}

bool gui_lockdown_blocks(const pmx_lockdown_policy *p) {
    return p->mode == PMX_LOCKDOWN_FAIL_CLOSED || p->mode == PMX_LOCKDOWN_FAIL_BACKUP;
}

size_t gui_lockdown_endpoints(const pmx_profile *pf) {
    size_t n = 0;
    for (size_t i = 0; i < pf->proxy_count; i++) n += pf->proxies[i].enabled;
    for (size_t i = 0; i < pf->vpn_count; i++)
        if (pf->vpns[i].enabled) n += pf->vpns[i].endpoint_count;
    return n;
}

const char *gui_lockdown_text(const gui_app *app, const float **color) {
    const gui_theme *t = &app->theme;
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    const pmx_lockdown_mode mode = pf->lockdown.mode;
    *color = t->text_dim;
    if (mode == PMX_LOCKDOWN_OFF) return "Lockdown off";
    if (!app->es.running) return "Lockdown not active";
    if (!app->real_mode) return "Lockdown simulated";
    if (!app->es.lockdown_blocking) {
        if (app->es.lockdown_state == PMX_LD_WATCHING) {
            *color = t->warn;
            return "Watching, not blocking";
        }
        *color = t->danger;
        return "Lockdown not blocking";
    }
    if (app->es.lockdown_endpoints == 0) {
        *color = t->danger;
        return "Everything is blocked";
    }
    if (app->es.lockdown_error != PMX_OK) {
        *color = t->danger;
        return "Lockdown not updated"; /* the filters from before still block */
    }
    if (app->es.lockdown_unchecked) {
        *color = t->warn;
        return "Lockdown not checked";
    }
    if (gui_on_backup(app)) {
        *color = t->warn;
        return "Lockdown, on backup";
    }
    switch (app->es.lockdown_state) {
    case PMX_LD_TRIPPED_BLOCKING:
        *color = app->ld_failures > 0 ? t->danger : t->warn;
        return app->ld_failures > 0 ? "Lockdown, proxy failing" : "Lockdown, checking";
    default:
        *color = t->ok;
        return "Lockdown on";
    }
}

/* ---- setup --------------------------------------------------------------- */

/* Two large choices. Returns true when this one was picked. */
static bool mode_choice(gui_app *app, const char *id, gui_icon_id icon,
                        const char *title, const char *text, bool selected,
                        const float color[4], float w, float h) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    float x, y;
    guix_cursor_screen(&x, &y);
    const bool pressed = igInvisibleButton(id, v2(w, h), ImGuiButtonFlags_EnableNav);
    const bool hover = igIsItemHovered(0);
    if (hover) igSetMouseCursor(ImGuiMouseCursor_Hand);
    guix_draw_rect_filled(x, y, x + w, y + h,
                          selected ? gui_theme_u32a(color, t->tint * 0.45f)
                          : hover ? gui_theme_u32(t->surface2) : 0, 9 * s);
    guix_draw_rect(x, y, x + w, y + h,
                   selected ? gui_theme_u32a(color, 0.75f) : gui_theme_u32(t->border),
                   9 * s, (selected ? 1.6f : 1.0f) * s);
    gui_icon(icon, x + 14 * s, y + 13 * s, 20 * s,
             gui_theme_u32(selected ? color : t->text_dim));
    guix_draw_text_fit(x + 44 * s, y + 13 * s, gui_theme_u32(t->text), title, 17,
                       GUIX_BOLD, w - 56 * s);
    guix_draw_text_fit(x + 44 * s, y + 36 * s, gui_theme_u32(t->text_dim), text, 15,
                       GUIX_BODY, w - 56 * s);
    return pressed;
}

static gui_btn_kind step_kind(const gui_app *app, int step) {
    return app->setup_step == step ? GUI_BTN_PRIMARY : GUI_BTN_SECONDARY;
}

static void download_button(gui_app *app, gui_btn_kind kind) {
    if (gui_button("Open download page", GUI_ICON_GLOBE, true, "Open download page", kind, 0)) {
        guix_open_url(GUI_WINDIVERT_URL);
        app->setup_step = 1;
    }
}

/* What is missing for real traffic, and the button that moves it forward. */
static void setup_steps(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_platform_state p = app->platform;

    if (p == PMX_PLATFORM_READY) {
        const bool lost = app->es.running && app->es.backend_lost;
        const bool on = app->es.running && !lost;
        gui_note(lost ? GUI_ICON_ALERT : on ? GUI_ICON_CHECK : GUI_ICON_PLAY,
                 lost ? "Interception stopped. Your rules are not applied."
                 : on ? "Running. Connections of this PC go through your rules."
                      : "Everything is in place.", lost ? t->danger : t->ok);
        if (app->start_error[0]) {
            gui_note(GUI_ICON_ALERT, app->start_error, t->danger);
        }
        if (!on) {
            gui_vspace(2 * s);
            if (gui_primary_button(lost ? "Start again" : "Start", GUI_ICON_PLAY)) {
                gui_engine_start(app);
            }
        }
        return;
    }
    gui_note(GUI_ICON_ALERT, app->platform_detail[0] ? app->platform_detail
                                                     : missing_short(p),
             p == PMX_PLATFORM_UNSUPPORTED ? t->text_dim : t->warn);
    if (p == PMX_PLATFORM_NO_DRIVER || p == PMX_PLATFORM_BAD_DRIVER) {
        /* The script in the program folder is the quick way, the download the other. */
        const bool quick = app->has_fetch_script;
        if (quick)
            gui_paragraph("Run get-windivert.ps1 in the program folder. It downloads the driver "
                          "files and checks them.");
        gui_paragraph(quick
            ? "Or download WinDivert-2.2.2-A.zip yourself and copy WinDivert.dll and "
              "WinDivert64.sys from its x64 folder into the program folder."
            : "Download WinDivert-2.2.2-A.zip. Copy WinDivert.dll and "
              "WinDivert64.sys from its x64 folder into the program folder.");
        gui_vspace(2 * s);
        if (!quick) {
            download_button(app, step_kind(app, 0));
            gui_flow(gui_button_width("Open program folder", true, 0));
        }
        if (gui_button("Open program folder", GUI_ICON_FOLDER, true, "Open program folder",
                       quick && app->setup_step == 0 ? GUI_BTN_PRIMARY : step_kind(app, 1), 0)) {
            char dir[PMX_MAX_PATH];
            if (guix_program_dir(dir, sizeof(dir))) guix_open_folder(dir);
            app->setup_step = 2;
        }
        gui_flow(gui_button_width("Check again", true, 0));
        if (gui_button("Check again", GUI_ICON_REFRESH, true, "Check again",
                       step_kind(app, 2), 0))
            gui_check_platform(app);
        if (quick) {
            gui_flow(gui_button_width("Open download page", true, 0));
            download_button(app, GUI_BTN_SECONDARY);
        }
    } else if (p == PMX_PLATFORM_OTHER_DRIVER) {
        gui_vspace(2 * s);
        if (gui_secondary_button("Check again", GUI_ICON_REFRESH))
            gui_check_platform(app);
    } else if (p == PMX_PLATFORM_NOT_ADMIN) {
        gui_vspace(2 * s);
        if (gui_primary_button("Restart as administrator", GUI_ICON_SHIELD)) {
            igCloseCurrentPopup();
            gui_app_request_exit(app, GUI_EXIT_RESTART);
        }
        gui_flow(gui_button_width("Check again", true, 0));
        if (gui_secondary_button("Check again", GUI_ICON_REFRESH))
            gui_check_platform(app);
    }
}

void gui_traffic_setup(gui_app *app) {
    const float s = guix_dpi_scale();
    const gui_theme *t = &app->theme;
    float w;
    guix_content_avail(&w, NULL);
    const float gap = 10 * s, cw = (w - gap) / 2, ch = 66 * s;
    if (mode_choice(app, "##sim", GUI_ICON_ACTIVITY, "Simulation",
                    "Sample connections only", !app->real_mode, t->warn, cw, ch))
        gui_set_real_mode(app, false);
    igSameLine(0, gap);
    if (mode_choice(app, "##real", GUI_ICON_ROUTE, "Real traffic",
                    "The apps on this PC", app->real_mode, t->ok, cw, ch))
        gui_set_real_mode(app, true);
    if (app->real_mode) {
        gui_vspace(2 * s);
        setup_steps(app);
    }
}

void gui_traffic_dialog(gui_app *app) {
    if (app->open_traffic && app->exit_kind == GUI_EXIT_NONE) {
        app->open_traffic = false;
        if (app->real_mode && !app->es.running && !gui_busy(app))
            gui_check_platform(app);
        igOpenPopup_Str("##traffic", 0);
    }
    const float s = guix_dpi_scale();
    gui_dialog_next(560);
    if (!igBeginPopupModal("##traffic", NULL, ImGuiWindowFlags_NoTitleBar |
                                              ImGuiWindowFlags_AlwaysAutoResize))
        return;
    gui_dialog_title(GUI_ICON_ROUTE, "Traffic");
    const bool was_running = app->es.running;
    gui_traffic_setup(app);
    gui_vspace(6 * s);
    if (gui_secondary_button("Close", GUI_ICON_CROSS) || gui_dialog_cancel() ||
        (!was_running && app->es.running && app->real_mode))
        igCloseCurrentPopup();
    igEndPopup();
}

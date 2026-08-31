/*
 * gui_main.c — process entry point.
 *
 * Wires up logging, the engine, and the GLFW/imgui window, then runs the frame
 * loop: pump the engine, build the UI, render.
 */
#include "proximight/pmx.h"
#include "gui_app.h"
#include "gui_backend.h"
#include "gui_icons.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <windows.h>
static void make_dir(const char *path) { CreateDirectoryA(path, NULL); }
#else
#include <sys/stat.h>
#include <sys/types.h>
static void make_dir(const char *path) { mkdir(path, 0700); }
#endif

/* Build "<config-base>/ProxiMight" (+ "/logs"), creating the dirs. Returns the
 * app dir in `out`. */
static void ensure_app_dir(char *out, size_t n) {
#if defined(_WIN32)
    const char *base = getenv("APPDATA");
    const char *sub = "\\ProxiMight";
    const char *logs = "\\ProxiMight\\logs";
#else
    const char *base = getenv("HOME");
    const char *sub = "/.config/proximight";
    const char *logs = "/.config/proximight/logs";
#endif
    if (base == NULL) {
        pmx_strlcpy(out, ".", n);
        return;
    }
    char appdir[PMX_MAX_PATH];
    char logdir[PMX_MAX_PATH];
    snprintf(appdir, sizeof(appdir), "%s%s", base, sub);
    snprintf(logdir, sizeof(logdir), "%s%s", base, logs);
    make_dir(appdir);
    make_dir(logdir);
    pmx_strlcpy(out, appdir, n);
}

/* Give the window the interlocked chain-link brand mark, rasterized at the sizes
 * Windows actually asks for (title bar 16, Alt-Tab 32, large taskbar 48/64). The
 * pixels come from the same geometry the sidebar paints, so there is no separate
 * image asset to drift out of sync. The .exe's own Explorer icon is a different
 * mechanism — that comes from the ICON resource in proximight.rc. */
static void set_window_icon(void) {
    static const int sizes[] = {16, 24, 32, 48, 64};
    const int count = (int)(sizeof(sizes) / sizeof(sizes[0]));
    unsigned char *pixels[5] = {0};
    guix_icon_image images[5];
    int n = 0;

    for (int i = 0; i < count; i++) {
        size_t bytes = (size_t)sizes[i] * (size_t)sizes[i] * 4u;
        unsigned char *buf = (unsigned char *)malloc(bytes);
        if (buf == NULL) {
            break; /* whatever we already built is still usable */
        }
        gui_icon_chain_rgba(sizes[i], buf);
        pixels[n] = buf;
        images[n].size = sizes[i];
        images[n].rgba = buf;
        n++;
    }
    if (n > 0) {
        guix_set_window_icon(images, n); /* copies the pixels */
    }
    for (int i = 0; i < n; i++) {
        free(pixels[i]);
    }
}

/* Map a --log=<level> argument to a level; -1 if unknown. */
static int log_level_from_name(const char *name) {
    static const char *const names[] = {"trace", "debug", "info",
                                        "warn",  "error", "off"};
    for (int i = 0; i < (int)(sizeof(names) / sizeof(names[0])); i++) {
        if (strcmp(name, names[i]) == 0) {
            return i; /* matches the pmx_log_level enum order */
        }
    }
    return -1;
}

/* Map a --panel=<name> argument to a gui_nav value; -1 if unknown. */
static int panel_from_name(const char *name) {
    static const char *const names[GUI_NAV__COUNT] = {
        "dashboard", "proxies",     "rules",    "chains",
        "vpn",       "connections", "checker",  "lockdown",
        "settings",
    };
    for (int i = 0; i < GUI_NAV__COUNT; i++) {
        if (strcmp(name, names[i]) == 0) {
            return i;
        }
    }
    return -1;
}

int main(int argc, char **argv) {
    char appdir[PMX_MAX_PATH];
    ensure_app_dir(appdir, sizeof(appdir));

    char logpath[PMX_MAX_PATH];
#if defined(_WIN32)
    snprintf(logpath, sizeof(logpath), "%s\\logs\\proximight.log", appdir);
#else
    snprintf(logpath, sizeof(logpath), "%s/logs/proximight.log", appdir);
#endif
    /* Scan for --log=<level> before initializing, so the very first lines are
     * captured at the requested verbosity. The redirect path's key evidence
     * ("redirecting ... via", the relay's "established through N hop(s)") is
     * logged at DEBUG, so verifying the packet rewrite needs --log=debug. */
    pmx_log_level level = PMX_LOG_INFO;
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--log=", 6) == 0) {
            int lv = log_level_from_name(argv[i] + 6);
            if (lv >= 0) {
                level = (pmx_log_level)lv;
            } else {
                fprintf(stderr,
                        "unknown --log value: %s (use trace|debug|info|warn|"
                        "error|off)\n",
                        argv[i] + 6);
            }
        }
    }
    pmx_log_init(logpath, level);
    PMX_LOGI("%s %s starting", PMX_APP_NAME, PMX_VERSION_STRING);

    pmx_net_init();

    /* Machine-local UI prefs (theme, last panel, window geometry). Loaded
     * before the window exists because they size it; missing/garbage files
     * degrade to defaults by construction. */
    char uipath[PMX_MAX_PATH];
#if defined(_WIN32)
    snprintf(uipath, sizeof(uipath), "%s\\ui.json", appdir);
#else
    snprintf(uipath, sizeof(uipath), "%s/ui.json", appdir);
#endif
    pmx_uistate ui;
    pmx_uistate_load(&ui, uipath);

    pmx_engine *engine = pmx_engine_create();
    if (engine == NULL) {
        PMX_LOGE("failed to create engine");
        pmx_log_shutdown();
        return 1;
    }

    if (!guix_init("ProxiMight", ui.win_w, ui.win_h)) {
        fprintf(stderr, "ProxiMight: failed to create the application window.\n");
        PMX_LOGE("guix_init failed (no window/GL context)");
        pmx_engine_destroy(engine);
        pmx_net_shutdown();
        pmx_log_shutdown();
        return 1;
    }
    guix_window_apply_geometry(ui.win_x, ui.win_y, ui.win_w, ui.win_h,
                               ui.win_x != PMX_UISTATE_POS_UNSET, ui.maximized);
    set_window_icon();

    gui_app *app = gui_app_create(engine);
    if (app == NULL) {
        guix_shutdown();
        pmx_engine_destroy(engine);
        pmx_net_shutdown();
        pmx_log_shutdown();
        return 1;
    }
    /* Restore the UI the user last had; command-line flags below still win. */
    if (!ui.dark) {
        app->dark = false;
        gui_theme_light(&app->theme);
    }
    if (ui.nav >= 0 && ui.nav < GUI_NAV__COUNT) {
        app->nav = ui.nav;
    }
    app->log_autoscroll = ui.log_autoscroll;
    app->minimize_to_tray = ui.minimize_to_tray;
    gui_app_apply_theme(app);

    /* Dev/test convenience:
     *   proximight.exe --panel=connections --autostart --dump-events=out.csv */
    bool autostart = false;
    char dump_events[PMX_MAX_PATH];
    dump_events[0] = '\0';
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--panel=", 8) == 0) {
            int nav = panel_from_name(argv[i] + 8);
            if (nav >= 0) {
                app->nav = nav;
            } else {
                fprintf(stderr, "unknown --panel value: %s\n", argv[i] + 8);
            }
        } else if (strcmp(argv[i], "--autostart") == 0) {
            autostart = true;
        } else if (strncmp(argv[i], "--dump-events=", 14) == 0) {
            pmx_strlcpy(dump_events, argv[i] + 14, sizeof(dump_events));
        } else if (strncmp(argv[i], "--test-conn=", 12) == 0) {
            /* Pre-fill the Rules panel's connection tester: "app,host,port".
             * Synthetic mouse clicks don't reach GLFW (Windows foreground
             * lock), so without this the tester cannot be exercised without a
             * human. Same reason --panel= and --trace= exist. */
            char spec[256];
            pmx_strlcpy(spec, argv[i] + 12, sizeof(spec));
            char *host = strchr(spec, ',');
            if (host != NULL) {
                *host++ = '\0';
                char *port = strchr(host, ',');
                if (port != NULL) {
                    *port++ = '\0';
                    int pv = atoi(port);
                    if (pv > 0 && pv <= 65535) {
                        app->test_port = pv;
                    }
                }
                pmx_strlcpy(app->test_host, host, sizeof(app->test_host));
            }
            pmx_strlcpy(app->test_app, spec, sizeof(app->test_app));
            app->nav = GUI_NAV_RULES;
        } else if (strncmp(argv[i], "--import-vpn=", 13) == 0) {
            pmx_vpn *nv = NULL;
            pmx_status st = pmx_profile_import_vpn(pmx_engine_profile(engine),
                                                   argv[i] + 13, &nv);
            if (st == PMX_OK && nv != NULL) {
                app->sel_vpn = nv->id;
            } else {
                fprintf(stderr, "could not import VPN config: %s\n", argv[i] + 13);
            }
        } else if (strncmp(argv[i], "--trace=", 8) == 0) {
            gui_app_start_path_scan(app, argv[i] + 8);
        } else if (strcmp(argv[i], "--backend=platform") == 0) {
            pmx_backend *nb = pmx_backend_platform_create();
            if (nb != NULL) {
                pmx_engine_set_backend(engine, nb);
                PMX_LOGI("switched to platform backend '%s' via command line",
                         nb->name);
            }
        }
    }
    /* The profile can also ask for an immediate start (Settings → General).
     * A silent failure here is the same trap as the tray's: the user enabled
     * "start on launch" precisely so they would not have to check, and would
     * run unproxied believing otherwise. Say so where they will see it. */
    if (autostart || pmx_engine_profile(engine)->settings.autostart) {
        if (pmx_engine_start(engine) != PMX_OK) {
            PMX_LOGE("autostart failed: the engine is NOT running");
            gui_app_status(app, "Autostart failed — the engine is not running.");
        }
    }

    if (!guix_tray_init()) {
        PMX_LOGW("tray icon unavailable; minimize-to-tray disabled");
    }
    bool prev_running = pmx_engine_is_running(engine);
    guix_tray_set_state(prev_running);
    guix_set_window_title(prev_running ? "ProxiMight — proxifying"
                                       : "ProxiMight");

    while (!guix_should_close()) {
        pmx_engine_pump(engine);

        int tev;
        while ((tev = guix_tray_poll()) != GUIX_TRAY_NONE) {
            if (tev == GUIX_TRAY_SHOW) {
                guix_window_show();
            } else if (tev == GUIX_TRAY_TOGGLE_ENGINE) {
                if (pmx_engine_is_running(engine)) {
                    pmx_engine_stop(engine);
                } else if (pmx_engine_start(engine) != PMX_OK) {
                    /* The GUI start button says "Failed to start."; swallowing
                     * the same failure here — likely with the window hidden —
                     * would leave the user believing they are proxified while
                     * everything flows direct. Bring the window back so the
                     * failure is actually seen. */
                    PMX_LOGE("engine start from the tray failed");
                    gui_app_status(app, "Failed to start.");
                    guix_window_show();
                }
            } else if (tev == GUIX_TRAY_QUIT) {
                guix_request_close();
            }
        }

        bool running = pmx_engine_is_running(engine);
        if (running != prev_running) {
            prev_running = running;
            guix_tray_set_state(running);
            guix_set_window_title(running ? "ProxiMight — proxifying"
                                          : "ProxiMight");
        }

        /* Minimize becomes hide-to-tray when the user asked for it — but only
         * while a tray icon actually exists to bring the window back.
         * guix_tray_available() is checked every time rather than the
         * start-up result: an Explorer restart can take the icon away for
         * good, and hiding then would strand the window. */
        if (guix_tray_available() && app->minimize_to_tray &&
            guix_window_minimized() && guix_window_visible()) {
            guix_window_hide();
        }

        if (!guix_window_visible()) {
            /* Hidden in the tray: keep the engine pumping and the tray menu
             * responsive, but build no frames (~25 Hz idle). */
            guix_poll_events();
            pmx_sleep_ms(40);
            /* No frames means no sparkline sampling. Without this the first
             * sample after restoring would book the WHOLE hidden period as one
             * per-second rate — a single spike that rescales the graph and
             * flattens every real bar. Re-prime instead: the next sample just
             * reseeds the counters and records nothing. */
            app->hist_primed = false;
            continue;
        }

        guix_begin_frame();
        gui_app_frame(app);
        float r = 0, g = 0, b = 0;
        gui_app_bg(app, &r, &g, &b);
        guix_end_frame(r, g, b);

        /* Track the restorable (non-maximized) geometry while it's live. */
        bool maxed = false;
        int wx = 0, wy = 0, ww = 0, wh = 0;
        guix_window_get_geometry(&wx, &wy, &ww, &wh, &maxed);
        ui.maximized = maxed;
        if (!maxed && !guix_window_minimized()) {
            ui.win_x = wx;
            ui.win_y = wy;
            ui.win_w = ww;
            ui.win_h = wh;
        }
    }

    /* Persist the working profile on exit (best effort). */
    pmx_engine_save_profile(engine, app->profile_path);

    /* And the machine-local UI prefs beside it. */
    ui.dark = app->dark;
    ui.nav = app->nav;
    ui.log_autoscroll = app->log_autoscroll;
    ui.minimize_to_tray = app->minimize_to_tray;
    if (pmx_uistate_save(&ui, uipath) != PMX_OK) {
        PMX_LOGW("could not save UI state to %s", uipath);
    }

    /* Scriptable post-run export of the connections log (see docs/BUILD.md). */
    if (dump_events[0] != '\0') {
        static pmx_conn_event evs[512];
        size_t n = pmx_engine_recent_events(engine, evs, 512);
        if (pmx_events_csv_save(evs, n, pmx_now_ms(), (int64_t)time(NULL),
                                dump_events) == PMX_OK) {
            PMX_LOGI("dumped %zu connection event(s) to %s", n, dump_events);
        } else {
            PMX_LOGE("could not dump connection events to %s", dump_events);
        }
    }

    guix_tray_shutdown();

    /* Tear the engine down FIRST. It owns the backend / checker / relay / VPN
     * worker threads, and those threads log. The log sink points at `app`, and
     * pmx_logv captures (sink, user) under the log mutex but invokes the sink
     * OUTSIDE it — so unregistering the sink cannot stop a call already in
     * flight. Freeing `app` while a worker sits between the capture and the call
     * is a use-after-free. pmx_engine_destroy joins every one of those threads,
     * so after it returns nothing can reach the sink but this thread. */
    pmx_engine_destroy(engine);
    gui_app_destroy(app);
    guix_shutdown();
    pmx_net_shutdown();
    PMX_LOGI("%s exiting", PMX_APP_NAME);
    pmx_log_shutdown();
    return 0;
}

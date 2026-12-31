/*
 * gui_main.c: process entry point.
 *
 * Wires up logging, the engine and the window, then runs the loop: pump the
 * engine, build the UI, render.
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
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/* Build "<config-base>/ProxiMight" (+ "/logs"), creating the folders. */
static void ensure_app_dir(char *out, size_t n) {
#if defined(_WIN32)
    /* The narrow environment is in the code page of this PC, which cannot hold
     * every user name. */
    wchar_t base[PMX_MAX_PATH], dir[PMX_MAX_PATH + 32];
    const DWORD got = GetEnvironmentVariableW(L"APPDATA", base, PMX_MAX_PATH);
    pmx_strlcpy(out, ".", n);
    if (got == 0 || got >= PMX_MAX_PATH) return;
    swprintf(dir, PMX_ARRAY_LEN(dir), L"%ls\\ProxiMight\\logs", base);
    wchar_t *leaf = wcsrchr(dir, L'\\');
    *leaf = L'\0';
    CreateDirectoryW(dir, NULL);
    WideCharToMultiByte(CP_UTF8, 0, dir, -1, out, (int)n, NULL, NULL);
    *leaf = L'\\';
    CreateDirectoryW(dir, NULL);
#else
    const char *base = getenv("HOME");
    char path[PMX_MAX_PATH + 32];
    if (base == NULL) {
        pmx_strlcpy(out, ".", n);
        return;
    }
    snprintf(path, sizeof(path), "%s/.config", base);
    mkdir(path, 0700);
    snprintf(out, n, "%s/.config/proximight", base);
    mkdir(out, 0700);
    snprintf(path, sizeof(path), "%s/logs", out);
    mkdir(path, 0700);
#endif
}

/* One running copy per data folder: two would overwrite each other's profile and,
 * with real traffic, redirect the same connections twice. The lock is an open file
 * handle, so it goes away with the process whatever happens to it. Waits up to
 * `wait_ms` for a copy that is on its way out. */
static bool lock_data_folder(const char *appdir, int wait_ms) {
    char path[PMX_MAX_PATH + 32];
#if defined(_WIN32)
    snprintf(path, sizeof(path), "%s\\proximight.lock", appdir);
#else
    snprintf(path, sizeof(path), "%s/proximight.lock", appdir);
#endif
    for (;;) {
        bool held_elsewhere;
#if defined(_WIN32)
        wchar_t wide[PMX_MAX_PATH + 32];
        if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wide, PMX_ARRAY_LEN(wide)) <= 0)
            return true;
        HANDLE h = CreateFileW(wide, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h != INVALID_HANDLE_VALUE) return true; /* kept open until exit */
        const DWORD err = GetLastError();
        held_elsewhere = err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED ||
                         err == ERROR_DELETE_PENDING;
#else
        int fd = open(path, O_CREAT | O_RDWR, 0600);
        if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0) return true;
        held_elsewhere = fd >= 0;
        if (fd >= 0) close(fd);
#endif
        /* A folder that cannot be written to at all is no reason not to start. */
        if (!held_elsewhere) return true;
        if (wait_ms <= 0) return false;
        pmx_sleep_ms(50);
        wait_ms -= 50;
    }
}

static unsigned folder_tag(const char *appdir) {
    unsigned h = 2166136261u;
    for (const char *p = appdir; *p; ++p) h = (h ^ (unsigned char)(*p | 32)) * 16777619u;
    return h;
}

/* Give the window the interlocked chain-link brand mark, rasterized at the sizes
 * Windows actually asks for (title bar 16, Alt-Tab 32, large taskbar 48/64). The
 * pixels come from the same geometry the sidebar paints. The .exe's own Explorer
 * icon comes from proximight.rc instead. */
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

/* Everything the window procedure may call back into. */
typedef struct shell {
    pmx_engine *engine;
    gui_app *app;
    pmx_uistate ui;
    char uipath[PMX_MAX_PATH + 16];
    int prev_state;
} shell;

static void save_ui(shell *sh) {
    sh->ui.dark = sh->app->dark;
    sh->ui.nav = sh->app->nav;
    sh->ui.log_autoscroll = sh->app->log_autoscroll;
    sh->ui.minimize_to_tray = sh->app->minimize_to_tray;
    sh->ui.real_traffic = sh->app->real_mode;
    sh->ui.real_reviewed = sh->app->real_reviewed;
    if (pmx_uistate_save(&sh->ui, sh->uipath) != PMX_OK) {
        PMX_LOGW("could not save UI state to %s", sh->uipath);
    }
    sh->app->ui_dirty = false;
}

static void sync_titles(shell *sh) {
    const pmx_engine_status *es = &sh->app->es;
    const int state = !es->running ? GUIX_ENGINE_STOPPED
                    : es->backend_lost ? GUIX_ENGINE_LOST : GUIX_ENGINE_RUNNING;
    if (state == sh->prev_state) return;
    sh->prev_state = state;
    const char *title = state == GUIX_ENGINE_STOPPED ? "ProxiMight"
                      : state == GUIX_ENGINE_LOST ? "ProxiMight: interception stopped"
                      : sh->app->real_mode ? "ProxiMight: engine running"
                                           : "ProxiMight: simulation running";
    guix_tray_set_state(state, title);
    guix_set_window_title(title);
}

/* Runs before every frame, and from a timer while Windows holds the message loop. */
static void pump(shell *sh) {
    gui_app_pump(sh->app);
    sync_titles(sh);
    if (sh->app->ui_dirty) save_ui(sh);
    /* A start that did not happen has to be seen: with the window hidden the user
     * would believe the apps are covered. */
    if (sh->app->want_window) {
        sh->app->want_window = false;
        guix_window_show();
    }
}

static void draw(shell *sh) {
    float r = 0, g = 0, b = 0;
    guix_begin_frame();
    gui_app_frame(sh->app);
    gui_app_bg(sh->app, &r, &g, &b);
    guix_end_frame(r, g, b);
}

static void on_tick(void *user) {
    shell *sh = (shell *)user;
    pump(sh);
    if (guix_window_visible() && !guix_window_minimized()) draw(sh);
}

static void on_session_end(void *user) {
    shell *sh = (shell *)user;
    gui_app_session_end(sh->app);
    save_ui(sh);
}

static void on_tray(shell *sh, int event) {
    if (event == GUIX_TRAY_SHOW) {
        guix_window_show();
    } else if (event == GUIX_TRAY_TOGGLE_ENGINE) {
        gui_engine_toggle(sh->app);
    } else if (event == GUIX_TRAY_QUIT) {
        gui_app_request_exit(sh->app, GUI_EXIT_QUIT); /* brings the window up to ask */
    } else if (event == GUIX_TRAY_START_AGAIN) {
        gui_engine_start(sh->app);
    }
}

/* "app,host,port" for the rule tester. */
static void fill_tester(gui_app *app, const char *arg) {
    char spec[256];
    pmx_strlcpy(spec, arg, sizeof(spec));
    char *host = strchr(spec, ',');
    if (host != NULL) {
        *host++ = '\0';
        char *port = strchr(host, ',');
        if (port != NULL) {
            *port++ = '\0';
            int pv = atoi(port);
            if (pv > 0 && pv <= 65535) app->test_port = pv;
        }
        pmx_strlcpy(app->test_host, host, sizeof(app->test_host));
    }
    pmx_strlcpy(app->test_app, spec, sizeof(app->test_app));
    app->nav = GUI_NAV_RULES;
}

int main(int argc, char **argv) {
#if defined(_WIN32)
    /* Before anything can load a library by its bare name, as GLFW does: only from the
     * system folder, not from beside this program. See also cmake/Hardening.cmake. */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
#endif
    /* Settings that have to be known before anything else is set up.
     *   --log=<level>      the redirect path logs its evidence at debug
     *   --size=<w>x<h>     window size in logical pixels, for this run only
     *   --scale=<factor>   display scale, instead of the monitor's
     *   --shot=<file.bmp>  save a picture of the window after two seconds and quit
     *   --restarted        started by "restart as administrator" */
    pmx_log_level level = PMX_LOG_INFO;
    int size_w = 0, size_h = 0;
    float scale = 0;
    bool restarted = false;
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--log=", 6) == 0) {
            int lv = log_level_from_name(argv[i] + 6);
            if (lv >= 0) level = (pmx_log_level)lv;
            else fprintf(stderr, "unknown --log value: %s (use trace|debug|info|warn|"
                         "error|off)\n", argv[i] + 6);
        } else if (strncmp(argv[i], "--size=", 7) == 0) {
            if (sscanf(argv[i] + 7, "%dx%d", &size_w, &size_h) != 2 || size_w < 320 ||
                size_h < 240 || size_w > 8192 || size_h > 8192)
                size_w = size_h = 0;
        } else if (strncmp(argv[i], "--scale=", 8) == 0) {
            scale = (float)atof(argv[i] + 8);
            if (!(scale >= 0.75f && scale <= 4.0f)) scale = 0;
        } else if (strcmp(argv[i], "--restarted") == 0) {
            restarted = true;
        }
    }

    char appdir[PMX_MAX_PATH];
    ensure_app_dir(appdir, sizeof(appdir));
    /* Before the log is opened: it belongs to the running copy too. */
    if (!lock_data_folder(appdir, restarted ? 20000 : 0)) {
        fprintf(stderr, "ProxiMight is already running.\n");
        guix_ask_other_to_show(folder_tag(appdir));
        return 0;
    }

    char logpath[PMX_MAX_PATH + 32];
    shell sh;
    memset(&sh, 0, sizeof(sh));
#if defined(_WIN32)
    snprintf(logpath, sizeof(logpath), "%s\\logs\\proximight.log", appdir);
    snprintf(sh.uipath, sizeof(sh.uipath), "%s\\ui.json", appdir);
#else
    snprintf(logpath, sizeof(logpath), "%s/logs/proximight.log", appdir);
    snprintf(sh.uipath, sizeof(sh.uipath), "%s/ui.json", appdir);
#endif
    pmx_log_init(logpath, level);
    PMX_LOGI("%s %s starting%s", PMX_APP_NAME, PMX_VERSION_STRING,
             pmx_proc_is_elevated() ? " as administrator" : "");
    pmx_net_init();

    /* Loaded before the window exists because it sizes it; a missing or garbage
     * file degrades to defaults. */
    pmx_uistate_load(&sh.ui, sh.uipath);

    pmx_engine *engine = sh.engine = pmx_engine_create();
    if (engine == NULL) {
        PMX_LOGE("failed to create engine");
        pmx_log_shutdown();
        return 1;
    }
    if (!guix_init("ProxiMight", size_w ? size_w : 1200, size_h ? size_h : 780, scale)) {
        fprintf(stderr, "ProxiMight: failed to create the application window.\n");
        PMX_LOGE("guix_init failed (no window/GL context)");
        pmx_engine_destroy(engine);
        pmx_net_shutdown();
        pmx_log_shutdown();
        return 1;
    }
    if (size_w == 0) {
        guix_window_apply_geometry(sh.ui.win_x, sh.ui.win_y, sh.ui.win_w, sh.ui.win_h,
                                   sh.ui.win_x != PMX_UISTATE_POS_UNSET, sh.ui.maximized);
    } else {
        const float k = scale > 0 ? scale : guix_dpi_scale();
        guix_window_set_size((int)((float)size_w * k), (int)((float)size_h * k));
    }
    set_window_icon();

    gui_app *app = sh.app = gui_app_create(engine, appdir);
    if (app == NULL) {
        guix_shutdown();
        pmx_engine_destroy(engine);
        pmx_net_shutdown();
        pmx_log_shutdown();
        return 1;
    }
    app->argc = argc;
    app->argv = argv;
    /* Restore the UI the user last had; command-line flags below still win. */
    if (sh.ui.nav >= 0 && sh.ui.nav < GUI_NAV__COUNT) app->nav = sh.ui.nav;
    app->log_autoscroll = sh.ui.log_autoscroll;
    app->minimize_to_tray = sh.ui.minimize_to_tray;
    app->real_reviewed = sh.ui.real_reviewed;
    bool dark = sh.ui.dark;
    bool real = sh.ui.real_traffic;
    bool autostart = pmx_engine_profile(engine)->settings.autostart;
    char dump_events[PMX_MAX_PATH] = "";
    char shot[PMX_MAX_PATH] = "";
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--panel=", 8) == 0) {
            int nav = panel_from_name(argv[i] + 8);
            if (nav >= 0) app->nav = nav;
            else fprintf(stderr, "unknown --panel value: %s\n", argv[i] + 8);
        } else if (strncmp(argv[i], "--theme=", 8) == 0) {
            dark = strcmp(argv[i] + 8, "light") != 0;
        } else if (strcmp(argv[i], "--autostart") == 0) {
            autostart = true;
        } else if (strncmp(argv[i], "--dump-events=", 14) == 0) {
            pmx_strlcpy(dump_events, argv[i] + 14, sizeof(dump_events));
        } else if (strncmp(argv[i], "--shot=", 7) == 0) {
            pmx_strlcpy(shot, argv[i] + 7, sizeof(shot));
        } else if (strncmp(argv[i], "--add-app=", 10) == 0) {
            const char *path = argv[i] + 10; /* as if it had been dropped here */
            gui_drop_apps(app, 1, &path);
        } else if (strncmp(argv[i], "--test-conn=", 12) == 0) {
            fill_tester(app, argv[i] + 12);
        } else if (strncmp(argv[i], "--import-vpn=", 13) == 0) {
            gui_import_vpn(app, argv[i] + 13);
        } else if (strncmp(argv[i], "--trace=", 8) == 0) {
            gui_app_start_path_scan(app, argv[i] + 8);
        } else if (strcmp(argv[i], "--backend=platform") == 0) {
            real = true;
        } else if (strcmp(argv[i], "--backend=stub") == 0 ||
                   strcmp(argv[i], "--backend=simulation") == 0) {
            real = false;
        }
    }
    gui_app_set_dark(app, dark);
    if (real) gui_set_real_mode(app, true);
    guix_set_drop_handler(gui_drop_apps, app);
    guix_set_tick_handler(on_tick, &sh);
    guix_set_session_end_handler(on_session_end, &sh);
    guix_listen_for_show(folder_tag(appdir));
    if (!guix_tray_init()) {
        PMX_LOGW("tray icon unavailable; minimize-to-tray disabled");
    }
    /* Real mode that is not ready opens the setup instead of starting, and never
     * starts the simulation in its place. */
    if (autostart && pmx_engine_may_autostart(engine)) {
        gui_engine_start(app);
    } else if (autostart) {
        PMX_LOGE("Not started: the saved profile could not be read.");
        gui_app_error(app, "Not started. The saved profile could not be read.");
        app->want_window = true;
    }

    const uint64_t shot_at = pmx_now_ms() + 2000;
    /* Full speed for a moment after every event, so that hover fades and scrolling
     * are smooth. With nobody at the window ten frames a second show new
     * connections soon enough, and this program is meant to stay open all day. */
    uint64_t lively_until = pmx_now_ms() + 1000;
    while (!app->exit_now) {
        const bool lively = pmx_now_ms() < lively_until;
        if (lively) guix_poll_events();
        else if (guix_wait_events(100)) lively_until = pmx_now_ms() + 600;
        guix_set_vsync(lively);
        if (guix_should_close()) {
            guix_cancel_close();
            gui_app_request_exit(app, GUI_EXIT_QUIT);
        }
        int tev;
        while ((tev = guix_tray_poll()) != GUIX_TRAY_NONE) on_tray(&sh, tev);
        pump(&sh);

        /* Minimize becomes hide-to-tray when the user asked for it, but only while
         * a tray icon exists to bring the window back: an Explorer restart can
         * take the icon away for good. */
        if (guix_tray_available() && app->minimize_to_tray && guix_window_minimized() &&
            guix_window_visible()) {
            guix_window_hide();
        }
        if (!guix_window_visible() || guix_window_minimized()) {
            /* Keep the engine pumping and the tray responsive, build no frames.
             * Without frames there are no timeline samples; priming again keeps
             * the hidden time from showing up as one spike. */
            app->hist_primed = false;
            if (app->exit_kind == GUI_EXIT_QUIT && !app->dirty && !gui_typing(app))
                app->exit_now = true;
            pmx_sleep_ms(40);
            continue;
        }
        const bool picture = shot[0] != '\0' && pmx_now_ms() >= shot_at;
        if (picture) guix_save_picture(shot);
        draw(&sh);
        if (picture) break; /* a run for a picture leaves nothing behind to ask about */
        gui_app_post_frame(app);

        /* Track the restorable (non-maximized) geometry while it is live. */
        bool maxed = false;
        int wx = 0, wy = 0, ww = 0, wh = 0;
        guix_window_get_geometry(&wx, &wy, &ww, &wh, &maxed);
        if (size_w == 0) {
            sh.ui.maximized = maxed;
            if (!maxed && !guix_window_minimized()) {
                sh.ui.win_x = wx;
                sh.ui.win_y = wy;
                sh.ui.win_w = ww;
                sh.ui.win_h = wh;
            }
        }
    }

    /* Stopping the engine can take a moment. Do not leave a dead window up. */
    guix_set_drop_handler(NULL, NULL);
    guix_set_tick_handler(NULL, NULL);
    guix_set_session_end_handler(NULL, NULL);
    guix_window_hide();
    guix_tray_shutdown();
    gui_job_finish(app);
    save_ui(&sh);
    /* The user has saved or chosen not to, so nothing is left to recover. Unless
     * the question about an earlier shutdown is still open, or a save failed on
     * the way out. */
    if (!app->recovery_found && !(app->dirty && app->exit_save)) guix_remove_file(app->recovery_path);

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

    /* Tear the engine down FIRST. It owns the backend, checker, relay and VPN
     * threads, and those threads log. The log sink points at `app`, and pmx_logv
     * captures (sink, user) under the log mutex but calls the sink outside it, so
     * unregistering the sink cannot stop a call already in flight.
     * pmx_engine_destroy joins every one of those threads. */
    pmx_engine_destroy(engine);
    gui_app_destroy(app);
    guix_shutdown();
    pmx_net_shutdown();
    PMX_LOGI("%s exiting", PMX_APP_NAME);
    pmx_log_shutdown();
    return 0;
}

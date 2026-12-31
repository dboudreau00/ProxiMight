/* test_gui.c: the real interface, driven through input events.
 *
 * Only ever runs the simulated backend or a fake one. Where a test needs the
 * platform probe to say something, it replaces the probe. The firewall is always
 * the simulated one: tests/no_platform_firewall.c sees to that, and main() checks.
 *
 * Set PMX_GUI_SHOTS to a folder to get a picture of every panel as well.
 */
#include "headless.h"
#include "gui_imgui.h"
#include "gui_backend.h"
#include "gui_widgets.h"
#include "pmx_test.h"
#include "../../src/core/pmx_firewall_hook.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#include <crtdbg.h>
#include <direct.h>
#define make_dir(p) _mkdir(p)
#else
#include <sys/stat.h>
#define make_dir(p) mkdir(p, 0700)
#endif

static const char *const kPanels[GUI_NAV__COUNT] = {
    "dashboard", "proxies", "rules", "chains", "vpn",
    "connections", "checker", "lockdown", "settings"};

/* A folder of its own under the working directory: never the user's profile. */
#define DATA_DIR "gui-test-data"

static pmx_engine *g_engine;
static gui_app *app;

/* ---- set-up ------------------------------------------------------------- */

static pmx_platform_state g_probe_state = PMX_PLATFORM_NO_DRIVER;
static int g_probe_calls, g_make_calls;

static pmx_platform_state fake_probe(char *detail, size_t n) {
    static const char *const text[] = {
        [PMX_PLATFORM_READY] = "",
        [PMX_PLATFORM_NO_DRIVER] =
            "WinDivert.dll and WinDivert64.sys are not in the program folder.",
        [PMX_PLATFORM_BAD_DRIVER] = "These WinDivert files are not release 2.2.2.",
        [PMX_PLATFORM_OTHER_DRIVER] = "Another program is using a different WinDivert version; "
                                      "close it and restart the computer.",
        [PMX_PLATFORM_NOT_ADMIN] = "ProxiMight is not running as administrator.",
        [PMX_PLATFORM_UNSUPPORTED] = "Real traffic needs Windows 10 or later."};
    g_probe_calls++;
    pmx_strlcpy(detail, text[g_probe_state], n);
    return g_probe_state;
}

static pmx_status refuse_start(pmx_backend *b, const pmx_backend_config *c) {
    (void)b;
    (void)c;
    return PMX_ERR_PERMISSION;
}

/* A "real" backend that never touches the network and never starts. */
static pmx_backend *fake_platform(void) {
    pmx_backend *b = pmx_backend_stub_create();
    g_make_calls++;
    b->name = "fake";
    b->caps.simulated = false;
    b->start = refuse_start;
    return b;
}
static pmx_backend *fake_platform_is_stub(void) {
    g_make_calls++;
    return pmx_backend_stub_create();
}
static int fake_elevate(const char *args) { return guix_restart_elevated(args); }

/* No test engine may ever hold the real firewall: on an elevated runner it would
 * block the whole machine. Nothing after this is worth running if one does. */
static void demand_simulated_firewall(void) {
    if (strcmp(pmx_lockdown_firewall_name(pmx_engine_lockdown(g_engine)), "stub") == 0) return;
    fprintf(stderr, "a test engine got the platform firewall\n");
    exit(1);
}

static void open_app(void) {
    g_engine = pmx_engine_create();
    app = gui_app_create(g_engine, DATA_DIR);
    app->probe = fake_probe;
    app->make_platform = fake_platform;
    app->elevate = fake_elevate;
    pmx_profile *pf = pmx_engine_profile(g_engine);
    pf->settings.demo_interval_ms = 200;
    /* Nothing in here may contact a proxy or arm a firewall. */
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    pmx_history_reset(app->history, pf);
    pmx_history_mark_saved(app->history);
    app->dirty = false;
    g_probe_state = PMX_PLATFORM_NO_DRIVER;
    memset(&hl, 0, sizeof(hl));
    hl_frames(app, 3);
    demand_simulated_firewall();
}

static void close_app(void) {
    gui_job_finish(app);
    demand_simulated_firewall();
    pmx_engine_destroy(g_engine);
    gui_app_destroy(app);
    if (igIsPopupOpen_Str("", ImGuiPopupFlags_AnyPopup)) igClosePopupToLevel(0, false);
    igClearActiveID();
    app = NULL;
}

static pmx_profile *profile(void) { return pmx_engine_profile(g_engine); }

static pmx_rule *add_rule(const char *name, const char *apps, pmx_action a) {
    pmx_rule *r = pmx_profile_add_rule(profile());
    pmx_strlcpy(r->name, name, sizeof(r->name));
    pmx_strlcpy(r->app_pattern, apps, sizeof(r->app_pattern));
    r->action = a;
    return r;
}

/* The profile was changed behind the interface's back: make it the new start. */
static void settle(void) {
    pmx_history_reset(app->history, profile());
    pmx_history_mark_saved(app->history);
    app->dirty = false;
    app->edit_rev++;
    hl_frames(app, 2);
}

static void clear_profile(void) {
    pmx_profile *pf = profile();
    while (pf->rule_count) pmx_profile_remove_rule(pf, pf->rules[0].id);
    while (pf->chain_count) pmx_profile_remove_chain(pf, pf->chains[0].id);
    while (pf->proxy_count) pmx_profile_remove_proxy(pf, pf->proxies[0].id);
}

static void go(int nav) {
    app->nav = nav;
    hl_frames(app, 3);
}

/* ---- every panel, size, scale and theme --------------------------------- */

#define LONG_NAME "An unreasonably long name that somebody pasted in from a ticket"

static void fill_events(void);

static void crowd(void) {
    pmx_profile *pf = profile();
    clear_profile();
    for (int i = 0; i < 50; i++) {
        pmx_proxy *p = pmx_profile_add_proxy(pf);
        snprintf(p->label, sizeof(p->label), i % 7 ? "Proxy %d" : LONG_NAME, i);
        snprintf(p->host, sizeof(p->host), i % 5 ? "10.0.%d.7"
                 : "a-very-long-host-name-%d.internal.corporate.example.com", i);
        p->type = (pmx_proxy_type)(i % 5);
        p->port = (pmx_port)(1000 + i);
        p->enabled = i % 6 != 0;
        p->use_auth = i % 3 == 0;
        pmx_check_result r;
        memset(&r, 0, sizeof(r));
        r.proxy_id = p->id;
        r.hop_index = -1;
        r.status = i % 4 ? PMX_OK : PMX_ERR_TIMEOUT;
        r.latency_ms = i % 4 ? 12 + i : -1;
        r.ping_ms = 3 + i;
        pmx_strlcpy(r.message, i % 4 ? "Works" : "The proxy did not answer within the time "
                    "limit, and here is a longer explanation of what that means",
                    sizeof(r.message));
        gui_app_store_check(app, &r);
    }
    for (int i = 0; i < 12; i++) {
        pmx_chain *c = pmx_profile_add_chain(pf);
        snprintf(c->label, sizeof(c->label), i % 3 ? "Chain %d" : LONG_NAME, i);
        c->mode = i % 2 ? PMX_CHAIN_REDUNDANCY : PMX_CHAIN_SEQUENTIAL;
        for (int h = 0; h < 8 - i % 8; h++) pmx_chain_add_hop(c, pf->proxies[h * 3].id);
    }
    for (int i = 0; i < 200; i++) {
        pmx_rule *r = pmx_profile_add_rule(pf);
        snprintf(r->name, sizeof(r->name), i % 9 ? "Rule number %d" : LONG_NAME, i);
        snprintf(r->app_pattern, sizeof(r->app_pattern), i % 4 ? "app%d.exe"
                 : "app%d.exe;second.exe;third.exe;fourth.exe;fifth.exe;sixth.exe", i);
        if (i % 3 == 0) pmx_strlcpy(r->host_pattern, "*.example.com;10.*;192.168.*;172.16.*",
                                    sizeof(r->host_pattern));
        if (i % 5 == 0) pmx_strlcpy(r->port_spec, "80,443,8000-8080", sizeof(r->port_spec));
        r->action = (pmx_action)(i % 3);
        if (r->action == PMX_ACTION_PROXY) {
            r->target_kind = i % 2 ? PMX_TARGET_CHAIN : PMX_TARGET_PROXY;
            r->target_id = i % 2 ? pf->chains[i % 12].id : pf->proxies[i % 50].id;
        }
    }
    add_rule("Everything", "", PMX_ACTION_DIRECT);
    add_rule("Never reached", "late.exe", PMX_ACTION_BLOCK);
    for (int i = 0; i < 6; i++) {
        pmx_vpn *v = pmx_profile_add_vpn(pf);
        pmx_strlcpy(v->label, i ? "Branch office" : LONG_NAME, sizeof(v->label));
        v->kind = i % 2 ? PMX_VPN_OPENVPN : PMX_VPN_WIREGUARD;
        v->endpoint_count = 2;
        for (int k = 0; k < 2; k++) {
            pmx_strlcpy(v->endpoints[k].host, "vpn-gateway-frankfurt-01.example.com",
                        sizeof(v->endpoints[k].host));
            v->endpoints[k].port = 51820;
            v->endpoints[k].udp = true;
        }
        pmx_strlcpy(v->config_path, "C:\\Users\\somebody\\Documents\\VPN configurations\\"
                    "vpn-gateway-frankfurt-01.conf", sizeof(v->config_path));
        pmx_strlcpy(v->allowed_ips, "0.0.0.0/0, ::/0", sizeof(v->allowed_ips));
        pmx_strlcpy(v->peer_public_key, "tHiSiSnOtArEaLkEyJuStFiLlEr0000000000000000=",
                    sizeof(v->peer_public_key));
        v->endpoints_truncated = i == 0;
        v->has_private_key = true;
        v->full_tunnel = true;
    }
    app->sel_proxy = pf->proxies[0].id;
    app->sel_chain = pf->chains[0].id;
    app->sel_rule = pf->rules[201].id;
    app->sel_vpn = pf->vpns[0].id;
    pmx_strlcpy(app->mtr_result.target, "a-very-long-host-name.example.com",
                sizeof(app->mtr_result.target));
    pmx_strlcpy(app->mtr_result.target_addr, "203.0.113.10",
                sizeof(app->mtr_result.target_addr));
    app->mtr_result.hop_count = 14;
    for (int i = 0; i < 14; i++) {
        pmx_hop *h = &app->mtr_result.hops[i];
        memset(h, 0, sizeof(*h));
        h->ttl = i + 1;
        h->sent = 2;
        h->recv = i % 5 ? 2 : 0;
        h->best_ms = h->recv ? i : -1;
        h->worst_ms = h->recv ? i * 3 : -1;
        h->avg_ms = i * 1.7;
        h->loss_pct = h->recv ? 0 : 100;
        if (h->recv) snprintf(h->addr, sizeof(h->addr), "198.51.100.%d", i);
        if (i % 2 && h->recv)
            pmx_strlcpy(h->name, "core-router-17.backbone.some-provider.example.net",
                        sizeof(h->name));
    }
    app->mtr_have_result = true;
    settle();
}

static void shot(const char *name) {
    const char *dir = getenv("PMX_GUI_SHOTS");
    if (dir == NULL || dir[0] == '\0') return;
    /* PMX_GUI_ONLY: a part of the name, to get a few pictures quickly. */
    const char *only = getenv("PMX_GUI_ONLY");
    if (only != NULL && only[0] && strstr(name, only) == NULL) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.ppm", dir, name);
    CHECK(hl_picture(path));
}

static void test_layout(void) {
    static const int sizes[][2] = {{1320, 888}, {1024, 700}, {720, 500}};
    static const float scales[] = {1.0f, 1.25f, 1.5f, 2.0f};
    static const char *const data[] = {"first-run", "empty", "crowded"};
    const bool pictures = getenv("PMX_GUI_SHOTS") != NULL;
    for (int d = 0; d < 3; d++) {
        open_app();
        if (d == 1) {
            clear_profile();
            settle();
        } else if (d == 2) {
            crowd();
            fill_events();
        } else {
            gui_engine_start(app);
            CHECK(app->es.running);
        }
        for (int sz = 0; sz < 3; sz++) {
            for (int sc = 0; sc < 4; sc++) {
                gui_app_set_dark(app, (sz + sc) % 2 == 0);
                hl_resize(sizes[sz][0], sizes[sz][1], scales[sc]);
                for (int nav = 0; nav < GUI_NAV__COUNT; nav++) {
                    char where[96];
                    snprintf(where, sizeof(where), "%s-%s-%dx%d-%.0f", kPanels[nav], data[d],
                             sizes[sz][0], sizes[sz][1], scales[sc] * 100);
                    go(nav);
                    hl_frames(app, 2); /* cards that fit their content have settled */
                    CHECK_EQ_INT(hl_layout_problems(where), 0);
                    CHECK_EQ_INT(hl_take_errors(), 0);
                    if (pictures) shot(where);
                }
            }
        }
        close_app();
    }
    hl_resize(1200, 780, 1.0f);
}

/* ---- contrast ------------------------------------------------------------ */

static double channel(double c) {
    return c <= 0.04045 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4);
}
static double luminance(const double c[3]) {
    return 0.2126 * channel(c[0]) + 0.7152 * channel(c[1]) + 0.0722 * channel(c[2]);
}
/* `ink` on `tint` (at `a`) on an opaque `base`. */
static double contrast(const float ink[4], const float base[4], const float tint[4], double a) {
    double bg[3], fg[3];
    for (int i = 0; i < 3; i++) {
        bg[i] = tint ? base[i] + (tint[i] - base[i]) * a : base[i];
        fg[i] = ink[i];
    }
    const double x = luminance(bg), y = luminance(fg);
    return ((x > y ? x : y) + 0.05) / ((x > y ? y : x) + 0.05);
}

static void test_contrast(void) {
    for (int k = 0; k < 2; k++) {
        gui_theme t;
        if (k) gui_theme_light(&t);
        else gui_theme_dark(&t);
        const float *inks[] = {t.text, t.text_dim, t.text_faint, t.text_mute,
                               t.accent, t.ok, t.warn, t.danger};
        const float *grounds[] = {t.bg, t.bg_top, t.surface, t.glass};
        for (int i = 0; i < 8; i++)
            for (int g = 0; g < 4; g++) CHECK(contrast(inks[i], grounds[g], NULL, 0) >= 4.5);
        /* Tinted chips, selected choices, notes and hovered rows. */
        for (int i = 4; i < 8; i++) CHECK(contrast(inks[i], t.glass, inks[i], 0.12) >= 4.5);
        for (int i = 4; i < 8; i++) CHECK(contrast(inks[i], t.bg, inks[i], t.tint) >= 4.5);
        CHECK(contrast(t.accent, t.surface, t.accent, 0.15) >= 4.5); /* sidebar */
        for (int i = 4; i < 8; i++) CHECK(contrast(t.text, t.glass, inks[i], 0.15) >= 4.5);
        CHECK(contrast(t.text_dim, t.glass, t.accent, 0.15) >= 4.5);
        CHECK(contrast(t.text_dim, t.surface, t.surface2, t.surface2[3]) >= 4.5);
        CHECK(contrast(t.accent_text, t.accent, NULL, 0) >= 4.5);
    }
}

/* ---- the new-rule dialog -------------------------------------------------- */

static void drop(int n, const char *const *paths) {
    gui_drop_apps(app, n, paths);
    hl_frames(app, 3);
}
static void drop1(const char *path) { drop(1, &path); }

static void test_draft(void) {
    open_app();
    pmx_profile *pf = profile();
    clear_profile();
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    pmx_strlcpy(p->host, "10.0.0.2", sizeof(p->host));
    pmx_strlcpy(p->label, "Office", sizeof(p->label));
    add_rule("Browsers", "chrome.exe;firefox.exe", PMX_ACTION_DIRECT);
    add_rule("Games", "steam.exe", PMX_ACTION_BLOCK);
    settle();

    /* Cancel leaves the profile untouched, by button and by key. */
    drop1("C:\\Program Files\\Tool\\tool.exe");
    CHECK(app->draft_pending);
    CHECK(hl_has("Create rule"));
    CHECK_STR_EQ(app->draft.app_pattern, "tool.exe");
    CHECK(hl_click(app, "Cancel", -1));
    CHECK(!app->draft_pending);
    CHECK_EQ_INT(pf->rule_count, 2);
    CHECK(!app->dirty);
    CHECK(!pmx_history_can_undo(app->history));
    drop1("C:\\Tool\\tool.exe");
    hl_key(app, ImGuiKey_Escape, false, false);
    CHECK(!app->draft_pending);
    CHECK_EQ_INT(pf->rule_count, 2);

    /* Last, above Default. */
    drop1("C:\\Tool\\tool.exe");
    CHECK(hl_click(app, "Create rule", -1));
    CHECK_EQ_INT(pf->rule_count, 3);
    CHECK_STR_EQ(pf->rules[2].app_pattern, "tool.exe");
    CHECK_EQ_INT(pf->rules[2].action, PMX_ACTION_PROXY);
    CHECK(pf->rules[2].target_id == pf->proxies[0].id);
    CHECK(pf->rules[2].enabled);
    CHECK_EQ_INT(app->nav, GUI_NAV_RULES);
    CHECK(app->sel_rule == pf->rules[2].id);
    CHECK(app->dirty);
    CHECK_STR_EQ(pmx_history_undo_label(app->history), "Create rule");

    /* First, with Enter instead of the button. */
    drop1("C:\\Other\\other.exe");
    CHECK(hl_click(app, "Before all other rules", -1));
    hl_key(app, ImGuiKey_Enter, false, false);
    CHECK_EQ_INT(pf->rule_count, 4);
    CHECK_STR_EQ(pf->rules[0].app_pattern, "other.exe");

    /* Exactly this file. */
    drop1("C:\\Exact\\exact.exe");
    CHECK(hl_click(app, "Only this file", -1));
    CHECK(app->draft_exact);
    CHECK_STR_EQ(app->draft.app_pattern, "C:\\Exact\\exact.exe");
    CHECK(hl_click(app, "In any folder", -1));
    CHECK_STR_EQ(app->draft.app_pattern, "exact.exe");

    /* Another drop joins the open dialog, the same file only once. */
    const char *more[] = {"C:\\Exact\\exact.exe", "D:\\More\\more.exe"};
    drop(2, more);
    CHECK_EQ_INT(app->draft_path_count, 2);
    CHECK_STR_EQ(app->draft.app_pattern, "exact.exe;more.exe");
    CHECK(hl_click(app, "Cancel", -1));

    /* A batch with one bad file changes nothing at all. */
    const char *mixed[] = {"C:\\a.exe", "C:\\notes.txt", "C:\\b.exe"};
    drop(3, mixed);
    CHECK(!app->draft_pending);
    CHECK(app->status_bad);
    CHECK(strstr(app->status_msg, "notes.txt") != NULL);
    drop1("C:\\Some\\Folder");
    CHECK(!app->draft_pending);
    CHECK(strstr(app->status_msg, "folder") != NULL);
    /* The same while a dialog is open: the dialog keeps what it had. */
    drop1("C:\\Tool\\tool.exe");
    drop(3, mixed);
    CHECK(app->draft_pending);
    CHECK_EQ_INT(app->draft_path_count, 1);
    CHECK_STR_EQ(app->draft.app_pattern, "tool.exe");
    CHECK(hl_click(app, "Cancel", -1));

    /* Shortcuts. */
    drop1("C:\\Desktop\\Broken.lnk");
    CHECK(!app->draft_pending);
    hl.shortcut_target = "C:\\Program Files\\Real\\real.exe";
    drop1("C:\\Desktop\\Real.lnk");
    CHECK(app->draft_pending);
    CHECK_STR_EQ(app->draft.app_pattern, "real.exe");
    CHECK_STR_EQ(app->draft_paths[0], "C:\\Program Files\\Real\\real.exe");
    CHECK(hl_click(app, "Cancel", -1));

    /* 300 files at once are refused as a whole, with words. */
    static char names[300][64];
    const char *many[300];
    for (int i = 0; i < 300; i++) {
        snprintf(names[i], sizeof(names[i]), "C:\\Bulk\\application-number-%03d.exe", i);
        many[i] = names[i];
    }
    app->status_msg[0] = '\0';
    drop(300, many);
    if (app->draft_pending) {
        /* Fits: then every one of them has to be in the rule. */
        CHECK(strstr(app->draft.app_pattern, "application-number-000.exe") != NULL);
        CHECK(strstr(app->draft.app_pattern, "application-number-299.exe") != NULL);
        CHECK(hl_click(app, "Cancel", -1));
    } else {
        CHECK(app->status_bad && app->status_msg[0]);
    }
    CHECK_EQ_INT(pf->rule_count, 4);
    CHECK_EQ_INT(hl_take_errors(), 0);

    /* A rule that could never fire says so before it is made. */
    add_rule("All", "", PMX_ACTION_DIRECT);
    settle();
    drop1("C:\\Tool\\new.exe");
    CHECK_EQ_INT(pmx_profile_shadowed_by(&app->preview, app->preview.rule_count - 1), 4);
    shot("dialog-new-rule");
    CHECK(hl_click(app, "Cancel", -1));
    close_app();
}

/* ---- undo, redo, reorder -------------------------------------------------- */

static void test_undo(void) {
    open_app();
    pmx_profile *pf = profile();
    clear_profile();
    add_rule("One", "one.exe", PMX_ACTION_DIRECT);
    add_rule("Two", "two.exe", PMX_ACTION_DIRECT);
    add_rule("Three", "three.exe", PMX_ACTION_DIRECT);
    settle();
    hl_resize(1320, 1000, 1.0f);
    go(GUI_NAV_RULES);

    /* A field is one step, not one per letter, and the live rule never holds a
     * half-typed or empty pattern: an empty one matches every app. */
    app->sel_rule = pf->rules[0].id;
    hl_frames(app, 3);
    CHECK(hl_type(app, "##app", 0, "", false));
    CHECK_STR_EQ(pf->rules[0].app_pattern, "one.exe");
    CHECK(hl_type(app, "##app", 0, "changed.exe", false));
    CHECK_STR_EQ(pf->rules[0].app_pattern, "one.exe");
    CHECK(!app->dirty);
    hl_key(app, ImGuiKey_Tab, false, false);
    CHECK_STR_EQ(pf->rules[0].app_pattern, "changed.exe");
    CHECK(app->dirty);
    hl_key(app, ImGuiKey_Escape, false, false);
    CHECK(hl_click(app, "##undo", 0));
    CHECK_STR_EQ(pf->rules[0].app_pattern, "one.exe");
    CHECK(!app->dirty);
    CHECK(!pmx_history_can_undo(app->history));
    CHECK(hl_click(app, "##redo", 0));
    CHECK_STR_EQ(pf->rules[0].app_pattern, "changed.exe");
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK_STR_EQ(pf->rules[0].app_pattern, "one.exe");

    /* Esc in a field takes the typing back. */
    CHECK(hl_type(app, "##name", 0, "Nope", false));
    hl_key(app, ImGuiKey_Escape, false, false);
    CHECK_STR_EQ(pf->rules[0].name, "One");
    CHECK(!app->dirty);

    /* Drag the first rule to the third place. */
    CHECK(hl_drag(app, "##grip", 0, "##grip", 2));
    CHECK_STR_EQ(pf->rules[0].name, "Two");
    CHECK_STR_EQ(pf->rules[2].name, "One");
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK_STR_EQ(pf->rules[0].name, "One");
    hl_key(app, ImGuiKey_Y, true, false);
    CHECK_STR_EQ(pf->rules[2].name, "One");
    hl_key(app, ImGuiKey_Z, true, false);

    /* Duplicate and delete with the editor open: the array moves under it. */
    app->sel_rule = pf->rules[1].id;
    hl_frames(app, 2);
    for (int i = 0; i < 40; i++) CHECK(hl_click(app, "Duplicate", 0));
    CHECK_EQ_INT(pf->rule_count, 43);
    CHECK(hl_click(app, "Delete", 0));
    CHECK(hl_has("Cancel"));
    CHECK(hl_click(app, "Delete", -1));
    CHECK_EQ_INT(pf->rule_count, 42);
    CHECK(app->status_undo);
    CHECK(hl_click(app, "Undo", -1));
    CHECK_EQ_INT(pf->rule_count, 43);
    for (int i = 0; i < 50; i++) hl_key(app, ImGuiKey_Z, true, false);
    CHECK_EQ_INT(pf->rule_count, 3);
    CHECK(!app->dirty);
    CHECK_EQ_INT(hl_take_errors(), 0);

    /* Undo of something another panel shows. */
    go(GUI_NAV_PROXIES);
    CHECK(hl_click(app, "Add proxy", 0));
    CHECK_EQ_INT(pf->proxy_count, 1);
    CHECK(app->sel_proxy == pf->proxies[0].id);
    CHECK(hl_type(app, "##host", 0, "10.1.2.3", true));
    CHECK_STR_EQ(pf->proxies[0].host, "10.1.2.3");
    hl_key(app, ImGuiKey_Escape, false, false);
    hl_key(app, ImGuiKey_Z, true, false);
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK_EQ_INT(pf->proxy_count, 0);
    CHECK_EQ_INT(hl_take_errors(), 0);

    /* Turn on, turn off. */
    go(GUI_NAV_RULES);
    CHECK(hl_click(app, "##on", 1));
    CHECK(!pf->rules[1].enabled);
    CHECK_STR_EQ(pmx_history_undo_label(app->history), "Turn off rule");
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(pf->rules[1].enabled);
    close_app();
    hl_resize(1200, 780, 1.0f);
}

/* ---- passwords ------------------------------------------------------------ */

static void test_password(void) {
    open_app();
    pmx_profile *pf = profile();
    clear_profile();
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    pmx_strlcpy(p->host, "10.0.0.2", sizeof(p->host));
    p->use_auth = true;
    pmx_strlcpy(p->username, "user", sizeof(p->username));
    pmx_strlcpy(p->password, "not-a-secret", sizeof(p->password));
    app->sel_proxy = p->id;
    settle();
    go(GUI_NAV_PROXIES);
    CHECK_EQ_INT(app->reveal_id, 0);
    CHECK_STR_EQ(hl_text_in("##pass", 0), "************");
    CHECK(!hl_sees("not-a-secret"));
    CHECK(hl_click(app, "##reveal", 0));
    CHECK(app->reveal_id != 0);
    CHECK_STR_EQ(hl_text_in("##pass", 0), "not-a-secret");
    CHECK(hl_click(app, "##reveal", 0));
    CHECK_EQ_INT(app->reveal_id, 0);
    CHECK_STR_EQ(hl_text_in("##pass", 0), "************");
    CHECK(hl_type(app, "##pass", 0, "changed-pass", true));
    CHECK_STR_EQ(pf->proxies[0].password, "changed-pass");
    /* The scratch copy does not outlive the field. */
    for (size_t i = 0; i < PMX_ARRAY_LEN(app->text_slots); i++)
        CHECK(app->text_slots[i].id == 0 && app->text_slots[i].text[0] == '\0');
    for (size_t i = 0; i < app->log_len; i++)
        CHECK(strstr(app->log[i].text, "changed-pass") == NULL);

    /* An HTTPS proxy is a proxy like any other. */
    pf->proxies[0].type = PMX_PROXY_HTTPS;
    settle();
    if (pmx_proxy_validate(&pf->proxies[0], NULL, 0) == PMX_OK) {
        drop1("C:\\Tool\\tool.exe");
        CHECK(app->draft.target_id == pf->proxies[0].id);
        CHECK(hl_click(app, "Cancel", -1));
    }
    close_app();
}

/* ---- simulation and real traffic ------------------------------------------ */

static void test_mode(void) {
    const float *color;
    char text[256];
    open_app();
    CHECK(!app->real_mode);
    CHECK(strstr(gui_mode_text(app, &color, text, sizeof(text)), "Simulation") != NULL);
    CHECK_EQ_INT(g_probe_calls, 0); /* simulation never asks about the driver */

    for (int state = PMX_PLATFORM_NO_DRIVER; state <= PMX_PLATFORM_UNSUPPORTED; state++) {
        g_probe_state = (pmx_platform_state)state;
        g_make_calls = 0;
        CHECK(hl_click(app, "##mode", 0));
        CHECK(hl_has("##real"));
        CHECK(hl_click(app, "##real", -1));
        CHECK(app->real_mode); /* the choice stands */
        CHECK(!gui_real_ready(app));
        CHECK_EQ_INT(app->platform, state);
        /* ... the backend was not touched, and nothing runs in its place. */
        CHECK_EQ_INT(g_make_calls, 0);
        CHECK(pmx_engine_backend(g_engine)->caps.simulated);
        CHECK(!app->es.running);
        CHECK(strstr(gui_mode_text(app, &color, text, sizeof(text)), "Real traffic") != NULL);
        CHECK(color == app->theme.danger);
        CHECK(hl_has("Check again") == (state != PMX_PLATFORM_UNSUPPORTED));
        CHECK(hl_has("Restart as administrator") == (state == PMX_PLATFORM_NOT_ADMIN));
        CHECK(hl_has("Open download page") == (state == PMX_PLATFORM_NO_DRIVER ||
                                 state == PMX_PLATFORM_BAD_DRIVER));
        char name[48];
        snprintf(name, sizeof(name), "dialog-traffic-%d", state);
        shot(name);
        CHECK_EQ_INT(hl_layout_problems(name), 0);
        if (state == PMX_PLATFORM_NO_DRIVER) {
            /* The script comes first, but only where there is one. */
            CHECK(hl_sees("Run get-windivert.ps1 in the program folder"));
            CHECK(hl_sees("Or download WinDivert-2.2.2-A.zip"));
            hl.no_script = true;
            CHECK(hl_click(app, "Check again", -1));
            CHECK(!hl_sees("get-windivert.ps1"));
            CHECK(hl_sees("Download WinDivert-2.2.2-A.zip"));
            shot("dialog-traffic-no-script");
            CHECK_EQ_INT(hl_layout_problems("dialog-traffic-no-script"), 0);
            hl.no_script = false;
            CHECK(hl_click(app, "Check again", -1));
            CHECK(hl_sees("Run get-windivert.ps1"));
            CHECK(hl_click(app, "Open download page", -1));
            CHECK_STR_EQ(hl.last_url, GUI_WINDIVERT_URL);
            CHECK(hl_click(app, "Open program folder", -1));
            CHECK(strstr(hl.last_folder, "ProxiMight") != NULL);
        }
        CHECK(hl_click(app, "Close", -1));
        /* The start button refuses and brings the setup up again. */
        CHECK(hl_click(app, "##engine", 0));
        CHECK(!app->es.running);
        CHECK(hl_has("##sim"));
        CHECK(hl_click(app, "##sim", -1));
        CHECK(!app->real_mode);
        CHECK(hl_click(app, "Close", -1));
    }

    /* A platform factory that can only offer the simulation is a refusal. */
    g_probe_state = PMX_PLATFORM_READY;
    app->make_platform = fake_platform_is_stub;
    gui_set_real_mode(app, true);
    CHECK(app->real_mode && !gui_real_ready(app));
    CHECK_EQ_INT(app->platform, PMX_PLATFORM_BAD_DRIVER); /* and the setup says why */
    CHECK(app->platform_detail[0] != '\0');
    gui_engine_start(app);
    CHECK(!app->es.running);
    gui_set_real_mode(app, false);
    app->make_platform = fake_platform;
    app->open_traffic = false;
    hl_frames(app, 2);

    /* Counters start over with the mode, and come back to zero, not to the sum. */
    gui_engine_start(app);
    CHECK(app->es.running);
    for (int i = 0; i < 100 && app->flows[0] < 2; i++) {
        pmx_sleep_ms(20);
        hl_frames(app, 1);
    }
    CHECK(app->flows[0] >= 2);
    gui_set_real_mode(app, true); /* stops the simulation first */
    gui_job_finish(app);
    hl_frames(app, 2);
    CHECK(!app->es.running);
    CHECK(gui_real_ready(app));
    CHECK(!pmx_engine_backend(g_engine)->caps.simulated);
    CHECK_EQ_INT(app->flows[0], 0);
    CHECK_EQ_INT(app->flows[1] + app->flows[2] + app->flows[3], 0);
    CHECK_EQ_INT(app->hist_len, 0);

    /* Ready, but the start itself fails: said plainly, still real mode. */
    app->real_reviewed = true;
    gui_engine_start(app);
    gui_job_finish(app);
    hl_frames(app, 2);
    CHECK(!app->es.running);
    CHECK(app->start_error[0]);
    CHECK(app->real_mode);
    CHECK(strstr(gui_mode_text(app, &color, text, sizeof(text)), "Did not start") != NULL);
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
}

/* ---- the look before a real start ------------------------------------------ */

static void answer(pmx_id id, pmx_status st) {
    pmx_check_result r;
    memset(&r, 0, sizeof(r));
    r.proxy_id = id;
    r.hop_index = -1;
    r.status = st;
    r.reachable = pmx_check_usable(st, false);
    r.latency_ms = r.reachable ? 31 : -1;
    pmx_strlcpy(r.message, st == PMX_OK ? "Works" : "No answer", sizeof(r.message));
    gui_app_store_check(app, &r);
}

static void test_review(void) {
    open_app();
    pmx_profile *pf = profile();
    clear_profile();
    /* What a 2.1 profile can hold: a rule through a proxy that is not there, and
     * a kill switch. The port is closed on loopback, so nothing leaves the PC. */
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    pmx_strlcpy(p->label, "Local Tor", sizeof(p->label));
    pmx_strlcpy(p->host, "127.0.0.1", sizeof(p->host));
    p->port = 9;
    p->enabled = true;
    pmx_rule *r = add_rule("Browsers via Tor", "chrome.exe", PMX_ACTION_PROXY);
    r->target_kind = PMX_TARGET_PROXY;
    r->target_id = p->id;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    settle();
    const pmx_id id = pf->proxies[0].id;
    g_probe_state = PMX_PLATFORM_READY;
    gui_set_real_mode(app, true);
    CHECK(gui_real_ready(app));

    /* First real start: the facts come first, and Cancel starts nothing. */
    gui_engine_start(app);
    CHECK(app->review.active);
    CHECK(!gui_busy(app));
    hl_frames(app, 3);
    CHECK(hl_has("Start"));
    CHECK_EQ_INT(app->review.count, 1);
    for (int i = 0; i < 400 && gui_app_find_check(app, id, -1) == NULL; i++) {
        pmx_sleep_ms(20);
        hl_frames(app, 1);
    }
    CHECK(gui_app_find_check(app, id, -1) != NULL);
    CHECK(gui_app_find_check(app, id, -1)->status != PMX_OK);
    hl_frames(app, 2);
    shot("dialog-review-offline");
    CHECK_EQ_INT(hl_layout_problems("dialog-review"), 0);
    hl_key(app, ImGuiKey_Enter, false, false); /* not by accident */
    CHECK(app->review.active);
    CHECK(hl_click(app, "Cancel", -1));
    CHECK(!app->review.active);
    CHECK(!app->real_reviewed);
    CHECK(!app->start_error[0]); /* the backend was never asked */

    /* Confirmed: the start goes ahead, and the answer is remembered. The engine arms
     * lockdown before it asks the backend, which here refuses. */
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    gui_engine_start(app);
    hl_frames(app, 3);
    CHECK(hl_click(app, "Start", -1));
    gui_job_finish(app);
    CHECK(app->real_reviewed);
    CHECK(app->ui_dirty);
    CHECK(app->start_error[0]);

    /* No question the second time with lockdown off. */
    app->start_error[0] = '\0';
    gui_engine_start(app);
    CHECK(!app->review.active);
    gui_job_finish(app);
    CHECK(app->start_error[0]);

    /* With lockdown on the proxies are asked every time, whatever they said before. */
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    CHECK(gui_review_needed(app));
    answer(id, PMX_OK);
    CHECK(gui_review_needed(app));
    gui_engine_start(app);
    CHECK(app->review.active && app->review.quiet);
    CHECK(gui_app_find_check(app, id, -1) == NULL);
    answer(id, PMX_OK); /* it still works: no question */
    hl_frames(app, 2);
    CHECK(!app->review.active && !hl_has("Start"));
    gui_job_finish(app);
    CHECK(app->start_error[0]);
    pf->proxies[0].enabled = false; /* off: nobody to ask, so it says so at once */
    hl_frames(app, 1);
    gui_engine_start(app);
    CHECK(app->review.active && app->review.quiet);
    hl_frames(app, 3);
    CHECK(hl_has("Cancel"));
    CHECK(hl_click(app, "Cancel", -1));
    CHECK(!app->review.active);
    CHECK_EQ_INT(hl_take_errors(), 0);
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    close_app();
}

/* ---- leaving --------------------------------------------------------------- */

static void test_exit(void) {
    open_app();
    /* Nothing to save: no question. */
    gui_app_request_exit(app, GUI_EXIT_QUIT);
    hl_frames(app, 2);
    CHECK(app->exit_now);
    close_app();

    open_app();
    remove(app->profile_path);
    gui_app_request_exit(app, GUI_EXIT_QUIT);
    hl_frames(app, 2);
    CHECK(app->exit_now);
    FILE *f = fopen(app->profile_path, "rb");
    CHECK(f == NULL); /* leaving never writes the profile by itself */
    if (f) fclose(f);
    close_app();

    open_app();
    go(GUI_NAV_RULES);
    CHECK(hl_click(app, "Add rule", 0));
    CHECK(app->dirty);
    hl_key(app, ImGuiKey_Q, true, false);
    CHECK(!app->exit_now);
    CHECK(hl_has("Save and quit"));
    shot("dialog-leave");
    CHECK(hl_click(app, "Cancel", -1));
    CHECK(!app->exit_now);
    CHECK_EQ_INT(app->exit_kind, GUI_EXIT_NONE);
    gui_app_request_exit(app, GUI_EXIT_QUIT);
    hl_frames(app, 3);
    CHECK(hl_click(app, "Save and quit", -1));
    CHECK(app->exit_now);
    CHECK(!app->dirty);
    f = fopen(app->profile_path, "rb");
    CHECK(f != NULL);
    if (f) fclose(f);
    const size_t saved = profile()->rule_count;
    close_app();

    /* Quit in the middle of typing: the field counts as an edit. */
    open_app();
    CHECK_EQ_INT(profile()->rule_count, saved);
    go(GUI_NAV_RULES);
    app->sel_rule = profile()->rules[0].id;
    hl_frames(app, 3);
    CHECK(hl_type(app, "##name", 0, "Half typed", false));
    CHECK(!app->dirty);
    gui_app_request_exit(app, GUI_EXIT_QUIT);
    hl_frames(app, 3);
    CHECK(!app->exit_now);
    CHECK(app->dirty);
    CHECK(hl_click(app, "Quit without saving", -1));
    CHECK(app->exit_now);
    close_app();

    /* Windows shuts down: kept aside, offered at the next start. */
    open_app();
    CHECK(!app->recovery_found);
    add_rule("Survivor", "s.exe", PMX_ACTION_BLOCK);
    gui_commit(app, "Add rule");
    gui_app_session_end(app);
    close_app();
    open_app();
    CHECK_EQ_INT(profile()->rule_count, saved);
    CHECK(app->recovery_found);
    CHECK(hl_has("Restore"));
    CHECK(hl_click(app, "Restore", -1));
    CHECK_EQ_INT(profile()->rule_count, saved + 1);
    CHECK(app->dirty);
    hl_key(app, ImGuiKey_S, true, false);
    CHECK(!app->dirty);
    close_app();
    open_app();
    CHECK(!app->recovery_found);
    CHECK_EQ_INT(profile()->rule_count, saved + 1);

    /* Restart as administrator: declined changes nothing, granted leaves. */
    hl.elevate_result = GUIX_ELEVATE_DECLINED;
    gui_commit(app, "Nothing");
    add_rule("Later", "l.exe", PMX_ACTION_BLOCK);
    gui_commit(app, "Add rule");
    gui_app_request_exit(app, GUI_EXIT_RESTART);
    hl_frames(app, 3);
    CHECK(hl_click(app, "Save and restart", -1));
    gui_job_finish(app);
    hl_frames(app, 2);
    CHECK_EQ_INT(hl.elevate_calls, 1);
    CHECK(!app->exit_now);
    CHECK(app->dirty); /* not saved either: nothing changed */
    CHECK(app->status_bad);
    hl.elevate_result = GUIX_ELEVATE_STARTED;
    gui_app_request_exit(app, GUI_EXIT_RESTART);
    hl_frames(app, 3);
    CHECK(hl_click(app, "Save and restart", -1));
    gui_job_finish(app);
    CHECK(app->exit_now);
    CHECK(!app->dirty);
    CHECK_EQ_INT(hl_take_errors(), 0);
    remove(app->profile_path);
    close_app();
}

/* ---- a profile that cannot be read ---------------------------------------- */

static void test_unreadable(void) {
    FILE *f = fopen(DATA_DIR "/profile.pmxprofile", "wb");
    CHECK(f != NULL);
    if (f == NULL) return;
    fputs("this is not a profile", f);
    fclose(f);
    open_app();
    CHECK(app->profile_locked);
    CHECK(!gui_app_save(app));
    CHECK(app->status_bad);
    CHECK_EQ_INT(hl_layout_problems("unreadable"), 0);
    shot("banner-unreadable");
    CHECK(hl_click(app, "Keep the old file and start a new profile", 0));
    CHECK(!app->profile_locked);
    CHECK(!app->status_bad);
    CHECK(strstr(app->status_msg, "unreadable") != NULL);
    char kept[PMX_MAX_PATH];
    pmx_strlcpy(kept, strstr(app->status_msg, "is now ") + 7, sizeof(kept));
    f = fopen(kept, "rb");
    CHECK(f != NULL); /* still there under its new name */
    if (f) fclose(f);
    CHECK(app->dirty);
    CHECK(gui_app_save(app));
    CHECK(!app->dirty);
    remove(kept);
    remove(app->profile_path);
    close_app();
}

/* ---- lockdown wording ------------------------------------------------------- */

static void test_lockdown(void) {
    const float *c;
    char text[256];
    open_app();
    pmx_profile *pf = profile();
    pmx_engine_status *es = &app->es;
    pf->proxies[0].enabled = true;
    CHECK(strcmp(gui_lockdown_text(app, &c), "Lockdown off") == 0);
    /* The words follow what the engine says it blocks, not what was asked for. */
    app->real_mode = true;
    app->platform = PMX_PLATFORM_READY;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    es->running = true;
    es->lockdown_state = PMX_LD_FAILED_OPEN;
    es->lockdown_blocking = false;
    CHECK(strstr(gui_lockdown_text(app, &c), "not blocking") != NULL);
    CHECK(c == app->theme.danger);
    CHECK(strstr(gui_mode_text(app, &c, text, sizeof(text)), "not blocking") != NULL);
    es->lockdown_state = PMX_LD_WATCHING;
    CHECK(strstr(gui_lockdown_text(app, &c), "not blocking") != NULL);
    es->lockdown_state = PMX_LD_ARMED_HEALTHY;
    es->lockdown_blocking = true;
    es->lockdown_endpoints = 1;
    CHECK(c != app->theme.ok);
    CHECK(strstr(gui_lockdown_text(app, &c), "on") != NULL);
    CHECK(c == app->theme.ok);
    /* Nobody can look at the filters right now, so nothing is green. */
    es->lockdown_unchecked = true;
    CHECK_STR_EQ(gui_lockdown_text(app, &c), "Lockdown not checked");
    CHECK(c == app->theme.warn);
    es->lockdown_lookups = PMX_LOOKUPS_STOPPED;
    CHECK(strstr(gui_mode_text(app, &c, text, sizeof(text)), "cannot be checked") != NULL);
    CHECK(c == app->theme.warn);
    es->lockdown_unchecked = false;
    es->lockdown_endpoints = 0;
    CHECK(strstr(gui_lockdown_text(app, &c), "Everything is blocked") != NULL);
    CHECK(strstr(gui_mode_text(app, &c, text, sizeof(text)), "everything is blocked") != NULL);
    es->running = false;
    es->lockdown_blocking = false;
    app->real_mode = false;
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;

    /* The leak switches do nothing without a blocking mode, and look like it. */
    go(GUI_NAV_LOCKDOWN);
    const bool before = pf->lockdown.block_ipv6;
    CHECK(hl_click(app, "##v6", 0));
    CHECK(pf->lockdown.block_ipv6 == before);
    CHECK(hl_click(app, "Only through proxies", 0));
    CHECK_EQ_INT(pf->lockdown.mode, PMX_LOCKDOWN_FAIL_CLOSED);
    CHECK(hl_click(app, "##v6", 0));
    CHECK(pf->lockdown.block_ipv6 != before);
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(pf->lockdown.block_ipv6 == before);
    shot("lockdown-no-proxy");
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
}

/* ---- connections ----------------------------------------------------------- */

static uint64_t g_flow;
static pmx_flow_cb g_flow_cb;
static void *g_flow_user;
static pmx_outcome_cb g_outcome_cb;
static void *g_outcome_user;

static void take_flow_cb(pmx_backend *b, pmx_flow_cb cb, void *user) {
    (void)b;
    g_flow_cb = cb;
    g_flow_user = user;
}
static void take_outcome_cb(pmx_backend *b, pmx_outcome_cb cb, void *user) {
    (void)b;
    g_outcome_cb = cb;
    g_outcome_user = user;
}
static pmx_backend *talking_platform(void) {
    pmx_backend *b = fake_platform();
    b->set_flow_cb = take_flow_cb;
    b->set_outcome_cb = take_outcome_cb;
    return b;
}

static void say(const char *name, const char *host, const char *ip, pmx_port port, bool udp,
                pmx_outcome o, const char *detail) {
    pmx_flow f;
    memset(&f, 0, sizeof(f));
    f.flow_id = ++g_flow;
    pmx_strlcpy(f.app_name, name, sizeof(f.app_name));
    snprintf(f.app_path, sizeof(f.app_path), "C:\\Program Files\\Some Vendor\\%s", name);
    pmx_strlcpy(f.dst_host, host, sizeof(f.dst_host));
    pmx_strlcpy(f.dst_ip, ip, sizeof(f.dst_ip));
    f.dst_port = port;
    f.udp = udp;
    f.created_ms = pmx_now_ms();
    g_flow_cb(g_flow_user, &f);
    if (o != PMX_OUTCOME_NONE) g_outcome_cb(g_outcome_user, f.flow_id, o, detail);
}

/* Simulated rows first, then real ones with every outcome. */
static void fill_events(void) {
    gui_engine_start(app);
    for (int i = 0; i < 100 && app->flows[0] < 3; i++) {
        pmx_sleep_ms(20);
        hl_frames(app, 1);
    }
    gui_engine_stop(app);
    gui_job_finish(app);
    g_probe_state = PMX_PLATFORM_READY;
    app->make_platform = talking_platform;
    gui_set_real_mode(app, true);
    CHECK(gui_real_ready(app));
    say("chrome.exe", "alpha.example.com", "203.0.113.10", 443, false, PMX_OUTCOME_TUNNELED, NULL);
    say("a-program-with-quite-a-long-name-for-this-column.exe",
        "an-equally-long-host-name.with.many.parts.example.com", "203.0.113.20", 8443, true,
        PMX_OUTCOME_FAILED, "The proxy refused the connection");
    say("steam.exe", "203.0.113.30", "203.0.113.30", 80, false, PMX_OUTCOME_BLOCKED, NULL);
    say("curl.exe", "2001:db8:113::10", "2001:db8:113::10", 53, true, PMX_OUTCOME_LEAKED,
        "Lockdown allows direct connections");
    say("code.exe", "beta.example.com", "203.0.113.20", 443, false, PMX_OUTCOME_PENDING, NULL);
    say("mail.exe", "192.0.2.7", "192.0.2.7", 993, false, PMX_OUTCOME_BLOCKED, "Kill switch");
    say("ssh.exe", "192.0.2.1", "192.0.2.1", 22, false, PMX_OUTCOME_ALLOWED, NULL);
    hl_frames(app, 3);
}

static void test_connections(void) {
    open_app();
    profile()->proxies[0].enabled = true; /* the examples start out off */
    settle();
    fill_events();
    go(GUI_NAV_CONNECTIONS);
    CHECK(app->events_mixed);
    CHECK(app->event_count >= 9);
    CHECK_EQ_INT(app->flows[0], 7); /* the simulated ones are not counted in */
    CHECK_EQ_INT(app->flows[4], 1);
    CHECK_EQ_INT(app->flows[6], 1);
    CHECK_EQ_INT(app->flows[7], 1);
    CHECK_EQ_INT(app->events[app->event_count - 4].outcome, PMX_OUTCOME_LEAKED);

    /* Open the leaked row and make a rule of it. */
    app->sel_event = app->events[app->event_count - 4];
    app->sel_event_valid = true;
    hl_frames(app, 3);
    shot("connections-detail");
    CHECK_EQ_INT(hl_layout_problems("connections-detail"), 0);
    const size_t before = profile()->rule_count;
    CHECK(hl_click(app, "Create rule", 0));
    CHECK(app->draft_pending);
    CHECK_STR_EQ(app->draft.app_pattern, "curl.exe");
    CHECK_STR_EQ(app->draft.host_pattern, "2001:db8:113::10");
    CHECK_STR_EQ(app->draft.port_spec, "53");
    CHECK_STR_EQ(app->draft_paths[0], "C:\\Program Files\\Some Vendor\\curl.exe");
    CHECK(app->draft_first);
    shot("dialog-rule-from-connection");
    CHECK_EQ_INT(hl_layout_problems("dialog-rule-from-connection"), 0);
    CHECK(hl_click(app, "Create rule", -1));
    CHECK_EQ_INT(profile()->rule_count, before + 1);
    CHECK_STR_EQ(profile()->rules[0].app_pattern, "curl.exe");

    /* What became of the decisions, the kill switch included. In a narrow window
     * that takes one word, and nothing falls off the end. */
    go(GUI_NAV_DASHBOARD);
    CHECK(hl_sees("1 leaked direct") && hl_sees("1 failed") && hl_sees("1 tunneled"));
    CHECK(hl_sees("1 stopped by the kill switch"));
    shot("dashboard-results");
    hl_resize(720, 500, 1.0f);
    app->flow_base[6] += app->flows[6]; /* leaks belong to the mode without a kill switch */
    hl_frames(app, 3);
    CHECK(hl_sees("1 stopped") && !hl_sees("1 stopped by the kill switch"));
    CHECK(hl_sees("1 failed") && hl_sees("1 tunneled"));
    hl_resize(1200, 780, 1.0f);

    /* A click picks a row, also on the dashboard. */
    go(GUI_NAV_DASHBOARD);
    app->sel_event_valid = false;
    CHECK(hl_click(app, "##row", 0));
    CHECK_EQ_INT(app->nav, GUI_NAV_CONNECTIONS);
    CHECK(app->sel_event_valid);
    CHECK_EQ_INT(app->sel_event.outcome, PMX_OUTCOME_ALLOWED);

    /* Blocked means blocked, whoever did it: a rule or the kill switch. */
    app->sel_event_valid = false;
    app->conn_verdict = PMX_VERDICT_BLOCK + 1;
    hl_frames(app, 2);
    CHECK_EQ_INT(hl_count("##row"), 2);
    app->conn_verdict = 0;
    pmx_strlcpy(app->conn_filter, "kill switch", sizeof(app->conn_filter));
    hl_frames(app, 2);
    CHECK_EQ_INT(hl_count("##row"), 1);

    /* Filters look at the outcome too. */
    pmx_strlcpy(app->conn_filter, "leaked", sizeof(app->conn_filter));
    hl_frames(app, 2);
    CHECK_EQ_INT(hl_count("##row"), 1);
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
}

/* ---- keyboard --------------------------------------------------------------- */

static void test_keyboard(void) {
    open_app();
    go(GUI_NAV_SETTINGS);
    /* Tab reaches a control in the panel, and Space works it. */
    bool reached = false;
    const bool before = profile()->settings.autostart;
    for (int i = 0; i < 60 && !reached; i++) {
        hl_key(app, ImGuiKey_Tab, false, false);
        reached = strcmp(hl_focused(), "##auto") == 0;
    }
    CHECK(reached);
    hl_key(app, ImGuiKey_Space, false, false);
    CHECK(profile()->settings.autostart != before);
    shot("focus-ring");

    /* Ctrl+number, and typing a digit in a field does not switch panels. */
    hl_key(app, ImGuiKey_Escape, false, false);
    hl_key(app, ImGuiKey_3, true, false);
    CHECK_EQ_INT(app->nav, GUI_NAV_RULES);

    /* No shortcut reaches the profile through an open dialog. */
    drop1("C:\\Tool\\tool.exe");
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(profile()->settings.autostart != before);
    hl_key(app, ImGuiKey_Escape, false, false);
    CHECK(!app->draft_pending);
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
}

/* ---- a slow engine ----------------------------------------------------------- */

static volatile bool g_slow_release;
static pmx_status slow_start(pmx_backend *b, const pmx_backend_config *c) {
    (void)b;
    (void)c;
    while (!g_slow_release) pmx_sleep_ms(5);
    return PMX_ERR_PERMISSION;
}
static pmx_backend *slow_platform(void) {
    pmx_backend *b = fake_platform();
    b->start = slow_start;
    return b;
}

static void test_slow_start(void) {
    open_app();
    g_probe_state = PMX_PLATFORM_READY;
    app->make_platform = slow_platform;
    gui_set_real_mode(app, true);
    CHECK(gui_real_ready(app));
    app->real_reviewed = true;
    go(GUI_NAV_RULES);
    const size_t rules = profile()->rule_count;
    const uint64_t t0 = pmx_now_ms();
    gui_engine_start(app);
    CHECK(pmx_now_ms() - t0 < 1000); /* handed back instead of waiting */
    CHECK(gui_busy(app));
    hl_frames(app, 3);
    /* Drawn, but nothing in it reacts: the worker is reading the profile. */
    CHECK(hl_has("Add rule"));
    hl_click(app, "Add rule", 0);
    hl_key(app, ImGuiKey_Z, true, false);
    gui_engine_start(app);
    CHECK_EQ_INT(profile()->rule_count, rules);
    CHECK(gui_busy(app));
    g_slow_release = true;
    gui_job_finish(app);
    hl_frames(app, 2);
    CHECK(!gui_busy(app));
    CHECK(!app->es.running);
    CHECK(hl_click(app, "Add rule", 0));
    CHECK_EQ_INT(profile()->rule_count, rules + 1);
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
}

/* ---- text that is still being typed ---------------------------------------- */

static void test_fields(void) {
    open_app();
    pmx_profile *pf = profile();
    clear_profile();
    add_rule("One", "one.exe", PMX_ACTION_DIRECT);
    settle();
    hl_resize(1320, 1000, 1.0f);
    go(GUI_NAV_RULES);
    app->sel_rule = pf->rules[0].id;
    hl_frames(app, 3);

    /* Leaving for a field further up or further down, by mouse or by key: what was
     * typed is applied either way. Upwards, the other field is drawn first. */
    CHECK(hl_type(app, "##name", 0, "Renamed", false));
    CHECK(hl_click(app, "##app", 0));
    CHECK_STR_EQ(pf->rules[0].name, "Renamed");
    CHECK(hl_type(app, "##host", 0, "*.bank.example", false));
    CHECK(hl_click(app, "##app", 0));
    CHECK_STR_EQ(pf->rules[0].host_pattern, "*.bank.example");
    CHECK(hl_type(app, "##name", 0, "Shift and Tab", false));
    hl_key(app, ImGuiKey_Tab, false, true);
    CHECK_STR_EQ(hl_focused(), "##app");
    CHECK_STR_EQ(pf->rules[0].name, "Shift and Tab");
    CHECK(hl_type(app, "##app", 0, "down.exe", false));
    CHECK(hl_click(app, "##name", 0));
    CHECK_STR_EQ(pf->rules[0].app_pattern, "down.exe");
    /* Each of them is a step of its own, and the fields did not mix. */
    CHECK_STR_EQ(pf->rules[0].name, "Shift and Tab");
    CHECK_STR_EQ(pf->rules[0].host_pattern, "*.bank.example");
    hl_key(app, ImGuiKey_Escape, false, false);
    for (int i = 0; i < 4; i++) hl_key(app, ImGuiKey_Z, true, false);
    CHECK(!app->dirty);
    CHECK_STR_EQ(pf->rules[0].name, "One");
    CHECK(!gui_typing(app));

    clear_profile();
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    pmx_strlcpy(p->host, "10.0.0.2", sizeof(p->host));
    app->sel_proxy = p->id;
    settle();
    go(GUI_NAV_PROXIES);
    CHECK(hl_type(app, "##port", 0, "4711", false));
    CHECK(hl_click(app, "##host", 0));
    CHECK_EQ_INT(pf->proxies[0].port, 4711);
    CHECK(hl_type(app, "##host", 0, "10.9.9.9", false));
    CHECK(hl_click(app, "##label", 0));
    CHECK_STR_EQ(pf->proxies[0].host, "10.9.9.9");
    close_app();
    hl_resize(1200, 780, 1.0f);
}

/* Shutdown does not wait for a field to be left. */
static void test_shutdown_while_typing(void) {
    open_app();
    pmx_profile *pf = profile();
    clear_profile();
    add_rule("One", "one.exe", PMX_ACTION_DIRECT);
    settle();
    app->sel_rule = pf->rules[0].id;
    go(GUI_NAV_RULES);
    CHECK(hl_type(app, "##name", 0, "Typed at shutdown", false));
    CHECK(!app->dirty);
    gui_app_session_end(app);
    CHECK_STR_EQ(pf->rules[0].name, "Typed at shutdown");
    pmx_profile kept;
    pmx_profile_init(&kept);
    CHECK_EQ_INT(pmx_profile_load(&kept, app->recovery_path), PMX_OK);
    CHECK(kept.rule_count == 1 && strcmp(kept.rules[0].name, "Typed at shutdown") == 0);
    pmx_profile_free(&kept);
    remove(app->recovery_path);
    close_app();
}

/* ---- names from all over the world ------------------------------------------ */

static bool have_file(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f != NULL) fclose(f);
    return f != NULL;
}

/* The whole string is well-formed UTF-8. */
static bool whole_utf8(const char *s) {
    while (*s) {
        const unsigned char c = (unsigned char)*s++;
        int more = c < 0x80 ? 0 : (c & 0xE0) == 0xC0 ? 1 : (c & 0xF0) == 0xE0 ? 2
                 : (c & 0xF8) == 0xF0 ? 3 : -1;
        if (more < 0) return false;
        while (more-- > 0)
            if (((unsigned char)*s++ & 0xC0) != 0x80) return false;
    }
    return true;
}

static void test_names(void) {
    char cut[8];
    /* 2, 3 and 4 bytes, cut at every place. */
    static const char *const in[] = {"a\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9", "\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88",
                                     "ab\xF0\x9F\x98\x80\xF0\x9F\x98\x80", "plain ascii"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(in); i++)
        for (size_t cap = 1; cap <= sizeof(cut); cap++) {
            gui_copy(cut, in[i], cap);
            CHECK(strlen(cut) < cap);
            CHECK(whole_utf8(cut));
            CHECK(strncmp(cut, in[i], strlen(cut)) == 0);
        }
    gui_copy(cut, "\xC3\xA9\xC3\xA9\xC3\xA9", sizeof(cut));
    CHECK_EQ_INT(strlen(cut), 6); /* what fits is not shortened */
    gui_copy(cut, "a\xC3\xA9\xE3\x83", sizeof(cut)); /* cut before it got here */
    CHECK_STR_EQ(cut, "a\xC3\xA9");

    open_app();
    clear_profile();
    settle();
    char longname[400] = "C:\\x\\";
    for (int i = 0; i < 80; i++) strcat(longname, "\xC3\xA9");
    strcat(longname, ".exe");
    drop1(longname);
    if (app->draft_pending) {
        CHECK(whole_utf8(app->draft.name));
        CHECK(hl_click(app, "Cancel", -1));
    }
    /* A refusal quotes the name, cut at an odd byte. */
    strcpy(longname, "C:\\x\\a");
    for (int i = 0; i < 80; i++) strcat(longname, "\xC3\xA9");
    strcat(longname, ".txt");
    drop1(longname);
    CHECK(!app->draft_pending);
    CHECK(strstr(app->status_msg, "is not a program") != NULL);
    CHECK(whole_utf8(app->status_msg));
    /* The backend keeps 95 bytes of a program name and can cut one in half. */
    pmx_conn_event ev;
    memset(&ev, 0, sizeof(ev));
    memset(ev.app_name, 'x', sizeof(ev.app_name) - 2);
    ev.app_name[sizeof(ev.app_name) - 2] = '\xC3';
    ev.port = 443;
    gui_draft_from_event(app, &ev);
    CHECK(app->draft_pending);
    CHECK_EQ_INT(strlen(app->draft.name), sizeof(ev.app_name) - 2);
    CHECK(whole_utf8(app->draft.name));
    CHECK_STR_EQ(app->draft.app_pattern, ev.app_name); /* this has to match, byte for byte */
    hl_frames(app, 3);
    CHECK(hl_click(app, "Cancel", -1));

    /* The big fonts are only there once something needs them, and then for all. */
    const int plain = igGetIO_Nil()->Fonts->Sources.Size;
    const bool han = have_file("C:\\Windows\\Fonts\\msyh.ttc") ||
                     have_file("C:\\Windows\\Fonts\\YuGothR.ttc") ||
                     have_file("C:\\Windows\\Fonts\\msgothic.ttc");
    const bool hangul = have_file("C:\\Windows\\Fonts\\malgun.ttf");
    drop1("C:\\\xD0\x9F\xD1\x80\xD0\xBE\\\xD0\xBF\xD1\x80\xD0\xB8 \xCE\xB1\xCE\xB2.exe");
    CHECK_EQ_INT(igGetIO_Nil()->Fonts->Sources.Size, plain);
    CHECK(hl_click(app, "Cancel", -1));
    if (han) {
        static const char ja[] = "\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88\xE4\xB8\xAD\xE6\x96\x87.exe";
        char path[64];
        snprintf(path, sizeof(path), "C:\\x\\%s", ja);
        drop1(path);
        hl_frames(app, 3);
        CHECK(igGetIO_Nil()->Fonts->Sources.Size > plain);
        CHECK_EQ_INT(hl_missing_glyphs(), 0);
        CHECK(hl_sees(ja));
        shot("dialog-new-rule-japanese");
        CHECK(hl_click(app, "Cancel", -1));
    } else {
        printf("  no Chinese or Japanese font on this machine\n");
    }
    if (hangul) {
        drop1("C:\\x\\\xED\x95\x9C\xEA\xB8\x80.exe");
        hl_frames(app, 3);
        CHECK_EQ_INT(hl_missing_glyphs(), 0);
        CHECK(hl_sees("\xED\x95\x9C\xEA\xB8\x80.exe"));
        CHECK(hl_click(app, "Cancel", -1));
    }
    close_app();
}

/* ---- proxy tests and the proxy they were about ------------------------------ */

static pmx_id lone_proxy(void) {
    clear_profile();
    pmx_proxy *p = pmx_profile_add_proxy(profile());
    pmx_strlcpy(p->label, "Local Tor", sizeof(p->label));
    pmx_strlcpy(p->host, "127.0.0.1", sizeof(p->host)); /* nobody listens there */
    p->port = 9;
    p->enabled = true;
    app->sel_proxy = p->id;
    return p->id;
}

static void wait_for_checker(void) {
    for (int i = 0; i < 500 && pmx_checker_pending(pmx_engine_checker(g_engine)) > 0; i++) {
        pmx_sleep_ms(20);
        hl_frames(app, 1);
    }
    hl_frames(app, 2);
}

static void test_checks(void) {
    open_app();
    pmx_profile *pf = profile();
    const pmx_id id = lone_proxy();
    settle();
    go(GUI_NAV_PROXIES);
    answer(id, PMX_OK);
    CHECK(hl_type(app, "##label", 0, "Another name", true)); /* not what was tested */
    CHECK(gui_app_find_check(app, id, -1) != NULL);
    CHECK(hl_type(app, "##host", 0, "192.0.2.250", true));
    CHECK(gui_app_find_check(app, id, -1) == NULL);
    hl_key(app, ImGuiKey_Escape, false, false);
    answer(id, PMX_OK);
    hl_key(app, ImGuiKey_Z, true, false); /* undo is an edit too */
    CHECK_STR_EQ(pf->proxies[0].host, "127.0.0.1");
    CHECK(gui_app_find_check(app, id, -1) == NULL);

    /* An answer that was on its way while the proxy changed answers nothing, and
     * does not pass for the answer to the question asked afterwards. */
    CHECK(gui_app_test_proxy(app, &pf->proxies[0]));
    pf->proxies[0].port = 10;
    gui_commit(app, "Change proxy port");
    CHECK(gui_app_test_proxy(app, &pf->proxies[0]));
    CHECK_EQ_INT(app->asked_count, 2);
    for (int i = 0; i < 500 && app->asked_count == 2; i++) {
        pmx_sleep_ms(10);
        hl_frames(app, 1);
    }
    if (app->asked_count == 1) CHECK(gui_app_find_check(app, id, -1) == NULL);
    wait_for_checker();
    CHECK_EQ_INT(app->asked_count, 0);
    CHECK(gui_app_find_check(app, id, -1) != NULL);

    /* Undo hands the test settings back to the checker as well: ping off, undone,
     * and the next test from the Proxies panel pings again. */
    go(GUI_NAV_CHECKER);
    const bool ping = pf->settings.check.measure_ping;
    CHECK(hl_click(app, "##ping", 0));
    CHECK(pf->settings.check.measure_ping != ping);
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(pf->settings.check.measure_ping == ping);
    gui_app_forget_check(app, id);
    CHECK(gui_app_ask(app, &pf->proxies[0])); /* with the options as they are */
    wait_for_checker();
    const pmx_check_result *r = gui_app_find_check(app, id, -1);
    CHECK(r != NULL && (r->ping_ms >= 0) == ping);
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
}

/* ---- a backend that runs, and one that dies ---------------------------------- */

static bool g_alive;
static pmx_status alive_start(pmx_backend *b, const pmx_backend_config *c) {
    (void)b;
    (void)c;
    g_alive = true;
    return PMX_OK;
}
static pmx_status alive_stop(pmx_backend *b) {
    (void)b;
    g_alive = false;
    return PMX_OK;
}
static bool alive_active(pmx_backend *b) {
    (void)b;
    return g_alive;
}
static pmx_backend *running_platform(void) {
    pmx_backend *b = fake_platform();
    b->start = alive_start;
    b->stop = alive_stop;
    b->is_active = alive_active;
    return b;
}

static void run_for_real(pmx_lockdown_mode mode) {
    profile()->lockdown.mode = mode;
    profile()->lockdown.block_until_verified = true;
    settle();
    g_probe_state = PMX_PLATFORM_READY;
    app->make_platform = running_platform;
    gui_set_real_mode(app, true);
    CHECK(gui_real_ready(app));
    demand_simulated_firewall();
    gui_job_begin(app, GUI_JOB_START, NULL, NULL); /* the review has its own test */
    gui_job_finish(app);
    hl_frames(app, 3);
    CHECK(app->es.running);
}

static void test_lost(void) {
    const float *c;
    char text[256];
    open_app();
    lone_proxy();
    run_for_real(PMX_LOCKDOWN_FAIL_CLOSED);
    CHECK(!app->es.backend_lost);
    CHECK(app->es.lockdown_blocking);
    CHECK(!hl_has("Start again"));
    app->want_window = false;

    g_alive = false;
    hl_frames(app, 3);
    CHECK(app->es.running && app->es.backend_lost);
    CHECK(app->es.lockdown_blocking); /* the kill switch stays */
    CHECK(app->want_window);          /* once: a hidden window helps nobody */
    app->want_window = false;
    hl_frames(app, 3);
    CHECK(!app->want_window);
    CHECK(strstr(gui_mode_text(app, &c, text, sizeof(text)), "Interception stopped") != NULL);
    CHECK(c == app->theme.danger);
    CHECK(hl_sees("Interception stopped, rules are not applied"));
    CHECK(hl_sees("Lockdown is still blocking"));
    CHECK(!hl_sees("Live") && !hl_sees("Waiting for the first connection"));
    shot("interception-lost");
    CHECK_EQ_INT(hl_layout_problems("interception-lost"), 0);

    app->event_count = 0;
    go(GUI_NAV_CONNECTIONS);
    CHECK(!hl_sees("Waiting for the first connection"));
    app->open_traffic = true;
    hl_frames(app, 3);
    CHECK(hl_sees("Your rules are not applied"));
    CHECK(!hl_sees("go through your rules"));
    hl_key(app, ImGuiKey_Escape, false, false);
    hl_frames(app, 2);
    go(GUI_NAV_DASHBOARD);

    CHECK(hl_click(app, "Start again", 0));
    gui_job_finish(app);
    hl_frames(app, 3);
    CHECK(app->es.running && !app->es.backend_lost && app->es.lockdown_blocking);
    CHECK(hl_sees("Live"));
    CHECK(!hl_has("Start again"));
    gui_engine_stop(app);
    gui_job_finish(app);
    hl_frames(app, 2);
    CHECK(!app->es.running && !app->es.lockdown_blocking);
    close_app();

    /* Without the kill switch: where the connections are now. */
    static const struct {
        pmx_lockdown_mode mode;
        const char *says, *never;
    } CASE[] = {{PMX_LOCKDOWN_OFF, "Connections may be blocked until you start it again",
                 "connect directly"},
                {PMX_LOCKDOWN_FAIL_OPEN, "apps connect directly", "may be blocked"}};
    for (size_t i = 0; i < PMX_ARRAY_LEN(CASE); i++) {
        open_app();
        lone_proxy();
        run_for_real(CASE[i].mode);
        g_alive = false;
        hl_frames(app, 3);
        CHECK(app->es.backend_lost && !app->es.lockdown_blocking);
        CHECK(hl_sees(CASE[i].says));
        CHECK(!hl_sees(CASE[i].never));
        CHECK_EQ_INT(hl_layout_problems("interception-lost-open"), 0);
        gui_engine_stop(app);
        gui_job_finish(app);
        hl_frames(app, 2);
        close_app();
    }
}

/* ---- lockdown that could not be changed --------------------------------------- */

static bool g_fw_engaged, g_fw_refuse;
static pmx_status fw_engage(pmx_firewall *f, const pmx_fw_endpoint *a, size_t n,
                            const pmx_lockdown_policy *p) {
    (void)f;
    (void)a;
    (void)n;
    (void)p;
    if (g_fw_refuse) return PMX_ERR_FIREWALL; /* what was there stays */
    g_fw_engaged = true;
    return PMX_OK;
}
static pmx_status fw_disengage(pmx_firewall *f) {
    (void)f;
    g_fw_engaged = false;
    return PMX_OK;
}
static bool fw_is_engaged(pmx_firewall *f) {
    (void)f;
    return g_fw_engaged;
}
static pmx_fw_check g_fw_found;
static pmx_fw_check fw_check(pmx_firewall *f) {
    (void)f;
    return g_fw_found;
}
static pmx_firewall *stubborn_firewall(void) {
    pmx_firewall *fw = pmx_firewall_stub_create(); /* still called "stub" */
    fw->engage = fw_engage;
    fw->disengage = fw_disengage;
    fw->is_engaged = fw_is_engaged;
    fw->check = fw_check;
    return fw;
}

static void test_refused_change(void) {
    const float *c;
    char text[256];
    g_fw_refuse = false;
    pmx_firewall_set_factory(stubborn_firewall);
    open_app();
    lone_proxy();
    profile()->lockdown.block_dns_leak = false;
    run_for_real(PMX_LOCKDOWN_FAIL_CLOSED);
    CHECK(app->es.lockdown_blocking);
    /* In force, with the DNS hole that comes with it: not plain green. */
    CHECK(strstr(gui_mode_text(app, &c, text, sizeof(text)), "DNS lookups stay open") != NULL);
    CHECK(c == app->theme.warn);
    go(GUI_NAV_LOCKDOWN);
    CHECK(hl_sees("DNS lookups by other programs are still allowed"));

    g_fw_refuse = true;
    CHECK(hl_click(app, "##dns", 0));
    hl_frames(app, 3);
    CHECK(profile()->lockdown.block_dns_leak);
    CHECK(app->es.lockdown_error != PMX_OK);
    CHECK(app->es.lockdown_blocking); /* the old filters */
    CHECK(hl_sees("The last change was not accepted"));
    /* What is in force, not what was asked for. */
    CHECK(hl_sees("DNS lookups by other programs are still allowed"));
    CHECK(!hl_sees("Other programs cannot look up any name"));
    CHECK(strstr(gui_mode_text(app, &c, text, sizeof(text)), "could not be updated") != NULL);
    CHECK(c != app->theme.ok);
    CHECK_STR_EQ(gui_lockdown_text(app, &c), "Lockdown not updated");
    CHECK(c == app->theme.danger);
    shot("lockdown-refused-change");
    CHECK_EQ_INT(hl_layout_problems("lockdown-refused-change"), 0);

    /* Undo reaches the running lockdown, and with it the error goes. */
    g_fw_refuse = false;
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(!profile()->lockdown.block_dns_leak);
    CHECK_EQ_INT(app->es.lockdown_error, PMX_OK);

    /* Another program holds the Windows firewall for a while. */
    CHECK(hl_sees("Only your proxies can be reached"));
    g_fw_found = PMX_FW_UNSURE;
    pmx_sleep_ms(1100);
    hl_frames(app, 3);
    CHECK(app->es.lockdown_unchecked && app->es.lockdown_blocking);
    CHECK(hl_sees("The filters cannot be checked until it lets go"));
    CHECK(hl_sees("Lockdown not checked"));
    CHECK(!hl_sees("Lockdown on") && !hl_sees("Only your proxies can be reached"));
    shot("lockdown-unchecked");
    CHECK_EQ_INT(hl_layout_problems("lockdown-unchecked"), 0);
    g_fw_found = PMX_FW_IN_FORCE;
    pmx_sleep_ms(1100);
    hl_frames(app, 3);
    CHECK(!app->es.lockdown_unchecked);
    CHECK(!hl_sees("cannot be checked"));

    CHECK(hl_click(app, "Off", 0));
    hl_frames(app, 2);
    CHECK(!app->es.lockdown_blocking);
    hl_key(app, ImGuiKey_Z, true, false);
    hl_frames(app, 2);
    CHECK(app->es.lockdown_blocking);
    gui_engine_stop(app);
    gui_job_finish(app);
    close_app();
    pmx_firewall_set_factory(pmx_firewall_stub_create);
}

/* ---- the question about leaving stays ------------------------------------------ */

static void test_leave_stays(void) {
    /* Start from the tray while the question is open: once with the driver missing
     * (which wants to show the setup), once ready (which wants the review), once
     * with a review already waiting in the background. */
    for (int variant = 0; variant < 3; variant++) {
        open_app();
        lone_proxy();
        settle();
        g_probe_state = variant ? PMX_PLATFORM_READY : PMX_PLATFORM_NO_DRIVER;
        gui_set_real_mode(app, true);
        go(GUI_NAV_RULES);
        CHECK(hl_click(app, "Add rule", 0));
        if (variant == 2) {
            app->real_reviewed = true;
            profile()->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
            gui_engine_start(app);
            CHECK(app->review.active && app->review.quiet);
        }
        app->want_window = false;
        gui_app_request_exit(app, GUI_EXIT_QUIT);
        CHECK(app->want_window); /* also when it was minimized */
        hl_frames(app, 3);
        CHECK(hl_has("Save and quit"));
        CHECK(!app->review.active);
        gui_engine_toggle(app);
        for (int i = 0; i < 50; i++) { /* longer than the quiet review waits */
            hl_frames(app, 1);
            pmx_sleep_ms(20);
        }
        CHECK(hl_has("Save and quit"));
        CHECK(!hl_has("##sim"));
        CHECK(!app->review.active);
        CHECK(!app->es.running);
        CHECK(!app->open_traffic); /* that start is forgotten, not put off */
        app->open_traffic = true;  /* not even for one frame */
        hl_frames(app, 1);
        CHECK(!hl_has("##sim") && hl_has("Save and quit"));
        app->open_traffic = false;
        /* Even if something did take the place of the dialog, it comes back. */
        igClosePopupToLevel(0, false);
        hl_frames(app, 3);
        CHECK(hl_has("Save and quit"));
        hl_key(app, ImGuiKey_Escape, false, false);
        CHECK_EQ_INT(app->exit_kind, GUI_EXIT_NONE);
        hl_frames(app, 3);
        CHECK(!hl_has("##sim"));
        gui_app_request_exit(app, GUI_EXIT_QUIT);
        hl_frames(app, 3);
        CHECK(hl_click(app, "Quit without saving", -1));
        CHECK(app->exit_now);
        profile()->lockdown.mode = PMX_LOCKDOWN_OFF;
        close_app();
    }
    /* Asked to leave with another dialog on screen: this question takes its place.
     * A half-made rule is still there when the answer is Cancel. */
    static const char *const over[] = {"##sim", "Cancel", "Create rule"};
    for (int variant = 0; variant < 3; variant++) {
        open_app();
        lone_proxy();
        settle();
        g_probe_state = PMX_PLATFORM_READY;
        gui_set_real_mode(app, true);
        go(GUI_NAV_RULES);
        CHECK(hl_click(app, "Add rule", 0));
        if (variant == 0) app->open_traffic = true;
        if (variant == 1) gui_engine_start(app); /* never reviewed, so it shows */
        if (variant == 2) drop1("C:\\Tool\\tool.exe");
        hl_frames(app, 3);
        CHECK(hl_has(over[variant]));
        gui_app_request_exit(app, GUI_EXIT_QUIT);
        hl_frames(app, 5);
        CHECK(hl_has("Save and quit"));
        CHECK(!app->review.active);
        CHECK(variant == 1 || !hl_has(over[variant]));
        CHECK(hl_click(app, "Cancel", -1));
        hl_frames(app, 3);
        CHECK_EQ_INT(app->exit_kind, GUI_EXIT_NONE);
        CHECK(!hl_has("Save and quit"));
        CHECK(hl_has("Create rule") == (variant == 2));
        close_app();
    }

    /* Nothing to ask: the window can stay where it is. */
    open_app();
    app->want_window = false;
    gui_app_request_exit(app, GUI_EXIT_QUIT);
    CHECK(!app->want_window);
    close_app();
}

/* ---- back to the saved profile --------------------------------------------------- */

static void test_reload(void) {
    open_app();
    CHECK(gui_app_save(app));
    pmx_profile *pf = profile();
    const size_t n = pf->rule_count;
    go(GUI_NAV_RULES);
    CHECK(hl_click(app, "Add rule", 0));
    CHECK(hl_click(app, "Add rule", 0));
    const pmx_id last = pf->rules[n + 1].id;
    go(GUI_NAV_SETTINGS);
    CHECK(hl_click(app, "Go back to saved", 0));
    CHECK_EQ_INT(pf->rule_count, n);
    CHECK(!app->dirty);
    CHECK_STR_EQ(pmx_history_undo_label(app->history), "Go back to saved");
    CHECK(hl_has("Undo"));
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK_EQ_INT(pf->rule_count, n + 2);
    CHECK(pf->rule_count == n + 2 && pf->rules[n + 1].id == last);
    CHECK(app->dirty);
    hl_key(app, ImGuiKey_Y, true, false);
    CHECK_EQ_INT(pf->rule_count, n);
    CHECK(!app->dirty);

    CHECK(hl_click(app, "Open log folder", 0));
    CHECK(strcmp(hl.last_folder, DATA_DIR "/logs") == 0 ||
          strcmp(hl.last_folder, DATA_DIR "\\logs") == 0);
    CHECK(hl_click(app, "Open folder", 0));
    CHECK(strstr(hl.last_folder, "logs") == NULL);
    remove(app->profile_path);
    close_app();
}

/* ---- what an elevated copy is told -------------------------------------------------- */

static void test_restart_args(void) {
    char *argv[] = {"proximight.exe", "--panel=rules", "--dump-events=C:\\Windows\\x.csv",
                    "--shot=C:\\Windows\\x.bmp", "--import-vpn=C:\\x.conf", "--add-app=C:\\x.exe",
                    "--trace=example.com", "--test-conn=My App.exe,example.com,443",
                    "--log=debug\" --shot=x", "--autostart", "--theme=light", "--log=C:\\",
                    "--something-new=1", "x"};
    char out[2048];
    CHECK(gui_restart_args((int)PMX_ARRAY_LEN(argv), argv, out, sizeof(out)));
    CHECK_STR_EQ(out, "\"--panel=rules\" \"--test-conn=My App.exe,example.com,443\" "
                      "\"--autostart\" \"--theme=light\" --restarted");
    CHECK(!gui_restart_args((int)PMX_ARRAY_LEN(argv), argv, out, 40));

    open_app();
    app->argc = (int)PMX_ARRAY_LEN(argv);
    app->argv = argv;
    hl.elevate_result = GUIX_ELEVATE_DECLINED;
    gui_app_request_exit(app, GUI_EXIT_RESTART);
    hl_frames(app, 3);
    gui_job_finish(app);
    CHECK_EQ_INT(hl.elevate_calls, 1);
    CHECK(strstr(hl.last_args, "--restarted") != NULL);
    CHECK(strstr(hl.last_args, "x.csv") == NULL && strstr(hl.last_args, "x.bmp") == NULL);
    close_app();
}

/* ---- tunnels and the profile they are in ---------------------------------------------- */

#if defined(_WIN32)
static char g_self[1024]; /* this program: started with --config it only waits */

static pmx_vpn_state tunnel_state(pmx_id id) {
    return pmx_vpn_runner_state(pmx_engine_vpn_runner(g_engine), id);
}
static bool tunnel_up(pmx_id id) {
    return tunnel_state(id) == PMX_VPN_STARTING || tunnel_state(id) == PMX_VPN_RUNNING;
}

static void write_config(const char *path, const char *host) {
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (f == NULL) return;
    fprintf(f, "client\ndev tun\nproto udp\nremote %s 1194\n", host);
    fclose(f);
}

static void test_tunnels(void) {
    open_app();
    pmx_profile *pf = profile();
    write_config(DATA_DIR "/first.ovpn", "192.0.2.1");
    write_config(DATA_DIR "/second.ovpn", "192.0.2.2");
    pmx_strlcpy(pf->settings.openvpn_path, g_self, sizeof(pf->settings.openvpn_path));
    CHECK(gui_app_save(app)); /* without the tunnels */
    settle();
    gui_import_vpn(app, DATA_DIR "/second.ovpn");
    gui_import_vpn(app, DATA_DIR "/first.ovpn");
    CHECK_EQ_INT(pf->vpn_count, 2);
    if (pf->vpn_count != 2) {
        close_app();
        return;
    }
    const pmx_id second = pf->vpns[0].id, first = pf->vpns[1].id;
    go(GUI_NAV_VPN);
    CHECK(app->sel_vpn == first);
    CHECK(hl_click(app, "##updown", 0));
    for (int i = 0; i < 200 && !tunnel_up(first); i++) {
        pmx_sleep_ms(10);
        hl_frames(app, 1);
    }
    CHECK(tunnel_up(first));

    /* Undo would take the tunnel out of the profile with its client still running,
     * and nothing left to stop it. */
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(pmx_profile_find_vpn(pf, first) != NULL);
    CHECK(app->status_bad && strstr(app->status_msg, "Disconnect") != NULL);
    CHECK(pmx_history_can_undo(app->history));
    go(GUI_NAV_SETTINGS);
    CHECK(hl_click(app, "Go back to saved", 0));
    CHECK(pmx_profile_find_vpn(pf, first) != NULL);
    CHECK(app->status_bad);

    /* A request that had to wait is for the tunnel it was made for, whatever is
     * selected by the time its turn comes. */
    go(GUI_NAV_VPN);
    const pmx_vpn *v = pmx_profile_find_vpn(pf, first);
    CHECK(app->vpn_job.kind != GUI_JOB_NONE ||
          gui_job_begin(app, GUI_JOB_VPN_QUERY, v, &app->vpn_clients[v->kind]));
    gui_vpn_request(app, GUI_JOB_VPN_DOWN, first);
    app->sel_vpn = second;
    for (int i = 0; i < 600 && (tunnel_up(first) || app->vpn_job.kind != GUI_JOB_NONE ||
                                app->vpn_next != GUI_JOB_NONE); i++) {
        pmx_sleep_ms(10);
        hl_frames(app, 1);
    }
    CHECK(!tunnel_up(first));
    CHECK_EQ_INT(tunnel_state(second), PMX_VPN_DOWN);
    CHECK_EQ_INT(app->vpn_next, GUI_JOB_NONE);

    /* Disconnected, so now it may go. */
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(pmx_profile_find_vpn(pf, first) == NULL);
    CHECK_EQ_INT(hl_take_errors(), 0);
    gui_job_finish(app);
    remove(app->profile_path);
    close_app();
    remove(DATA_DIR "/first.ovpn");
    remove(DATA_DIR "/second.ovpn");
}
#endif

/* ---- the rest of what has to hold --------------------------------------------------------- */

static void test_guards(void) {
    /* Esc in a field of the new-rule dialog takes back the typing, not the dialog. */
    open_app();
    pmx_profile *pf = profile();
    drop1("C:\\Tool\\tool.exe");
    CHECK(hl_type(app, "##name", -1, "my long rule name", false));
    hl_key(app, ImGuiKey_Escape, false, false);
    CHECK(app->draft_pending);
    CHECK(hl_has("Create rule"));
    CHECK_STR_EQ(app->draft.app_pattern, "tool.exe");
    hl_key(app, ImGuiKey_Escape, false, false);
    CHECK(!app->draft_pending);

    /* Whatever becomes of a drop, the window comes up from behind Explorer to say so. */
    app->want_window = false;
    drop1("C:\\Tool\\tool.exe");
    CHECK(app->draft_pending && app->want_window);
    CHECK(hl_click(app, "Cancel", -1));
    app->want_window = false;
    drop1("C:\\Tool\\readme.txt");
    CHECK(!app->draft_pending && app->want_window);

    /* Files dropped on another dialog are refused, with words. */
    app->open_traffic = true;
    hl_frames(app, 3);
    CHECK(hl_has("##sim"));
    app->status_msg[0] = '\0';
    app->want_window = false;
    drop1("C:\\Tool\\tool.exe");
    CHECK(!app->draft_pending);
    CHECK(app->status_bad && strstr(app->status_msg, "dialog") != NULL);
    CHECK(app->want_window);
    CHECK(hl_has("##sim"));
    CHECK(hl_click(app, "Close", -1));
    CHECK(!app->draft_pending);

    /* Undo takes the selected object away: something else is selected. */
    go(GUI_NAV_PROXIES);
    const size_t n = pf->proxy_count;
    CHECK(hl_click(app, "Add", 0));
    CHECK_EQ_INT(pf->proxy_count, n + 1);
    CHECK(app->sel_proxy == pf->proxies[n].id);
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK_EQ_INT(pf->proxy_count, n);
    CHECK(pmx_profile_find_proxy(pf, app->sel_proxy) != NULL);
    CHECK(hl_has("##host"));
    go(GUI_NAV_RULES);
    CHECK(hl_click(app, "Add rule", 0));
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK(pmx_profile_find_rule(pf, app->sel_rule) != NULL);
    go(GUI_NAV_CHAINS);
    CHECK(hl_click(app, "Add chain", 0));
    CHECK(hl_click(app, "Add", 0));
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK_EQ_INT(pf->chain_count, 1);
    CHECK(pmx_profile_find_chain(pf, app->sel_chain) != NULL);

    /* The lockdown state is in the sidebar at every width, and leads to its panel. */
    hl_resize(720, 500, 1.0f);
    go(GUI_NAV_DASHBOARD);
    CHECK(hl_click(app, "##lockdown", 0));
    CHECK_EQ_INT(app->nav, GUI_NAV_LOCKDOWN);
    hl_resize(1200, 780, 1.0f);
    hl_frames(app, 2);
    CHECK(hl_sees("Lockdown off"));
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
}

/* The worker reads the profile while it starts the engine. A field that loses the
 * focus because of that keeps its text and applies it afterwards. */
static void test_busy_field(void) {
    open_app();
    pmx_profile *pf = profile();
    clear_profile();
    add_rule("One", "one.exe", PMX_ACTION_DIRECT);
    settle();
    g_slow_release = false;
    g_probe_state = PMX_PLATFORM_READY;
    app->make_platform = slow_platform;
    app->real_reviewed = true;
    gui_set_real_mode(app, true);
    app->sel_rule = pf->rules[0].id;
    go(GUI_NAV_RULES);
    CHECK(hl_type(app, "##name", 0, "Typed before the start", false));
    gui_engine_start(app); /* from the tray, so the focus was still in the field */
    CHECK(gui_busy(app));
    hl_frames(app, 5);
    CHECK_STR_EQ(pf->rules[0].name, "One");
    CHECK(gui_typing(app));
    g_slow_release = true;
    gui_job_finish(app);
    hl_frames(app, 3);
    CHECK_STR_EQ(pf->rules[0].name, "Typed before the start");
    CHECK(!gui_typing(app));
    close_app();
}

/* The lines of the review that depend on the profile. */
static void test_review_lines(void) {
    open_app();
    pmx_profile *pf = profile();
    const pmx_id id = lone_proxy();
    pf->proxies[0].enabled = false;
    pmx_rule *r = add_rule("Browsers", "chrome.exe", PMX_ACTION_PROXY);
    r->target_kind = PMX_TARGET_PROXY;
    r->target_id = id;
    settle();
    g_probe_state = PMX_PLATFORM_READY;
    gui_set_real_mode(app, true);
    gui_engine_start(app);
    hl_frames(app, 4);
    CHECK(hl_sees("1 rule needs a proxy that is missing or turned off"));
    CHECK(!hl_sees("Default needs a proxy"));
    CHECK(hl_sees("Lockdown is off and blocks nothing"));
    CHECK(!hl_sees("DNS lookups"));
    CHECK(hl_click(app, "Cancel", -1));

    /* Default counts as well: it is what every other app gets. */
    pf->rules[0].enabled = false;
    pf->default_rule.action = PMX_ACTION_PROXY;
    pf->default_rule.target_kind = PMX_TARGET_PROXY;
    pf->default_rule.target_id = id;
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    pf->lockdown.block_dns_leak = false;
    gui_engine_start(app);
    hl_frames(app, 4);
    CHECK(hl_sees("Default needs a proxy that is missing or turned off"));
    CHECK(!hl_sees("1 rule needs"));
    CHECK(hl_sees("No proxy is turned on, so lockdown blocks everything"));
    CHECK(hl_sees("DNS lookups by other programs are still allowed"));
    shot("dialog-review-default-off");
    CHECK_EQ_INT(hl_layout_problems("dialog-review-default-off"), 0);
    CHECK(hl_click(app, "Cancel", -1));

    pf->lockdown.block_dns_leak = true;
    pf->proxies[0].enabled = true;
    gui_engine_start(app);
    hl_frames(app, 4);
    CHECK(hl_sees("Lockdown also blocks DNS lookups"));
    CHECK(!hl_sees("Default needs a proxy"));
    CHECK(hl_click(app, "Cancel", -1));
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    close_app();
}

/* ---- what is wrong with a proxy, in the same words everywhere ------------------ */

typedef enum tale { SAYS_YES, REFUSES_LOGIN, NO_WAY_OUT, FORBIDS, HANGS_UP } tale;
typedef struct tale_proxy {
    pmx_socket listener;
    pmx_port port;
    pmx_thread *thread;
    volatile int tale;
} tale_proxy;

static void tale_main(void *arg) {
    tale_proxy *t = (tale_proxy *)arg;
    pmx_socket s;
    while (pmx_tcp_accept(t->listener, &s, NULL) == PMX_OK) {
        uint8_t b[300];
        const int what = t->tale;
        const uint8_t end[10] = {5, (uint8_t)(what == NO_WAY_OUT ? 4 : what == FORBIDS ? 2 : 0), 0, 1};
        if (what != HANGS_UP && pmx_recv_exact(s, b, 2, 1000) == PMX_OK &&
            pmx_recv_exact(s, b + 2, b[1], 1000) == PMX_OK) {
            if (what == REFUSES_LOGIN) {
                pmx_send_all(s, "\5\2", 2);
                if (pmx_recv_exact(s, b, 2, 1000) == PMX_OK) {
                    pmx_recv_exact(s, b + 2, (size_t)b[1] + 1, 1000);
                    pmx_recv_exact(s, b, b[2 + b[1]], 1000);
                }
                pmx_send_all(s, "\1\1", 2);
            } else if (pmx_send_all(s, "\5\0", 2) == PMX_OK &&
                       pmx_recv_exact(s, b, 5, 1000) == PMX_OK &&
                       pmx_recv_exact(s, b + 5, (size_t)(b[3] == 3 ? b[4] + 2 : 5), 1000) ==
                           PMX_OK) {
                pmx_send_all(s, end, sizeof(end));
            }
        }
        pmx_socket_close(s);
    }
}
static void tale_start(tale_proxy *t, tale what) {
    memset(t, 0, sizeof(*t));
    t->tale = what;
    CHECK_EQ_INT(pmx_tcp_listen("127.0.0.1", 0, &t->listener, &t->port), PMX_OK);
    CHECK_EQ_INT(pmx_thread_start(tale_main, t, &t->thread), PMX_OK);
}
static void tale_stop(tale_proxy *t) {
    pmx_socket_close(t->listener);
    pmx_thread_join(t->thread);
}

static bool sees_within(const char *text, int ms) {
    const uint64_t t0 = pmx_now_ms();
    do {
        hl_frames(app, 2);
        if (hl_sees(text)) return true;
        pmx_sleep_ms(10);
    } while (pmx_now_ms() - t0 < (uint64_t)ms);
    printf("  never saw \"%s\"\n", text);
    return false;
}

static void quick_checks(void) {
    pmx_lockdown_policy *pol = &profile()->lockdown;
    pol->health_interval_ms = 500;
    pol->failures_before_trip = 1;
    pol->successes_before_restore = 1;
}

static void test_faults(void) {
    char text[256];
    open_app();
    pmx_profile *pf = profile();
    const pmx_id id = lone_proxy();
    settle();
    /* Every status has words of its own kind, and the target is the configured one. */
    for (int st = PMX_OK + 1; st < PMX_STATUS__COUNT; st++) {
        gui_proxy_fault(app, (pmx_status)st, text, sizeof(text));
        CHECK(strlen(text) > 8 && whole_utf8(text));
        CHECK(strstr(text, "unknown") == NULL);
    }
    CHECK_STR_EQ(gui_proxy_fault(app, PMX_ERR_TIMEOUT, text, sizeof(text)), "does not answer");
    CHECK_STR_EQ(gui_proxy_fault(app, PMX_ERR_PROXY_AUTH, text, sizeof(text)),
                 "refused the login");
    CHECK(strstr(gui_proxy_fault(app, PMX_ERR_CERT_NAME, text, sizeof(text)), "certificate"));
    CHECK_STR_EQ(gui_proxy_fault(app, PMX_ERR_TARGET, text, sizeof(text)),
                 "cannot reach example.com:443");
    CHECK_STR_EQ(gui_proxy_fault(app, PMX_ERR_PROXY_FORBIDS, text, sizeof(text)),
                 "does not allow example.com:443");
    /* A no without a reason can come from something that is no proxy. */
    CHECK(gui_answers_but(PMX_ERR_PROXY_FORBIDS) && !gui_answers_but(PMX_ERR_PROXY_REFUSED));

    /* On the checker, in the list and in the editor. Amber: the proxy itself works. */
    answer(id, PMX_ERR_TARGET);
    go(GUI_NAV_CHECKER);
    CHECK(hl_sees("Answers, but cannot reach example.com:443"));
    const pmx_check_result *r = gui_app_find_check(app, id, -1);
    CHECK(r != NULL && gui_check_color(&app->theme, r) == app->theme.warn);
    shot("checker-no-way-out");
    go(GUI_NAV_PROXIES);
    CHECK(hl_sees("Answers, but cannot reach example.com:443"));
    CHECK(!hl_sees("Failed"));
    /* The same places and the same color when its rules forbid the site. */
    answer(id, PMX_ERR_PROXY_FORBIDS);
    hl_frames(app, 2);
    CHECK(hl_sees("Answers, but does not allow example.com:443"));
    CHECK(!hl_sees("Failed"));
    r = gui_app_find_check(app, id, -1);
    CHECK(r != NULL && gui_check_color(&app->theme, r) == app->theme.warn);
    go(GUI_NAV_CHECKER);
    CHECK(hl_sees("Answers, but does not allow example.com:443"));
    shot("checker-forbidden");
    CHECK_EQ_INT(hl_layout_problems("checker-forbidden"), 0);
    go(GUI_NAV_PROXIES);
    answer(id, PMX_ERR_PROXY_REFUSED);
    hl_frames(app, 2);
    CHECK(hl_sees("Failed"));
    /* The result names the site it was for. Another site, another question. */
    pmx_strlcpy(pf->settings.check.probe_host, "intranet.example",
                sizeof(pf->settings.check.probe_host));
    gui_commit(app, "Change test site");
    CHECK(gui_app_find_check(app, id, -1) == NULL);
    answer(id, PMX_ERR_PROXY_AUTH);
    hl_frames(app, 2);
    CHECK(hl_sees("Refused the login"));
    r = gui_app_find_check(app, id, -1);
    CHECK(r != NULL && gui_check_color(&app->theme, r) == app->theme.danger);

    /* In the review, over a panel that does not say it as well. */
    go(GUI_NAV_DASHBOARD);
    g_probe_state = PMX_PLATFORM_READY;
    gui_set_real_mode(app, true);
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_CLOSED;
    gui_engine_start(app);
    answer(id, PMX_ERR_TARGET);
    hl_frames(app, 4);
    CHECK(hl_sees("Answers, but cannot reach intranet.example:443"));
    CHECK(!hl_sees("this PC will have no connection"));
    shot("dialog-review-no-way-out");
    CHECK_EQ_INT(hl_layout_problems("dialog-review-no-way-out"), 0);
    answer(id, PMX_ERR_PROXY_FORBIDS);
    hl_frames(app, 2);
    CHECK(hl_sees("Answers, but does not allow intranet.example:443"));
    CHECK(!hl_sees("this PC will have no connection"));
    answer(id, PMX_ERR_PROXY_AUTH);
    hl_frames(app, 2);
    CHECK(hl_sees("Refused the login"));
    CHECK(hl_sees("No proxy works, so this PC will have no connection"));
    CHECK(!hl_sees("not answer") && !hl_sees("answered"));
    CHECK(hl_click(app, "Cancel", -1));
    CHECK_EQ_INT(hl_take_errors(), 0);
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    close_app();
}

/* The header and the Lockdown page while it runs, against a proxy that really says so. */
static void test_fault_live(void) {
    const float *c;
    char text[256];
    tale_proxy a, b;
    tale_start(&a, SAYS_YES);
    tale_start(&b, SAYS_YES);
    open_app();
    pmx_profile *pf = profile();
    lone_proxy();
    pf->proxies[0].type = PMX_PROXY_SOCKS5;
    pf->proxies[0].port = a.port;
    pf->proxies[0].use_auth = true;
    pmx_strlcpy(pf->proxies[0].username, "tester", sizeof(pf->proxies[0].username));
    pmx_strlcpy(pf->proxies[0].password, "not-a-secret", sizeof(pf->proxies[0].password));
    pf->lockdown.block_dns_leak = true;
    quick_checks();
    run_for_real(PMX_LOCKDOWN_FAIL_CLOSED);
    go(GUI_NAV_LOCKDOWN);
    CHECK(sees_within("The first one answers.", 4000));
    CHECK_STR_EQ(gui_lockdown_text(app, &c), "Lockdown on");

    a.tale = NO_WAY_OUT; /* it used to get there, so this is a failure */
    CHECK(sees_within("The first one answers, but cannot reach example.com:443.", 4000));
    CHECK(!hl_sees("does not answer"));
    CHECK(sees_within("Proxy cannot reach example.com:443, lockdown is blocking", 4000));
    shot("lockdown-no-way-out");
    CHECK_EQ_INT(hl_layout_problems("lockdown-no-way-out"), 0);

    a.tale = FORBIDS;
    CHECK(sees_within("The first one answers, but does not allow example.com:443.", 4000));
    CHECK(sees_within("Proxy does not allow example.com:443, lockdown is blocking", 4000));

    a.tale = REFUSES_LOGIN;
    CHECK(sees_within("and the first one refused the login.", 4000));
    gui_mode_text(app, &c, text, sizeof(text));
    CHECK(strstr(text, "Proxy refused the login, lockdown is blocking") != NULL);
    CHECK(c == app->theme.danger);
    CHECK(!hl_sees("does not answer"));
    shot("lockdown-login-refused");

    /* Another proxy works. Redundancy chains use it in both blocking modes, so both
     * say so, and neither is red. */
    pmx_proxy *second = pmx_profile_add_proxy(pf);
    second->type = PMX_PROXY_SOCKS5;
    second->port = b.port;
    second->enabled = true;
    pmx_strlcpy(second->host, "127.0.0.1", sizeof(second->host));
    pmx_strlcpy(second->label, "Spare", sizeof(second->label));
    CHECK(sees_within("The first one refused the login. Another one works.", 6000));
    CHECK_STR_EQ(gui_lockdown_text(app, &c), "Lockdown, on backup");
    CHECK(c == app->theme.warn);
    CHECK(hl_sees("First proxy refused the login, another one works"));
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_BACKUP;
    hl_frames(app, 3);
    CHECK_EQ_INT(app->es.lockdown_state, PMX_LD_FAILING_OVER);
    CHECK_STR_EQ(gui_lockdown_text(app, &c), "Lockdown, on backup");
    CHECK(hl_sees("The first one refused the login. Another one works."));

    /* The mode that lets apps out says why, too. */
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_OPEN;
    CHECK(sees_within("The proxy refused the login. Apps connect directly.", 4000));
    CHECK(hl_sees("Proxy refused the login, apps connect directly"));
    a.tale = SAYS_YES;
    CHECK(sees_within("The proxy works. If it fails, apps connect directly.", 4000));
    /* A first proxy nobody has asked yet does not "work". */
    pf->proxies[0].port = b.port;
    hl_frames(app, 1);
    CHECK(!app->es.main_proxy_checked);
    CHECK(!hl_sees("The proxy works"));

    gui_engine_stop(app);
    gui_job_finish(app);
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    CHECK_EQ_INT(hl_take_errors(), 0);
    close_app();
    tale_stop(&a);
    tale_stop(&b);
}

/* ---- three choices, and a profile that holds the fourth ------------------------------ */

static void test_backup_mode(void) {
    open_app();
    pmx_profile *pf = profile();
    lone_proxy();
    pf->lockdown.mode = PMX_LOCKDOWN_FAIL_BACKUP;
    settle();
    go(GUI_NAV_LOCKDOWN);
    CHECK(hl_has("Only through proxies") && hl_has("Direct when a proxy fails") && hl_has("Off"));
    CHECK_EQ_INT(hl_count("Only through proxies, with a backup"), 0);
    CHECK(!hl_sees("with a backup"));
    /* It is that option already, so choosing it changes nothing. */
    CHECK(hl_click(app, "Only through proxies", 0));
    CHECK_EQ_INT(pf->lockdown.mode, PMX_LOCKDOWN_FAIL_BACKUP);
    CHECK(!app->dirty);
    CHECK(hl_click(app, "Off", 0));
    CHECK_EQ_INT(pf->lockdown.mode, PMX_LOCKDOWN_OFF);
    CHECK(hl_click(app, "Only through proxies", 0));
    CHECK_EQ_INT(pf->lockdown.mode, PMX_LOCKDOWN_FAIL_CLOSED);
    hl_key(app, ImGuiKey_Z, true, false);
    hl_key(app, ImGuiKey_Z, true, false);
    CHECK_EQ_INT(pf->lockdown.mode, PMX_LOCKDOWN_FAIL_BACKUP);
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    close_app();
}

/* ---- a label is not repeated in a tooltip over the next entries -------------------------- */

static void test_nav_tooltip(void) {
    open_app();
    hl_resize(1024, 768, 1.0f);
    hl_frames(app, 3);
    CHECK(hl_click(app, "##nav", 3));
    const int nav = app->nav;
    CHECK(nav != GUI_NAV_DASHBOARD);
    hl_frames(app, 120); /* the pointer stays where it clicked */
    CHECK(!hl_sees("Ctrl+"));
    hl_resize(720, 500, 1.0f);
    app->nav = GUI_NAV_DASHBOARD;
    hl_frames(app, 3);
    CHECK(hl_click(app, "##nav", 3));
    CHECK_EQ_INT(app->nav, nav);
    hl_frames(app, 120);
    CHECK(hl_sees("Ctrl+"));
    close_app();
    hl_resize(1200, 780, 1.0f);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--config") == 0) {
        pmx_sleep_ms(60000); /* playing the VPN client for test_tunnels */
        return 0;
    }
#if defined(_WIN32)
    /* A failed assertion ends the test instead of waiting for a click. */
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
#endif
    make_dir(DATA_DIR);
    pmx_net_init();
    pmx_log_set_level(PMX_LOG_INFO);
    {
        pmx_firewall *fw = pmx_firewall_platform_create();
        if (fw == NULL || strcmp(fw->name, "stub") != 0) {
            fprintf(stderr, "the platform firewall is within reach of this test\n");
            return 1;
        }
        fw->destroy(fw);
    }
    hl_init(1200, 780, 1.0f);

#if defined(_WIN32)
    GetModuleFileNameA(NULL, g_self, sizeof(g_self));
#endif
    static const struct { const char *name; void (*run)(void); } tests[] = {
        {"contrast", test_contrast},     {"draft", test_draft},
        {"undo", test_undo},             {"password", test_password},
        {"mode", test_mode},             {"review", test_review},
        {"exit", test_exit},             {"unreadable", test_unreadable},
        {"lockdown", test_lockdown},
        {"connections", test_connections}, {"keyboard", test_keyboard},
        {"slow", test_slow_start},       {"layout", test_layout},
        {"fields", test_fields},         {"shutdown", test_shutdown_while_typing},
        {"names", test_names},           {"checks", test_checks},
        {"lost", test_lost},             {"refused", test_refused_change},
        {"leave", test_leave_stays},     {"reload", test_reload},
        {"args", test_restart_args},     {"guards", test_guards},
        {"busy", test_busy_field},       {"lines", test_review_lines},
        {"faults", test_faults},         {"live", test_fault_live},
        {"backup", test_backup_mode},    {"tooltip", test_nav_tooltip},
#if defined(_WIN32)
        {"tunnels", test_tunnels},
#endif
    };
    for (size_t i = 0; i < PMX_ARRAY_LEN(tests); i++) {
        if (argc > 1 && strcmp(argv[1], tests[i].name) != 0) continue;
        const int failed = pmx__fails;
        const uint64_t t0 = pmx_now_ms();
        remove(DATA_DIR "/profile.pmxprofile");
        remove(DATA_DIR "/profile.pmxprofile.unsaved");
        tests[i].run();
        printf("%-12s %s  %llu ms\n", tests[i].name, pmx__fails == failed ? "ok" : "FAILED",
               (unsigned long long)(pmx_now_ms() - t0));
        fflush(stdout);
    }
    hl_shutdown();
    pmx_net_shutdown();
    return pmx_test_report();
}

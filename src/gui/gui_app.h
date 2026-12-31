/*
 * gui_app.h: application state and the top-level shell.
 *
 * The struct is public to the GUI translation units so each panel can read and
 * write shared UI state. Three rules keep that safe:
 *
 *   - Panels never add, remove or reorder profile objects while drawing. They
 *     queue a gui_action, which runs after the last widget of the frame, so no
 *     pointer into a profile array can go stale under an editor.
 *   - Every edit ends in gui_commit(), which records it for undo.
 *   - While an engine job runs (gui_busy), another thread owns the engine and
 *     reads the profile. The whole window is disabled, and panels read the
 *     cached `es` and `ld` instead of asking the engine.
 */
#ifndef PMX_GUI_APP_H
#define PMX_GUI_APP_H

#include "proximight/pmx.h"
#include "proximight/pmx_history.h"
#include "gui_theme.h"

#define GUI_LOG_CAP 600
#define GUI_EVENT_CAP 512
#define GUI_HISTORY_STATES 60
#define GUI_TEXT_MAX PMX_MAX_APP_PATTERN /* the longest string in a profile */
#define GUI_WINDIVERT_URL "https://github.com/basil00/WinDivert/releases/tag/v2.2.2"

typedef enum gui_nav {
    GUI_NAV_DASHBOARD = 0,
    GUI_NAV_PROXIES,
    GUI_NAV_RULES,
    GUI_NAV_CHAINS,
    GUI_NAV_VPN,
    GUI_NAV_CONNECTIONS,
    GUI_NAV_CHECKER,
    GUI_NAV_LOCKDOWN,
    GUI_NAV_SETTINGS,
    GUI_NAV__COUNT
} gui_nav;

typedef struct gui_log_entry {
    int level;
    char time[12];   /* "HH:MM:SS", captured when the line was emitted     */
    char source[16]; /* the "[subsystem]" prefix, if the line carries one  */
    char text[192];  /* the message, with that prefix stripped             */
} gui_log_entry;

/* ---- deferred actions --------------------------------------------------- */

typedef enum gui_act {
    GUI_ACT_NONE = 0,
    GUI_ACT_ADD_PROXY,
    GUI_ACT_ADD_RULE,
    GUI_ACT_ADD_CHAIN,
    GUI_ACT_DUP_PROXY,
    GUI_ACT_DUP_RULE,
    GUI_ACT_DUP_CHAIN,
    GUI_ACT_DEL_PROXY,
    GUI_ACT_DEL_RULE,
    GUI_ACT_DEL_CHAIN,
    GUI_ACT_DEL_VPN,
    GUI_ACT_MOVE_RULE, /* from, to */
    GUI_ACT_CREATE_DRAFT,
    GUI_ACT_UNDO,
    GUI_ACT_REDO,
    GUI_ACT_SAVE,
    GUI_ACT_RELOAD,
    GUI_ACT_SET_ASIDE,  /* rename an unreadable profile and allow saving */
    GUI_ACT_RESTORE,    /* bring back edits kept at the last shutdown */
    /* These open a native dialog, so they wait until the frame is presented. */
    GUI_ACT_BROWSE_APP,
    GUI_ACT_BROWSE_VPN
} gui_act;

typedef struct gui_action {
    gui_act kind;
    pmx_id id;
    size_t from, to;
} gui_action;

/* ---- background jobs ---------------------------------------------------- */

/* Two at most: one that owns the engine and disables the window, and one that
 * talks to a VPN client and leaves everything usable. */
typedef enum gui_job_kind {
    GUI_JOB_NONE = 0,
    GUI_JOB_START,
    GUI_JOB_STOP,
    GUI_JOB_ELEVATE, /* the Windows prompt is open */
    GUI_JOB_VPN_UP,
    GUI_JOB_VPN_DOWN,
    GUI_JOB_VPN_QUERY
} gui_job_kind;

typedef struct gui_job {
    gui_job_kind kind;
    struct gui_app *app;
    pmx_thread *thread;
    pmx_mutex *mutex;
    bool done;
    uint64_t since_ms;
    pmx_status result;
    int elevate_result;
    /* Private copies: the worker never reads the profile for these. */
    pmx_vpn vpn;
    pmx_vpn_client client;
    pmx_vpn_status vpn_status;
} gui_job;

/* A real start waiting for a look at the facts, see gui_review.c. */
typedef struct gui_review {
    bool active;
    bool quiet; /* confirmed before: starts by itself when a proxy answers */
    bool open, shown;
    uint64_t since_ms;
    pmx_id ids[64]; /* proxies that were asked */
    size_t count;
} gui_review;

/* ---- leaving the program ------------------------------------------------ */

typedef enum gui_exit_kind {
    GUI_EXIT_NONE = 0,
    GUI_EXIT_QUIT,
    GUI_EXIT_RESTART /* as administrator */
} gui_exit_kind;

/* What is being typed into one field, until that field applies it. Moving the
 * focus makes two fields hold text in the same frame, so there is more than one. */
typedef struct gui_text_slot {
    unsigned id;
    int frame; /* the last one the field was drawn in */
    char text[GUI_TEXT_MAX];
} gui_text_slot;

/* A proxy test on its way: what the proxy looked like when it was asked. */
typedef struct gui_asked {
    pmx_id id;
    int hop;
    uint32_t print;
} gui_asked;

typedef struct gui_app {
    pmx_engine *engine;

    gui_theme theme;
    bool dark;
    float theme_scale; /* the display scale the style was built for */

    int nav;
    bool timeline;
    int open_conn_tab; /* 1 = connections, 2 = system log, 0 = keep current */

    /* What the engine looked like at the start of the frame. */
    pmx_engine_status es;
    char ld_firewall[32];
    int ld_failures, ld_successes;
    bool ld_backup; /* another proxy than the first one works */

    /* ---- traffic mode ---- */
    bool real_mode;  /* the user's choice; stays set when it cannot start */
    pmx_platform_state platform;
    char platform_detail[PMX_MAX_MSG];
    char start_error[PMX_MAX_MSG]; /* why the last start failed, or empty */
    bool has_fetch_script; /* get-windivert.ps1 is in the program folder */
    int setup_step;                /* which button moves the setup forward */
    bool open_traffic;             /* show the traffic dialog              */
    bool ui_dirty;                 /* ask gui_main to write ui.json now    */
    bool want_window;              /* ask gui_main to bring the window up  */
    bool real_reviewed;            /* this profile was started for real    */
    gui_review review;
    /* Replaced by the headless test. */
    pmx_platform_state (*probe)(char *detail, size_t detail_size);
    pmx_backend *(*make_platform)(void);
    int (*elevate)(const char *args);
    /* The command line, for "restart as administrator". */
    int argc;
    char **argv;

    gui_job job;
    gui_job vpn_job;
    bool lost_seen; /* the window came up for this loss of interception */

    /* ---- editing ---- */
    pmx_history *history;
    gui_action action;
    unsigned edit_rev; /* goes up with every change to the profile */
    bool dirty;
    bool profile_locked; /* the file on disk could not be read, saving is off */
    gui_text_slot text_slots[3];
    unsigned reveal_id;  /* the password field shown in clear                 */
    char recovery_path[PMX_MAX_PATH + 16];
    bool recovery_found;

    gui_exit_kind exit_kind; /* asked for, not granted yet */
    bool exit_ask;           /* show the question          */
    bool exit_save;          /* answer: save first         */
    bool exit_now;           /* leave the frame loop       */

    pmx_id sel_rule;
    pmx_id sel_proxy;
    pmx_id sel_chain;
    pmx_id sel_vpn;
    pmx_id scroll_rule; /* bring this rule into view once */

    /* ---- new-rule dialog ---- */
    pmx_rule draft;
    bool draft_pending;
    bool draft_first;
    bool draft_exact;        /* match the full path, not the file name */
    char draft_title[48];
    char (*draft_paths)[PMX_MAX_PATH]; /* what was dropped, full paths */
    int draft_path_count, draft_path_cap;
    pmx_profile preview;     /* the profile as it would be with the draft */

    /* ---- VPN ---- */
    pmx_vpn_client vpn_clients[2]; /* by pmx_vpn_kind, refreshed every 2 s */
    uint64_t vpn_clients_next_ms;
    gui_job_kind vpn_next; /* connect or disconnect, waiting for a query to end */
    pmx_id vpn_next_id;
    pmx_vpn_status vpn_status;
    pmx_id vpn_status_id;
    uint64_t vpn_status_next_ms;
    bool vpn_status_valid;

    /* Network-path (MTR) scan owned by the checker panel. */
    struct pmx_mtr_job *mtr_job;
    pmx_mtr_result mtr_result;
    bool mtr_have_result;
    char mtr_target[PMX_MAX_HOST];

    /* Latest check result per (proxy_id, hop_index). */
    pmx_check_result checks[256];
    uint32_t check_prints[256]; /* of the proxy each one is about */
    size_t check_count;
    gui_asked asked[256]; /* answers come back in the order of the questions */
    size_t asked_count;

    /* Thread-safe log ring, fed by the pmx_log sink. */
    pmx_mutex *log_mutex;
    gui_log_entry log[GUI_LOG_CAP];
    size_t log_head, log_len;
    bool log_autoscroll;

    char profile_path[PMX_MAX_PATH];

    /* Message at the bottom of the window. */
    char status_msg[PMX_MAX_MSG + PMX_MAX_PATH];
    uint64_t status_msg_until;
    bool status_bad;
    bool status_undo; /* offer Undo beside it */

    /* ---- connections ---- */
    pmx_conn_event events[GUI_EVENT_CAP]; /* this frame's copy, oldest first */
    size_t event_count;
    bool events_mixed; /* simulated and real rows are both in the history */
    char conn_filter[128];
    int conn_verdict; /* 0 All, then PMX_VERDICT_* + 1 */
    int conn_tab;     /* 0 connections, 1 system log */
    pmx_conn_event sel_event;
    bool sel_event_valid;

    /* Rules panel. */
    char rule_filter[96];
    float rule_editor_h; /* last frame's, so the table can leave room for it */
    int *shadow; /* per rule: the earlier rule that hides it, or -1 */
    size_t shadow_count, shadow_cap;
    unsigned shadow_rev;
    char test_app[96];
    char test_host[256];
    int test_port;

    /* Machine-local preference, persisted in ui.json by gui_main. */
    bool minimize_to_tray;

    /* Dashboard timeline: one sample per second of per-second flow rates,
     * newest last. The totals start over when the traffic mode changes, so
     * simulated and real connections are never added together. */
#define GUI_HIST_CAP 60
    /* total, proxied, direct, blocked: what the rules decided.
     * tunneled, failed, leaked: what then happened, with real traffic only. */
#define GUI_FLOWS 8
    uint64_t flow_base[GUI_FLOWS]; /* engine counters when the mode was chosen */
    uint64_t flows[GUI_FLOWS];     /* since then */
    float hist_total[GUI_HIST_CAP];
    float hist_proxied[GUI_HIST_CAP];
    float hist_direct[GUI_HIST_CAP];
    float hist_blocked[GUI_HIST_CAP];
    int hist_len;
    uint64_t hist_next_ms;
    uint64_t hist_prev[4];
    bool hist_primed; /* first sample only seeds hist_prev */

    /* Delete confirmation modal. */
    bool confirm_open;
    gui_act confirm_act;
    pmx_id confirm_id;
    char confirm_label[PMX_MAX_NAME];
} gui_app;

/* ---- shell (gui_app.c) -------------------------------------------------- */

/* `data_dir` (UTF-8) holds the profile, exports and the recovery file. */
gui_app *gui_app_create(pmx_engine *engine, const char *data_dir);
void gui_app_destroy(gui_app *app);

void gui_flow_counters(const pmx_engine_status *es, uint64_t out[GUI_FLOWS]);

/* Pump the engine and collect finished jobs. Call once per loop turn, also
 * while the window is hidden. */
void gui_app_pump(gui_app *app);
/* Build the entire UI for one frame. */
void gui_app_frame(gui_app *app);
/* Work that cannot run inside a frame: native dialogs. */
void gui_app_post_frame(gui_app *app);

void gui_app_apply_theme(gui_app *app);
void gui_app_set_dark(gui_app *app, bool dark);
void gui_app_bg(gui_app *app, float *r, float *g, float *b);

/* Transient message; gui_app_error stays longer and is colored. */
void gui_app_status(gui_app *app, const char *msg);
void gui_app_error(gui_app *app, const char *msg);

/* Test a proxy, or every hop of a chain, with the settings of the profile. All
 * tests started by hand go through here. A result only counts for the proxy as it
 * was when it was asked: editing or undoing makes it disappear. */
bool gui_app_test_proxy(gui_app *app, const pmx_proxy *p);
bool gui_app_test_chain(gui_app *app, const pmx_chain *c);
bool gui_app_ask(gui_app *app, const pmx_proxy *p); /* with the options as they are */
void gui_app_drop_stale_checks(gui_app *app);
void gui_app_forget_check(gui_app *app, pmx_id proxy_id);
void gui_app_store_check(gui_app *app, const pmx_check_result *r);
const pmx_check_result *gui_app_find_check(gui_app *app, pmx_id proxy_id,
                                           int hop_index);
/* ok / warn / danger / faint for a check result (NULL = not tested). */
/* What is wrong with a proxy, to go after its name: "does not answer", "refused the
 * login", "cannot reach example.com:443". */
const char *gui_proxy_fault(const gui_app *app, pmx_status st, char *buf, size_t cap);
/* The proxy itself works, only not for the test site. Not green, but not red. */
bool gui_answers_but(pmx_status st);
/* A finished test in one line, saying the same. */
const char *gui_check_text(const gui_app *app, const pmx_check_result *r, char *buf, size_t cap);
const float *gui_check_color(const gui_theme *t, const pmx_check_result *r);

/* Ask to delete something (opens the confirm modal). */
void gui_app_request_delete(gui_app *app, gui_act act, pmx_id id,
                            const char *label);

/* How many rules (returned) and chains depend on a proxy or chain. */
size_t gui_count_uses(const pmx_profile *pf, pmx_target_kind kind, pmx_id id,
                      size_t *chains);

/* Start an async MTR scan of `host` and switch to the checker panel. */
void gui_app_start_path_scan(gui_app *app, const char *host);

/* Local wall-clock "HH:MM:SS" for an event's MONOTONIC timestamp
 * (pmx_conn_event.ts_ms has no epoch, so it is converted by age). */
void gui_event_clock(uint64_t ts_ms, char *buf, size_t n);

/* Center the next popup and cap it to the window. `width` in logical px. */
void gui_dialog_next(float width);

/* ---- editing (gui_edit.c) ----------------------------------------------- */

void gui_edit_init(gui_app *app);
void gui_edit_free(gui_app *app);

/* Queue work for the end of the frame. The first request of a frame wins. */
void gui_act_queue(gui_app *app, gui_act kind, pmx_id id);
void gui_act_move(gui_app *app, size_t from, size_t to);
void gui_act_run(gui_app *app);

/* Record the profile as it is now. `label` names the edit in Undo. */
void gui_commit(gui_app *app, const char *label);

/* Text and number fields bound to live profile data. The live value changes
 * once, when the field is left or Enter is pressed: a rule must never match a
 * half-typed pattern, and an empty one matches everything. True on commit. */
bool gui_text(gui_app *app, const char *id, const char *hint, char *live,
              size_t cap);
bool gui_password(gui_app *app, const char *id, char *live, size_t cap);
bool gui_number(gui_app *app, const char *id, int *live, int minv, int maxv);

/* Some field holds text that is not in the profile yet. */
bool gui_typing(const gui_app *app);

bool gui_app_save(gui_app *app);

/* Every way out goes through here. With unsaved changes it asks first; without
 * them, or once answered, exit_now is set. */
void gui_app_request_exit(gui_app *app, gui_exit_kind kind);
void gui_exit_dialog(gui_app *app);
/* Windows is shutting down: there is no time to ask, so unsaved edits go to a
 * separate file that the next start offers to restore. */
void gui_app_session_end(gui_app *app);
void gui_recovery_dialog(gui_app *app);

/* ---- traffic mode and jobs (gui_traffic.c) ------------------------------ */

/* Another thread owns the engine: draw, but touch nothing. */
bool gui_busy(const gui_app *app);
const char *gui_busy_text(const gui_app *app);
void gui_job_poll(gui_app *app);
void gui_job_finish(gui_app *app); /* wait for running jobs, then collect */

void gui_set_real_mode(gui_app *app, bool real);
/* Re-run the platform probe; binds the real backend when it is ready. */
void gui_check_platform(gui_app *app);
/* The arguments an elevated copy may get: how to look and what to open. Nothing
 * that writes or reads a file, because this command line came from a process with
 * fewer rights. False when they do not fit. */
bool gui_restart_args(int argc, char **argv, char *out, size_t cap);
/* Connect or disconnect; waits for a status query that is still out. */
void gui_vpn_request(gui_app *app, gui_job_kind kind, pmx_id id);
/* Real mode is chosen and could start. */
bool gui_real_ready(const gui_app *app);
void gui_engine_start(gui_app *app);
void gui_engine_stop(gui_app *app);
void gui_engine_toggle(gui_app *app);
/* `v` and `client` are copied; NULL for the engine jobs. False when a job of the
 * same sort is still running. */
bool gui_job_begin(gui_app *app, gui_job_kind kind, const pmx_vpn *v,
                   const pmx_vpn_client *client);

/* One line saying what this program is doing to traffic right now. */
const char *gui_mode_text(const gui_app *app, const float **color, char *buf,
                          size_t cap);
/* Short lockdown state and its color. */
/* How the last check of the first enabled proxy went. False before there was one. */
bool gui_main_proxy(const gui_app *app, pmx_status *st);
/* The first proxy is down, but redundancy chains have another one to go to. */
bool gui_on_backup(const gui_app *app);
const char *gui_lockdown_text(const gui_app *app, const float **color);
/* This policy blocks once the engine runs. */
bool gui_lockdown_blocks(const pmx_lockdown_policy *p);
/* Proxies and VPN servers that lockdown would leave reachable after a start. For
 * a running engine, es.lockdown_endpoints has the answer. */
size_t gui_lockdown_endpoints(const pmx_profile *pf);
/* The mode choice and whatever is missing; shared by the dialog and Settings. */
void gui_traffic_setup(gui_app *app);
void gui_traffic_dialog(gui_app *app);

/* ---- before the first real start (gui_review.c) ---------------------------- */

bool gui_review_needed(gui_app *app);
void gui_review_begin(gui_app *app);
void gui_review_cancel(gui_app *app);
void gui_review_poll(gui_app *app);
void gui_review_dialog(gui_app *app);

/* What keeps a proxy or chain from carrying traffic, NULL when nothing does. */
const char *gui_target_problem(const pmx_profile *pf, pmx_target_kind kind, pmx_id id);

/* ---- new-rule dialog (panel_rules.c) ------------------------------------ */

void gui_drop_apps(void *user, int count, const char *const *paths);
void gui_draft_from_event(gui_app *app, const pmx_conn_event *e);
void gui_rule_draft(gui_app *app);
bool gui_draft_create(gui_app *app); /* runs as GUI_ACT_CREATE_DRAFT */

/* ---- panels (one per nav section) --------------------------------------- */

void panel_dashboard(gui_app *app);
void panel_proxies(gui_app *app);
void panel_rules(gui_app *app);
void panel_chains(gui_app *app);
void panel_vpn(gui_app *app);
void gui_import_vpn(gui_app *app, const char *path);
void panel_connections(gui_app *app);
/* Rows newest first or in order; `indices` may be NULL. */
void gui_event_table(gui_app *app, const size_t *indices, size_t n,
                     bool newest_first);
void panel_checker(gui_app *app);
void panel_lockdown(gui_app *app);
void panel_settings(gui_app *app);

#endif /* PMX_GUI_APP_H */

#include "proximight/pmx_engine.h"
#include "proximight/pmx_hostwatch.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_posture.h"
#include "proximight/pmx_proc.h"
#include "proximight/pmx_thread.h"
#include "proximight/pmx_log.h"
#include "pmx_fs.h"
#include "pmx_ip.h"
#include "pmx_ruleset.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PMX_EVENT_RING 512
/* Cap on unpumped flows. Generous for a normal frame (the pump drains fully
 * every frame) but bounded if the frame loop stalls. */
#define PMX_INBOX_MAX 4096

/* Same bound for transport results, which arrive at up to two per flow. */
#define PMX_OUTCOMES_MAX 8192
/* A result can overtake its flow by a thread switch, never by seconds. After
 * this long the flow was dropped or its row has left the log. */
#define PMX_OUTCOME_WAIT_MS 2000u
#define PMX_OUTCOME_WAIT_MAX 1024

/* Which backend, and which run of it, a report came from. Taken when the report
 * is queued: by the time it is drained another backend may be bound, and flow ids
 * start over with every run. */
typedef struct report_origin {
    uint32_t epoch;
    bool simulated;
    char source[PMX_MAX_LABEL];
} report_origin;

typedef struct flow_node {
    pmx_flow flow;
    report_origin origin;
    struct flow_node *next;
} flow_node;

typedef struct outcome_node {
    uint64_t flow_id;
    uint32_t epoch;
    pmx_outcome outcome;
    uint64_t at_ms;
    char detail[PMX_MAX_MSG];
    struct outcome_node *next;
} outcome_node;

typedef struct outcome_list {
    outcome_node *head, *tail;
    size_t len;
} outcome_list;

/* Which results of a flow are in the counters already. Ids are handed out one by
 * one, so indexing by id remembers the last PMX_COUNTED flows of a run. */
#define PMX_COUNTED 4096u
/* What results are counted as: every pmx_outcome, and one more, because BLOCKED can
 * be a rule or the kill switch. */
#define TALLY_KILL_SWITCH PMX_OUTCOME__COUNT
#define PMX_TALLIES (PMX_OUTCOME__COUNT + 1)
typedef struct counted_flow {
    uint64_t flow_id;
    uint32_t epoch; /* 0 = unused, runs start at 1 */
    uint32_t outcomes; /* one bit each */
} counted_flow;

/* How many proxies the health watcher tracks. Beyond this, extra proxies are
 * simply never probed (and so never considered down) rather than displacing
 * one that is — degrading to the pre-failover behaviour, not to a wrong one. */
#define PMX_MAX_PROXY_HEALTH 64

typedef struct pmx_proxy_health {
    pmx_id id;
    uint32_t print; /* which settings of the proxy this verdict is about */
    bool probed;   /* false until the first result arrives   */
    bool proven;   /* has worked, and not been down since    */
    bool reached;  /* the probe target was reached through it once */
    bool healthy;  /* meaningless while !probed              */
    int fails;     /* consecutive failures                   */
    int oks;       /* consecutive successes                  */
    uint64_t at_ms;
} pmx_proxy_health;

struct pmx_engine {
    pmx_profile profile;

    pmx_backend *backend;      /* owned */
    pmx_checker *checker;      /* owned; exposed to the GUI for manual checks */
    pmx_checker *health_check; /* owned; internal lockdown health probes       */
    pmx_lockdown *lockdown;    /* owned */
    pmx_firewall *firewall;    /* owned; lent to lockdown                       */
    pmx_vpn_runner *vpn_runner; /* owned; drives the vendor VPN clients          */
    pmx_hostwatch *vpn_names;  /* owned; VPN servers given by name, while running */

    bool running;

    /* A snapshot of `profile` with its rules prepared, renewed by the pump after an
     * edit. Backends resolve against this from their own threads, which keeps the
     * live profile single-threaded (and therefore lock-free) on the pump/GUI side.
     * Only the pump writes it, so only the pump may read it without the mutex. */
    pmx_profile snap;
    pmx_ruleset *snap_rules; /* NULL until the first copy succeeds */
    pmx_profile snap_spare;  /* where the next one is made, outside the mutex */
    pmx_mutex *snap_mutex;

    pmx_mutex *inbox_mutex;
    flow_node *flow_head, *flow_tail;
    size_t inbox_len;       /* bounded by PMX_INBOX_MAX */
    uint64_t inbox_dropped; /* flows dropped because the inbox was full */

    /* Also under inbox_mutex: transport results from backend and relay threads,
     * and who is reporting. Results that did not fit are only counted. */
    outcome_list outcomes;
    uint64_t outcomes_overflow[PMX_TALLIES];
    report_origin origin;

    /* Results whose flow has not shown up yet. Pump thread only. */
    outcome_list waiting;
    counted_flow counted[PMX_COUNTED]; /* pump thread only */

    pmx_conn_event events[PMX_EVENT_RING];
    uint32_t event_epoch[PMX_EVENT_RING]; /* origin of each row */
    uint64_t event_seq;
    size_t event_head;
    size_t event_len;

    pmx_engine_status status;

    uint64_t last_health_submit_ms;
    pmx_id health_proxy_id; /* the PRIMARY path lockdown's verdict follows */
    uint32_t health_proxy_print;
    uint32_t probe_print; /* the settings the probe now in flight was given */
    pmx_check_opts health_opts; /* the settings the health checker was given */

    /* Per-proxy health, so failover has something to fail over TO.
     *
     * The watcher probes every enabled proxy in rotation rather than only the
     * primary: knowing merely that the primary is down tells you to block, not
     * where else to go. `down` is the subset handed to resolution, and is
     * mirrored into the snapshot so the backend thread can read it without
     * touching the live profile. */
    pmx_proxy_health health[PMX_MAX_PROXY_HEALTH];
    size_t health_count;
    size_t health_cursor; /* round-robin position across enabled proxies */
    pmx_id snap_down[PMX_MAX_PROXY_HEALTH];
    size_t snap_down_count;
    /* The published copy the backend thread reads, guarded by snap_mutex like
     * the profile snapshot beside it. Kept separate from snap_down so the pump
     * can rebuild that one without tearing what a decide() is mid-read. */
    pmx_id snap_down_pub[PMX_MAX_PROXY_HEALTH];
    size_t snap_down_pub_count;

    /* Last allowlist actually pushed to lockdown, so rebuild_allowlist() can run
     * every health tick (picking up profile edits) without re-applying — and on
     * a real firewall, re-creating — identical filters each time. */
    pmx_fw_endpoint *allow_applied; /* owned */
    size_t allow_applied_count;

    /* Set when a load found a profile file that exists but could not be read
     * (sealed for another user/machine, or corrupt). While set, saving is
     * refused so the working defaults never clobber the user's real file. A
     * successful load clears it, but the unreadable file itself stays off limits
     * until it can be read. */
    bool profile_locked;
    char locked_path[PMX_MAX_PATH];
};

static void engine_bind_backend(pmx_engine *e, pmx_backend *b);
static void engine_refresh_snapshot(pmx_engine *e);

/* Push the user's checker settings to BOTH checkers — but strip the optional
 * extras from the background health watcher.
 *
 * The interactive checker is a thing the user asked for, once, by pressing Test.
 * The health watcher runs every health_interval_ms (4 s by default) for as long
 * as lockdown is armed, and handing it the same options meant enabling the
 * egress-IP check — documented as an opt-in, deliberate leak for a manual
 * check — silently turned into an HTTP GET to a third-party IP-echo service
 * roughly 900 times an hour. ICMP ping goes too: it is diagnostic colour for the
 * checker panel, it does not traverse the proxy, and the kill switch does not
 * need it. Reachability plus the proxy handshake is the whole question here.
 *
 * Both call sites go through this so the two can never drift apart again. */
static void apply_check_opts(pmx_engine *e) {
    pmx_check_opts hopts = e->profile.settings.check;
    hopts.measure_egress_ip = false;
    hopts.measure_ping = false;
    /* A proxy that swallows packets must not stretch the watcher: with the
     * manual check's 5 s per stage, "every 4 s, 2 failures" took 14 s or more to
     * notice, and it held up the probes of the other proxies meanwhile. */
    const int interval = e->profile.lockdown.health_interval_ms > 0
                             ? e->profile.lockdown.health_interval_ms
                             : 4000;
    const int longest = interval > 2000 ? interval : 2000;
    if (hopts.timeout_ms <= 0 || hopts.timeout_ms > longest) {
        hopts.timeout_ms = longest;
    }
    pmx_checker_set_opts(e->checker, &e->profile.settings.check);
    if (memcmp(&hopts, &e->health_opts, sizeof(hopts)) != 0) {
        e->health_opts = hopts;
        pmx_checker_set_opts(e->health_check, &hopts);
    }
}

/* Point out enabled rules that look active and may not be. Runs whenever the
 * backend changes AND on a successful start, because the capability is known as
 * soon as the backend is set — waiting for a start that may fail (WinDivert needs
 * Administrator) would hide it exactly when the user is switching to the backend
 * that has the limitation.
 *
 * Host names: programs resolve a name themselves and then connect to an address,
 * so a name pattern only matches when the backend saw the lookup. */
static void audit_host_name_rules(pmx_engine *e) {
    if (e == NULL) {
        return;
    }
    const pmx_backend *b = e->backend;
    bool by_name = false;
    for (size_t i = 0; i < e->profile.rule_count; i++) {
        const pmx_rule *r = &e->profile.rules[i];
        if (!r->enabled) {
            continue;
        }
        if (pmx_host_pattern_needs_names(r->host_pattern)) {
            by_name = true;
            if (b != NULL && !b->caps.host_names) {
                PMX_LOGW("Rule '%s' has host NAMES in it, but backend '%s' only "
                         "reports numeric addresses. Those names will never "
                         "match; use address patterns (e.g. 10.*) instead.",
                         r->name, b->name);
            }
        }
        /* The editor marks it, but only while somebody looks at that rule. */
        if (pmx_port_spec_validate(r->port_spec) != PMX_OK) {
            PMX_LOGW("Rule '%s' has ports that cannot be read (\"%s\"). %s "
                     "Write them like 80,443,8000-8080.",
                     r->name, r->port_spec,
                     r->action == PMX_ACTION_DIRECT ? "It matches nothing."
                                                    : "It applies to every port.");
        }
    }
    if (by_name && b != NULL && b->caps.host_names && !b->caps.simulated) {
        PMX_LOGI("Rules with host names rely on ordinary DNS lookups. A program "
                 "that uses its own encrypted DNS is seen by address only.");
    }
}

/* ---- flow inbox (called from the backend thread) ----------------------- */

static void engine_on_flow(void *user, const pmx_flow *flow) {
    pmx_engine *e = (pmx_engine *)user;

    /* Bounded, like the event ring next door. The backend thread enqueues one
     * node per intercepted connect; the pump drains them once per GUI FRAME. If
     * the frame loop stalls — dragging the window puts Win32 in a modal
     * move/size loop, so glfwPollEvents does not return — a connect storm
     * (a port scan, a reconnect loop) grew this list without limit: ~1.4 KB per
     * node, ~92 MB for a single full-range scan. Dropping the newest flow costs
     * a log row; it never changes a verdict, because backends that must gate a
     * connection use pmx_engine_decide() inline rather than this queue. */
    pmx_mutex_lock(e->inbox_mutex);
    if (e->inbox_len >= PMX_INBOX_MAX) {
        e->inbox_dropped++;
        /* Say it out loud the first time and then at decade boundaries: a
         * counter nobody looks at is the same as dropping them silently, and
         * the connection log is now incomplete. Rate-limited because this runs
         * on the backend thread during exactly the storm that caused it. */
        bool announce = (e->inbox_dropped == 1) || (e->inbox_dropped % 1000 == 0);
        uint64_t n = e->inbox_dropped;
        pmx_mutex_unlock(e->inbox_mutex);
        if (announce) {
            PMX_LOGW("Connection log is behind: %llu flow(s) dropped because the "
                     "engine could not keep up. Verdicts are unaffected (they are "
                     "decided inline), but the Connections view is incomplete.",
                     (unsigned long long)n);
        }
        return;
    }
    pmx_mutex_unlock(e->inbox_mutex);

    flow_node *n = (flow_node *)calloc(1, sizeof(*n));
    if (n == NULL) {
        return;
    }
    n->flow = *flow;
    n->flow.names = NULL; /* only good during the call */
    pmx_mutex_lock(e->inbox_mutex);
    n->origin = e->origin;
    if (e->flow_tail != NULL) {
        e->flow_tail->next = n;
    } else {
        e->flow_head = n;
    }
    e->flow_tail = n;
    e->inbox_len++;
    pmx_mutex_unlock(e->inbox_mutex);
}

static flow_node *inbox_pop(pmx_engine *e) {
    pmx_mutex_lock(e->inbox_mutex);
    flow_node *n = e->flow_head;
    if (n != NULL) {
        e->flow_head = n->next;
        if (e->flow_head == NULL) {
            e->flow_tail = NULL;
        }
        if (e->inbox_len > 0) {
            e->inbox_len--;
        }
    }
    pmx_mutex_unlock(e->inbox_mutex);
    return n;
}

/* ---- transport results (called from backend and relay threads) ---------- */

static void outcome_push(outcome_list *l, outcome_node *n) {
    n->next = NULL;
    if (l->tail != NULL) {
        l->tail->next = n;
    } else {
        l->head = n;
    }
    l->tail = n;
    l->len++;
}

static outcome_node *outcome_pop(outcome_list *l) {
    outcome_node *n = l->head;
    if (n != NULL) {
        l->head = n->next;
        if (l->head == NULL) {
            l->tail = NULL;
        }
        l->len--;
    }
    return n;
}

static void outcome_free_all(outcome_list *l) {
    outcome_node *n;
    while ((n = outcome_pop(l)) != NULL) {
        free(n);
    }
}

static int tally_of(pmx_outcome o, const char *detail) {
    return o == PMX_OUTCOME_BLOCKED && detail != NULL &&
                   strcmp(detail, PMX_DETAIL_KILL_SWITCH) == 0
               ? TALLY_KILL_SWITCH
               : (int)o;
}

static void engine_on_outcome(void *user, uint64_t flow_id, pmx_outcome outcome,
                              const char *detail) {
    pmx_engine *e = (pmx_engine *)user;
    if (e == NULL || (int)outcome <= PMX_OUTCOME_NONE ||
        (int)outcome >= PMX_OUTCOME__COUNT) {
        return;
    }
    outcome_node *n = (outcome_node *)calloc(1, sizeof(*n));
    if (n != NULL) {
        n->flow_id = flow_id;
        n->outcome = outcome;
        n->at_ms = pmx_now_ms();
        pmx_strlcpy(n->detail, detail, sizeof(n->detail));
    }
    pmx_mutex_lock(e->inbox_mutex);
    bool full = (n == NULL || e->outcomes.len >= PMX_OUTCOMES_MAX);
    if (full) {
        /* The row stays without its result, but a leak still gets counted. */
        e->outcomes_overflow[tally_of(outcome, detail)]++;
    } else {
        n->epoch = e->origin.epoch;
        outcome_push(&e->outcomes, n);
    }
    pmx_mutex_unlock(e->inbox_mutex);
    if (full) {
        free(n);
    }
}

/* Everything reported from here on belongs to a new run of `b`. */
static void engine_new_epoch(pmx_engine *e, const pmx_backend *b) {
    pmx_mutex_lock(e->inbox_mutex);
    e->origin.epoch++;
    e->origin.simulated = b->caps.simulated;
    pmx_strlcpy(e->origin.source, b->name, sizeof(e->origin.source));
    pmx_mutex_unlock(e->inbox_mutex);
}

/* ---- lifecycle --------------------------------------------------------- */

pmx_engine *pmx_engine_create(void) {
    pmx_engine *e = (pmx_engine *)calloc(1, sizeof(*e));
    if (e == NULL) {
        return NULL;
    }
    pmx_net_init();
    pmx_profile_seed_defaults(&e->profile);

    e->inbox_mutex = pmx_mutex_create();
    pmx_profile_init(&e->snap);
    pmx_profile_init(&e->snap_spare);
    e->snap_mutex = pmx_mutex_create();
    /* The initial backend generates demo flows. It must never arm WFP. */
    e->firewall = pmx_firewall_stub_create();
    e->lockdown = pmx_lockdown_create(&e->profile.lockdown, e->firewall);
    e->checker = pmx_checker_create(&e->profile.settings.check);
    e->health_check = pmx_checker_create(&e->profile.settings.check);
    e->vpn_runner = pmx_vpn_runner_create();
    e->vpn_names = pmx_hostwatch_create(NULL);
    e->backend = pmx_backend_stub_create();

    if (e->inbox_mutex == NULL || e->snap_mutex == NULL || e->lockdown == NULL ||
        e->vpn_names == NULL ||
        e->checker == NULL || e->health_check == NULL || e->backend == NULL) {
        pmx_engine_destroy(e);
        return NULL;
    }
    engine_bind_backend(e, e->backend);
    engine_refresh_snapshot(e);

    e->status.backend_active = false;
    pmx_strlcpy(e->status.backend_name, e->backend->name,
                sizeof(e->status.backend_name));
    e->status.backend_real = e->backend->caps.real;
    e->status.backend_host_names = e->backend->caps.host_names;
    e->status.backend_can_block = e->backend->caps.can_block;
    e->status.lockdown_state = PMX_LD_INACTIVE;
    PMX_LOGI("Engine created (backend '%s', firewall '%s')", e->backend->name,
             e->firewall ? e->firewall->name : "none");
    return e;
}

void pmx_engine_destroy(pmx_engine *e) {
    if (e == NULL) {
        return;
    }
    if (e->running) {
        pmx_engine_stop(e);
    }
    if (e->backend != NULL) {
        e->backend->destroy(e->backend);
    }
    pmx_checker_destroy(e->checker);
    pmx_checker_destroy(e->health_check);
    pmx_vpn_runner_destroy(e->vpn_runner);
    pmx_hostwatch_destroy(e->vpn_names);
    pmx_lockdown_destroy(e->lockdown);
    if (e->firewall != NULL) {
        e->firewall->destroy(e->firewall);
    }
    flow_node *n = e->flow_head;
    while (n != NULL) {
        flow_node *nx = n->next;
        free(n);
        n = nx;
    }
    free(e->allow_applied);
    outcome_free_all(&e->outcomes);
    outcome_free_all(&e->waiting);
    pmx_mutex_destroy(e->inbox_mutex);
    pmx_mutex_destroy(e->snap_mutex);
    pmx_profile_free(&e->snap);
    pmx_profile_free(&e->snap_spare);
    pmx_ruleset_free(e->snap_rules);
    pmx_profile_free(&e->profile);
    pmx_net_shutdown();
    free(e);
}

pmx_profile *pmx_engine_profile(pmx_engine *e) { return e ? &e->profile : NULL; }

pmx_status pmx_engine_load_profile(pmx_engine *e, const char *path) {
    if (e == NULL || path == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (e->running) {
        return PMX_ERR_STATE;
    }
    pmx_profile tmp;
    pmx_profile_init(&tmp);
    pmx_status st = pmx_profile_load(&tmp, path);
    if (st != PMX_OK) {
        pmx_profile_free(&tmp);
        /* NOT_FOUND is a clean first run, or the unreadable file is gone and there
         * is nothing left to protect. Any other failure means a file is there but
         * unreadable (locked by another program, damaged, sealed for someone
         * else) — lock saves so we don't overwrite it with the seeded defaults
         * we're falling back to. */
        if (st == PMX_ERR_NOT_FOUND) {
            if (strcmp(e->locked_path, path) == 0) {
                e->profile_locked = false;
                e->locked_path[0] = '\0';
            }
        } else {
            e->profile_locked = true;
            pmx_strlcpy(e->locked_path, path, sizeof(e->locked_path));
            PMX_LOGW("Refusing to overwrite the existing profile at %s until it "
                     "can be read; saving is disabled this session.",
                     path);
        }
        return st;
    }
    pmx_profile_free(&e->profile);
    e->profile = tmp; /* move ownership of the arrays */
    e->profile_locked = false;
    if (strcmp(e->locked_path, path) == 0) {
        e->locked_path[0] = '\0';
    }
    /* Proxy ids are only meaningful within one profile, so health verdicts
     * about the outgoing profile's ids must not be applied to the incoming
     * profile's proxies — that would hand a fresh proxy a stranger's "DOWN". */
    e->health_count = 0;
    e->health_cursor = 0;
    e->snap_down_count = 0;
    pmx_lockdown_set_policy(e->lockdown, &e->profile.lockdown);
    apply_check_opts(e);
    engine_refresh_snapshot(e);
    return PMX_OK;
}

pmx_status pmx_engine_save_profile(pmx_engine *e, const char *path) {
    if (e == NULL || path == NULL || path[0] == '\0') {
        return PMX_ERR_INVALID_ARG;
    }
    if (e->profile_locked || strcmp(e->locked_path, path) == 0) {
        PMX_LOGW("Not saving: an existing profile at %s could not be read; "
                 "overwriting it would discard it.",
                 path);
        return PMX_ERR_STATE;
    }
    pmx_status st = pmx_profile_save(&e->profile, path);
    if (st == PMX_OK) {
        pmx_strlcpy(e->profile.path, path, sizeof(e->profile.path));
    }
    return st;
}

pmx_status pmx_engine_set_profile_aside(pmx_engine *e, const char *path,
                                        char *out_new_name, size_t size) {
    char name[PMX_MAX_PATH];
    if (out_new_name != NULL && size > 0) {
        out_new_name[0] = '\0';
    }
    if (e == NULL || path == NULL || path[0] == '\0' ||
        strlen(path) + 40 > sizeof(name) ||
        (out_new_name != NULL && size < strlen(path) + 40)) {
        return PMX_ERR_INVALID_ARG;
    }
    if (strcmp(e->locked_path, path) != 0) {
        return PMX_ERR_STATE;
    }

    /* It may only have been busy, with a virus scanner for one. Pushing a good
     * profile aside would look to the user like losing it. */
    pmx_profile probe;
    pmx_profile_init(&probe);
    pmx_status st = pmx_profile_load(&probe, path);
    pmx_profile_free(&probe);
    if (st == PMX_OK) {
        return PMX_ERR_STATE;
    }

    if (st != PMX_ERR_NOT_FOUND) {
        time_t now = time(NULL);
        struct tm day;
        memset(&day, 0, sizeof(day));
#if defined(_WIN32)
        localtime_s(&day, &now);
#else
        localtime_r(&now, &day);
#endif
        char stamp[16];
        strftime(stamp, sizeof(stamp), "%Y-%m-%d", &day);
        st = PMX_ERR_EXISTS;
        for (int i = 1; st == PMX_ERR_EXISTS && i < 1000; i++) {
            int n = snprintf(name, sizeof(name), "%s.unreadable-%s", path, stamp);
            if (i > 1) {
                snprintf(name + n, sizeof(name) - (size_t)n, "-%d", i);
            }
            st = pmx_fs_rename_new(path, name);
        }
        if (st != PMX_OK && st != PMX_ERR_NOT_FOUND) {
            PMX_LOGE("Could not rename the unreadable profile %s; saving stays off.",
                     path);
            return PMX_ERR_IO;
        }
    }
    if (st == PMX_OK) {
        PMX_LOGI("The unreadable profile was renamed to %s.", name);
        pmx_strlcpy(out_new_name, name, size);
    }
    e->profile_locked = false;
    e->locked_path[0] = '\0';
    return PMX_OK;
}

/* ---- resolution -------------------------------------------------------- */

bool pmx_health_is_down(const pmx_health_view *health, pmx_id id) {
    if (health == NULL || health->down == NULL || id == PMX_ID_NONE) {
        return false;
    }
    for (size_t i = 0; i < health->down_count; i++) {
        if (health->down[i] == id) {
            return true;
        }
    }
    return false;
}

pmx_decision pmx_resolve_with_profile(const pmx_profile *pf,
                                      const pmx_conn_query *q) {
    return pmx_resolve_with_profile_health(pf, q, NULL);
}

static const pmx_rule *rule_at(const pmx_profile *pf, int match) {
    return match >= 0 ? &pf->rules[match] : &pf->default_rule;
}

/* The one place that turns a query into a decision. With `set` (made from the rules
 * of `pf`) it is quick, without it goes through the rules as they are written. */
static pmx_decision resolve(const pmx_profile *pf, const pmx_ruleset *set,
                            const pmx_conn_query *q, const pmx_health_view *health) {
    pmx_decision d;
    memset(&d, 0, sizeof(d));
    d.verdict = PMX_VERDICT_DIRECT;
    d.target_kind = PMX_TARGET_NONE;
    d.block_if_unroutable = true;
    pmx_strlcpy(d.via_label, "\xE2\x80\x94", sizeof(d.via_label));
    pmx_strlcpy(d.rule_name, "Default", sizeof(d.rule_name));

    if (pf == NULL || q == NULL) {
        d.verdict = PMX_VERDICT_BLOCK; /* no rules to go by */
        return d;
    }

    const char *host[PMX_MAX_NAMES] = {q->host};
    size_t names = 1;
    if (q->names != NULL && q->names->count > 0) {
        names = q->names->count < PMX_MAX_NAMES ? q->names->count : PMX_MAX_NAMES;
        for (size_t i = 0; i < names; i++) {
            host[i] = q->names->name[i];
        }
    }
    int first[PMX_MAX_NAMES];
    if (set != NULL) {
        /* A rule for certain programs might be meant for one that is not known. If it
         * holds back more than the rule that applies anyway, it is the one to go by:
         * otherwise a program could get around its rule by not being recognised. */
        int maybe[PMX_MAX_NAMES];
        pmx_ruleset_first_match(set, q, host, names, first, maybe);
        for (size_t i = 0; i < names; i++) {
            if (maybe[i] >= 0 && pmx_strictness(rule_at(pf, maybe[i])->action) >
                                     pmx_strictness(rule_at(pf, first[i])->action)) {
                first[i] = maybe[i];
            }
        }
    } else if (q->name_unsure || q->path_unsure) {
        d.verdict = PMX_VERDICT_BLOCK; /* no memory to go through the possibilities */
        return d;
    } else {
        for (size_t i = 0; i < names; i++) {
            pmx_conn_query one = *q;
            one.host = host[i];
            first[i] = pmx_profile_first_match(pf, &one);
        }
    }
    /* Several names, one connection, and no way to tell which name it is for. The
     * strictest answer counts, so that a name somebody else looked up can only hold
     * a connection back, never let it out. Equal ones go to the last name. */
    size_t by = 0;
    for (size_t i = 1; i < names; i++) {
        if (pmx_strictness(rule_at(pf, first[i])->action) >
            pmx_strictness(rule_at(pf, first[by])->action)) {
            by = i;
        }
    }
    const pmx_rule *chosen = rule_at(pf, first[by]);
    pmx_strlcpy(d.rule_name, chosen->name, sizeof(d.rule_name));
    pmx_strlcpy(d.host, host[by], sizeof(d.host));

    d.block_if_unroutable = (pf->lockdown.mode != PMX_LOCKDOWN_FAIL_OPEN);

    switch (chosen->action) {
    case PMX_ACTION_DIRECT:
        d.verdict = PMX_VERDICT_DIRECT;
        break;
    case PMX_ACTION_BLOCK:
        d.verdict = PMX_VERDICT_BLOCK;
        break;
    case PMX_ACTION_PROXY: {
        d.verdict = PMX_VERDICT_PROXY;
        d.target_kind = chosen->target_kind;
        d.target_id = chosen->target_id;
        pmx_profile_target_label(pf, chosen->target_kind, chosen->target_id,
                                 d.via_label, sizeof(d.via_label));

        /* Resolve the concrete endpoints for the redirection backend. */
        if (chosen->target_kind == PMX_TARGET_PROXY) {
            const pmx_proxy *p = pmx_profile_find_proxy_c(pf, chosen->target_id);
            d.via_hop_count = 1;
            if (p != NULL && p->enabled) {
                d.via_chain[0] = *p;
                d.via_count = 1;
            }
        } else if (chosen->target_kind == PMX_TARGET_CHAIN) {
            const pmx_chain *c = pmx_profile_find_chain_c(pf, chosen->target_id);
            if (c != NULL && c->enabled && c->hop_count > 0) {
                if (c->mode == PMX_CHAIN_REDUNDANCY) {
                    /* A set of interchangeable alternatives, not a path: take
                     * ONE hop, preferring the first the health watcher has not
                     * marked down. That is the failover.
                     *
                     * If every alternative is down we still hand back the first
                     * enabled one rather than nothing: the checker can be wrong
                     * or stale, the connection attempt is the better evidence,
                     * and it still goes through a proxy either way. Returning
                     * zero hops here would fail the flow closed on the
                     * checker's word alone. */
                    const pmx_proxy *fallback = NULL;
                    for (size_t i = 0; i < c->hop_count &&
                                       i < PMX_MAX_CHAIN_HOPS;
                         i++) {
                        const pmx_proxy *hp =
                            pmx_profile_find_proxy_c(pf, c->hops[i]);
                        if (hp == NULL || !hp->enabled) {
                            continue;
                        }
                        if (fallback == NULL) {
                            fallback = hp;
                        }
                        if (!pmx_health_is_down(health, hp->id)) {
                            fallback = hp;
                            break;
                        }
                    }
                    if (fallback != NULL) {
                        d.via_chain[0] = *fallback;
                        d.via_count = 1;
                    }
                    d.via_hop_count = 1;
                } else {
                    /* SEQUENTIAL: the hops ARE the protection asked for, so it
                     * is all or nothing. Health is deliberately ignored —
                     * skipping a sick hop would silently under-proxy. */
                    d.via_hop_count = c->hop_count;
                    size_t n = 0;
                    for (size_t i = 0; i < c->hop_count &&
                                       i < PMX_MAX_CHAIN_HOPS;
                         i++) {
                        const pmx_proxy *hp =
                            pmx_profile_find_proxy_c(pf, c->hops[i]);
                        if (hp == NULL || !hp->enabled) {
                            n = 0; /* all or nothing — never under-proxy */
                            break;
                        }
                        d.via_chain[n++] = *hp;
                    }
                    d.via_count = n;
                }
            }
        }
        /* Fail open is the user's word that a dead proxy means "go direct". An
         * empty path is how a backend learns that there is no way through;
         * block_if_unroutable is false in this mode. In every other mode the
         * attempt is made, and fails if the watcher was right. */
        if (pf->lockdown.mode == PMX_LOCKDOWN_FAIL_OPEN) {
            for (size_t i = 0; i < d.via_count; i++) {
                if (pmx_health_is_down(health, d.via_chain[i].id)) {
                    d.via_count = 0;
                }
            }
        }
        break;
    }
    default:
        d.verdict = PMX_VERDICT_BLOCK; /* an action this version does not know */
        break;
    }
    return d;
}

pmx_decision pmx_resolve_with_profile_health(const pmx_profile *pf,
                                             const pmx_conn_query *q,
                                             const pmx_health_view *health) {
    /* Prepared like the snapshot, so that the rule tester runs the very code that
     * decides about connections. Without memory for it the slow way will do. */
    pmx_ruleset *set = pf != NULL ? pmx_ruleset_build(pf->rules, pf->rule_count) : NULL;
    pmx_decision d = resolve(pf, set, q, health);
    pmx_ruleset_free(set);
    return d;
}

pmx_decision pmx_engine_resolve(pmx_engine *e, const pmx_conn_query *q) {
    if (e == NULL) {
        return pmx_resolve_with_profile(NULL, q);
    }
    /* Same health picture the backend sees, so the Connections log cannot
     * disagree with the route actually taken. */
    pmx_health_view hv;
    hv.down = e->snap_down;
    hv.down_count = e->snap_down_count;
    return pmx_resolve_with_profile_health(&e->profile, q, &hv);
}

/* Keep the VPN servers that are given by name looked up, for is_vpn_server(). The kill
 * switch does that as well, but only while it is on. */
static void watch_vpn_names(pmx_engine *e, bool on) {
    const char **names = NULL;
    size_t n = 0;
    if (on && !e->backend->caps.simulated && e->profile.vpn_count > 0) {
        names = (const char **)calloc(e->profile.vpn_count * PMX_MAX_VPN_ENDPOINTS,
                                      sizeof(*names));
    }
    for (size_t i = 0; names != NULL && i < e->profile.vpn_count; i++) {
        const pmx_vpn *v = &e->profile.vpns[i];
        for (size_t j = 0; v->enabled && j < v->endpoint_count; j++) {
            pmx_addr numeric;
            if (!pmx_addr_parse(v->endpoints[j].host, &numeric)) {
                names[n++] = v->endpoints[j].host;
            }
        }
    }
    pmx_hostwatch_set(e->vpn_names, names, n);
    free((void *)names);
}

/* Is this the server of an enabled VPN? A name counts with the addresses that were
 * looked up for it here, and with the kill switch on with those it lets out. The name
 * the flow goes by proves nothing: it is from DNS answers any web page can cause.
 * Needs snap_mutex. */
static bool is_vpn_server(pmx_engine *e, const pmx_flow *f) {
    pmx_addr to, a;
    if (!pmx_addr_parse(f->dst_ip, &to)) {
        return false;
    }
    for (size_t i = 0; i < e->snap.vpn_count; i++) {
        const pmx_vpn *v = &e->snap.vpns[i];
        for (size_t j = 0; v->enabled && j < v->endpoint_count; j++) {
            const pmx_vpn_endpoint *p = &v->endpoints[j];
            if (p->port != f->dst_port || p->udp != f->udp) {
                continue;
            }
            if (pmx_addr_parse(p->host, &a)) {
                if (pmx_addr_equal(&a, &to)) {
                    return true;
                }
                continue;
            }
            pmx_ip_text ips[PMX_HOST_ADDRS];
            size_t n = 0;
            if (!pmx_hostpin_get(p->host, ips, PMX_HOST_ADDRS, &n)) {
                n = pmx_hostwatch_get(e->vpn_names, p->host, ips, PMX_HOST_ADDRS, NULL);
            }
            while (n > 0) {
                if (pmx_addr_parse(ips[--n], &a) && pmx_addr_equal(&a, &to)) {
                    return true;
                }
            }
        }
    }
    return false;
}

/* Publish the current profile so other threads can resolve against it. */
static void engine_refresh_snapshot(pmx_engine *e) {
    if (e == NULL || e->snap_mutex == NULL) {
        return;
    }
    /* Most pumps come without an edit, and preparing the rules is work. */
    bool fresh = e->snap_rules != NULL && pmx_profile_equal(&e->snap, &e->profile);
    pmx_ruleset *rules = NULL;
    pmx_status cst = PMX_OK;
    if (!fresh) {
        rules = pmx_ruleset_build(e->profile.rules, e->profile.rule_count);
        cst = rules == NULL ? PMX_ERR_NO_MEMORY
                            : pmx_profile_copy(&e->snap_spare, &e->profile);
    }
    pmx_mutex_lock(e->snap_mutex);
    if (!fresh && cst == PMX_OK) {
        pmx_profile old = e->snap;
        e->snap = e->snap_spare;
        e->snap_spare = old;
        pmx_ruleset *old_rules = e->snap_rules;
        e->snap_rules = rules;
        rules = old_rules;
    }
    /* Publish the health picture alongside the rules it will be resolved with,
     * so a backend never mixes a new down-list with an old rule set. */
    memcpy(e->snap_down_pub, e->snap_down,
           e->snap_down_count * sizeof(e->snap_down[0]));
    e->snap_down_pub_count = e->snap_down_count;
    pmx_mutex_unlock(e->snap_mutex);
    if (!fresh) {
        pmx_ruleset_free(rules);
        pmx_profile_clear(&e->snap_spare); /* no second copy of the credentials */
        watch_vpn_names(e, e->running);
    }
    if (cst != PMX_OK) {
        /* Profile and rules are replaced together or not at all. The previous pair
         * stands, which is the safe failure. */
        PMX_LOGE("Could not publish a rule snapshot (%s); still enforcing the "
                 "previous one. Edits will not take effect until this clears.",
                 pmx_status_str(cst));
    }
}

void pmx_engine_decide(pmx_engine *e, const pmx_flow *flow, pmx_decision *out) {
    if (out == NULL) {
        return;
    }
    if (e == NULL || flow == NULL || e->snap_mutex == NULL) {
        *out = pmx_resolve_with_profile(NULL, NULL); /* refuse */
        return;
    }

    pmx_conn_query q;
    memset(&q, 0, sizeof(q));
    q.app_name = flow->app_name;
    q.app_path = flow->app_path;
    q.name_unsure = flow->name_unsure;
    q.path_unsure = flow->path_unsure;
    q.host = flow->dst_host;
    q.port = flow->dst_port;
    q.host_ip = flow->dst_ip;
    q.names = flow->names;

    pmx_mutex_lock(e->snap_mutex);
    pmx_health_view hv;
    hv.down = e->snap_down_pub;
    hv.down_count = e->snap_down_pub_count;
    *out = resolve(e->snap_rules != NULL ? &e->snap : NULL, e->snap_rules, &q, &hv);
    out->vpn_server = out->verdict == PMX_VERDICT_PROXY && is_vpn_server(e, flow);
    pmx_mutex_unlock(e->snap_mutex);

    out->direct_dropped =
        !pmx_lockdown_permits(e->lockdown, flow->dst_ip, flow->dst_port, flow->udp,
                              flow->pid != 0 && flow->pid == pmx_proc_self());
}

/* Trampoline handed to backends via set_decide_cb. */
static void engine_decide_cb(void *user, const pmx_flow *flow, pmx_decision *out) {
    pmx_engine_decide((pmx_engine *)user, flow, out);
}

/* Attach the callbacks to a backend (all but the flow one are optional). */
static void engine_bind_backend(pmx_engine *e, pmx_backend *b) {
    if (b == NULL) {
        return;
    }
    if (b->set_flow_cb != NULL) {
        b->set_flow_cb(b, engine_on_flow, e);
    }
    if (b->set_decide_cb != NULL) {
        b->set_decide_cb(b, engine_decide_cb, e);
    }
    if (b->set_outcome_cb != NULL) {
        b->set_outcome_cb(b, engine_on_outcome, e);
    }
    engine_new_epoch(e, b);
}

/* ---- event ring -------------------------------------------------------- */

static void count_outcome(pmx_engine *e, int tally, uint64_t n) {
    switch (tally) {
    case PMX_OUTCOME_TUNNELED: e->status.flows_tunneled += n; break;
    case PMX_OUTCOME_FAILED:   e->status.flows_failed += n;   break;
    case PMX_OUTCOME_LEAKED:   e->status.flows_leaked += n;   break;
    case TALLY_KILL_SWITCH:    e->status.flows_stopped += n;  break;
    default: break;
    }
}

/* A result can be reported again, and the flow need not have a row. */
static void count_once(pmx_engine *e, uint32_t epoch, uint64_t flow_id,
                       int tally) {
    counted_flow *c = &e->counted[flow_id % PMX_COUNTED];
    if (c->epoch != epoch || c->flow_id != flow_id) {
        c->epoch = epoch;
        c->flow_id = flow_id;
        c->outcomes = 0;
    }
    if ((c->outcomes & (1u << tally)) == 0) {
        c->outcomes |= 1u << tally;
        count_outcome(e, tally, 1);
    }
}

/* Put a result on a row. */
static void apply_outcome(pmx_conn_event *ev, pmx_outcome o, const char *detail) {
    if (ev->outcome == PMX_OUTCOME_LEAKED && o != PMX_OUTCOME_LEAKED) {
        return; /* traffic did go out unproxied; nothing undoes that */
    }
    if (o == PMX_OUTCOME_PENDING && ev->outcome != PMX_OUTCOME_NONE) {
        return; /* overtaken by the result */
    }
    if (ev->outcome != o || detail[0] != '\0') {
        pmx_strlcpy(ev->outcome_detail, detail, sizeof(ev->outcome_detail));
    }
    ev->outcome = o;
}

static pmx_conn_event *find_event(pmx_engine *e, uint32_t epoch,
                                  uint64_t flow_id) {
    for (size_t i = e->event_len; i-- > 0;) { /* results follow closely */
        size_t idx = (e->event_head + i) % PMX_EVENT_RING;
        if (e->events[idx].flow_id == flow_id && e->event_epoch[idx] == epoch) {
            return &e->events[idx];
        }
    }
    return NULL;
}

static void record_event(pmx_engine *e, const flow_node *n) {
    const pmx_flow *f = &n->flow;
    size_t idx;
    if (e->event_len < PMX_EVENT_RING) {
        idx = (e->event_head + e->event_len) % PMX_EVENT_RING;
        e->event_len++;
    } else {
        idx = e->event_head;
        e->event_head = (e->event_head + 1) % PMX_EVENT_RING;
    }
    pmx_conn_event *ev = &e->events[idx];
    memset(ev, 0, sizeof(*ev));
    e->event_epoch[idx] = n->origin.epoch;
    ev->seq = ++e->event_seq;
    ev->flow_id = f->flow_id;
    ev->ts_ms = f->created_ms;
    pmx_strlcpy(ev->app_name, f->app_name, sizeof(ev->app_name));
    /* All or nothing: a rule made from a shortened path would never match. */
    if (strlen(f->app_path) < sizeof(ev->app_path)) {
        pmx_strlcpy(ev->app_path, f->app_path, sizeof(ev->app_path));
    }
    pmx_strlcpy(ev->host, f->dst_host, sizeof(ev->host));
    unsigned char ip[16];
    if (!pmx_ip_mapped(f->dst_host, ip)) {
        pmx_strlcpy(ev->host_ip, f->dst_ip, sizeof(ev->host_ip));
    }
    ev->port = f->dst_port;
    ev->udp = f->udp;
    ev->verdict = f->verdict;
    pmx_strlcpy(ev->via_label, f->via_label, sizeof(ev->via_label));
    pmx_strlcpy(ev->rule_name, f->rule_name, sizeof(ev->rule_name));
    pmx_strlcpy(ev->source, n->origin.source, sizeof(ev->source));
    ev->simulated = n->origin.simulated;

    /* Results that got here first. They were counted on arrival. */
    if (e->waiting.head != NULL) {
        outcome_list keep = {0};
        outcome_node *o;
        while ((o = outcome_pop(&e->waiting)) != NULL) {
            if (o->flow_id == f->flow_id && o->epoch == n->origin.epoch) {
                apply_outcome(ev, o->outcome, o->detail);
                free(o);
            } else {
                outcome_push(&keep, o);
            }
        }
        e->waiting = keep;
    }
}

/* Resolve what still needs it, then log and count every queued flow. */
static void drain_flows(pmx_engine *e) {
    flow_node *n;
    while ((n = inbox_pop(e)) != NULL) {
        pmx_flow *f = &n->flow;
        if (!f->decided) {
            pmx_conn_query q;
            memset(&q, 0, sizeof(q));
            q.app_name = f->app_name;
            q.app_path = f->app_path;
            q.name_unsure = f->name_unsure;
            q.path_unsure = f->path_unsure;
            q.host = f->dst_host;
            q.port = f->dst_port;
            q.host_ip = f->dst_ip;
            pmx_decision d = pmx_engine_resolve(e, &q);
            /* Not if the backend that asked has been replaced since. */
            if (e->backend->apply_decision != NULL &&
                n->origin.epoch == e->origin.epoch) {
                e->backend->apply_decision(e->backend, f, &d);
            }
            pmx_flow_set_decision(f, &d);
        }
        record_event(e, n);
        e->status.flows_total++;
        switch (f->verdict) {
        case PMX_VERDICT_PROXY:  e->status.flows_proxied++; break;
        case PMX_VERDICT_DIRECT: e->status.flows_direct++;  break;
        case PMX_VERDICT_BLOCK:  e->status.flows_blocked++; break;
        default: break;
        }
        free(n);
    }
}

/* Drain flows and transport results together. The results are taken off their
 * queue FIRST, so a flow reported before its result is in the log by the time
 * the result is looked up. */
static void drain_reports(pmx_engine *e) {
    uint64_t overflow[PMX_TALLIES];
    pmx_mutex_lock(e->inbox_mutex);
    outcome_list taken = e->outcomes;
    memset(&e->outcomes, 0, sizeof(e->outcomes));
    memcpy(overflow, e->outcomes_overflow, sizeof(overflow));
    memset(e->outcomes_overflow, 0, sizeof(e->outcomes_overflow));
    pmx_mutex_unlock(e->inbox_mutex);

    drain_flows(e);

    uint64_t lost = 0;
    for (int o = 0; o < PMX_TALLIES; o++) {
        count_outcome(e, o, overflow[o]);
        lost += overflow[o];
    }
    if (lost > 0) {
        PMX_LOGW("Connection log is behind: %llu result(s) were counted but not "
                 "shown on their row.",
                 (unsigned long long)lost);
    }

    outcome_node *n;
    while ((n = outcome_pop(&taken)) != NULL) {
        pmx_conn_event *ev = find_event(e, n->epoch, n->flow_id);
        count_once(e, n->epoch, n->flow_id, tally_of(n->outcome, n->detail));
        if (ev != NULL) {
            apply_outcome(ev, n->outcome, n->detail);
            free(n);
        } else {
            outcome_push(&e->waiting, n);
        }
    }
    uint64_t now = pmx_now_ms();
    while (e->waiting.head != NULL &&
           (e->waiting.len > PMX_OUTCOME_WAIT_MAX ||
            now - e->waiting.head->at_ms > PMX_OUTCOME_WAIT_MS)) {
        free(outcome_pop(&e->waiting));
    }
}

/* The relay is gone, so nothing is still connecting. */
static void close_pending_events(pmx_engine *e) {
    for (size_t i = 0; i < e->event_len; i++) {
        size_t idx = (e->event_head + i) % PMX_EVENT_RING;
        pmx_conn_event *ev = &e->events[idx];
        if (ev->outcome == PMX_OUTCOME_PENDING) {
            apply_outcome(ev, PMX_OUTCOME_FAILED,
                          "Stopped before the proxy answered");
            count_once(e, e->event_epoch[idx], ev->flow_id, PMX_OUTCOME_FAILED);
        }
    }
}

size_t pmx_engine_recent_events(pmx_engine *e, pmx_conn_event *out, size_t max) {
    if (e == NULL || out == NULL || max == 0) {
        return 0;
    }
    size_t n = e->event_len < max ? e->event_len : max;
    size_t start = e->event_len - n;
    for (size_t i = 0; i < n; i++) {
        size_t idx = (e->event_head + start + i) % PMX_EVENT_RING;
        out[i] = e->events[idx];
    }
    return n;
}

void pmx_engine_clear_events(pmx_engine *e) {
    if (e != NULL) {
        e->event_head = 0;
        e->event_len = 0;
    }
}

/* ---- lifecycle: start/stop/pump --------------------------------------- */

/* ---- per-proxy health (the substrate failover runs on) ------------------ */

/* A fingerprint of everything that decides whether a probe of this proxy can work,
 * the probe target included. A verdict reached with other settings says nothing
 * about these. */
static uint32_t proxy_print(const pmx_engine *e, const pmx_proxy *p) {
    uint32_t h = 2166136261u;
    const pmx_check_opts *probe = &e->profile.settings.check;
    const char *const text[] = {p->host, p->username, p->password,
                                probe->probe_host};
    for (size_t i = 0; i < PMX_ARRAY_LEN(text); i++) {
        for (const char *c = text[i]; *c != '\0'; c++) {
            h = (h ^ (uint8_t)*c) * 16777619u;
        }
        h = (h ^ 0xFFu) * 16777619u;
    }
    h = (h ^ (uint32_t)p->port) * 16777619u;
    h = (h ^ (uint32_t)probe->probe_port) * 16777619u;
    return (h ^ (uint32_t)p->type) * 16777619u;
}

/* Find (or create) the health record for a proxy. NULL when the table is full;
 * the caller then simply does not track that proxy. */
static pmx_proxy_health *health_slot(pmx_engine *e, pmx_id id) {
    for (size_t i = 0; i < e->health_count; i++) {
        if (e->health[i].id == id) {
            return &e->health[i];
        }
    }
    pmx_proxy_health *h = NULL;
    if (e->health_count < PMX_MAX_PROXY_HEALTH) {
        h = &e->health[e->health_count++];
    }
    /* Full: take the place of a proxy that no longer exists. */
    for (size_t i = 0; h == NULL && i < e->health_count; i++) {
        if (pmx_profile_find_proxy_c(&e->profile, e->health[i].id) == NULL) {
            h = &e->health[i];
        }
    }
    if (h == NULL) {
        return NULL;
    }
    memset(h, 0, sizeof(*h));
    h->id = id;
    /* Start OPTIMISTIC. calloc would leave healthy=false, and since a single
     * failed probe sets probed=true the proxy would be declared DOWN on its
     * very first failure — no hysteresis at all, however high
     * failures_before_trip was set. */
    h->healthy = true;
    return h;
}

/* Record one probe result with the kill switch's own thresholds: a single dropped
 * probe should not reroute every redundancy chain, and routing returns to a
 * recovered proxy at the moment the reported state does. */
static bool health_record(pmx_engine *e, pmx_id id, uint32_t print,
                          pmx_status status) {
    const int trip = e->profile.lockdown.failures_before_trip;
    const int restore = e->profile.lockdown.successes_before_restore;
    pmx_proxy_health *h = health_slot(e, id);
    if (h == NULL) {
        return pmx_check_usable(status, false);
    }
    if (h->print != print) {
        memset(h, 0, sizeof(*h));
        h->id = id;
        h->print = print;
        h->healthy = true;
    }
    const bool ok = pmx_check_usable(status, h->reached);
    h->reached = h->reached || status == PMX_OK;
    const bool was_up = h->healthy;
    h->probed = true;
    h->at_ms = pmx_now_ms();
    if (ok) {
        h->oks++;
        h->fails = 0;
        if (h->healthy || h->oks >= restore) {
            h->healthy = true;
            h->proven = true;
        }
    } else {
        h->fails++;
        h->oks = 0;
        if (h->fails >= trip) {
            h->healthy = false;
            h->proven = false;
        }
    }
    if (was_up != h->healthy) {
        PMX_LOGW("[failover] proxy id %llu is now %s (%s)", (unsigned long long)id,
                 h->healthy ? "UP" : "DOWN", pmx_status_str(status));
    }
    return ok;
}

/* The verdict on this proxy with its current settings, or NULL. */
static const pmx_proxy_health *health_of(const pmx_engine *e, const pmx_proxy *p) {
    for (size_t i = 0; i < e->health_count; i++) {
        if (e->health[i].id == p->id) {
            return e->health[i].print == proxy_print(e, p) ? &e->health[i] : NULL;
        }
    }
    return NULL;
}

/* Rebuild the down-list handed to resolution, and report whether any enabled
 * proxy OTHER than the primary is currently usable — the "is there a backup"
 * question PMX_LOCKDOWN_FAIL_BACKUP turns on. */
static bool health_refresh_down_list(pmx_engine *e) {
    size_t n = 0;
    bool backup = false;
    for (size_t i = 0; i < e->profile.proxy_count; i++) {
        const pmx_proxy *p = &e->profile.proxies[i];
        if (!p->enabled) {
            continue;
        }
        const pmx_proxy_health *h = health_of(e, p);
        if (h == NULL) {
            continue; /* no evidence either way: routable, but no backup yet */
        }
        if (h->probed && !h->healthy) {
            if (n < PMX_MAX_PROXY_HEALTH) {
                e->snap_down[n++] = p->id;
            }
        } else if (p->id != e->health_proxy_id && h->proven) {
            /* Seen working. One failed probe on a proxy nobody ever reached is
             * not yet "down", but it is no backup to promise either. */
            backup = true;
        }
    }
    e->snap_down_count = n;
    return backup;
}

/* The proxy whose health decides lockdown's state: the first enabled one. */
static void pick_primary(pmx_engine *e) {
    pmx_id id = PMX_ID_NONE;
    uint32_t print = 0;
    for (size_t i = 0; i < e->profile.proxy_count; i++) {
        if (e->profile.proxies[i].enabled) {
            id = e->profile.proxies[i].id;
            print = proxy_print(e, &e->profile.proxies[i]);
            break;
        }
    }
    if (id != e->health_proxy_id || print != e->health_proxy_print) {
        /* "Armed, main proxy up" must never be about a proxy that is gone or was
         * edited since. */
        pmx_lockdown_reset_health(e->lockdown);
        e->status.main_proxy_checked = false;
    }
    e->health_proxy_id = id;
    e->health_proxy_print = print;
}

/* Hand lockdown the endpoints that must stay reachable: every enabled proxy, so
 * a failover needs no firewall change, and every enabled VPN endpoint, or the
 * tunnel could never come up. Runs on every pump, because the profile can be
 * edited at any time, and passes the list on only when it changed. */
static void rebuild_allowlist(pmx_engine *e) {
    size_t cap = e->profile.proxy_count +
                 e->profile.vpn_count * PMX_MAX_VPN_ENDPOINTS;
    pmx_fw_endpoint *eps = NULL;
    if (cap > 0) {
        eps = (pmx_fw_endpoint *)calloc(cap, sizeof(*eps));
        if (eps == NULL) {
            return; /* the previous allowlist stays in force; try next time */
        }
    }
    size_t n = 0;
    for (size_t i = 0; i < e->profile.proxy_count; i++) {
        const pmx_proxy *p = &e->profile.proxies[i];
        if (p->enabled) {
            pmx_strlcpy(eps[n].host, p->host, sizeof(eps[n].host));
            eps[n++].port = p->port;
        }
    }
    for (size_t i = 0; i < e->profile.vpn_count; i++) {
        const pmx_vpn *v = &e->profile.vpns[i];
        for (size_t j = 0; v->enabled && j < v->endpoint_count; j++) {
            pmx_strlcpy(eps[n].host, v->endpoints[j].host, sizeof(eps[n].host));
            eps[n++].port = v->endpoints[j].port;
        }
    }
    if (n == e->allow_applied_count &&
        (n == 0 || memcmp(eps, e->allow_applied, n * sizeof(*eps)) == 0)) {
        free(eps);
        return;
    }
    pmx_status st = pmx_lockdown_set_allowlist(e->lockdown, eps, n);
    if (st != PMX_OK && st != PMX_ERR_UNSUPPORTED) {
        free(eps);
        return; /* try again on the next pump */
    }
    free(e->allow_applied);
    e->allow_applied = eps;
    e->allow_applied_count = n;
}

/* Everything lockdown takes from the profile. */
static void sync_lockdown(pmx_engine *e) {
    apply_check_opts(e); /* the probe target may have been edited */
    pmx_lockdown_set_policy(e->lockdown, &e->profile.lockdown);
    rebuild_allowlist(e);
    pick_primary(e);
}

bool pmx_engine_is_running(pmx_engine *e) { return e && e->running; }

bool pmx_engine_may_autostart(const pmx_engine *e) {
    return e != NULL && (!e->profile_locked || e->backend->caps.simulated);
}

pmx_status pmx_engine_start(pmx_engine *e) {
    if (e == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    const bool again = e->running && e->status.backend_lost;
    if (e->running && !again) {
        return PMX_OK;
    }
    apply_check_opts(e);

    pmx_backend_config cfg;
    pmx_backend_config_defaults(&cfg);
    cfg.demo_traffic = e->profile.settings.demo_traffic;
    cfg.demo_interval_ms = e->profile.settings.demo_interval_ms > 0
                               ? e->profile.settings.demo_interval_ms
                               : 1500;
    /* Only a starting value: each decision carries the policy of the moment in
     * block_if_unroutable. */
    cfg.block_when_cannot_proxy =
        (e->profile.lockdown.mode != PMX_LOCKDOWN_FAIL_OPEN);

    if (again) {
        /* No stop() in between: what is left of the old one may be all that keeps this
         * PC closed, and start() replaces it. */
        drain_reports(e);
        close_pending_events(e);
    } else {
        /* What was probed before Stop says nothing about now. */
        pmx_check_result old;
        while (pmx_checker_poll(e->health_check, &old)) {
        }
        e->health_count = 0;
        e->snap_down_count = 0;
        e->status.main_proxy_checked = false;

        /* Block first, then redirect: the other way round, programs that no rule
         * sends to a proxy get out between the two. */
        sync_lockdown(e);
        pmx_lockdown_arm(e->lockdown);
    }

    watch_vpn_names(e, true); /* a tunnel may be waiting already */
    engine_new_epoch(e, e->backend);
    pmx_status st = e->backend->start(e->backend, &cfg);
    if (st != PMX_OK) {
        PMX_LOGE("Backend '%s' failed to start: %s", e->backend->name,
                 pmx_status_str(st));
        if (!again) {
            pmx_lockdown_disarm(e->lockdown);
            watch_vpn_names(e, false);
        }
        return st;
    }

    e->running = true;
    e->status.running = true;
    e->status.backend_lost = false;
    e->status.backend_active = true;
    e->status.backend_real = e->backend->caps.real;
    e->status.backend_can_block = e->backend->caps.can_block;
    e->status.backend_host_names = e->backend->caps.host_names;
    pmx_strlcpy(e->status.backend_name, e->backend->name,
                sizeof(e->status.backend_name));
    e->last_health_submit_ms = 0;
    PMX_LOGI(again ? "Interception started again" : "Engine started");
    audit_host_name_rules(e);
    return PMX_OK;
}

pmx_status pmx_engine_stop(pmx_engine *e) {
    if (e == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (!e->running) {
        return PMX_OK;
    }
    e->backend->stop(e->backend);
    drain_reports(e);
    close_pending_events(e);
    pmx_lockdown_disarm(e->lockdown);
    watch_vpn_names(e, false);
    e->running = false;
    e->status.running = false;
    e->status.backend_active = false;
    e->status.backend_lost = false;
    e->status.lockdown_state = pmx_lockdown_get_state(e->lockdown);
    PMX_LOGI("Engine stopped");
    return PMX_OK;
}

/* The kill switch reports on the proxies, and a redundancy chain has to know which
 * of its proxies to pass over, whatever the kill switch is set to. */
static bool needs_health(const pmx_engine *e) {
    if (e->profile.lockdown.mode != PMX_LOCKDOWN_OFF) {
        return true;
    }
    for (size_t i = 0; i < e->profile.chain_count; i++) {
        const pmx_chain *c = &e->profile.chains[i];
        if (c->enabled && c->mode == PMX_CHAIN_REDUNDANCY && c->hop_count > 1) {
            return true;
        }
    }
    return false;
}

static size_t enabled_proxies(const pmx_engine *e) {
    size_t n = 0;
    for (size_t i = 0; i < e->profile.proxy_count; i++) {
        n += e->profile.proxies[i].enabled ? 1 : 0;
    }
    return n;
}

/* Take in finished probes. Runs before the next one is submitted, so probe_print
 * still belongs to the result being read. */
static void take_probe_results(pmx_engine *e) {
    pmx_check_result r;
    while (pmx_checker_poll(e->health_check, &r)) {
        const pmx_proxy *p = pmx_profile_find_proxy_c(&e->profile, r.proxy_id);
        if (p == NULL || !p->enabled || proxy_print(e, p) != e->probe_print) {
            continue; /* removed or edited while the probe was under way */
        }
        const bool healthy =
            health_record(e, r.proxy_id, e->probe_print, r.status);
        pmx_lockdown_set_backup_available(e->lockdown,
                                          health_refresh_down_list(e));
        /* Only the main proxy moves lockdown: a healthy second one must not hide
         * that the path in use is down. */
        if (r.proxy_id == e->health_proxy_id) {
            e->status.main_proxy_checked = true;
            e->status.main_proxy_status = r.status;
            pmx_lockdown_on_health(e->lockdown, healthy, NULL);
        }
    }
}

/* Probe the enabled proxies one after the other. */
static void health_tick(pmx_engine *e) {
    take_probe_results(e);

    const uint64_t now = pmx_now_ms();
    const size_t enabled = enabled_proxies(e);
    int interval = e->profile.lockdown.health_interval_ms > 0
                       ? e->profile.lockdown.health_interval_ms
                       : 4000;
    /* One proxy per tick, so with N of them tick N times as often: each is still
     * probed once per interval and failures_before_trip keeps its meaning. The
     * floor keeps a long proxy list from hammering the network. */
    if (enabled > 1) {
        interval = (int)((size_t)interval / enabled);
        if (interval < 250) {
            interval = 250;
        }
    }
    if (now - e->last_health_submit_ms < (uint64_t)interval ||
        pmx_checker_pending(e->health_check) > 0) {
        return;
    }
    e->last_health_submit_ms = now;
    if (enabled == 0) {
        /* Nothing to route through is not "healthy". */
        pmx_lockdown_on_health(e->lockdown, false, NULL);
        return;
    }
    const size_t turn = e->health_cursor++ % enabled;
    size_t seen = 0;
    for (size_t i = 0; i < e->profile.proxy_count; i++) {
        const pmx_proxy *p = &e->profile.proxies[i];
        if (p->enabled && seen++ == turn) {
            e->probe_print = proxy_print(e, p);
            pmx_checker_submit(e->health_check, p);
            return;
        }
    }
}

void pmx_engine_pump(pmx_engine *e) {
    if (e == NULL) {
        return;
    }

    /* 0) Publish the profile for backend threads that need inline verdicts.
     *    Profiles are small, so copying once per frame is cheaper than trying
     *    to track every in-place edit the GUI makes. */
    engine_refresh_snapshot(e);

    /* Notice a VPN client that exited on its own. */
    pmx_vpn_runner_poll(e->vpn_runner);

    /* 1) Resolve + record + enforce every queued flow, and note what became of
     *    the earlier ones. */
    drain_reports(e);

    if (!e->running) {
        pmx_lockdown_poll(e->lockdown); /* it may still be letting go */
        return;
    }

    /* A driver can be unloaded and a worker can fail while everything else goes on.
     * From then on no rule is applied, and only this notices. */
    if (!e->status.backend_lost && e->backend->is_active != NULL &&
        !e->backend->is_active(e->backend)) {
        e->status.backend_lost = true;
        e->status.backend_active = false;
        close_pending_events(e);
        PMX_LOGE("Interception stopped by itself: rules are not applied any more. "
                 "The kill switch stays as it is.");
    }

    /* 2) Lockdown: pick up profile edits, finished lookups and network changes,
     *    then probe the proxies. */
    sync_lockdown(e);
    pmx_lockdown_poll(e->lockdown);
    if (needs_health(e)) {
        health_tick(e);
    } else {
        /* Nobody looks any more, so nobody may be called down any more. */
        e->health_count = 0;
        e->snap_down_count = 0;
    }

    e->status.lockdown_state = pmx_lockdown_get_state(e->lockdown);
}

/* ---- introspection ----------------------------------------------------- */

void pmx_engine_get_status(pmx_engine *e, pmx_engine_status *out) {
    if (e == NULL || out == NULL) {
        return;
    }
    e->status.lockdown_state = pmx_lockdown_get_state(e->lockdown);
    pmx_mutex_lock(e->inbox_mutex);
    e->status.flows_dropped = e->inbox_dropped;
    pmx_mutex_unlock(e->inbox_mutex);

    e->status.lockdown_blocking =
        pmx_lockdown_state_blocks(e->status.lockdown_state) &&
        !e->backend->caps.simulated;
    e->status.lockdown_error = pmx_lockdown_last_error(e->lockdown);
    e->status.lockdown_unchecked = pmx_lockdown_unchecked(e->lockdown);
    e->status.lockdown_unresolved = pmx_lockdown_unresolved(e->lockdown);
    e->status.lockdown_dropped = pmx_lockdown_allowlist_dropped(e->lockdown);
    e->status.lockdown_endpoints = pmx_lockdown_endpoint_count(e->lockdown);
    e->status.lockdown_lookups =
        e->status.lockdown_blocking
            ? pmx_lockdown_lookups_now(e->lockdown)
            : PMX_LOOKUPS_UNCHANGED;
    e->status.cannot_proxy_blocks =
        (e->profile.lockdown.mode != PMX_LOCKDOWN_FAIL_OPEN);
    e->status.lockdown_change_pending = false;
    *out = e->status;
}

pmx_checker *pmx_engine_checker(pmx_engine *e) { return e ? e->checker : NULL; }
pmx_lockdown *pmx_engine_lockdown(pmx_engine *e) { return e ? e->lockdown : NULL; }
pmx_backend *pmx_engine_backend(pmx_engine *e) { return e ? e->backend : NULL; }
pmx_vpn_runner *pmx_engine_vpn_runner(pmx_engine *e) {
    return e ? e->vpn_runner : NULL;
}

pmx_status pmx_engine_set_backend(pmx_engine *e, pmx_backend *backend) {
    if (e == NULL || backend == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (e->running) {
        return PMX_ERR_STATE;
    }
    if (backend == e->backend) return PMX_OK;

    /* Prepare the matching firewall before releasing the working pair. It goes by
     * `simulated`, not by `real`: a backend may block before it is proven. */
    if (e->backend->caps.simulated != backend->caps.simulated) {
        pmx_firewall *fw = backend->caps.simulated ? pmx_firewall_stub_create()
                                                  : pmx_firewall_platform_create();
        if (fw == NULL) return PMX_ERR_NO_MEMORY;
        pmx_lockdown *ld = pmx_lockdown_create(&e->profile.lockdown, fw);
        if (ld == NULL) {
            fw->destroy(fw);
            return PMX_ERR_NO_MEMORY;
        }
        pmx_lockdown_destroy(e->lockdown);
        e->firewall->destroy(e->firewall);
        e->lockdown = ld;
        e->firewall = fw;
        free(e->allow_applied); /* the new lockdown has not seen it */
        e->allow_applied = NULL;
        e->allow_applied_count = 0;
    }
    e->backend->destroy(e->backend);
    e->backend = backend;
    engine_bind_backend(e, e->backend);
    pmx_strlcpy(e->status.backend_name, backend->name,
                sizeof(e->status.backend_name));
    e->status.backend_real = backend->caps.real;
    e->status.backend_host_names = backend->caps.host_names;
    e->status.backend_can_block = backend->caps.can_block;
    audit_host_name_rules(e);
    return PMX_OK;
}

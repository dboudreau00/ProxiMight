/*
 * pmx_engine.h — the orchestrator that ties a profile to a redirection backend,
 * the proxy checker, and the lockdown kill-switch.
 *
 * Threading model (kept deliberately simple and race-free):
 *   - The backend runs on its own thread and pushes flows, and later what
 *     became of them, into the engine's lock-protected inbox.
 *   - Everything that touches the profile (rule resolution, event recording,
 *     applying decisions, driving lockdown) happens on the caller's thread when
 *     it calls pmx_engine_pump() — typically the GUI thread, once per frame.
 *   - The checker owns a separate worker for network probes and hands results
 *     back through its own queue.
 * So the profile is only ever read/written from one thread. No profile locks.
 */
#ifndef PROXIMIGHT_PMX_ENGINE_H
#define PROXIMIGHT_PMX_ENGINE_H

#include "proximight/pmx_profile.h"
#include "proximight/pmx_backend.h"
#include "proximight/pmx_checker.h"
#include "proximight/pmx_lockdown.h"

PMX_BEGIN_DECLS

/* One entry in the connections log shown by the GUI. */
typedef struct pmx_conn_event {
    /* Identifies the row for as long as the engine lives. flow_id does not: the
     * numbering starts over whenever a backend is recreated. */
    uint64_t seq;
    uint64_t flow_id;
    uint64_t ts_ms;
    char app_name[PMX_MAX_NAME];
    char app_path[PMX_MAX_PATTERN]; /* full image path, "" when unknown or longer */
    char host[PMX_MAX_HOST];
    pmx_port port;
    pmx_verdict verdict;
    char via_label[PMX_MAX_LABEL];
    char rule_name[PMX_MAX_NAME];

    /* Where the row came from. A history can span a backend switch, so each row
     * says for itself whether it was simulated. */
    char source[PMX_MAX_LABEL];
    bool simulated;
    bool udp;
    char host_ip[PMX_MAX_IP]; /* numeric address when `host` is a name, else "" */
    /* The transport result, separate from the rule's verdict. */
    pmx_outcome outcome;
    char outcome_detail[PMX_MAX_MSG];
} pmx_conn_event;

typedef struct pmx_engine_status {
    bool running;
    bool backend_active;
    /* Running, but the backend ended by itself: rules are not applied any more.
     * The kill switch is left as it is. pmx_engine_start() tries again. */
    bool backend_lost;
    bool backend_real;
    /* Mirrors caps.host_names: false means flows only ever carry a numeric IP,
     * so rules whose host pattern needs a NAME can never match. */
    bool backend_host_names;
    /* Mirrors caps.can_block. Distinct from backend_real: a backend may block real
     * connections before its redirection has been proven. */
    bool backend_can_block;
    char backend_name[PMX_MAX_LABEL];
    pmx_lockdown_state lockdown_state;

    /* Whether the kill switch is in force right now. False in the simulation. */
    bool lockdown_blocking;
    /* Why it is not when it should be, or cannot be updated; else PMX_OK. */
    pmx_status lockdown_error;
    /* Blocking as far as known, but another program holds the Windows filter engine
     * and nobody can check. */
    bool lockdown_unchecked;
    /* What the last health check of the main proxy (the first enabled one) said.
     * Not every error means that it is down: PMX_ERR_TARGET or PMX_ERR_PROXY_FORBIDS
     * with the state "main proxy up" is a proxy that works but has never reached the
     * test site, and with "not up" one that used to reach it. Meaningless until main_proxy_checked. */
    bool main_proxy_checked;
    pmx_status main_proxy_status;
    size_t lockdown_unresolved; /* proxies or VPN endpoints with no address yet */
    size_t lockdown_dropped;    /* endpoints beyond PMX_MAX_ALLOWLIST: blocked  */
    size_t lockdown_endpoints;  /* enabled proxies and VPN endpoints. 0 while
                                 * blocking: nothing at all can leave           */
    /* While blocking: PMX_LOOKUPS_OPEN means other programs' name lookups still
     * leave, outside every proxy. The UI must say that beside the state. For a
     * policy that is not running yet, ask pmx_lockdown_lookup_effect(). */
    pmx_lookup_effect lockdown_lookups;

    /* Going away: the leak policy travels with each decision
     * (pmx_decision.block_if_unroutable), so the first is simply the current
     * mode and the second is always false. */
    bool cannot_proxy_blocks;
    bool lockdown_change_pending;
    /* What the rules decided. */
    uint64_t flows_total;
    uint64_t flows_proxied;
    uint64_t flows_direct;
    uint64_t flows_blocked;
    /* What the transport then reported. These only ever grow. A flow that was
     * tunneled and later failed counts in both, and flows whose row is no longer
     * in the log still count. Always 0 on a simulated backend. */
    uint64_t flows_tunneled;
    uint64_t flows_failed;
    uint64_t flows_leaked;
    uint64_t flows_stopped; /* by the kill switch, whatever the rules had decided */
    /* Flows the backend reported but the engine had to drop because the inbox
     * was full (the frame loop stalled). Display-only: a dropped flow never
     * changes a verdict, since gating backends decide inline via
     * pmx_engine_decide(). Non-zero means the connection LOG is incomplete. */
    uint64_t flows_dropped;
} pmx_engine_status;

typedef struct pmx_engine pmx_engine;

pmx_engine *pmx_engine_create(void);
void pmx_engine_destroy(pmx_engine *e);

/* The active, editable profile. Edit it only from the pump/GUI thread. */
pmx_profile *pmx_engine_profile(pmx_engine *e);

/* See pmx_profile.h for what each status means. PMX_ERR_NOT_FOUND is a first run
 * and keeps the seeded defaults. After any other failure the profile in memory is
 * unchanged and saving is refused (PMX_ERR_STATE), so that the file on disk is
 * not replaced by something that never contained it. */
pmx_status pmx_engine_load_profile(pmx_engine *e, const char *path);
pmx_status pmx_engine_save_profile(pmx_engine *e, const char *path);

/* The way out after a failed load: rename the unreadable file next to itself,
 * "<path>.unreadable-2026-12-30" (then "-2", "-3"...), and allow saving to `path`
 * again. Nothing is deleted or replaced, and the profile in memory stays.
 * `out_new_name` (optional) receives the new path, or "" when the file was gone
 * already; give it PMX_MAX_PATH bytes.
 *   PMX_ERR_STATE   `path` is not a file that failed to load, or it can be read
 *                   after all (it was only busy): load it instead
 *   PMX_ERR_IO      it could not be renamed; saving stays refused */
pmx_status pmx_engine_set_profile_aside(pmx_engine *e, const char *path,
                                        char *out_new_name, size_t size);

/* ---- rule resolution (pure; the heart of the proxifier) ---------------- */

/* Classify a query against the engine's active profile. */
pmx_decision pmx_engine_resolve(pmx_engine *e, const pmx_conn_query *q);

/* Stateless resolution against an arbitrary profile. When q->names lists several
 * names for one address, each is resolved and the strictest answer counts: Block
 * before Proxy before Direct, and the name looked up last among equals. The decision
 * says in `host` which one it was. */
pmx_decision pmx_resolve_with_profile(const pmx_profile *pf,
                                      const pmx_conn_query *q);

/*
 * Which proxies the health watcher currently believes are DOWN.
 *
 * Resolution consults this so a REDUNDANCY chain -- a set of interchangeable
 * alternatives rather than a path -- can route around a dead one instead of
 * always taking hop 0. A SEQUENTIAL chain is unaffected: its hops are the
 * protection the user asked for, and silently skipping one would under-proxy.
 */
typedef struct pmx_health_view {
    const pmx_id *down; /* proxy ids considered unhealthy */
    size_t down_count;
} pmx_health_view;

/* As above, but health-aware. `health` may be NULL, which means "no health
 * information" and reproduces the pre-failover behaviour exactly. */
pmx_decision pmx_resolve_with_profile_health(const pmx_profile *pf,
                                             const pmx_conn_query *q,
                                             const pmx_health_view *health);

/* True if `id` appears in the view's down list (NULL view => never down). */
bool pmx_health_is_down(const pmx_health_view *health, pmx_id id);

/*
 * Thread-safe resolution for a flow, answered from the engine's snapshot of the
 * profile. Safe to call from any thread — this is what a redirection backend
 * uses to get an inline verdict. The snapshot is refreshed by pmx_engine_pump(),
 * so edits made in the GUI take effect on the next pump (one frame). Without a
 * snapshot, or with an action it does not know, the answer is BLOCK.
 */
void pmx_engine_decide(pmx_engine *e, const pmx_flow *flow, pmx_decision *out);

/* ---- lifecycle --------------------------------------------------------- */

bool pmx_engine_is_running(pmx_engine *e);
/* Arm lockdown, then start the backend. On a running engine whose backend was
 * lost, start the backend again without touching the blocking in between. */
pmx_status pmx_engine_start(pmx_engine *e);
pmx_status pmx_engine_stop(pmx_engine *e);

/* Whether a start that nobody asked for just now ("start when opened", --autostart)
 * may go ahead. Not for real traffic while the profile file could not be read: the
 * example profile that is loaded instead sends everything direct. */
bool pmx_engine_may_autostart(const pmx_engine *e);

/* Drain queued flows, resolve+record+enforce them, and service the lockdown
 * watcher. Call once per GUI frame (or on a timer for a headless front-end). */
void pmx_engine_pump(pmx_engine *e);

/* ---- introspection for the GUI ---------------------------------------- */

void pmx_engine_get_status(pmx_engine *e, pmx_engine_status *out);

/* Copy up to `max` most-recent events into out[] (chronological, newest last).
 * Returns the number copied. */
size_t pmx_engine_recent_events(pmx_engine *e, pmx_conn_event *out, size_t max);
void pmx_engine_clear_events(pmx_engine *e);

/* Sub-objects the GUI drives directly. */
pmx_checker *pmx_engine_checker(pmx_engine *e);
pmx_lockdown *pmx_engine_lockdown(pmx_engine *e);
pmx_backend *pmx_engine_backend(pmx_engine *e);
/* Tunnel control, polled by pmx_engine_pump(). */
pmx_vpn_runner *pmx_engine_vpn_runner(pmx_engine *e);

/* Swap only while stopped. Ownership transfers on success. Reacquire
 * pmx_engine_lockdown() after switching between simulation and platform. */
pmx_status pmx_engine_set_backend(pmx_engine *e, pmx_backend *backend);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_ENGINE_H */

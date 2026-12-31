/*
 * pmx_backend.h — the pluggable traffic-redirection backend contract.
 *
 * A backend observes new outbound connections ("flows"), reports each to the
 * engine (which resolves a decision from the active profile's rules), and then
 * enforces that decision (direct / via proxy / block).
 *
 * Backends:
 *   - stub      : always available; optionally fabricates demo traffic so the
 *                 whole pipeline (rules -> decision -> connection log) is live
 *                 without touching the OS network stack. caps.real == false.
 *   - windows   : redirects real connections through WinDivert.
 *   - macos     : pf + utun (scaffolded).
 */
#ifndef PROXIMIGHT_PMX_BACKEND_H
#define PROXIMIGHT_PMX_BACKEND_H

#include "proximight/pmx_rule.h" /* pmx_target_kind */
#include "proximight/pmx_proxy.h"

PMX_BEGIN_DECLS

typedef enum pmx_verdict {
    PMX_VERDICT_DIRECT = 0,
    PMX_VERDICT_PROXY,
    PMX_VERDICT_BLOCK,
    PMX_VERDICT__COUNT
} pmx_verdict;

const char *pmx_verdict_str(pmx_verdict v);

/* An intercepted (or simulated) outbound connection. */
typedef struct pmx_flow {
    uint64_t flow_id;
    char app_name[PMX_MAX_APP];  /* "chrome.exe"        */
    char app_path[PMX_MAX_PATH]; /* full image path     */
    /* Name or path are missing or not the whole truth. The rules then take every one
     * into account that might be meant for this program, see pmx_conn_query. */
    bool name_unsure, path_unsure;
    uint32_t pid;
    /* The destination as rules and the UI see it: a NAME that was looked up for
     * this address when the backend knows one, otherwise the numeric address. It
     * is evidence, not fact, and never where to connect: that is dst_ip, which
     * always holds the numeric address (empty when only a name exists). */
    char dst_host[PMX_MAX_HOST];
    char dst_ip[PMX_MAX_IP];
    /* Every name the address goes by at the moment, when the backend knows any. For
     * the decide callback only: it picks the one that decides, and
     * pmx_flow_set_decision() writes that to dst_host and clears this pointer. */
    const pmx_name_list *names;
    bool ipv6;
    pmx_port dst_port;
    bool udp;
    uint64_t created_ms;

    /* The verdict this flow was given, for a backend that has to decide before
     * it can report. Set with pmx_flow_set_decision(). Leave `decided` false
     * otherwise: the engine then resolves the flow in its next pump and answers
     * through apply_decision. Resolving a decided flow a second time would show
     * what the rules say NOW, not what was enforced. */
    bool decided;
    pmx_verdict verdict;
    char via_label[PMX_MAX_LABEL];
    char rule_name[PMX_MAX_NAME];
} pmx_flow;

/* What actually happened to a flow, as opposed to what the rules decided.
 * Reported by the backend after the fact, possibly more than once per flow
 * (PENDING first, then the result). The simulated backend never reports one. */
typedef enum pmx_outcome {
    PMX_OUTCOME_NONE = 0, /* no transport result: simulated, or not reported */
    PMX_OUTCOME_PENDING,  /* redirected to the relay, handshake in progress  */
    PMX_OUTCOME_ALLOWED,  /* left the machine directly, as the rules asked   */
    PMX_OUTCOME_BLOCKED,  /* refused by a rule or by lockdown                */
    PMX_OUTCOME_TUNNELED, /* every hop of the proxy path accepted the flow   */
    PMX_OUTCOME_FAILED,   /* meant for a proxy, did not get through; nothing
                             left the machine unproxied                      */
    PMX_OUTCOME_LEAKED,   /* meant for a proxy, let out direct (fail open)   */
    PMX_OUTCOME__COUNT
} pmx_outcome;

const char *pmx_outcome_str(pmx_outcome o);

/* The detail of a BLOCKED that no rule asked for. The engine counts by it. */
#define PMX_DETAIL_KILL_SWITCH "Kill switch"

/* May be called from any backend or relay thread, before or after the flow itself
 * is reported, but not after stop() has returned. `detail` is a short reason for
 * the user ("proxy refused the connection"), or NULL; it is copied. flow_id only
 * has to be unique between one start() and the next. A later result replaces an
 * earlier one, except that PENDING never replaces a result and nothing replaces
 * LEAKED. */
typedef void (*pmx_outcome_cb)(void *user, uint64_t flow_id, pmx_outcome outcome,
                               const char *detail);

/* The resolved outcome for a flow. */
typedef struct pmx_decision {
    pmx_verdict verdict;
    pmx_target_kind target_kind;
    pmx_id target_id;               /* proxy/chain id when verdict==PROXY */
    char via_label[PMX_MAX_LABEL];  /* proxy/chain label, for display     */
    char rule_name[PMX_MAX_NAME];   /* the rule that decided (or "Default")*/
    char host[PMX_MAX_HOST];        /* the destination it decided about   */

    /* The concrete proxy chain to hand to the relay when verdict == PROXY, in
     * traversal order. A redirection backend runs on its own thread and must
     * not reach into the profile, so the resolved endpoints travel with the
     * decision.
     *
     * via_count == 0 means the target could not be fully resolved (a hop is
     * missing or disabled). Backends must then FAIL CLOSED — proxying through
     * fewer hops than the user asked for misrepresents their protection, which
     * is worse than not proxying at all. via_hop_count is what the target asked
     * for, so the refusal can say why. */
    pmx_proxy via_chain[PMX_MAX_CHAIN_HOPS];
    size_t via_count;
    size_t via_hop_count;

    /* What to do with this flow when it cannot be carried to its proxy: true =
     * refuse it, false = let it out direct (only when the user chose fail open).
     * It travels with every decision, so changing the lockdown mode applies to
     * the next connection instead of the next Start. */
    bool block_if_unroutable;

    /* The kill switch would drop a direct packet of this flow right now. It sits
     * below the backend and says nothing, so a backend that is about to let the
     * flow out direct must refuse it instead, or it would report as sent what never
     * left. Set whatever the verdict is: some flows go out direct although the
     * rules say proxy (DNS lookups, for one). */
    bool direct_dropped;

    /* The rules say proxy, but this is the server of a VPN that is enabled in the
     * profile: same address, port and protocol. Nothing can go through a tunnel that
     * cannot come up, so a backend sends the flow direct. */
    bool vpn_server;
} pmx_decision;

typedef struct pmx_backend_caps {
    bool per_app;    /* can attribute a connection to a process   */
    bool can_block;  /* can enforce BLOCK                         */
    bool killswitch; /* cooperates with a firewall for lockdown   */
    bool real;       /* true redirection vs a simulation          */

    /* True when `flow.dst_host` can carry a host NAME. When false the backend
     * only ever reports a numeric IP literal, because that is all the OS hands
     * it — the application resolved the name itself before connecting.
     *
     * This matters a great deal for rules: `host_pattern` is globbed against
     * dst_host, so a name pattern like "*.example.com" can NEVER match on a
     * backend with host_names == false. It is not a small display detail, it
     * silently disables the rule. The GUI warns when a rule's host pattern
     * needs names the active backend cannot supply.
     *
     * (The stub sets this true — it fabricates named demo traffic — which is
     * exactly why name-based rules looked like they worked for so long.) */
    bool host_names;
    /* Only an explicitly simulated backend gets a simulated firewall.
     * The absence of proven redirection does not make a backend simulated. */
    bool simulated;
} pmx_backend_caps;

typedef struct pmx_backend_config {
    bool demo_traffic;    /* stub only: generate synthetic flows      */
    int demo_interval_ms; /* spacing between synthetic flows          */

    /* When a rule says PROXY and the connection cannot be carried there: refuse it
     * (true, the default) or let it out direct. Holds until the first decision, which
     * brings the policy of its moment along in block_if_unroutable. */
    bool block_when_cannot_proxy;
} pmx_backend_config;

void pmx_backend_config_defaults(pmx_backend_config *cfg);

/* Note on `flow` what `d` decided. A gating backend does, per connection:
 *     decide(decide_user, &flow, &d);
 *     pmx_flow_set_decision(&flow, &d);
 *     flow_cb(cb_user, &flow);
 *     outcome_cb(outcome_user, flow.flow_id, ...);
 * Only the labels and the host are copied. The proxies in `d` carry credentials and have no
 * business in the connection log. */
void pmx_flow_set_decision(pmx_flow *flow, const pmx_decision *d);

/* What a proxy has to be asked for: the address, because that is what the program
 * connected to. Never dst_host. That name comes from the last DNS answers for the
 * address, any web page can cause one with a name of its own, and a proxy asked for
 * the name would connect wherever the owner of the name likes. */
const char *pmx_flow_destination(const pmx_flow *flow);

/* Called by a backend for every new flow it sees. */
typedef void (*pmx_flow_cb)(void *user, const pmx_flow *flow);

/*
 * Ask for a verdict *synchronously*. A redirection backend must decide whether
 * to allow, block, or divert a connection at the moment the OS reports it —
 * it cannot wait for the next engine pump. Backends may call this from their
 * own thread; the engine answers from a lock-protected snapshot of the profile,
 * so the live profile stays single-threaded and lock-free.
 */
typedef void (*pmx_decide_fn)(void *user, const pmx_flow *flow,
                              pmx_decision *out);

typedef struct pmx_backend pmx_backend;
struct pmx_backend {
    const char *name;
    void *impl;
    pmx_backend_caps caps;

    /* Also after the backend ended by itself, without stop() in between: it then
     * replaces what is left, and nothing gets out while it does, nor if it fails. */
    pmx_status (*start)(pmx_backend *self, const pmx_backend_config *cfg);
    pmx_status (*stop)(pmx_backend *self);
    bool (*is_active)(pmx_backend *self);

    void (*set_flow_cb)(pmx_backend *self, pmx_flow_cb cb, void *user);

    /* Optional — may be NULL for backends that never need an inline verdict
     * (the stub, for instance, just reports flows and lets the engine resolve
     * them on its pump thread). */
    void (*set_decide_cb)(pmx_backend *self, pmx_decide_fn fn, void *user);

    /* Not called for a flow that already carries its decision. */
    pmx_status (*apply_decision)(pmx_backend *self, const pmx_flow *flow,
                                 const pmx_decision *decision);

    void (*destroy)(pmx_backend *self);

    /* Optional: transport results, see pmx_outcome. */
    void (*set_outcome_cb)(pmx_backend *self, pmx_outcome_cb cb, void *user);
};

/* Factories. */
pmx_backend *pmx_backend_stub_create(void);
pmx_backend *pmx_backend_platform_create(void); /* best real backend, else stub */

/* Whether the real backend could start right now, and what is missing if not. */
typedef enum pmx_platform_state {
    PMX_PLATFORM_READY = 0,
    PMX_PLATFORM_NO_DRIVER,   /* WinDivert files are not beside the program     */
    PMX_PLATFORM_BAD_DRIVER,  /* files present but not the supported release    */
    PMX_PLATFORM_OTHER_DRIVER, /* files are fine, but another program's WinDivert
                                 is running and is not the same release        */
    PMX_PLATFORM_NOT_ADMIN,   /* files are fine, the process is not elevated    */
    PMX_PLATFORM_UNSUPPORTED  /* no real backend for this operating system      */
} pmx_platform_state;

/* Cheap enough for a button press, not for every frame. `detail` (optional)
 * receives one plain sentence for the user. */
pmx_platform_state pmx_backend_platform_probe(char *detail, size_t detail_size);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_BACKEND_H */

/*
 * pmx_lockdown.h: the kill switch and failover.
 *
 * A proxifier that silently falls back to a DIRECT connection when the proxy
 * dies is a leak. Lockdown blocks everything that leaves the machine except the
 * configured proxies, the VPN endpoints and loopback, for as long as the engine
 * runs. The proxy going down does not open or close anything in the blocking
 * modes; it changes what is reported and, in FAIL_BACKUP, where traffic is
 * routed.
 *
 * The controller decides and reports; a pmx_firewall blocks (WFP on Windows, or
 * a stub that only tracks state). The rule the two keep between them: the state
 * says "blocking" only while the firewall confirms its filters are in force.
 *
 * Call everything here from one thread (the engine's pump thread). Name lookups
 * run on a thread of their own and never hold this one up.
 */
#ifndef PROXIMIGHT_PMX_LOCKDOWN_H
#define PROXIMIGHT_PMX_LOCKDOWN_H

#include "proximight/pmx_error.h"

PMX_BEGIN_DECLS

typedef enum pmx_lockdown_mode {
    PMX_LOCKDOWN_OFF = 0,     /* no enforcement                                */
    PMX_LOCKDOWN_FAIL_CLOSED, /* only the allowlist may leave, proxy up or down */
    /* The same filters as FAIL_CLOSED. While the main proxy is down and another
     * enabled one is up, the state is FAILING_OVER instead of TRIPPED_BLOCKING.
     * Where traffic goes is the redundancy chains' business: they pass over a
     * proxy that is down in every mode. */
    PMX_LOCKDOWN_FAIL_BACKUP,
    PMX_LOCKDOWN_FAIL_OPEN, /* never blocks; proxy down => direct (leaky)     */
    PMX_LOCKDOWN_MODE__COUNT
} pmx_lockdown_mode;

typedef struct pmx_lockdown_policy {
    pmx_lockdown_mode mode;
    /* The three switches below matter in the two blocking modes only: the other
     * modes install no filters at all. */

    /* true: block from the moment of Start. false: start blocking at the first
     * verdict on the proxy, good or bad; until then the state is WATCHING. */
    bool block_until_verified;
    /* true: no program but ProxiMight may use the system's DNS servers. Programs
     * that resolve names themselves then cannot, unless they hand the name to
     * the proxy. false: port 53 of the system's DNS servers stays open. Any
     * other DNS server is out of reach either way. */
    bool block_dns_leak;
    /* true: no IPv6 packet leaves, not even to a proxy. false: IPv6 is treated
     * like IPv4, so only allowlisted addresses are reachable. */
    bool block_ipv6;
    int health_interval_ms;    /* how often the watcher probes each proxy      */
    int failures_before_trip;  /* consecutive failures that count as "down"    */
    int successes_before_restore; /* consecutive successes that count as "up"  */
} pmx_lockdown_policy;

/* Fail closed from the start, no IPv6, DNS lookups allowed. */
void pmx_lockdown_policy_defaults(pmx_lockdown_policy *out);

/* What a policy means for name lookups once it blocks. Programs other than
 * ProxiMight either cannot look names up at all, or they ask the system's DNS
 * servers outside any proxy. Both deserve to be said before Start. */
typedef enum pmx_lookup_effect {
    PMX_LOOKUPS_UNCHANGED = 0, /* the mode never blocks                       */
    PMX_LOOKUPS_OPEN,          /* allowed, and visible to the DNS server      */
    PMX_LOOKUPS_STOPPED        /* no other program can resolve a name         */
} pmx_lookup_effect;
pmx_lookup_effect pmx_lockdown_lookup_effect(const pmx_lockdown_policy *policy);
/* The same for the filters in force right now. After a refused change that is not
 * the policy that was asked for. UNCHANGED when nothing is in force. */
struct pmx_lockdown;
pmx_lookup_effect pmx_lockdown_lookups_now(const struct pmx_lockdown *ld);
const char *pmx_lockdown_mode_str(pmx_lockdown_mode m);

/* ---- firewall backend (pluggable enforcement) -------------------------- */

/* The most endpoints lockdown handles. Going over is reported, never silent:
 * see pmx_lockdown_set_allowlist. */
#define PMX_MAX_ALLOWLIST 1024

typedef struct pmx_fw_endpoint {
    char host[PMX_MAX_HOST];
    pmx_port port;
} pmx_fw_endpoint;

/* Answer to "is what you installed still in force?" */
typedef enum pmx_fw_check {
    PMX_FW_IN_FORCE = 0,
    PMX_FW_STALE, /* blocking, but the network changed or a hole is gone:
                     engage again                                          */
    PMX_FW_UNSURE, /* another program has kept everybody from looking for
                     seconds. They were in force before that               */
    PMX_FW_LOST   /* the filters are gone; is_engaged() is now false       */
} pmx_fw_check;

typedef struct pmx_firewall pmx_firewall;
struct pmx_firewall {
    const char *name;
    void *impl;

    /* Block everything except the given endpoints and loopback. The hosts are
     * numeric addresses. Calling it again replaces the allowlist without a gap;
     * if that fails, the previous one must stay in force and is_engaged() keeps
     * saying so. */
    pmx_status (*engage)(pmx_firewall *self, const pmx_fw_endpoint *allow,
                         size_t allow_count, const pmx_lockdown_policy *policy);
    /* Remove all ProxiMight firewall rules, restoring normal connectivity. */
    pmx_status (*disengage)(pmx_firewall *self);
    bool (*is_engaged)(pmx_firewall *self);
    bool (*requires_privilege)(pmx_firewall *self); /* needs admin/root? */
    void (*destroy)(pmx_firewall *self);

    /* Optional, for a firewall that does its work on a thread of its own. engage()
     * and disengage() then only hand the wish over and return PMX_OK. busy() waits at
     * most wait_ms for the last wish to be carried out and says whether it still
     * is not; if it is, *result is how it went. is_engaged() always tells what is
     * in force at that moment, never what was asked for. */
    bool (*busy)(pmx_firewall *self, int wait_ms, pmx_status *result);
    /* Optional. Called about once a second while engaged. */
    pmx_fw_check (*check)(pmx_firewall *self);
    /* Optional, any thread: see pmx_lockdown_permits. */
    bool (*permits)(pmx_firewall *self, const char *ip, pmx_port port, bool udp,
                    bool own_process);
};

/* A no-op firewall that only records engaged/allowlist state and logs — used by
 * the stub redirection backend so the whole lockdown pipeline is exercisable. */
pmx_firewall *pmx_firewall_stub_create(void);

/* The best real firewall for this platform, or the stub if none is wired. */
pmx_firewall *pmx_firewall_platform_create(void);

/* ---- lockdown controller ---------------------------------------------- */

/* Every state says what the network does at that moment. */
typedef enum pmx_lockdown_state {
    PMX_LD_INACTIVE = 0,     /* off or not started; nothing blocked           */
    PMX_LD_ARMED_HEALTHY,    /* blocking; the main proxy answers              */
    PMX_LD_TRIPPED_BLOCKING, /* blocking; the main proxy is down or not yet
                                verified                                      */
    PMX_LD_FAILING_OVER,     /* blocking; the main proxy is down and another
                                one is up (FAIL_BACKUP only)                  */
    PMX_LD_FAILED_OPEN,      /* NOT blocking: the proxy is down in FAIL_OPEN,
                                or the firewall could not be engaged          */
    PMX_LD_WATCHING,         /* NOT blocking, by choice: FAIL_OPEN with a
                                working proxy, or waiting for the first
                                verdict with block_until_verified off         */
    PMX_LD_STATE__COUNT
} pmx_lockdown_state;

const char *pmx_lockdown_state_str(pmx_lockdown_state s);

/* True for the states in which the firewall is in force. */
bool pmx_lockdown_state_blocks(pmx_lockdown_state s);

typedef struct pmx_lockdown pmx_lockdown;

/* Borrows `fw` (does not take ownership). Copies the policy. */
pmx_lockdown *pmx_lockdown_create(const pmx_lockdown_policy *policy,
                                  pmx_firewall *fw);
void pmx_lockdown_destroy(pmx_lockdown *ld);

/* Takes effect at once, whichever field changed. Cheap when nothing did. */
void pmx_lockdown_set_policy(pmx_lockdown *ld, const pmx_lockdown_policy *policy);

/*
 * The endpoints that stay reachable: enabled proxies and VPN endpoints. A host
 * may be a name; it is looked up in the background and opened as soon as it is
 * known, and looked up again regularly. Until then it stays closed.
 *
 * Returns PMX_ERR_UNSUPPORTED when there are more than PMX_MAX_ALLOWLIST. The
 * first ones are used, the rest stay unreachable, and
 * pmx_lockdown_allowlist_dropped() says how many that is.
 */
pmx_status pmx_lockdown_set_allowlist(pmx_lockdown *ld, const pmx_fw_endpoint *eps,
                                      size_t count);
size_t pmx_lockdown_allowlist_dropped(const pmx_lockdown *ld);

/* Endpoints whose name has no known address, so they are unreachable now. */
size_t pmx_lockdown_unresolved(const pmx_lockdown *ld);

/* Tell lockdown whether another proxy than the main one is up. FAIL_BACKUP
 * reports FAILING_OVER instead of TRIPPED_BLOCKING while there is. The firewall
 * does not change: every enabled proxy is on the allowlist already. */
void pmx_lockdown_set_backup_available(pmx_lockdown *ld, bool available);
bool pmx_lockdown_backup_available(const pmx_lockdown *ld);

/* Begin/stop enforcement. arm() returns the firewall's error when it should be
 * blocking and is not; the state is then FAILED_OPEN and poll() keeps trying. Both
 * give the firewall a quarter of a second to finish. One that needs longer, because
 * another program keeps the Windows filter engine busy, makes arm() return
 * PMX_ERR_TIMEOUT; the state follows as soon as it is done. */
pmx_status pmx_lockdown_arm(pmx_lockdown *ld);
pmx_status pmx_lockdown_disarm(pmx_lockdown *ld);

/* Call often (once a frame is fine): applies finished lookups, notices a changed
 * network or missing filters, and retries what failed. */
void pmx_lockdown_poll(pmx_lockdown *ld);

/* One observation of the main proxy. *changed (optional) is set when the state
 * changed. */
pmx_status pmx_lockdown_on_health(pmx_lockdown *ld, bool healthy, bool *changed);

/* The main proxy is a different one now: forget the verdict on the old one. The
 * firewall stays as it is. */
void pmx_lockdown_reset_health(pmx_lockdown *ld);

pmx_lockdown_state pmx_lockdown_get_state(const pmx_lockdown *ld);

/* Why the firewall is not doing what it should, PMX_OK when it is. */
pmx_status pmx_lockdown_last_error(const pmx_lockdown *ld);

/* The state says "blocking", but for some seconds nobody has been able to check it,
 * because another program holds the Windows filter engine. */
bool pmx_lockdown_unchecked(const pmx_lockdown *ld);

/* Any thread. Would the kill switch let a packet to this numeric address out right
 * now? Always true while it is not in force; while it is, false for an address
 * that cannot be read. `own_process`: the packet comes from ProxiMight. */
bool pmx_lockdown_permits(const pmx_lockdown *ld, const char *ip, pmx_port port,
                          bool udp, bool own_process);

/* Enabled proxies and VPN endpoints. 0 while blocking means everything is
 * blocked: there is no way out. It stays closed on purpose, because switching the
 * last proxy off must not open the machine. */
size_t pmx_lockdown_endpoint_count(const pmx_lockdown *ld);

/* Name of the enforcement backend actually in use ("wfp", "stub", "none"). */
const char *pmx_lockdown_firewall_name(const pmx_lockdown *ld);

/* Introspection for the GUI status panel. */
int pmx_lockdown_consecutive_failures(const pmx_lockdown *ld);
int pmx_lockdown_consecutive_successes(const pmx_lockdown *ld);

/* Test seam: replaces the system resolver. Call before arming. */
struct pmx_hostwatch_config;
pmx_status pmx_lockdown_set_resolver(pmx_lockdown *ld,
                                     const struct pmx_hostwatch_config *cfg);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_LOCKDOWN_H */

#include "proximight/pmx_lockdown.h"
#include "pmx_firewall_hook.h"
#include "proximight/pmx_hostwatch.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_posture.h"

#include <stdlib.h>
#include <string.h>

void pmx_lockdown_policy_defaults(pmx_lockdown_policy *out) {
    if (out == NULL) {
        return;
    }
    out->mode = PMX_LOCKDOWN_FAIL_CLOSED;
    out->block_until_verified = true;
    /* Off by default: with it on, programs that look names up themselves cannot
     * connect to anything, proxied or not. */
    out->block_dns_leak = false;
    out->block_ipv6 = true;
    out->health_interval_ms = 4000;
    out->failures_before_trip = 2;
    out->successes_before_restore = 2;
}

const char *pmx_lockdown_mode_str(pmx_lockdown_mode m) {
    switch (m) {
    case PMX_LOCKDOWN_OFF:         return "Off";
    case PMX_LOCKDOWN_FAIL_CLOSED: return "Fail closed";
    case PMX_LOCKDOWN_FAIL_BACKUP: return "Fail to backup";
    case PMX_LOCKDOWN_FAIL_OPEN:   return "Fail open (leaky)";
    case PMX_LOCKDOWN_MODE__COUNT: break;
    }
    return "?";
}

const char *pmx_lockdown_state_str(pmx_lockdown_state s) {
    switch (s) {
    case PMX_LD_INACTIVE:         return "Inactive";
    case PMX_LD_ARMED_HEALTHY:    return "Armed, main proxy up";
    case PMX_LD_TRIPPED_BLOCKING: return "Blocking, main proxy not up";
    case PMX_LD_FAILING_OVER:     return "Failing over to a backup";
    case PMX_LD_FAILED_OPEN:      return "Failed open, not blocking";
    case PMX_LD_WATCHING:         return "Watching, not blocking";
    case PMX_LD_STATE__COUNT:     break;
    }
    return "?";
}

bool pmx_lockdown_state_blocks(pmx_lockdown_state s) {
    return s == PMX_LD_ARMED_HEALTHY || s == PMX_LD_TRIPPED_BLOCKING ||
           s == PMX_LD_FAILING_OVER;
}

/* ------------------------------------------------------ stub firewall ---- */

typedef struct stub_fw {
    bool engaged;
} stub_fw;

static pmx_status stub_engage(pmx_firewall *self, const pmx_fw_endpoint *allow,
                              size_t allow_count, const pmx_lockdown_policy *pol) {
    stub_fw *fw = (stub_fw *)self->impl;
    fw->engaged = true;
    PMX_LOGW("[firewall:stub] Simulation only. Would allow %zu endpoint(s)%s%s",
             allow_count, pol && pol->block_dns_leak ? " +dns-guard" : "",
             pol && pol->block_ipv6 ? " +ipv6-block" : "");
    for (size_t i = 0; i < allow_count; i++) {
        PMX_LOGI("[firewall:stub]   allow %s:%u", allow[i].host,
                 (unsigned)allow[i].port);
    }
    return PMX_OK;
}

static pmx_status stub_disengage(pmx_firewall *self) {
    stub_fw *fw = (stub_fw *)self->impl;
    if (fw->engaged) {
        PMX_LOGI("[firewall:stub] Simulation ended");
    }
    fw->engaged = false;
    return PMX_OK;
}

static bool stub_is_engaged(pmx_firewall *self) {
    return ((stub_fw *)self->impl)->engaged;
}
static bool stub_requires_priv(pmx_firewall *self) {
    (void)self;
    return false;
}
static void stub_destroy(pmx_firewall *self) {
    if (self == NULL) {
        return;
    }
    free(self->impl);
    free(self);
}

pmx_firewall *pmx_firewall_stub_create(void) {
    pmx_firewall *fw = (pmx_firewall *)calloc(1, sizeof(*fw));
    stub_fw *impl = (stub_fw *)calloc(1, sizeof(*impl));
    if (fw == NULL || impl == NULL) {
        free(fw);
        free(impl);
        return NULL;
    }
    fw->name = "stub";
    fw->impl = impl;
    fw->engage = stub_engage;
    fw->disengage = stub_disengage;
    fw->is_engaged = stub_is_engaged;
    fw->requires_privilege = stub_requires_priv;
    fw->destroy = stub_destroy;
    return fw;
}

/* Platform selection lives here; platform files provide the concrete creators. */
#if defined(PMX_PLATFORM_WINDOWS)
extern pmx_firewall *pmx_firewall_wfp_create(void);
#elif defined(PMX_PLATFORM_MACOS)
extern pmx_firewall *pmx_firewall_pf_create(void);
#endif

static pmx_firewall_factory g_factory; /* set by tests only, before main() */

void pmx_firewall_set_factory(pmx_firewall_factory make) { g_factory = make; }

pmx_firewall *pmx_firewall_platform_create(void) {
    if (g_factory != NULL) {
        return g_factory();
    }
#if defined(PMX_PLATFORM_WINDOWS)
    pmx_firewall *fw = pmx_firewall_wfp_create();
    return fw ? fw : pmx_firewall_stub_create();
#elif defined(PMX_PLATFORM_MACOS)
    pmx_firewall *fw = pmx_firewall_pf_create();
    return fw ? fw : pmx_firewall_stub_create();
#else
    return pmx_firewall_stub_create();
#endif
}

/* ------------------------------------------------- lockdown controller --- */

/* How often an engaged firewall is asked whether it still is. */
#define CHECK_INTERVAL_MS 1000
/* Pause before trying a failed engage again. */
#define RETRY_INTERVAL_MS 3000
/* How long arm() and disarm() give the firewall. A healthy one needs 20 ms. */
#define SETTLE_MS 250

typedef enum health_verdict {
    HEALTH_UNKNOWN = 0, /* not enough observations yet */
    HEALTH_UP,
    HEALTH_DOWN
} health_verdict;

struct pmx_lockdown {
    pmx_lockdown_policy policy;
    pmx_firewall *fw; /* borrowed */
    bool armed;

    pmx_fw_endpoint *names; /* the allowlist as configured */
    size_t name_count;
    size_t dropped;
    pmx_hostwatch *watch; /* owned */
    unsigned watch_gen;

    pmx_fw_endpoint *addrs; /* the allowlist as addresses, what fw is given */
    size_t addr_count;
    size_t unresolved;

    bool fw_used; /* engage() was called since the last disengage() */
    bool pinned;  /* this lockdown published host pins */
    bool dirty; /* policy or addresses changed since the last good engage */
    bool waiting; /* the firewall has our last wish and is not done with it */
    pmx_lockdown_policy asked; /* the policy of that wish */
    /* A verdict has been reached since arming. With block_until_verified off
     * this is what starts the blocking, and nothing but disarming ends it. */
    bool verdict_seen;
    uint64_t next_check_ms;
    uint64_t next_try_ms;
    pmx_status last_error;
    bool unsure; /* the last check could not look */
    /* The policy of the last good engage: what the filters in force do, which is
     * not `policy` when a change was refused. */
    pmx_lockdown_policy engaged;

    health_verdict health;
    int fails;
    int succ;
    /* Set by the engine from per-proxy health. Only FAIL_BACKUP reads it. */
    bool backup_available;
    pmx_lockdown_state state;
};

static bool mode_blocks(pmx_lockdown_mode m) {
    return m == PMX_LOCKDOWN_FAIL_CLOSED || m == PMX_LOCKDOWN_FAIL_BACKUP;
}

/* A mode we don't recognize (a corrupt or hand-edited profile) must never mean
 * "never block". */
static pmx_lockdown_mode sanitize_mode(pmx_lockdown_mode m) {
    switch (m) {
    case PMX_LOCKDOWN_OFF:
    case PMX_LOCKDOWN_FAIL_CLOSED:
    case PMX_LOCKDOWN_FAIL_BACKUP:
    case PMX_LOCKDOWN_FAIL_OPEN:
        return m;
    default:
        break;
    }
    return PMX_LOCKDOWN_FAIL_CLOSED;
}

static pmx_lockdown_policy sanitize_policy(const pmx_lockdown_policy *in) {
    pmx_lockdown_policy p = *in;
    p.mode = sanitize_mode(p.mode);
    if (p.failures_before_trip < 1) {
        p.failures_before_trip = 1;
    }
    if (p.successes_before_restore < 1) {
        p.successes_before_restore = 1;
    }
    return p;
}

pmx_lookup_effect pmx_lockdown_lookup_effect(const pmx_lockdown_policy *policy) {
    if (policy == NULL || !mode_blocks(sanitize_mode(policy->mode))) {
        return PMX_LOOKUPS_UNCHANGED;
    }
    return policy->block_dns_leak ? PMX_LOOKUPS_STOPPED : PMX_LOOKUPS_OPEN;
}

static bool fw_engaged(const pmx_lockdown *ld) {
    return ld->fw != NULL && ld->fw->is_engaged(ld->fw);
}

pmx_lookup_effect pmx_lockdown_lookups_now(const pmx_lockdown *ld) {
    return ld == NULL || !fw_engaged(ld) ? PMX_LOOKUPS_UNCHANGED
                                         : pmx_lockdown_lookup_effect(&ld->engaged);
}

static bool policy_equal(const pmx_lockdown_policy *a,
                         const pmx_lockdown_policy *b) {
    return a->mode == b->mode &&
           a->block_until_verified == b->block_until_verified &&
           a->block_dns_leak == b->block_dns_leak &&
           a->block_ipv6 == b->block_ipv6 &&
           a->health_interval_ms == b->health_interval_ms &&
           a->failures_before_trip == b->failures_before_trip &&
           a->successes_before_restore == b->successes_before_restore;
}

/* Should the firewall be in force right now? */
static bool wants_block(const pmx_lockdown *ld) {
    return ld->armed && mode_blocks(ld->policy.mode) &&
           (ld->policy.block_until_verified || ld->verdict_seen);
}

/* The state is computed from what is true now, never carried along, so it cannot
 * go stale: a blocking state requires the firewall to say it is engaged. */
static pmx_lockdown_state derive_state(const pmx_lockdown *ld) {
    if (!wants_block(ld) && fw_engaged(ld)) {
        return PMX_LD_TRIPPED_BLOCKING; /* told to let go, and has not yet */
    }
    if (!ld->armed || ld->policy.mode == PMX_LOCKDOWN_OFF) {
        return PMX_LD_INACTIVE;
    }
    if (ld->policy.mode == PMX_LOCKDOWN_FAIL_OPEN) {
        return ld->health == HEALTH_DOWN ? PMX_LD_FAILED_OPEN : PMX_LD_WATCHING;
    }
    if (!wants_block(ld)) {
        return PMX_LD_WATCHING;
    }
    if (!fw_engaged(ld)) {
        return PMX_LD_FAILED_OPEN;
    }
    if (ld->health == HEALTH_UP) {
        return PMX_LD_ARMED_HEALTHY;
    }
    if (ld->policy.mode == PMX_LOCKDOWN_FAIL_BACKUP &&
        ld->health == HEALTH_DOWN && ld->backup_available) {
        return PMX_LD_FAILING_OVER;
    }
    return PMX_LD_TRIPPED_BLOCKING;
}

static void update_state(pmx_lockdown *ld) {
    const pmx_lockdown_state next = derive_state(ld);
    if (next != ld->state) {
        PMX_LOGW("[lockdown] %s -> %s", pmx_lockdown_state_str(ld->state),
                 pmx_lockdown_state_str(next));
        ld->state = next;
    }
}

static void forget_health(pmx_lockdown *ld) {
    ld->health = HEALTH_UNKNOWN;
    ld->fails = 0;
    ld->succ = 0;
}

/* Tell the rest of the program which addresses of a proxy name are open. */
static void publish_pins(pmx_lockdown *ld) {
    pmx_hostpin *pins = NULL;
    size_t n = 0;
    pmx_addr a;
    if (ld->name_count > 0) {
        pins = (pmx_hostpin *)calloc(ld->name_count, sizeof(*pins));
        if (pins == NULL) {
            return; /* names are then looked up as usual */
        }
    }
    for (size_t i = 0; i < ld->name_count; i++) {
        if (pmx_addr_parse(ld->names[i].host, &a)) {
            continue;
        }
        pmx_hostpin *pin = &pins[n++];
        pmx_ip_text ips[PMX_HOST_ADDRS];
        const size_t k = pmx_hostwatch_get(ld->watch, ld->names[i].host, ips,
                                           PMX_HOST_ADDRS, NULL);
        pmx_strlcpy(pin->name, ld->names[i].host, sizeof(pin->name));
        for (size_t j = 0; j < k; j++) {
            if (pmx_addr_parse(ips[j], &a) &&
                (!a.v6 || !ld->policy.block_ipv6 || pmx_addr_is_loopback(&a))) {
                memcpy(pin->ip[pin->count++], ips[j], sizeof(ips[j]));
            }
        }
    }
    if (n == 0) {
        free(pins);
        pins = NULL;
    }
    pmx_hostpin_replace(pins, n);
    ld->pinned = n > 0;
}

static void release_firewall(pmx_lockdown *ld) {
    /* Also when it says it is not engaged: a firewall that lost some of its filters
     * may still hold the others. */
    if (ld->fw_used) {
        ld->fw->disengage(ld->fw);
        ld->fw_used = false;
    }
    if (ld->pinned) {
        pmx_hostpin_replace(NULL, 0);
        ld->pinned = false;
    }
}

/* The firewall has answered our last engage(). */
static void take_answer(pmx_lockdown *ld, pmx_status st) {
    const pmx_status prev = ld->last_error;
    const uint64_t now = pmx_now_ms();
    ld->waiting = false;
    ld->last_error = st;
    /* Only a failure waits; a new address must open at once. */
    ld->next_try_ms = st == PMX_OK ? 0 : now + RETRY_INTERVAL_MS;
    if (st == PMX_OK) {
        ld->engaged = ld->asked;
        ld->next_check_ms = now + CHECK_INTERVAL_MS;
        publish_pins(ld);
        return;
    }
    ld->dirty = true;
    if (st != prev) {
        PMX_LOGE("[lockdown] the firewall reported: %s. %s", pmx_status_str(st),
                 fw_engaged(ld) ? "The previous allowlist stays in force."
                                : "Traffic is NOT being blocked.");
    }
}

/* Bring the firewall in line with what is wanted. Never waits longer than
 * wait_ms, and only arm() and disarm() wait at all. */
static void reconcile(pmx_lockdown *ld, bool now_please, int wait_ms) {
    pmx_status st = PMX_OK;
    if (!wants_block(ld)) {
        release_firewall(ld);
        if (wait_ms > 0 && ld->fw != NULL && ld->fw->busy != NULL) {
            ld->fw->busy(ld->fw, wait_ms, NULL);
        }
        ld->waiting = false;
        ld->last_error = PMX_OK;
        update_state(ld);
        return;
    }
    if (now_please || (!ld->waiting && pmx_now_ms() >= ld->next_try_ms)) {
        if (ld->fw == NULL) {
            take_answer(ld, PMX_ERR_FIREWALL);
        } else if (ld->dirty || (!ld->waiting && !fw_engaged(ld))) {
            ld->fw_used = true;
            ld->dirty = false;
            ld->asked = ld->policy;
            st = ld->fw->engage(ld->fw, ld->addrs, ld->addr_count, &ld->policy);
            ld->waiting = st == PMX_OK && ld->fw->busy != NULL;
            if (!ld->waiting) {
                take_answer(ld, st);
            }
        }
    }
    if (ld->waiting && !ld->fw->busy(ld->fw, wait_ms, &st)) {
        take_answer(ld, st);
    }
    update_state(ld);
}

/* Turn the configured names into the address list the firewall gets. Marks the
 * controller dirty only when the result differs. */
static pmx_status rebuild_addresses(pmx_lockdown *ld) {
    size_t cap = ld->name_count * PMX_HOST_ADDRS;
    pmx_fw_endpoint *list = NULL;
    if (cap > 0) {
        list = (pmx_fw_endpoint *)calloc(cap, sizeof(*list));
        if (list == NULL) {
            return PMX_ERR_NO_MEMORY;
        }
    }
    size_t n = 0;
    size_t unresolved = 0;
    for (size_t i = 0; i < ld->name_count; i++) {
        const pmx_fw_endpoint *e = &ld->names[i];
        pmx_addr numeric;
        if (pmx_addr_parse(e->host, &numeric)) {
            list[n++] = *e;
            continue;
        }
        pmx_ip_text ips[PMX_HOST_ADDRS];
        const size_t k = pmx_hostwatch_get(ld->watch, e->host, ips,
                                           PMX_HOST_ADDRS, NULL);
        if (k == 0) {
            unresolved++;
        }
        for (size_t j = 0; j < k; j++) {
            pmx_strlcpy(list[n].host, ips[j], sizeof(list[n].host));
            list[n].port = e->port;
            n++;
        }
    }
    ld->unresolved = unresolved;
    if (n == ld->addr_count &&
        (n == 0 || memcmp(list, ld->addrs, n * sizeof(*list)) == 0)) {
        free(list);
        return PMX_OK;
    }
    free(ld->addrs);
    ld->addrs = list;
    ld->addr_count = n;
    ld->dirty = true;
    return PMX_OK;
}

/* Look names up only while the answer matters: with the switch off, asking the DNS
 * server about the user's proxies every half minute serves nobody. */
static pmx_status sync_watch(pmx_lockdown *ld) {
    const bool wanted = ld->armed && mode_blocks(ld->policy.mode);
    const char **names = NULL;
    size_t n = 0;
    if (wanted && ld->name_count > 0) {
        names = (const char **)calloc(ld->name_count, sizeof(*names));
        if (names == NULL) {
            return PMX_ERR_NO_MEMORY;
        }
        for (size_t i = 0; i < ld->name_count; i++) {
            pmx_addr numeric;
            if (!pmx_addr_parse(ld->names[i].host, &numeric)) {
                names[n++] = ld->names[i].host;
            }
        }
    }
    pmx_status st = pmx_hostwatch_set(ld->watch, names, n);
    free((void *)names);
    return st == PMX_OK ? rebuild_addresses(ld) : st;
}

pmx_lockdown *pmx_lockdown_create(const pmx_lockdown_policy *policy,
                                  pmx_firewall *fw) {
    pmx_lockdown *ld = (pmx_lockdown *)calloc(1, sizeof(*ld));
    if (ld == NULL) {
        return NULL;
    }
    pmx_lockdown_policy_defaults(&ld->policy);
    if (policy != NULL) {
        ld->policy = sanitize_policy(policy);
    }
    ld->fw = fw;
    ld->watch = pmx_hostwatch_create(NULL);
    if (ld->watch == NULL) {
        free(ld);
        return NULL;
    }
    pmx_hostwatch_use_own_queries(ld->watch, ld->policy.block_dns_leak);
    return ld;
}

void pmx_lockdown_destroy(pmx_lockdown *ld) {
    if (ld == NULL) {
        return;
    }
    if (ld->armed) {
        release_firewall(ld);
    }
    pmx_hostwatch_destroy(ld->watch);
    free(ld->names);
    free(ld->addrs);
    free(ld);
}

pmx_status pmx_lockdown_set_resolver(pmx_lockdown *ld,
                                     const pmx_hostwatch_config *cfg) {
    if (ld == NULL || ld->armed) {
        return PMX_ERR_STATE;
    }
    pmx_hostwatch *w = pmx_hostwatch_create(cfg);
    if (w == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    pmx_hostwatch_destroy(ld->watch);
    ld->watch = w;
    ld->watch_gen = pmx_hostwatch_generation(w);
    return PMX_OK;
}

void pmx_lockdown_set_backup_available(pmx_lockdown *ld, bool available) {
    if (ld != NULL) {
        ld->backup_available = available;
        update_state(ld);
    }
}

bool pmx_lockdown_backup_available(const pmx_lockdown *ld) {
    return ld != NULL && ld->backup_available;
}

void pmx_lockdown_set_policy(pmx_lockdown *ld, const pmx_lockdown_policy *policy) {
    if (ld == NULL || policy == NULL) {
        return;
    }
    const pmx_lockdown_policy next = sanitize_policy(policy);
    if (policy_equal(&next, &ld->policy)) {
        return;
    }
    const pmx_lockdown_mode prev = ld->policy.mode;
    if (next.block_dns_leak != ld->policy.block_dns_leak ||
        next.block_ipv6 != ld->policy.block_ipv6) {
        ld->dirty = true;
    }
    ld->policy = next;
    pmx_hostwatch_use_own_queries(ld->watch, next.block_dns_leak);
    if (!ld->armed) {
        return;
    }
    if (next.mode != prev && sync_watch(ld) != PMX_OK) {
        PMX_LOGE("[lockdown] out of memory; proxies given by name stay blocked.");
    }
    if (prev == PMX_LOCKDOWN_OFF) {
        /* Nothing was probed while it was off, so the old verdict is void. */
        ld->verdict_seen = false;
        forget_health(ld);
    }
    if (next.mode != prev) {
        PMX_LOGI("[lockdown] mode is now %s", pmx_lockdown_mode_str(next.mode));
    }
    reconcile(ld, true, 0);
}

pmx_status pmx_lockdown_set_allowlist(pmx_lockdown *ld, const pmx_fw_endpoint *eps,
                                      size_t count) {
    if (ld == NULL || (eps == NULL && count > 0)) {
        return PMX_ERR_INVALID_ARG;
    }
    const size_t use = count < PMX_MAX_ALLOWLIST ? count : PMX_MAX_ALLOWLIST;
    pmx_fw_endpoint *copy = NULL;
    if (use > 0) {
        copy = (pmx_fw_endpoint *)calloc(use, sizeof(*copy));
        if (copy == NULL) {
            return PMX_ERR_NO_MEMORY; /* the old allowlist stays in force */
        }
    }
    for (size_t i = 0; i < use; i++) {
        /* Field by field: rebuild_addresses compares whole entries. */
        pmx_strlcpy(copy[i].host, eps[i].host, sizeof(copy[i].host));
        copy[i].port = eps[i].port;
    }
    free(ld->names);
    ld->names = copy;
    ld->name_count = use;
    ld->dropped = count - use;
    if (ld->dropped > 0) {
        PMX_LOGE("[lockdown] %zu proxies and VPN endpoints are enabled, but only "
                 "%d can stay reachable. The last %zu are blocked.",
                 count, PMX_MAX_ALLOWLIST, ld->dropped);
    }
    pmx_status st = sync_watch(ld);
    if (st != PMX_OK) {
        return st;
    }
    if (ld->armed) {
        reconcile(ld, ld->dirty, 0);
    }
    return ld->dropped > 0 ? PMX_ERR_UNSUPPORTED : PMX_OK;
}

size_t pmx_lockdown_allowlist_dropped(const pmx_lockdown *ld) {
    return ld ? ld->dropped : 0;
}

size_t pmx_lockdown_unresolved(const pmx_lockdown *ld) {
    return ld ? ld->unresolved : 0;
}

pmx_status pmx_lockdown_arm(pmx_lockdown *ld) {
    if (ld == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (!ld->armed) {
        ld->armed = true;
        ld->verdict_seen = false;
        ld->dirty = true;
        forget_health(ld);
        if (sync_watch(ld) != PMX_OK) {
            PMX_LOGE("[lockdown] out of memory; proxies given by name stay "
                     "blocked.");
        }
    }
    reconcile(ld, true, SETTLE_MS);
    PMX_LOGI("[lockdown] %s: %s", pmx_lockdown_mode_str(ld->policy.mode),
             pmx_lockdown_state_str(ld->state));
    return ld->waiting && !fw_engaged(ld) ? PMX_ERR_TIMEOUT : ld->last_error;
}

pmx_status pmx_lockdown_disarm(pmx_lockdown *ld) {
    if (ld == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    ld->armed = false;
    sync_watch(ld);
    reconcile(ld, true, SETTLE_MS);
    return PMX_OK;
}

void pmx_lockdown_poll(pmx_lockdown *ld) {
    if (ld == NULL) {
        return;
    }
    const unsigned gen = pmx_hostwatch_generation(ld->watch);
    if (gen != ld->watch_gen && rebuild_addresses(ld) == PMX_OK) {
        ld->watch_gen = gen;
    }
    if (!ld->armed) {
        update_state(ld); /* a slow firewall may let go only now */
        return;
    }
    bool urgent = false;
    const uint64_t now = pmx_now_ms();
    if (fw_engaged(ld) && ld->fw->check != NULL && now >= ld->next_check_ms) {
        ld->next_check_ms = now + CHECK_INTERVAL_MS;
        const pmx_fw_check found = ld->fw->check(ld->fw);
        ld->unsure = found == PMX_FW_UNSURE;
        /* While a change is on its way there is nothing to ask for. */
        switch (ld->waiting ? PMX_FW_IN_FORCE : found) {
        case PMX_FW_IN_FORCE:
        case PMX_FW_UNSURE:
            break;
        case PMX_FW_STALE:
            PMX_LOGI("[lockdown] the network changed, updating the filters.");
            pmx_hostwatch_refresh(ld->watch);
            ld->dirty = true;
            urgent = true;
            break;
        case PMX_FW_LOST:
            PMX_LOGE("[lockdown] the firewall filters are gone, installing them "
                     "again.");
            urgent = true;
            break;
        }
    }
    reconcile(ld, urgent, 0);
}

void pmx_lockdown_reset_health(pmx_lockdown *ld) {
    if (ld != NULL) {
        forget_health(ld);
        update_state(ld);
    }
}

pmx_status pmx_lockdown_on_health(pmx_lockdown *ld, bool healthy, bool *changed) {
    if (changed != NULL) {
        *changed = false;
    }
    if (ld == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (!ld->armed || ld->policy.mode == PMX_LOCKDOWN_OFF) {
        return PMX_OK;
    }
    const pmx_lockdown_state prev = ld->state;
    if (healthy) {
        ld->succ++;
        ld->fails = 0;
        if (ld->succ >= ld->policy.successes_before_restore) {
            ld->health = HEALTH_UP;
        }
    } else {
        ld->fails++;
        ld->succ = 0;
        if (ld->fails >= ld->policy.failures_before_trip) {
            ld->health = HEALTH_DOWN;
        }
    }
    if (ld->health != HEALTH_UNKNOWN && !ld->verdict_seen) {
        ld->verdict_seen = true;
        reconcile(ld, true, 0);
    } else {
        reconcile(ld, false, 0);
    }
    if (changed != NULL) {
        *changed = ld->state != prev;
    }
    return PMX_OK;
}

pmx_lockdown_state pmx_lockdown_get_state(const pmx_lockdown *ld) {
    return ld ? ld->state : PMX_LD_INACTIVE;
}

bool pmx_lockdown_unchecked(const pmx_lockdown *ld) {
    return ld != NULL && ld->unsure && fw_engaged(ld);
}

pmx_status pmx_lockdown_last_error(const pmx_lockdown *ld) {
    return ld ? ld->last_error : PMX_OK;
}

bool pmx_lockdown_permits(const pmx_lockdown *ld, const char *ip, pmx_port port,
                          bool udp, bool own_process) {
    /* fw is set at creation and does its own locking. */
    return ld == NULL || ld->fw == NULL || ld->fw->permits == NULL ||
           ld->fw->permits(ld->fw, ip, port, udp, own_process);
}

size_t pmx_lockdown_endpoint_count(const pmx_lockdown *ld) {
    return ld ? ld->name_count + ld->dropped : 0;
}

const char *pmx_lockdown_firewall_name(const pmx_lockdown *ld) {
    if (ld == NULL || ld->fw == NULL || ld->fw->name == NULL) {
        return "none";
    }
    return ld->fw->name;
}
int pmx_lockdown_consecutive_failures(const pmx_lockdown *ld) {
    return ld ? ld->fails : 0;
}
int pmx_lockdown_consecutive_successes(const pmx_lockdown *ld) {
    return ld ? ld->succ : 0;
}

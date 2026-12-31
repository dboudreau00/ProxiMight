/*
 * pmx_hostwatch.h: keeps a set of host names resolved on its own thread.
 *
 * The kill switch permits addresses, but proxies are often configured by name.
 * Looking a name up can take seconds, so it never happens on the caller's
 * thread: the caller sets the names, carries on, and picks the addresses up
 * when pmx_hostwatch_generation() changes. Names are looked up again on a timer
 * so a proxy that moves stays reachable. A failed lookup keeps the addresses
 * already known.
 */
#ifndef PROXIMIGHT_PMX_HOSTWATCH_H
#define PROXIMIGHT_PMX_HOSTWATCH_H

#include "proximight/pmx_error.h"

PMX_BEGIN_DECLS

#define PMX_HOST_ADDRS 16 /* addresses kept per name */

typedef char pmx_ip_text[PMX_MAX_IP];

/* Resolve one name to numeric addresses. Runs on the watch thread and may
 * block, but should return soon after cancelled(cancel_ctx) turns true. */
typedef pmx_status (*pmx_resolve_fn)(void *user, const char *host,
                                     bool (*cancelled)(void *), void *cancel_ctx,
                                     pmx_ip_text *out, size_t max,
                                     size_t *count);

typedef struct pmx_hostwatch_config {
    pmx_resolve_fn resolve; /* NULL = the system resolver                    */
    void *user;
    int refresh_ms; /* look a resolved name up again after this long (30 s)  */
    int retry_ms;   /* a name that failed, first retry; doubles (1 s)        */
    int keep_ms;    /* forget an address not seen in answers for this long,
                       so a rotating DNS pool stays reachable (10 min)       */
} pmx_hostwatch_config;

typedef struct pmx_hostwatch pmx_hostwatch;

/* cfg may be NULL; zero fields take the defaults above. */
pmx_hostwatch *pmx_hostwatch_create(const pmx_hostwatch_config *cfg);
void pmx_hostwatch_destroy(pmx_hostwatch *w);

/* Replace the watched names. Names already known keep their addresses. Never
 * blocks on a lookup. */
pmx_status pmx_hostwatch_set(pmx_hostwatch *w, const char *const *names,
                             size_t count);

/* Look everything up again now (the network changed). */
void pmx_hostwatch_refresh(pmx_hostwatch *w);

/* Changes whenever the known addresses of any name change. */
unsigned pmx_hostwatch_generation(pmx_hostwatch *w);

/* Known addresses of a name, most recent answer first. *tried (optional) says
 * whether a lookup has finished yet, successful or not. */
size_t pmx_hostwatch_get(pmx_hostwatch *w, const char *name, pmx_ip_text *out,
                         size_t max, bool *tried);

/* The system resolver used by default. With `own_queries` ProxiMight asks the
 * configured DNS servers itself instead of going through the Windows DNS
 * service, which the kill switch may be keeping quiet. */
void pmx_hostwatch_use_own_queries(pmx_hostwatch *w, bool own_queries);

/* ---- pinned names ------------------------------------------------------ */
/*
 * While the kill switch is on, a proxy must be dialled at an address the
 * firewall permits, not at whatever the next DNS answer says. The lockdown
 * publishes the addresses it opened here and pmx_net consults them first.
 */
typedef struct pmx_hostpin {
    char name[PMX_MAX_HOST];
    pmx_ip_text ip[PMX_HOST_ADDRS];
    size_t count;
} pmx_hostpin;

/* Swap in a new set in one step. Takes ownership of `pins`, which must come from
 * malloc or be NULL (nothing pinned). */
void pmx_hostpin_replace(pmx_hostpin *pins, size_t count);

/* False when the name is not pinned: resolve it normally. True with *count == 0
 * means it is known to have no reachable address right now. */
bool pmx_hostpin_get(const char *name, pmx_ip_text *out, size_t max,
                     size_t *count);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_HOSTWATCH_H */

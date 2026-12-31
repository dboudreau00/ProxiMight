/*
 * pmx_dnsmap.h: remembers which host names an address was looked up under.
 *
 * A redirection backend sees numeric destinations only; the application resolved
 * the name before connecting. The backend feeds DNS answers it observes into this
 * map and asks it for the name when a connection to that address appears, which
 * is what lets a rule on "*.example.com" match real traffic.
 *
 * The packet parser takes untrusted network input and must reject anything
 * malformed. All functions are thread-safe.
 *
 * What the map cannot know: whether a response was asked for. It sees messages,
 * not flows, so the caller should only feed payloads that arrive from port 53 of
 * a server this machine talks to. Names resolved over TCP, DoH or DoT, or before
 * the backend started, are never seen; such a flow keeps its numeric address.
 */
#ifndef PROXIMIGHT_PMX_DNSMAP_H
#define PROXIMIGHT_PMX_DNSMAP_H

#include "proximight/pmx_types.h"

PMX_BEGIN_DECLS

typedef struct pmx_dnsmap pmx_dnsmap;

pmx_dnsmap *pmx_dnsmap_create(size_t capacity); /* 0 picks a default */
void pmx_dnsmap_destroy(pmx_dnsmap *m);

/* Parse one DNS message (the UDP payload) and remember its A and AAAA answers
 * under the name that was asked for, following CNAMEs. Returns the number of
 * addresses stored: 0 for a query, an error, a truncated or malformed message,
 * and for answers that point at loopback or at no address. */
size_t pmx_dnsmap_feed(pmx_dnsmap *m, const void *msg, size_t len,
                       uint64_t now_ms);

/* The names of a numeric address, in lower case, the one looked up last first.
 * Returns how many, 0 when unknown. Any spelling of the address works, IPv4-mapped
 * IPv6 included.
 *
 * One address can serve many sites, and which of them a connection is for does not
 * show. So the caller gets every name that a program may still be holding:
 *  - The last one for at least an hour after its last use, whatever its TTL.
 *    Programs keep connecting to an address long after the TTL ran out.
 *  - Each other one for its TTL, but at least 1 and at most 10 minutes after it was
 *    looked up. Windows and the browsers answer from their own cache for that long,
 *    unseen. Any longer, and a name nobody uses any more would go on deciding about
 *    its neighbours on the same address.
 * At most PMX_MAX_NAMES. When there are more, a name makes room for one from the
 * same domain first, so that a page cannot push others out with names of its own. */
size_t pmx_dnsmap_names(pmx_dnsmap *m, const char *ip, uint64_t now_ms,
                        pmx_name_list *out);

/* Just the first of them. False when unknown. */
bool pmx_dnsmap_lookup(pmx_dnsmap *m, const char *ip, uint64_t now_ms,
                       char *out, size_t out_size);

void pmx_dnsmap_clear(pmx_dnsmap *m);
size_t pmx_dnsmap_count(pmx_dnsmap *m);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_DNSMAP_H */

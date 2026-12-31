/*
 * pmx_relay.h — the local SOCKSifier that carries redirected connections.
 *
 * This is the second half of real redirection. The flow is:
 *
 *   1. The redirect layer (WinDivert, pf, ...) sees an outbound SYN it has
 *      decided to proxy. It records where the connection was *really* headed
 *      and which proxy to use, keyed by the connection's source port:
 *          pmx_relay_register(relay, src_port, "example.com", 443, &proxy);
 *   2. It then NATs the packet so the connection lands on the relay's loopback
 *      listener instead of the real destination.
 *   3. The relay accepts, looks up the entry by the peer's source port,
 *      opens the proxy path to the original destination (pmx_proxy_dial) and
 *      moves bytes both ways until both sides have finished sending. A side that
 *      finishes first still receives the rest of the answer.
 *
 * The application never knows: it thinks it opened a normal socket to the
 * destination. When the path fails, or breaks later, its connection is reset, so
 * it sees an error rather than an empty or shortened answer. (When it breaks later
 * the reset waits a little, so that the application can read what did arrive.) A connection that
 * was not registered is reset at once. Registrations expire so a dropped SYN
 * can't leak an entry.
 *
 * Capacity: 2048 connections and 8192 registrations at a time. Beyond that new
 * ones are refused and existing ones are left alone. Up to 256 paths are opened at
 * once; a proxy that does not answer cannot take the share of the others.
 *
 * The relay itself is portable C and independently testable — you can drive it
 * without any driver by registering an entry and connecting from that source
 * port yourself (see tests/test_relay.c).
 */
#ifndef PROXIMIGHT_PMX_RELAY_H
#define PROXIMIGHT_PMX_RELAY_H

#include "proximight/pmx_proxy.h"

PMX_BEGIN_DECLS

typedef struct pmx_relay pmx_relay;

/* Start a relay on 127.0.0.1. `port` 0 picks an ephemeral port. */
pmx_status pmx_relay_start(pmx_relay **out, pmx_port port);

/* As above on a chosen local address ("127.0.0.1", "0.0.0.0", "::"). Source
 * ports are only unique per address family, so a backend that redirects IPv4 and
 * IPv6 runs one relay for each ("::" takes IPv6 only, so both can use the same
 * port number). On an address other machines can reach, a registered source port
 * is the only thing that lets a connection in: the backend has to keep outside
 * traffic away from the port. */
pmx_status pmx_relay_start_on(pmx_relay **out, const char *bind_addr,
                              pmx_port port);

/* Stop accepting, reset what is in flight, and free. Returns promptly: every
 * callback has been made by then. */
void pmx_relay_stop(pmx_relay *r);

/* The port the relay is listening on (redirect targets point here). */
pmx_port pmx_relay_port(const pmx_relay *r);

/* Record the real destination and the proxy chain for a connection that will
 * arrive from `src_port`. Re-registering the same source port replaces the
 * entry.
 *
 * `chain` is traversed in order: the relay connects to chain[0], then asks each
 * hop to reach the next one, and finally asks the last hop for the real
 * destination. `chain_len` of 1 is the ordinary single-proxy case.
 *
 * `dst_host` is passed to the last hop as given. For an intercepted connection it
 * must be the address the program connected to and not a name learned from DNS
 * (pmx_flow_destination says why). Plain SOCKS4 only takes IPv4 addresses.
 *
 * Copies what it needs. PMX_ERR_STATE when the table is full: the flow must then
 * be refused. */
pmx_status pmx_relay_register(pmx_relay *r, pmx_port src_port,
                              const char *dst_host, pmx_port dst_port,
                              const pmx_proxy *chain, size_t chain_len);

/* Optional: invoked (on a relay thread) when a relayed connection ends, whether or
 * not it ever got through, with the source port it was registered under. The backend uses this to drop
 * the flow's NAT entry so the table isn't wedged by dead connections — which is
 * what lets pmx_nat_add fail closed on a full table instead of evicting (and
 * silently un-proxying) a live flow. Set it before traffic starts; the callback
 * must be cheap and must not call back into the relay. */
typedef void (*pmx_relay_close_cb)(void *user, pmx_port src_port);
void pmx_relay_set_close_cb(pmx_relay *r, pmx_relay_close_cb cb, void *user);

/* Optional: invoked exactly once per relayed connection, before the close
 * callback, when the proxy path is settled. PMX_OK after the last hop accepted the
 * destination. Otherwise the reason and the label of the hop at fault: the one
 * that could not be reached, failed verification, refused or broke off.
 * PMX_ERR_TARGET means the last hop works but could not reach the destination,
 * PMX_ERR_PROXY_FORBIDS that its rules do not allow it, and PMX_ERR_STATE that the
 * relay was full, stopping, or too busy to try in time; none of them says anything
 * bad about a proxy. Same rules as the close callback. */
typedef void (*pmx_relay_result_cb)(void *user, pmx_port src_port, pmx_status st,
                                    const char *hop_label);
void pmx_relay_set_result_cb(pmx_relay *r, pmx_relay_result_cb cb, void *user);

/* Connections currently being relayed. */
size_t pmx_relay_active(pmx_relay *r);

/* Counters since start: connections successfully proxied, and failures
 * (no registration, proxy unreachable, handshake rejected). */
void pmx_relay_stats(pmx_relay *r, uint64_t *out_ok, uint64_t *out_failed);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_RELAY_H */

/*
 * pmx_proxy.h: a proxy server entry, and getting from here to a target host:port
 * through one proxy or a chain of them.
 *
 * SOCKS4, SOCKS4a, SOCKS5 (with username/password), HTTP CONNECT, and HTTPS
 * proxies (HTTP CONNECT over TLS to the proxy, Windows only: see pmx_tls.h).
 */
#ifndef PROXIMIGHT_PMX_PROXY_H
#define PROXIMIGHT_PMX_PROXY_H

#include "proximight/pmx_stream.h"

PMX_BEGIN_DECLS

typedef enum pmx_proxy_type {
    PMX_PROXY_SOCKS5 = 0,
    PMX_PROXY_SOCKS4,
    PMX_PROXY_SOCKS4A,
    PMX_PROXY_HTTP,  /* HTTP CONNECT tunnel                 */
    PMX_PROXY_HTTPS, /* HTTP CONNECT over TLS to the proxy  */
    PMX_PROXY_TYPE__COUNT
} pmx_proxy_type;

typedef struct pmx_proxy {
    pmx_id id;
    char label[PMX_MAX_LABEL];
    pmx_proxy_type type;
    char host[PMX_MAX_HOST];
    pmx_port port;
    bool use_auth;
    char username[PMX_MAX_USER];
    char password[PMX_MAX_PASS]; /* never logged */
    bool enabled;
} pmx_proxy;

/* Initialize a proxy to sane defaults (SOCKS5, enabled, port 1080). */
void pmx_proxy_init(pmx_proxy *p);

const char *pmx_proxy_type_str(pmx_proxy_type t);       /* "SOCKS5", ...      */
const char *pmx_proxy_type_short(pmx_proxy_type t);     /* "socks5", ...      */
bool pmx_proxy_type_from_str(const char *s, pmx_proxy_type *out);
pmx_port pmx_proxy_type_default_port(pmx_proxy_type t);

/* Validate user-entered fields. Returns PMX_OK or a specific error; on error,
 * *why (optional) gets a short human message. */
pmx_status pmx_proxy_validate(const pmx_proxy *p, char *why, size_t why_size);

/*
 * Ask proxy `p`, connected as *s, for a tunnel to dst_host:dst_port. A host NAME
 * is passed on as a name and the proxy resolves it (plain SOCKS4 only takes IPv4
 * addresses). That is for the next hop of a chain and the checker's test site; a
 * program's connection is asked for by address, see pmx_flow_destination. The
 * deadline covers the whole exchange.
 *
 * On success *s is the tunnel: for an HTTPS proxy a new stream that owns the old
 * one. On failure the caller still closes *s. PMX_ERR_TARGET means the proxy did
 * its part and could not reach the destination, PMX_ERR_PROXY_FORBIDS that its rules
 * do not allow it.
 */
pmx_status pmx_proxy_handshake(pmx_stream **s, const pmx_proxy *p,
                               const char *dst_host, pmx_port dst_port,
                               const pmx_deadline *dl);

typedef struct pmx_dial_opts {
    int connect_ms; /* finding and connecting to the first hop */
    int hop_ms;     /* each hop's handshake                    */
    int total_ms;   /* everything together                     */
    const pmx_waker *cancel; /* optional */
} pmx_dial_opts;

/*
 * Open a tunnel to dst_host:dst_port through chain[0..len-1], in that order.
 * Blocking. On failure *failed_hop (optional) is the hop at fault: the one that
 * refused, broke off or failed verification, or the one its predecessor could not
 * reach.
 */
pmx_status pmx_proxy_dial(const pmx_proxy *chain, size_t len,
                          const char *dst_host, pmx_port dst_port,
                          const pmx_dial_opts *opts, pmx_stream **out,
                          size_t *failed_hop);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_PROXY_H */

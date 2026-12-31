/*
 * pmx_http_connect.h — HTTP CONNECT request builder + reply parser.
 *
 * Pure functions, unit-testable without I/O. Used by pmx_proxy_handshake() for
 * PMX_PROXY_HTTP and PMX_PROXY_HTTPS.
 */
#ifndef PROXIMIGHT_PMX_HTTP_CONNECT_H
#define PROXIMIGHT_PMX_HTTP_CONNECT_H

#include "proximight/pmx_error.h"

PMX_BEGIN_DECLS

#define PMX_HTTP_CONNECT_MAX 1280 /* fits the longest host and credentials */

/*
 * Build a "CONNECT host:port HTTP/1.1" request into `buf`. If user/pass are
 * non-empty, adds a Proxy-Authorization: Basic header. Writes a NUL-terminated
 * string and sets *out_len to its byte length (excluding the NUL). An IPv6
 * address gets its brackets; a host that could break the request is refused. The
 * result holds the credentials, so wipe it after use.
 */
pmx_status pmx_http_build_connect(char *buf, size_t cap, size_t *out_len,
                                  const char *host, pmx_port port,
                                  const char *user, const char *pass);

/*
 * Parse the status line of a CONNECT reply. `buf` holds `len` received bytes
 * (need at least the status line). *out_code gets the numeric HTTP status.
 * Returns PMX_OK on 2xx, PMX_ERR_PROXY_AUTH on 407, PMX_ERR_PROXY_FORBIDS on 403,
 * else PMX_ERR_PROXY_REFUSED: a web server that is no proxy gives such answers too.
 * Returns PMX_ERR_PARSE while more bytes are needed to tell, and
 * PMX_ERR_PROXY_HANDSHAKE as soon as it is clear this is not HTTP.
 */
pmx_status pmx_http_parse_connect_reply(const char *buf, size_t len,
                                        int *out_code);

/* Length of the header block at the start of `buf`, blank line included, or 0
 * when its end has not arrived yet. Whatever follows belongs to the tunnel. */
size_t pmx_http_head_end(const char *buf, size_t len);

/* Standard Base64 of `in` into `out` (NUL-terminated). Exposed for auth headers
 * and unit tests. */
pmx_status pmx_base64_encode(const uint8_t *in, size_t in_len, char *out,
                             size_t out_cap, size_t *out_len);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_HTTP_CONNECT_H */

/*
 * pmx_tls.h: a TLS client on top of any stream, for HTTPS proxies.
 *
 * Windows only (Schannel), TLS 1.2 and 1.3. The server is always verified: a
 * chain to a root this machine trusts, the validity dates, the name or address
 * the user entered, and known revocations. There is no way to turn that off.
 */
#ifndef PROXIMIGHT_PMX_TLS_H
#define PROXIMIGHT_PMX_TLS_H

#include "proximight/pmx_stream.h"

PMX_BEGIN_DECLS

/* False when this build cannot speak TLS; pmx_tls_connect then returns
 * PMX_ERR_UNSUPPORTED. */
bool pmx_tls_available(void);

/* Complete the handshake with `host` and verify it, before anything of the
 * caller's is sent. On success *s is the encrypted stream, which owns the one it
 * replaced. On failure (PMX_ERR_TLS, PMX_ERR_CERT_*, timeout, ...) *s is
 * unchanged, still the caller's, and fit only to be closed. */
pmx_status pmx_tls_connect(pmx_stream **s, const char *host, const pmx_deadline *dl);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_TLS_H */

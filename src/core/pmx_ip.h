/*
 * pmx_ip.h: PRIVATE. One notion of "the same address" for the whole core.
 *
 * Addresses reach us as text in several spellings: "::1" and "0:0:0:0:0:0:0:1",
 * "1.2.3.4" and "::ffff:1.2.3.4", with brackets or a zone. Comparing the text
 * would call those different.
 */
#ifndef PMX_INTERNAL_IP_H
#define PMX_INTERNAL_IP_H

#include "proximight/pmx_types.h"

/* Parse a numeric address into 16 bytes; IPv4 becomes ::ffff:a.b.c.d. False for
 * anything else, names included. Never touches the network. */
bool pmx_ip_mapped(const char *text, unsigned char out[16]);

/* Rewrite a numeric address in its usual spelling ("1.2.3.4", "2001:db8::1").
 * False, with an empty `out`, when `text` is not an address or does not fit. */
bool pmx_ip_canonical(const char *text, char *out, size_t out_size);

#endif /* PMX_INTERNAL_IP_H */

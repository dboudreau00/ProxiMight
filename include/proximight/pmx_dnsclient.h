/*
 * pmx_dnsclient.h: a small DNS client that asks the system's DNS servers from
 * ProxiMight's own process.
 *
 * Normally Windows looks names up in a shared service, so the kill switch cannot
 * tell our lookup from anybody else's. With "block DNS" on, that service is cut
 * off and this is how a proxy given by name is still found.
 *
 * Plain DNS over UDP, A and AAAA only. Answers are untrusted input: the parser
 * rejects anything malformed.
 */
#ifndef PROXIMIGHT_PMX_DNSCLIENT_H
#define PROXIMIGHT_PMX_DNSCLIENT_H

#include "proximight/pmx_hostwatch.h"

PMX_BEGIN_DECLS

#define PMX_DNS_A 1
#define PMX_DNS_AAAA 28

/* Write one query. Returns its length, 0 when the name cannot be a DNS name. */
size_t pmx_dns_build_query(uint16_t id, const char *name, uint16_t qtype,
                           uint8_t *out, size_t cap);

/* Collect the addresses in the answer to that query, skipping duplicates.
 * PMX_ERR_PARSE: malformed, or not the answer to this question.
 * PMX_ERR_DNS: a valid answer without addresses. */
pmx_status pmx_dns_parse_answer(const uint8_t *msg, size_t len, uint16_t id,
                                const char *name, uint16_t qtype,
                                pmx_ip_text *out, size_t max, size_t *count);

/* Ask the DNS servers of the network adapters. Same contract as pmx_resolve_fn.
 * Windows only; elsewhere PMX_ERR_UNSUPPORTED. */
pmx_status pmx_dns_resolve_direct(const char *host, bool (*cancelled)(void *),
                                  void *cancel_ctx, pmx_ip_text *out, size_t max,
                                  size_t *count);

/* The source ports those questions come from: a block picked at random once per
 * run. Within it every question takes another one. The kill switch uses it to tell
 * ProxiMight's questions from what else the system sends to a DNS server. */
void pmx_dns_source_ports(uint16_t *from, uint16_t *to);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_DNSCLIENT_H */

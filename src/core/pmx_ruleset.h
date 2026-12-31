/*
 * pmx_ruleset.h: PRIVATE. The rules of a profile, prepared for quick answers.
 *
 * The interception thread asks once per new connection while it holds the snapshot,
 * and a profile can have thousands of patterns. Reading them again each time took
 * 1 to 2 ms. A set is built once per edit and is read-only afterwards.
 */
#ifndef PMX_INTERNAL_RULESET_H
#define PMX_INTERNAL_RULESET_H

#include "proximight/pmx_rule.h"

typedef struct pmx_ruleset pmx_ruleset;

/* NULL when out of memory. Keeps nothing of `rules`. */
pmx_ruleset *pmx_ruleset_build(const pmx_rule *rules, size_t count);
void pmx_ruleset_free(pmx_ruleset *set);

/* How much an action holds back. One this version does not know blocks. */
int pmx_strictness(pmx_action a);

/* first[i] is what pmx_profile_first_match() says when `q->host` is hosts[i]: the
 * index of the first enabled rule that matches, or -1. At most PMX_MAX_NAMES.
 *
 * With a program that is not known for sure (q->name_unsure, q->path_unsure) only
 * rules count that match whatever the program is. maybe[i] (optional) is then the
 * strictest of the rules before that one that might match, or -1. */
void pmx_ruleset_first_match(const pmx_ruleset *set, const pmx_conn_query *q,
                             const char *const *hosts, size_t host_count, int *first,
                             int *maybe);

#endif /* PMX_INTERNAL_RULESET_H */

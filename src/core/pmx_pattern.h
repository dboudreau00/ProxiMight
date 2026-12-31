/*
 * pmx_pattern.h: PRIVATE. How rule patterns are read, shared by the two matchers.
 *
 * pmx_rule.c matches one rule at a time and is written to be plainly right. It
 * serves the rule editor. pmx_ruleset.c prepares all rules of a profile once and is
 * written to be fast. It serves the interception thread. Both read a pattern with
 * the functions here, and test_ruleset compares their answers.
 */
#ifndef PMX_INTERNAL_PATTERN_H
#define PMX_INTERNAL_PATTERN_H

#include "proximight/pmx_rule.h"

/* One pattern of a ';'-separated list, without the blanks around it. */
typedef struct segment {
    const char *p, *end;
} segment;

bool pmx_next_segment(const char **list, segment *out);
bool pmx_is_path_sep(char c);
const char *pmx_base_name(const char *path);

/* Next character of UTF-8 text. A stray byte gives PMX_STRAY_BYTE + the byte. */
#define PMX_STRAY_BYTE 0x110000u
uint32_t pmx_next_char(const char **p, const char *end);
/* One case for each letter, in every script Windows folds. */
uint32_t pmx_fold_char(uint32_t c);

enum {
    MATCH_CI = 1,
    MATCH_PATH = 2, /* '/' and '\' are the same character */
    /* The text is itself a pattern, and the question is whether `pattern` accepts
     * everything it can stand for: '*' may only be taken by '*', and '?' by '?'
     * or '*'. A yes is a proof; a no is not. */
    MATCH_PATTERN = 4
};
bool pmx_match_range(const char *p, const char *pe, const char *t, const char *te,
                     unsigned flags);

typedef enum host_kind {
    HOST_ANY,     /* "*" or "*.*": every destination, also an unknown one */
    HOST_LITERAL, /* one address                                          */
    HOST_ADDRESS, /* a pattern that some numeric address is written like  */
    HOST_NAME     /* anything else                                        */
} host_kind;

#define PMX_NAME_BUF 1024 /* PMX_MAX_PATTERN bytes, xn-- encoded */

typedef struct host_pattern {
    host_kind kind;
    bool readable; /* HOST_NAME without an xn-- form: see pmx_readable_name */
    unsigned char ip[16];     /* HOST_LITERAL */
    char text[PMX_NAME_BUF];  /* HOST_ADDRESS, HOST_NAME */
} host_pattern;

void pmx_read_host_pattern(const segment *s, host_pattern *out);

/* A numeric address in every way a pattern may describe it. */
typedef struct host_address {
    unsigned char ip[16];
    size_t count;                /* texts in use */
    size_t plain;                /* of these, the ones for patterns without ':' */
    char text[4][PMX_MAX_IP];
} host_address;

bool pmx_view_address(host_address *a, const char *text);

/* The form of a host name that patterns are compared with: as DNS carries it, no
 * dot at the end. And the form for `readable` patterns. */
void pmx_plain_name(const char *host, char out[PMX_NAME_BUF]);
void pmx_readable_name(const char *plain, char out[PMX_NAME_BUF]);

/* What the port field of a rule comes to. One that cannot be read must not let
 * anything out by accident: it is every port for Block and Proxy, none for Direct. */
typedef enum port_kind { PORTS_ANY, PORTS_NONE, PORTS_LISTED } port_kind;
port_kind pmx_rule_ports(const pmx_rule *r);
/* For PORTS_LISTED: the next range, false at the end. */
bool pmx_next_port_range(const char **spec, long *lo, long *hi);

#endif /* PMX_INTERNAL_PATTERN_H */

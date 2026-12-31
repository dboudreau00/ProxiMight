/*
 * pmx_rule.h — proxification rules and their matching, à la Proxifier.
 *
 * The engine walks a profile's rules top to bottom; the first ENABLED rule
 * whose criteria all match decides the action. If none match, the profile's
 * default rule applies. Ordering is significant — the GUI lets you drag to
 * reorder.
 */
#ifndef PROXIMIGHT_PMX_RULE_H
#define PROXIMIGHT_PMX_RULE_H

#include "proximight/pmx_types.h"
#include "proximight/pmx_error.h"

PMX_BEGIN_DECLS

typedef enum pmx_action {
    PMX_ACTION_DIRECT = 0, /* connect straight out, no proxy   */
    PMX_ACTION_PROXY,      /* route via target proxy or chain  */
    PMX_ACTION_BLOCK,      /* refuse the connection            */
    PMX_ACTION__COUNT
} pmx_action;

typedef enum pmx_target_kind {
    PMX_TARGET_NONE = 0, /* for DIRECT / BLOCK               */
    PMX_TARGET_PROXY,    /* target_id refers to a pmx_proxy  */
    PMX_TARGET_CHAIN     /* target_id refers to a pmx_chain  */
} pmx_target_kind;

typedef struct pmx_rule {
    pmx_id id;
    char name[PMX_MAX_NAME];
    bool enabled;

    /* Match criteria. An empty pattern means "any" for that dimension.
     * Both patterns are ';'-separated lists of case-insensitive globs (* and ?)
     * in UTF-8, and ignore case in every script Windows does.
     *
     * app_pattern: a pattern with a path separator in it matches the full path
     * only ("C:\\Apps\\*", "*\\Steam\\*.exe"; either slash will do). Any other
     * matches the file name or the full path.
     * host_pattern: each pattern is about addresses or about names, never both.
     *   "*" and "*.*"            any destination
     *   "10.*", "1.2.3.4", "fd??:*"  digits, dots, wildcards, and hex digits next
     *                            to a colon: the numeric address of the flow, in
     *                            any spelling, and never its name. Otherwise
     *                            "10.evil.com" would pass for a LAN address.
     *   everything else          the host name, and never the address. Names
     *                            outside ASCII match the xn-- form DNS has.
     *   A dot at the end and full-width characters make no difference.
     * port_spec is like "80,443,8000-8080"; empty means any port. One that cannot
     * be read (see pmx_port_spec_validate) is any port for Block and Proxy and no
     * port for Direct, so that a typing error never lets traffic out. */
    char app_pattern[PMX_MAX_APP_PATTERN];
    char host_pattern[PMX_MAX_PATTERN];
    char port_spec[PMX_MAX_PORTSPEC];

    pmx_action action;
    pmx_target_kind target_kind;
    pmx_id target_id; /* proxy or chain id when action == PMX_ACTION_PROXY */
} pmx_rule;

/* A connection to be classified. */
typedef struct pmx_conn_query {
    const char *app_name; /* e.g. "chrome.exe"        (may be NULL) */
    const char *app_path; /* full path                (may be NULL) */
    const char *host;     /* target hostname or IP    (may be NULL) */
    pmx_port port;        /* target port                            */
    /* Numeric address behind `host` when `host` is a name (may be NULL). Host
     * patterns for addresses look here, or at `host` when that is an address. */
    const char *host_ip;
    /* All names that `host_ip` goes by, when there is more than one (may be NULL).
     * Only pmx_resolve_with_profile() uses this, in place of `host`: it decides for
     * each name and takes the strictest answer. */
    const pmx_name_list *names;
    /* The program is not known, or not all of it: app_name or app_path is missing or
     * not the whole truth. A rule for certain programs then MIGHT match. Only
     * pmx_resolve_with_profile() uses this: of all rules that might decide, up to the
     * first that matches for certain, it takes the strictest. */
    bool name_unsure, path_unsure;
} pmx_conn_query;

void pmx_rule_init(pmx_rule *r);

/* Create a draft rule from .exe paths without reading or launching them.
 *   pmx_rule_from_apps       the file name, in any folder
 *   pmx_rule_from_app_paths  exactly these files; the paths must be absolute
 * Nothing is ever shortened or left out: a batch with a wildcard, a semicolon or
 * more text than a rule can hold is refused whole, and `out` is unchanged. */
bool pmx_rule_from_apps(pmx_rule *out, int count, const char *const *paths);
bool pmx_rule_from_app_paths(pmx_rule *out, int count, const char *const *paths);
const char *pmx_action_str(pmx_action a); /* "Direct" / "Proxy" / "Block" */

/* True if every non-empty criterion in `r` matches `q`. Ignores r->enabled. */
bool pmx_rule_matches(const pmx_rule *r, const pmx_conn_query *q);

/* True when `outer` matches every connection `inner` could match, so that an
 * earlier `outer` leaves `inner` nothing. Ignores ->enabled. Only a yes is
 * certain: patterns that cover each other in ways this cannot prove give false,
 * and so does an `inner` that matches nothing at all. */
bool pmx_rule_covers(const pmx_rule *outer, const pmx_rule *inner);

/* ---- matching primitives (exposed for reuse + tests) ------------------- */

/* Glob match with '*' and '?'. If ci, comparison is case-insensitive. */
bool pmx_glob_match(const char *pattern, const char *text, bool ci);

/* Match `text` against a ';'-separated list of globs. Empty/NULL list => true
 * (i.e. "any"). */
bool pmx_glob_list_match(const char *list, const char *text, bool ci);

/* Match a port against a spec like "80,443,1000-2000". Empty/NULL => true, a spec
 * that cannot be read => false. What such a spec means in a rule is up to the rule. */
bool pmx_port_spec_match(const char *spec, pmx_port port);

/* Validate a port spec string. PMX_OK or PMX_ERR_PARSE. */
pmx_status pmx_port_spec_validate(const char *spec);

/* True if any segment of this ';'-separated host pattern is one for host NAMES
 * ("*.example.com", "localhost" yes; "10.*", "fe80::*", "*" no). It then never
 * matches a numeric address; see host_pattern above.
 *
 * Why this exists: a flow has a name only when the backend saw it being looked
 * up. With caps.host_names false that is never, and such a segment is dead. With
 * it true it still depends on ordinary DNS: a program that resolves names itself
 * (DNS over HTTPS) is seen by address only. Callers use this to say so instead of
 * leaving a rule that looks active and is not. */
bool pmx_host_pattern_needs_names(const char *pattern);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_RULE_H */

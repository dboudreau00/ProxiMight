#include "proximight/pmx_profile.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_protect.h"
#include "pmx_json.h"
#include "pmx_fs.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Grow a dynamic array by doubling. Used only in functions that return a
 * pointer (so a failed realloc can bail with NULL). */
#define PMX_GROW(arrptr, capptr, count, type)                                   \
    do {                                                                        \
        if ((count) >= *(capptr)) {                                             \
            size_t nc = (*(capptr) == 0) ? 8u : (*(capptr) * 2u);               \
            type *np = (type *)realloc(*(arrptr), nc * sizeof(type));           \
            if (np == NULL)                                                     \
                return NULL;                                                    \
            *(arrptr) = np;                                                     \
            *(capptr) = nc;                                                     \
        }                                                                       \
    } while (0)

/* Proxies carry passwords, so their array never goes through realloc: that would
 * leave the old block in the heap with the credentials still in it. */
static bool grow_proxies(pmx_profile *pf, size_t want) {
    if (want <= pf->proxy_cap) {
        return true;
    }
    size_t nc = pf->proxy_cap ? pf->proxy_cap : 8u;
    while (nc < want) {
        nc *= 2u;
    }
    pmx_proxy *np = (pmx_proxy *)calloc(nc, sizeof(*np));
    if (np == NULL) {
        return false;
    }
    if (pf->proxy_count > 0) {
        memcpy(np, pf->proxies, pf->proxy_count * sizeof(*np));
    }
    if (pf->proxies != NULL) {
        pmx_protect_wipe(pf->proxies, pf->proxy_cap * sizeof(*np));
        free(pf->proxies);
    }
    pf->proxies = np;
    pf->proxy_cap = nc;
    return true;
}

/* ---------------------------------------------------------------- lifecycle */

void pmx_profile_init(pmx_profile *pf) {
    if (pf == NULL) {
        return;
    }
    memset(pf, 0, sizeof(*pf));
    pf->next_id = 1;
    pmx_rule_init(&pf->default_rule);
    pmx_strlcpy(pf->default_rule.name, "Default", sizeof(pf->default_rule.name));
    pf->default_rule.action = PMX_ACTION_DIRECT;
    pf->default_rule.target_kind = PMX_TARGET_NONE;
    pmx_lockdown_policy_defaults(&pf->lockdown);
    pf->settings.dns_through_proxy = true;
    pf->settings.demo_traffic = true;
    pf->settings.demo_interval_ms = 1500;
    pmx_check_opts_defaults(&pf->settings.check);
    pmx_strlcpy(pf->label, "New profile", sizeof(pf->label));
}

void pmx_profile_clear(pmx_profile *pf) {
    if (pf == NULL) {
        return;
    }
    if (pf->proxies != NULL) {
        pmx_protect_wipe(pf->proxies, pf->proxy_cap * sizeof(*pf->proxies));
    }
    pf->proxy_count = 0;
    pf->rule_count = 0;
    pf->chain_count = 0;
    pf->vpn_count = 0;
}

void pmx_profile_free(pmx_profile *pf) {
    if (pf == NULL) {
        return;
    }
    if (pf->proxies != NULL) {
        pmx_protect_wipe(pf->proxies, pf->proxy_cap * sizeof(*pf->proxies));
    }
    free(pf->proxies);
    free(pf->rules);
    free(pf->chains);
    free(pf->vpns);
    memset(pf, 0, sizeof(*pf));
}

pmx_status pmx_profile_copy(pmx_profile *dst, const pmx_profile *src) {
    if (dst == NULL || src == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (dst == src) {
        return PMX_OK;
    }

    /* Reserve capacity for EVERY array before copying ANY of them.
     *
     * This is deliberately two passes. Growing-and-copying one array at a time
     * meant a realloc failure partway through left `dst` holding some arrays
     * from the new generation and some from the old. The engine publishes this
     * copy as the snapshot that backend threads resolve verdicts against, so a
     * half-updated copy would enforce a mixture of two profiles — e.g. a rule
     * the user just disabled still proxying, or pointing at a proxy that no
     * longer exists. Reserving first makes the operation all-or-nothing: on
     * failure `dst` is untouched and the previous consistent snapshot stands. */
#define PMX_RESERVE_ARRAY(field, count_field, cap_field, type)                  \
    do {                                                                        \
        if (src->count_field > dst->cap_field) {                                \
            size_t nc = dst->cap_field ? dst->cap_field : 8u;                   \
            while (nc < src->count_field) {                                     \
                nc *= 2u;                                                       \
            }                                                                   \
            type *np = (type *)realloc(dst->field, nc * sizeof(type));          \
            if (np == NULL) {                                                   \
                return PMX_ERR_NO_MEMORY;                                       \
            }                                                                   \
            dst->field = np;                                                    \
            dst->cap_field = nc;                                                \
        }                                                                       \
    } while (0)

#define PMX_ASSIGN_ARRAY(field, count_field, type)                              \
    do {                                                                        \
        if (src->count_field > 0) {                                             \
            memcpy(dst->field, src->field, src->count_field * sizeof(type));    \
        }                                                                       \
        dst->count_field = src->count_field;                                    \
    } while (0)

    PMX_RESERVE_ARRAY(rules, rule_count, rule_cap, pmx_rule);
    PMX_RESERVE_ARRAY(chains, chain_count, chain_cap, pmx_chain);
    PMX_RESERVE_ARRAY(vpns, vpn_count, vpn_cap, pmx_vpn);
    if (!grow_proxies(dst, src->proxy_count)) {
        return PMX_ERR_NO_MEMORY;
    }

    /* The arrays are reused, so a shorter copy would leave the old tail, with
     * its passwords, sitting past the end. */
    if (dst->proxy_count > src->proxy_count) {
        pmx_protect_wipe(&dst->proxies[src->proxy_count],
                         (dst->proxy_count - src->proxy_count) *
                             sizeof(*dst->proxies));
    }
    PMX_ASSIGN_ARRAY(proxies, proxy_count, pmx_proxy);
    PMX_ASSIGN_ARRAY(rules, rule_count, pmx_rule);
    PMX_ASSIGN_ARRAY(chains, chain_count, pmx_chain);
    PMX_ASSIGN_ARRAY(vpns, vpn_count, pmx_vpn);
#undef PMX_RESERVE_ARRAY
#undef PMX_ASSIGN_ARRAY

    pmx_strlcpy(dst->label, src->label, sizeof(dst->label));
    pmx_strlcpy(dst->path, src->path, sizeof(dst->path));
    dst->default_rule = src->default_rule;
    dst->lockdown = src->lockdown;
    dst->settings = src->settings;
    dst->next_id = src->next_id;
    return PMX_OK;
}

/* ------------------------------------------------------------------ equality */

/* Field by field on purpose. memcmp would also see struct padding and whatever
 * a text field held before its last edit, and report changes nobody made.
 * test_history flips every byte of every struct against this. */
#define SAME(f) (a->f == b->f)
#define SAME_STR(f) (strcmp(a->f, b->f) == 0)

static bool proxy_equal(const pmx_proxy *a, const pmx_proxy *b) {
    return SAME(id) && SAME_STR(label) && SAME(type) && SAME_STR(host) &&
           SAME(port) && SAME(use_auth) && SAME_STR(username) &&
           SAME_STR(password) && SAME(enabled);
}

static bool rule_equal(const pmx_rule *a, const pmx_rule *b) {
    return SAME(id) && SAME_STR(name) && SAME(enabled) &&
           SAME_STR(app_pattern) && SAME_STR(host_pattern) &&
           SAME_STR(port_spec) && SAME(action) && SAME(target_kind) &&
           SAME(target_id);
}

static bool chain_equal(const pmx_chain *a, const pmx_chain *b) {
    if (!(SAME(id) && SAME_STR(label) && SAME(mode) && SAME(hop_count) &&
          SAME(enabled))) {
        return false;
    }
    for (size_t i = 0; i < a->hop_count && i < PMX_MAX_CHAIN_HOPS; i++) {
        if (!SAME(hops[i])) {
            return false;
        }
    }
    return true;
}

static bool vpn_equal(const pmx_vpn *a, const pmx_vpn *b) {
    if (!(SAME(id) && SAME_STR(label) && SAME(kind) && SAME(enabled) &&
          SAME_STR(config_path) && SAME(endpoint_count) &&
          SAME(endpoints_truncated) && SAME_STR(dns) && SAME(mtu) &&
          SAME_STR(address) && SAME_STR(allowed_ips) &&
          SAME_STR(peer_public_key) && SAME(persistent_keepalive) &&
          SAME_STR(cipher) && SAME_STR(auth_digest) && SAME_STR(dev) &&
          SAME(has_private_key) && SAME(has_preshared_key) &&
          SAME(has_inline_secrets) && SAME(requires_user_pass) &&
          SAME(full_tunnel))) {
        return false;
    }
    for (size_t i = 0; i < a->endpoint_count && i < PMX_MAX_VPN_ENDPOINTS; i++) {
        if (!(SAME_STR(endpoints[i].host) && SAME(endpoints[i].port) &&
              SAME(endpoints[i].udp))) {
            return false;
        }
    }
    return true;
}

static bool lockdown_equal(const pmx_lockdown_policy *a,
                           const pmx_lockdown_policy *b) {
    return SAME(mode) && SAME(block_until_verified) && SAME(block_dns_leak) &&
           SAME(block_ipv6) && SAME(health_interval_ms) &&
           SAME(failures_before_trip) && SAME(successes_before_restore);
}

static bool settings_equal(const pmx_profile_settings *a,
                           const pmx_profile_settings *b) {
    return SAME(dns_through_proxy) && SAME(demo_traffic) &&
           SAME(demo_interval_ms) && SAME(autostart) &&
           SAME_STR(check.probe_host) && SAME(check.probe_port) &&
           SAME(check.timeout_ms) && SAME(check.measure_egress_ip) &&
           SAME_STR(check.egress_service) && SAME_STR(check.egress_path) &&
           SAME(check.measure_ping) && SAME_STR(wireguard_path) &&
           SAME_STR(openvpn_path);
}

bool pmx_profile_equal(const pmx_profile *a, const pmx_profile *b) {
    if (a == b) {
        return true;
    }
    if (a == NULL || b == NULL) {
        return false;
    }
    if (!(SAME_STR(label) && SAME(proxy_count) && SAME(rule_count) &&
          SAME(chain_count) && SAME(vpn_count) &&
          rule_equal(&a->default_rule, &b->default_rule) &&
          lockdown_equal(&a->lockdown, &b->lockdown) &&
          settings_equal(&a->settings, &b->settings))) {
        return false;
    }
#define SAME_ARRAY(field, count_field, eq)                                      \
    do {                                                                        \
        for (size_t i = 0; i < a->count_field; i++) {                           \
            if (!eq(&a->field[i], &b->field[i])) {                              \
                return false;                                                   \
            }                                                                   \
        }                                                                       \
    } while (0)
    SAME_ARRAY(proxies, proxy_count, proxy_equal);
    SAME_ARRAY(rules, rule_count, rule_equal);
    SAME_ARRAY(chains, chain_count, chain_equal);
    SAME_ARRAY(vpns, vpn_count, vpn_equal);
#undef SAME_ARRAY
    return true;
}
#undef SAME
#undef SAME_STR

pmx_id pmx_profile_next_id(pmx_profile *pf) {
    if (pf == NULL) {
        return PMX_ID_NONE;
    }
    if (pf->next_id == PMX_ID_NONE) {
        pf->next_id = 1;
    }
    return pf->next_id++;
}

/* ------------------------------------------------------------------ proxies */

static pmx_proxy *append_proxy(pmx_profile *pf) {
    if (!grow_proxies(pf, pf->proxy_count + 1)) {
        return NULL;
    }
    pmx_proxy *p = &pf->proxies[pf->proxy_count++];
    memset(p, 0, sizeof(*p));
    return p;
}

pmx_proxy *pmx_profile_add_proxy(pmx_profile *pf) {
    if (pf == NULL) {
        return NULL;
    }
    pmx_proxy *p = append_proxy(pf);
    if (p == NULL) {
        return NULL;
    }
    pmx_proxy_init(p);
    p->id = pmx_profile_next_id(pf);
    return p;
}

pmx_proxy *pmx_profile_find_proxy(pmx_profile *pf, pmx_id id) {
    if (pf == NULL || id == PMX_ID_NONE) {
        return NULL;
    }
    for (size_t i = 0; i < pf->proxy_count; i++) {
        if (pf->proxies[i].id == id) {
            return &pf->proxies[i];
        }
    }
    return NULL;
}

const pmx_proxy *pmx_profile_find_proxy_c(const pmx_profile *pf, pmx_id id) {
    return pmx_profile_find_proxy((pmx_profile *)pf, id);
}

pmx_status pmx_profile_remove_proxy(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    size_t idx = pf->proxy_count;
    for (size_t i = 0; i < pf->proxy_count; i++) {
        if (pf->proxies[i].id == id) {
            idx = i;
            break;
        }
    }
    if (idx == pf->proxy_count) {
        return PMX_ERR_NOT_FOUND;
    }
    for (size_t i = idx; i + 1 < pf->proxy_count; i++) {
        pf->proxies[i] = pf->proxies[i + 1];
    }
    pf->proxy_count--;
    pmx_protect_wipe(&pf->proxies[pf->proxy_count], sizeof(*pf->proxies));

    /* Fix up chains that referenced it — and the right fix depends on what the
     * chain's hops MEAN.
     *
     * SEQUENTIAL: the hops are a path, so their number and order are the
     * protection the user asked for. Compacting the deleted hop out would
     * silently turn a 3-hop chain into a 2-hop one and quietly route traffic
     * through less protection than requested — the exact under-proxying this
     * project refuses elsewhere. Leave the reference dangling instead: the
     * engine's resolver is already all-or-nothing on an unresolvable hop, so the
     * flow fails closed, and the editor already renders it as "(missing proxy)"
     * with a Remove button, so it is visible and fixable rather than silent.
     * This mirrors how a rule pointing at the deleted proxy is handled below.
     *
     * REDUNDANCY: the hops are an unordered set of alternatives, so dropping one
     * genuinely leaves a smaller-but-correct set. Compact it. */
    for (size_t c = 0; c < pf->chain_count; c++) {
        pmx_chain *ch = &pf->chains[c];
        if (ch->mode == PMX_CHAIN_REDUNDANCY) {
            size_t w = 0;
            for (size_t h = 0; h < ch->hop_count; h++) {
                if (ch->hops[h] != id) {
                    ch->hops[w++] = ch->hops[h];
                }
            }
            ch->hop_count = w;
        } else {
            for (size_t h = 0; h < ch->hop_count; h++) {
                if (ch->hops[h] == id) {
                    ch->hops[h] = PMX_ID_NONE;
                }
            }
        }
    }
    /* Flag rules that pointed at it as missing (validate() will surface it). */
    for (size_t r = 0; r < pf->rule_count; r++) {
        if (pf->rules[r].target_kind == PMX_TARGET_PROXY &&
            pf->rules[r].target_id == id) {
            pf->rules[r].target_id = PMX_ID_NONE;
        }
    }
    return PMX_OK;
}

/* Write "<src> (copy)" into a fixed label buffer; a nameless source still gets
 * a visible name. snprintf truncates safely when the suffix doesn't fit. */
static void label_with_copy_suffix(char *dst, size_t cap, const char *src) {
    if (src == NULL || src[0] == '\0') {
        pmx_strlcpy(dst, "(copy)", cap);
        return;
    }
    snprintf(dst, cap, "%s (copy)", src);
}

pmx_proxy *pmx_profile_duplicate_proxy(pmx_profile *pf, pmx_id id) {
    const pmx_proxy *src = pmx_profile_find_proxy_c(pf, id);
    if (src == NULL) {
        return NULL;
    }
    /* Copy by value BEFORE appending: growing the array may move it. */
    pmx_proxy tmp = *src;
    pmx_proxy *np = pmx_profile_add_proxy(pf);
    if (np == NULL) {
        return NULL;
    }
    pmx_id nid = np->id;
    *np = tmp;
    np->id = nid;
    label_with_copy_suffix(np->label, sizeof(np->label), tmp.label);
    return np;
}

/* -------------------------------------------------------------------- rules */

static pmx_rule *append_rule(pmx_profile *pf) {
    PMX_GROW(&pf->rules, &pf->rule_cap, pf->rule_count, pmx_rule);
    pmx_rule *r = &pf->rules[pf->rule_count++];
    memset(r, 0, sizeof(*r));
    return r;
}

pmx_rule *pmx_profile_add_rule(pmx_profile *pf) {
    if (pf == NULL) {
        return NULL;
    }
    pmx_rule *r = append_rule(pf);
    if (r == NULL) {
        return NULL;
    }
    pmx_rule_init(r);
    r->id = pmx_profile_next_id(pf);
    return r;
}

pmx_rule *pmx_profile_find_rule(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pf->rule_count; i++) {
        if (pf->rules[i].id == id) {
            return &pf->rules[i];
        }
    }
    return NULL;
}

pmx_status pmx_profile_remove_rule(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < pf->rule_count; i++) {
        if (pf->rules[i].id == id) {
            for (size_t j = i; j + 1 < pf->rule_count; j++) {
                pf->rules[j] = pf->rules[j + 1];
            }
            pf->rule_count--;
            return PMX_OK;
        }
    }
    return PMX_ERR_NOT_FOUND;
}

pmx_status pmx_profile_move_rule(pmx_profile *pf, size_t from, size_t to) {
    if (pf == NULL || from >= pf->rule_count || to >= pf->rule_count) {
        return PMX_ERR_INVALID_ARG;
    }
    if (from == to) {
        return PMX_OK;
    }
    pmx_rule moved = pf->rules[from];
    if (from < to) {
        for (size_t i = from; i < to; i++) {
            pf->rules[i] = pf->rules[i + 1];
        }
    } else {
        for (size_t i = from; i > to; i--) {
            pf->rules[i] = pf->rules[i - 1];
        }
    }
    pf->rules[to] = moved;
    return PMX_OK;
}

pmx_rule *pmx_profile_duplicate_rule(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return NULL;
    }
    size_t orig_idx = pf->rule_count;
    for (size_t i = 0; i < pf->rule_count; i++) {
        if (pf->rules[i].id == id) {
            orig_idx = i;
            break;
        }
    }
    if (orig_idx == pf->rule_count) {
        return NULL;
    }
    pmx_rule tmp = pf->rules[orig_idx];
    pmx_rule *nr = pmx_profile_add_rule(pf);
    if (nr == NULL) {
        return NULL;
    }
    pmx_id nid = nr->id;
    *nr = tmp;
    nr->id = nid;
    label_with_copy_suffix(nr->name, sizeof(nr->name), tmp.name);
    /* Slot it right behind the original: rules are first-match-wins, so an
     * unedited copy there changes nothing — duplicating never changes routing. */
    pmx_profile_move_rule(pf, pf->rule_count - 1, orig_idx + 1);
    return &pf->rules[orig_idx + 1];
}

/* ------------------------------------------------------------------- chains */

static pmx_chain *append_chain(pmx_profile *pf) {
    PMX_GROW(&pf->chains, &pf->chain_cap, pf->chain_count, pmx_chain);
    pmx_chain *c = &pf->chains[pf->chain_count++];
    memset(c, 0, sizeof(*c));
    return c;
}

pmx_chain *pmx_profile_add_chain(pmx_profile *pf) {
    if (pf == NULL) {
        return NULL;
    }
    pmx_chain *c = append_chain(pf);
    if (c == NULL) {
        return NULL;
    }
    pmx_chain_init(c);
    c->id = pmx_profile_next_id(pf);
    return c;
}

pmx_chain *pmx_profile_find_chain(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pf->chain_count; i++) {
        if (pf->chains[i].id == id) {
            return &pf->chains[i];
        }
    }
    return NULL;
}

const pmx_chain *pmx_profile_find_chain_c(const pmx_profile *pf, pmx_id id) {
    return pmx_profile_find_chain((pmx_profile *)pf, id);
}

pmx_status pmx_profile_remove_chain(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < pf->chain_count; i++) {
        if (pf->chains[i].id == id) {
            for (size_t j = i; j + 1 < pf->chain_count; j++) {
                pf->chains[j] = pf->chains[j + 1];
            }
            pf->chain_count--;
            for (size_t r = 0; r < pf->rule_count; r++) {
                if (pf->rules[r].target_kind == PMX_TARGET_CHAIN &&
                    pf->rules[r].target_id == id) {
                    pf->rules[r].target_id = PMX_ID_NONE;
                }
            }
            return PMX_OK;
        }
    }
    return PMX_ERR_NOT_FOUND;
}

pmx_chain *pmx_profile_duplicate_chain(pmx_profile *pf, pmx_id id) {
    const pmx_chain *src = pmx_profile_find_chain_c(pf, id);
    if (src == NULL) {
        return NULL;
    }
    pmx_chain tmp = *src;
    pmx_chain *nc = pmx_profile_add_chain(pf);
    if (nc == NULL) {
        return NULL;
    }
    pmx_id nid = nc->id;
    *nc = tmp;
    nc->id = nid;
    label_with_copy_suffix(nc->label, sizeof(nc->label), tmp.label);
    return nc;
}

/* --------------------------------------------------------------------- VPNs */

static pmx_vpn *append_vpn(pmx_profile *pf) {
    PMX_GROW(&pf->vpns, &pf->vpn_cap, pf->vpn_count, pmx_vpn);
    pmx_vpn *v = &pf->vpns[pf->vpn_count++];
    memset(v, 0, sizeof(*v));
    return v;
}

pmx_vpn *pmx_profile_add_vpn(pmx_profile *pf) {
    if (pf == NULL) {
        return NULL;
    }
    pmx_vpn *v = append_vpn(pf);
    if (v == NULL) {
        return NULL;
    }
    pmx_vpn_init(v);
    v->id = pmx_profile_next_id(pf);
    return v;
}

pmx_vpn *pmx_profile_find_vpn(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < pf->vpn_count; i++) {
        if (pf->vpns[i].id == id) {
            return &pf->vpns[i];
        }
    }
    return NULL;
}

pmx_status pmx_profile_remove_vpn(pmx_profile *pf, pmx_id id) {
    if (pf == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < pf->vpn_count; i++) {
        if (pf->vpns[i].id == id) {
            for (size_t j = i; j + 1 < pf->vpn_count; j++) {
                pf->vpns[j] = pf->vpns[j + 1];
            }
            pf->vpn_count--;
            return PMX_OK;
        }
    }
    return PMX_ERR_NOT_FOUND;
}

pmx_status pmx_profile_import_vpn(pmx_profile *pf, const char *path,
                                  pmx_vpn **out) {
    if (pf == NULL || path == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_vpn parsed;
    pmx_status st = pmx_vpn_load_file(path, &parsed);
    if (st != PMX_OK) {
        return st;
    }
    pmx_vpn *v = append_vpn(pf);
    if (v == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    *v = parsed;
    v->id = pmx_profile_next_id(pf);
    if (out != NULL) {
        *out = v;
    }
    return PMX_OK;
}

/* ------------------------------------------------------------------ helpers */

void pmx_profile_target_label(const pmx_profile *pf, pmx_target_kind kind,
                              pmx_id id, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0) {
        return;
    }
    if (kind == PMX_TARGET_NONE || id == PMX_ID_NONE) {
        pmx_strlcpy(buf, "\xE2\x80\x94", buf_size); /* em dash */
        return;
    }
    if (kind == PMX_TARGET_PROXY) {
        const pmx_proxy *p = pmx_profile_find_proxy_c(pf, id);
        pmx_strlcpy(buf, p != NULL ? p->label : "(missing)", buf_size);
    } else if (kind == PMX_TARGET_CHAIN) {
        const pmx_chain *c = pmx_profile_find_chain_c(pf, id);
        pmx_strlcpy(buf, c != NULL ? c->label : "(missing)", buf_size);
    } else {
        pmx_strlcpy(buf, "?", buf_size);
    }
}

pmx_status pmx_profile_validate(const pmx_profile *pf, char *msg,
                                size_t msg_size) {
#define VFAIL(text)                                                             \
    do {                                                                        \
        if (msg != NULL)                                                        \
            pmx_strlcpy(msg, (text), msg_size);                                 \
        return PMX_ERR_PARSE;                                                   \
    } while (0)

    if (pf == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < pf->rule_count; i++) {
        const pmx_rule *r = &pf->rules[i];
        if (pmx_port_spec_validate(r->port_spec) != PMX_OK) {
            VFAIL("a rule has an invalid port spec");
        }
        if (r->action == PMX_ACTION_PROXY) {
            if (r->target_kind == PMX_TARGET_PROXY &&
                pmx_profile_find_proxy_c(pf, r->target_id) == NULL) {
                VFAIL("a rule points at a missing proxy");
            }
            if (r->target_kind == PMX_TARGET_CHAIN &&
                pmx_profile_find_chain_c(pf, r->target_id) == NULL) {
                VFAIL("a rule points at a missing chain");
            }
            if (r->target_kind == PMX_TARGET_NONE) {
                VFAIL("a proxy rule has no target selected");
            }
        }
    }
    for (size_t c = 0; c < pf->chain_count; c++) {
        const pmx_chain *ch = &pf->chains[c];
        for (size_t h = 0; h < ch->hop_count; h++) {
            if (pmx_profile_find_proxy_c(pf, ch->hops[h]) == NULL) {
                VFAIL("a chain references a missing proxy");
            }
        }
    }
    if (msg != NULL && msg_size > 0) {
        msg[0] = '\0';
    }
    return PMX_OK;
#undef VFAIL
}

/* ------------------------------------------------------------ seed defaults */

void pmx_profile_seed_defaults(pmx_profile *pf) {
    if (pf == NULL) {
        return;
    }
    pmx_profile_init(pf);
    pmx_strlcpy(pf->label, "Default profile", sizeof(pf->label));

    /* Two examples that show the fields and cannot be mistaken for a service:
     * the .example domain is reserved and never resolves (RFC 2606). Both are
     * off, so nothing is sent to them until they have been edited. */
    pmx_proxy *socks = pmx_profile_add_proxy(pf);
    if (socks != NULL) {
        pmx_strlcpy(socks->label, "Example SOCKS5 proxy", sizeof(socks->label));
        socks->type = PMX_PROXY_SOCKS5;
        pmx_strlcpy(socks->host, "socks5.example", sizeof(socks->host));
        socks->port = 1080;
        socks->enabled = false;
    }
    pmx_id socks_id = (socks != NULL) ? socks->id : PMX_ID_NONE;
    pmx_proxy *http = pmx_profile_add_proxy(pf);
    if (http != NULL) {
        pmx_strlcpy(http->label, "Example HTTP proxy", sizeof(http->label));
        http->type = PMX_PROXY_HTTP;
        pmx_strlcpy(http->host, "http.example", sizeof(http->host));
        http->port = 8080;
        http->enabled = false;
    }

    /* Keep local and LAN traffic direct, whatever is added below it. */
    pmx_rule *local = pmx_profile_add_rule(pf);
    if (local != NULL) {
        pmx_strlcpy(local->name, "Local & LAN direct", sizeof(local->name));
        /* Numeric patterns only, deliberately. A flow has a name only when its
         * lookup was seen, but it always has an address. 172.16.0.0/12 has to be
         * spelled out: "172.1?.*" would let public addresses out too. */
        pmx_strlcpy(local->host_pattern,
                    "127.*;10.*;192.168.*;169.254.*;"
                    "172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;"
                    "172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;"
                    "172.28.*;172.29.*;172.30.*;172.31.*;"
                    "::1;fe80:*;fc??:*;fd??:*",
                    sizeof(local->host_pattern));
        local->action = PMX_ACTION_DIRECT;
        local->target_kind = PMX_TARGET_NONE;
    }

    /* What a typical rule looks like. Off as well: with the proxy still an
     * example it could only refuse every browser connection. */
    pmx_rule *browsers = pmx_profile_add_rule(pf);
    if (browsers != NULL) {
        pmx_strlcpy(browsers->name, "Browsers via proxy", sizeof(browsers->name));
        pmx_strlcpy(browsers->app_pattern, "chrome.exe;firefox.exe;msedge.exe",
                    sizeof(browsers->app_pattern));
        browsers->action = PMX_ACTION_PROXY;
        browsers->target_kind = PMX_TARGET_PROXY;
        browsers->target_id = socks_id;
        browsers->enabled = false;
    }

    /* No kill switch yet. It lets out nothing but the way to the proxies, and
     * there is no proxy: arming it on first start would only cut the network.
     * A rule that sends traffic to a proxy still refuses it when the proxy
     * cannot be used, with the kill switch off as well. */
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;

    /* The catch-all default: everything else goes direct. */
    pmx_strlcpy(pf->default_rule.name, "Default", sizeof(pf->default_rule.name));
    pf->default_rule.action = PMX_ACTION_DIRECT;
    pf->default_rule.target_kind = PMX_TARGET_NONE;
}

/* --------------------------------------------------------------- JSON I/O */

static void rule_to_json(cJSON *o, const pmx_rule *r) {
    cJSON_AddNumberToObject(o, "id", (double)r->id);
    cJSON_AddStringToObject(o, "name", r->name);
    cJSON_AddBoolToObject(o, "enabled", r->enabled);
    pmx_json_add_str_if(o, "app", r->app_pattern);
    pmx_json_add_str_if(o, "host", r->host_pattern);
    pmx_json_add_str_if(o, "ports", r->port_spec);
    cJSON_AddNumberToObject(o, "action", (double)r->action);
    cJSON_AddNumberToObject(o, "target_kind", (double)r->target_kind);
    cJSON_AddNumberToObject(o, "target_id", (double)r->target_id);
}

/* Clamp a persisted integer into a sane range.
 *
 * Profile JSON is not trusted input: it can be hand-edited, shared between
 * users, or written by another build. Timeouts in particular are cast to DWORD
 * deep in the checker (IcmpSendEcho) and to a timeval in select(), so a negative
 * or absurd value becomes a multi-week wait on a worker thread that nothing can
 * interrupt — which then hangs shutdown, because destroy joins that thread. */
static int clamp_int(int v, int lo, int hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

pmx_status pmx_profile_to_json(const pmx_profile *pf, char **out) {
    if (pf == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    *out = NULL;
    cJSON *root = cJSON_CreateObject();
    if (root == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    cJSON_AddStringToObject(root, "format", PMX_PROFILE_FORMAT);
    cJSON_AddNumberToObject(root, "version", PMX_PROFILE_VERSION);
    cJSON_AddStringToObject(root, "label", pf->label);
    cJSON_AddNumberToObject(root, "next_id", (double)pf->next_id);

    /* settings */
    cJSON *st = cJSON_AddObjectToObject(root, "settings");
    cJSON_AddBoolToObject(st, "dns_through_proxy", pf->settings.dns_through_proxy);
    cJSON_AddBoolToObject(st, "demo_traffic", pf->settings.demo_traffic);
    cJSON_AddNumberToObject(st, "demo_interval_ms", pf->settings.demo_interval_ms);
    cJSON_AddBoolToObject(st, "autostart", pf->settings.autostart);
    cJSON *ck = cJSON_AddObjectToObject(st, "check");
    cJSON_AddStringToObject(ck, "probe_host", pf->settings.check.probe_host);
    cJSON_AddNumberToObject(ck, "probe_port", pf->settings.check.probe_port);
    cJSON_AddNumberToObject(ck, "timeout_ms", pf->settings.check.timeout_ms);
    cJSON_AddBoolToObject(ck, "measure_egress_ip",
                          pf->settings.check.measure_egress_ip);
    cJSON_AddBoolToObject(ck, "measure_ping", pf->settings.check.measure_ping);
    cJSON_AddStringToObject(ck, "egress_service", pf->settings.check.egress_service);
    cJSON_AddStringToObject(ck, "egress_path", pf->settings.check.egress_path);
    pmx_json_add_str_if(st, "wireguard_path", pf->settings.wireguard_path);
    pmx_json_add_str_if(st, "openvpn_path", pf->settings.openvpn_path);

    /* lockdown */
    cJSON *ld = cJSON_AddObjectToObject(root, "lockdown");
    cJSON_AddNumberToObject(ld, "mode", (double)pf->lockdown.mode);
    cJSON_AddBoolToObject(ld, "block_until_verified",
                          pf->lockdown.block_until_verified);
    cJSON_AddBoolToObject(ld, "block_dns_leak", pf->lockdown.block_dns_leak);
    cJSON_AddBoolToObject(ld, "block_ipv6", pf->lockdown.block_ipv6);
    cJSON_AddNumberToObject(ld, "health_interval_ms",
                            pf->lockdown.health_interval_ms);
    cJSON_AddNumberToObject(ld, "failures_before_trip",
                            pf->lockdown.failures_before_trip);
    cJSON_AddNumberToObject(ld, "successes_before_restore",
                            pf->lockdown.successes_before_restore);

    /* proxies */
    cJSON *parr = cJSON_AddArrayToObject(root, "proxies");
    for (size_t i = 0; i < pf->proxy_count; i++) {
        const pmx_proxy *p = &pf->proxies[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "id", (double)p->id);
        cJSON_AddStringToObject(o, "label", p->label);
        cJSON_AddStringToObject(o, "type", pmx_proxy_type_short(p->type));
        cJSON_AddStringToObject(o, "host", p->host);
        cJSON_AddNumberToObject(o, "port", p->port);
        cJSON_AddBoolToObject(o, "use_auth", p->use_auth);
        pmx_json_add_str_if(o, "username", p->username);
        /* The password lives in this in-memory JSON, but the file written by
         * pmx_profile_save is sealed at rest (DPAPI on Windows) so it never
         * hits disk in cleartext. See pmx_protect.h / docs/PRIVACY-SECURITY.md.
         * On platforms with no provider the file is still plaintext — the save
         * path logs a loud warning in that case. */
        pmx_json_add_str_if(o, "password", p->password);
        cJSON_AddBoolToObject(o, "enabled", p->enabled);
        cJSON_AddItemToArray(parr, o);
    }

    /* chains */
    cJSON *carr = cJSON_AddArrayToObject(root, "chains");
    for (size_t i = 0; i < pf->chain_count; i++) {
        const pmx_chain *c = &pf->chains[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "id", (double)c->id);
        cJSON_AddStringToObject(o, "label", c->label);
        cJSON_AddNumberToObject(o, "mode", (double)c->mode);
        cJSON_AddBoolToObject(o, "enabled", c->enabled);
        cJSON *hops = cJSON_AddArrayToObject(o, "hops");
        for (size_t h = 0; h < c->hop_count; h++) {
            cJSON_AddItemToArray(hops, cJSON_CreateNumber((double)c->hops[h]));
        }
        cJSON_AddItemToArray(carr, o);
    }

    /* vpns — non-secret metadata only. The tunnel's keys stay in the original
     * config file on disk; see the secrets policy in pmx_vpn.h. */
    cJSON *varr = cJSON_AddArrayToObject(root, "vpns");
    for (size_t i = 0; i < pf->vpn_count; i++) {
        const pmx_vpn *v = &pf->vpns[i];
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "id", (double)v->id);
        cJSON_AddStringToObject(o, "label", v->label);
        cJSON_AddNumberToObject(o, "kind", (double)v->kind);
        cJSON_AddBoolToObject(o, "enabled", v->enabled);
        pmx_json_add_str_if(o, "config_path", v->config_path);
        pmx_json_add_str_if(o, "dns", v->dns);
        cJSON_AddNumberToObject(o, "mtu", v->mtu);
        pmx_json_add_str_if(o, "address", v->address);
        pmx_json_add_str_if(o, "allowed_ips", v->allowed_ips);
        pmx_json_add_str_if(o, "peer_public_key", v->peer_public_key);
        cJSON_AddNumberToObject(o, "keepalive", v->persistent_keepalive);
        pmx_json_add_str_if(o, "cipher", v->cipher);
        pmx_json_add_str_if(o, "auth", v->auth_digest);
        pmx_json_add_str_if(o, "dev", v->dev);
        cJSON_AddBoolToObject(o, "has_private_key", v->has_private_key);
        cJSON_AddBoolToObject(o, "has_preshared_key", v->has_preshared_key);
        cJSON_AddBoolToObject(o, "has_inline_secrets", v->has_inline_secrets);
        cJSON_AddBoolToObject(o, "requires_user_pass", v->requires_user_pass);
        cJSON_AddBoolToObject(o, "full_tunnel", v->full_tunnel);
        cJSON_AddBoolToObject(o, "endpoints_truncated", v->endpoints_truncated);
        cJSON *eps = cJSON_AddArrayToObject(o, "endpoints");
        for (size_t j = 0; j < v->endpoint_count; j++) {
            cJSON *e = cJSON_CreateObject();
            cJSON_AddStringToObject(e, "host", v->endpoints[j].host);
            cJSON_AddNumberToObject(e, "port", v->endpoints[j].port);
            cJSON_AddBoolToObject(e, "udp", v->endpoints[j].udp);
            cJSON_AddItemToArray(eps, e);
        }
        cJSON_AddItemToArray(varr, o);
    }

    /* rules + default rule */
    cJSON *rarr = cJSON_AddArrayToObject(root, "rules");
    for (size_t i = 0; i < pf->rule_count; i++) {
        cJSON *o = cJSON_CreateObject();
        rule_to_json(o, &pf->rules[i]);
        cJSON_AddItemToArray(rarr, o);
    }
    cJSON *dr = cJSON_AddObjectToObject(root, "default_rule");
    rule_to_json(dr, &pf->default_rule);

    char *text = cJSON_Print(root);
    cJSON_Delete(root);
    if (text == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    *out = text;
    return PMX_OK;
}

/* ---- reading a file nobody vouches for ------------------------------------
 *
 * Two kinds of surprise, two answers. Something this version cannot represent
 * (a text that does not fit, a field of the wrong type, a list that is not one)
 * refuses the whole file: guessing would change what a rule applies to, and the
 * file stays as it is on disk. A value that is merely wrong (an unknown enum, a
 * bad id or port, a reference to nothing) is replaced by whatever lets the least
 * traffic out, and logged. */
typedef struct loader {
    const char *bad_field; /* the first one that refuses the file */
    unsigned repairs;
} loader;

#define PMX_MAX_OBJECTS 4096          /* per list */
#define PMX_MAX_FILE_ID (1ull << 52)  /* exact in a JSON number, room to count on */

static void refuse(loader *ld, const char *field) {
    if (ld->bad_field == NULL) {
        ld->bad_field = field;
    }
}

static void repaired(loader *ld, const char *what) {
    ld->repairs++;
    PMX_LOGW("Profile: %s.", what);
}

/* The value of `key`, or NULL when it is absent or null. */
static const cJSON *field(const cJSON *o, const char *key) {
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsNull(it) ? NULL : it;
}

static void read_text(loader *ld, const cJSON *o, const char *key, char *dst,
                      size_t size) {
    const cJSON *it = field(o, key);
    dst[0] = '\0';
    if (it == NULL) {
        return;
    }
    if (!cJSON_IsString(it) || it->valuestring == NULL ||
        strlen(it->valuestring) >= size) {
        refuse(ld, key);
        return;
    }
    pmx_strlcpy(dst, it->valuestring, size);
}

/* A name for the user to read may be shortened, but not inside a character. */
static void read_label(loader *ld, const cJSON *o, const char *key, char *dst,
                       size_t size, const char *def) {
    const cJSON *it = field(o, key);
    if (it != NULL && !cJSON_IsString(it)) {
        refuse(ld, key);
        it = NULL;
    }
    const char *text = (it != NULL && it->valuestring != NULL) ? it->valuestring : def;
    size_t n = strlen(text);
    if (n >= size) {
        n = size - 1;
        while (n > 0 && ((unsigned char)text[n] & 0xC0u) == 0x80u) {
            n--;
        }
    }
    memcpy(dst, text, n);
    dst[n] = '\0';
}

static bool read_flag(loader *ld, const cJSON *o, const char *key, bool def) {
    const cJSON *it = field(o, key);
    if (it != NULL && !cJSON_IsBool(it)) {
        refuse(ld, key);
    }
    return cJSON_IsBool(it) ? cJSON_IsTrue(it) != 0 : def;
}

/* -1 when absent, not a whole number, or not below `count`. */
static int read_enum(const cJSON *o, const char *key, int count) {
    const cJSON *it = field(o, key);
    if (!cJSON_IsNumber(it) || !(it->valuedouble >= 0 && it->valuedouble < count) ||
        it->valuedouble != (double)it->valueint) {
        return -1;
    }
    return it->valueint;
}

static pmx_id id_value(const cJSON *it) {
    if (!cJSON_IsNumber(it) || !(it->valuedouble >= 1) ||
        it->valuedouble > (double)PMX_MAX_FILE_ID) {
        return PMX_ID_NONE;
    }
    pmx_id id = (pmx_id)it->valuedouble;
    return (double)id == it->valuedouble ? id : PMX_ID_NONE;
}

/* False when the file has a port that is none; *out is then 0. */
static bool read_port(const cJSON *o, const char *key, pmx_port def, pmx_port *out) {
    if (field(o, key) == NULL) {
        *out = def;
        return true;
    }
    int v = read_enum(o, key, 65536);
    *out = (pmx_port)(v < 0 ? 0 : v);
    return v >= 0;
}

/* The list under `key`; NULL when absent, and refused when it is not a list of
 * objects of a sane length. */
static const cJSON *read_list(loader *ld, const cJSON *o, const char *key) {
    const cJSON *arr = field(o, key);
    if (arr == NULL) {
        return NULL;
    }
    const cJSON *it = NULL;
    size_t n = 0;
    bool ok = cJSON_IsArray(arr);
    if (ok) {
        cJSON_ArrayForEach(it, arr) {
            ok = ok && cJSON_IsObject(it) && ++n <= PMX_MAX_OBJECTS;
        }
    }
    if (!ok) {
        refuse(ld, key);
        return NULL;
    }
    return arr;
}

static void rule_from_json(loader *ld, const cJSON *o, pmx_rule *r) {
    pmx_rule_init(r);
    r->id = id_value(field(o, "id"));
    read_label(ld, o, "name", r->name, sizeof(r->name), "Rule");
    r->enabled = read_flag(ld, o, "enabled", true);
    read_text(ld, o, "app", r->app_pattern, sizeof(r->app_pattern));
    read_text(ld, o, "host", r->host_pattern, sizeof(r->host_pattern));
    read_text(ld, o, "ports", r->port_spec, sizeof(r->port_spec));
    int action = read_enum(o, "action", PMX_ACTION__COUNT);
    if (action < 0) {
        repaired(ld, "a rule had no action this version knows; it now blocks");
        action = PMX_ACTION_BLOCK;
    }
    r->action = (pmx_action)action;
    int kind = read_enum(o, "target_kind", PMX_TARGET_CHAIN + 1);
    if (kind < 0) {
        if (r->action == PMX_ACTION_PROXY) {
            repaired(ld, "a rule had no kind of target; its traffic is refused "
                         "until you choose one");
        }
        kind = PMX_TARGET_NONE;
    }
    r->target_kind = (pmx_target_kind)kind;
    r->target_id = id_value(field(o, "target_id"));
}

static void proxy_from_json(loader *ld, const cJSON *o, pmx_proxy *p) {
    pmx_proxy_init(p);
    p->id = id_value(field(o, "id"));
    read_label(ld, o, "label", p->label, sizeof(p->label), "Proxy");
    read_text(ld, o, "host", p->host, sizeof(p->host));
    p->use_auth = read_flag(ld, o, "use_auth", false);
    read_text(ld, o, "username", p->username, sizeof(p->username));
    read_text(ld, o, "password", p->password, sizeof(p->password));
    p->enabled = read_flag(ld, o, "enabled", true);
    pmx_proxy_type type = PMX_PROXY_SOCKS5;
    if (!pmx_proxy_type_from_str(pmx_json_str(o, "type", ""), &type) ||
        !read_port(o, "port", 1080, &p->port)) {
        repaired(ld, "a proxy had an unknown type or a bad port; it is now off");
        p->enabled = false;
    }
    p->type = type;
}

static void chain_from_json(loader *ld, const cJSON *o, pmx_chain *c) {
    pmx_chain_init(c);
    c->id = id_value(field(o, "id"));
    read_label(ld, o, "label", c->label, sizeof(c->label), "Chain");
    c->enabled = read_flag(ld, o, "enabled", true);
    int mode = read_enum(o, "mode", PMX_CHAIN_MODE__COUNT);
    if (mode < 0) {
        repaired(ld, "a chain had no mode this version knows; it is now off");
        c->enabled = false;
        mode = PMX_CHAIN_SEQUENTIAL;
    }
    c->mode = (pmx_chain_mode)mode;
    const cJSON *hops = field(o, "hops");
    if (hops != NULL && !cJSON_IsArray(hops)) {
        refuse(ld, "hops");
        return;
    }
    const cJSON *h = NULL;
    cJSON_ArrayForEach(h, hops) {
        if (c->hop_count == PMX_MAX_CHAIN_HOPS) {
            refuse(ld, "hops"); /* the rest would be lost with the next save */
            break;
        }
        /* Not a proxy id: keep the place, so that the chain reads as broken
         * instead of as a shorter one. */
        c->hops[c->hop_count++] = id_value(h);
    }
}

static void vpn_from_json(loader *ld, const cJSON *o, pmx_vpn *v) {
    pmx_vpn_init(v);
    v->id = id_value(field(o, "id"));
    read_label(ld, o, "label", v->label, sizeof(v->label), "VPN");
    v->enabled = read_flag(ld, o, "enabled", true);
    int kind = read_enum(o, "kind", PMX_VPN_KIND__COUNT);
    if (kind < 0) {
        repaired(ld, "a VPN had no kind this version knows; it is now off");
        v->enabled = false;
        kind = PMX_VPN_WIREGUARD;
    }
    v->kind = (pmx_vpn_kind)kind;
    read_text(ld, o, "config_path", v->config_path, sizeof(v->config_path));
    read_text(ld, o, "dns", v->dns, sizeof(v->dns));
    v->mtu = clamp_int(pmx_json_int(o, "mtu", 0), 0, 65535);
    read_text(ld, o, "address", v->address, sizeof(v->address));
    read_text(ld, o, "allowed_ips", v->allowed_ips, sizeof(v->allowed_ips));
    read_text(ld, o, "peer_public_key", v->peer_public_key,
              sizeof(v->peer_public_key));
    v->persistent_keepalive = clamp_int(pmx_json_int(o, "keepalive", 0), 0, 65535);
    read_text(ld, o, "cipher", v->cipher, sizeof(v->cipher));
    read_text(ld, o, "auth", v->auth_digest, sizeof(v->auth_digest));
    read_text(ld, o, "dev", v->dev, sizeof(v->dev));
    v->has_private_key = read_flag(ld, o, "has_private_key", false);
    v->has_preshared_key = read_flag(ld, o, "has_preshared_key", false);
    v->has_inline_secrets = read_flag(ld, o, "has_inline_secrets", false);
    v->requires_user_pass = read_flag(ld, o, "requires_user_pass", false);
    v->full_tunnel = read_flag(ld, o, "full_tunnel", false);
    v->endpoints_truncated = read_flag(ld, o, "endpoints_truncated", false);
    const cJSON *eps = read_list(ld, o, "endpoints");
    const cJSON *e = NULL;
    cJSON_ArrayForEach(e, eps) {
        if (v->endpoint_count >= PMX_MAX_VPN_ENDPOINTS) {
            v->endpoints_truncated = true;
            break;
        }
        pmx_vpn_endpoint *ep = &v->endpoints[v->endpoint_count++];
        memset(ep, 0, sizeof(*ep));
        read_text(ld, e, "host", ep->host, sizeof(ep->host));
        ep->udp = read_flag(ld, e, "udp", true);
        if (!read_port(e, "port", 0, &ep->port)) {
            repaired(ld, "a VPN had a bad port; it is now off");
            v->enabled = false;
        }
    }
}

/* Every object gets an id of its own, and every reference points at something
 * or at nothing. An id that is missing from the file must not stay in a rule: a
 * proxy added later could be given that number, and take the rule's traffic. For
 * the same reason references are settled before any new number is given out. */
static void fix_ids(loader *ld, pmx_profile *pf) {
#define EACH_LIST(DO)                                                           \
    DO(proxies, proxy_count)                                                    \
    DO(rules, rule_count)                                                       \
    DO(chains, chain_count)                                                     \
    DO(vpns, vpn_count)
#define DROP_DUPLICATES(list, count)                                            \
    for (size_t i = 0; i < pf->count; i++) {                                    \
        for (size_t j = 0; j < i; j++) {                                        \
            if (pf->list[i].id == pf->list[j].id) {                             \
                pf->list[i].id = PMX_ID_NONE; /* the first one keeps it */      \
            }                                                                   \
        }                                                                       \
        if (pf->list[i].id >= pf->next_id) {                                    \
            pf->next_id = pf->list[i].id + 1;                                   \
        }                                                                       \
    }
#define NUMBER_THE_REST(list, count)                                            \
    for (size_t i = 0; i < pf->count; i++) {                                    \
        if (pf->list[i].id == PMX_ID_NONE) {                                    \
            pf->list[i].id = pmx_profile_next_id(pf);                           \
            repaired(ld, "an entry had a missing or repeated id; it got a "     \
                         "new one");                                            \
        }                                                                       \
    }
    EACH_LIST(DROP_DUPLICATES)

    for (size_t i = 0; i <= pf->rule_count; i++) {
        pmx_rule *r = i < pf->rule_count ? &pf->rules[i] : &pf->default_rule;
        bool found = r->target_kind == PMX_TARGET_PROXY
                         ? pmx_profile_find_proxy_c(pf, r->target_id) != NULL
                         : r->target_kind == PMX_TARGET_CHAIN &&
                               pmx_profile_find_chain_c(pf, r->target_id) != NULL;
        if (!found && r->target_id != PMX_ID_NONE) {
            r->target_id = PMX_ID_NONE;
            repaired(ld, "a rule pointed at a proxy or chain that is not there");
        }
    }
    for (size_t i = 0; i < pf->chain_count; i++) {
        pmx_chain *c = &pf->chains[i];
        for (size_t h = 0; h < c->hop_count; h++) {
            if (c->hops[h] != PMX_ID_NONE &&
                pmx_profile_find_proxy_c(pf, c->hops[h]) == NULL) {
                c->hops[h] = PMX_ID_NONE;
                repaired(ld, "a chain pointed at a proxy that is not there");
            }
        }
    }
    EACH_LIST(NUMBER_THE_REST)
#undef EACH_LIST
#undef DROP_DUPLICATES
#undef NUMBER_THE_REST
}

static pmx_status read_root(loader *ld, const cJSON *root, pmx_profile *pf) {
    if (strcmp(pmx_json_str(root, "format", ""), PMX_PROFILE_FORMAT) != 0) {
        return PMX_ERR_PARSE;
    }
    int version = pmx_json_int(root, "version", 1);
    if (version > PMX_PROFILE_VERSION) {
        PMX_LOGE("The profile was written by a newer version (format %d).", version);
        return PMX_ERR_UNSUPPORTED;
    }
    read_label(ld, root, "label", pf->label, sizeof(pf->label), "Profile");
    pf->next_id = id_value(field(root, "next_id"));
    if (pf->next_id == PMX_ID_NONE) {
        pf->next_id = 1;
    }

    const cJSON *st = field(root, "settings");
    if (st != NULL) {
        pmx_profile_settings *set = &pf->settings;
        set->dns_through_proxy = read_flag(ld, st, "dns_through_proxy", true);
        set->demo_traffic = read_flag(ld, st, "demo_traffic", true);
        set->demo_interval_ms =
            clamp_int(pmx_json_int(st, "demo_interval_ms", 1500), 50, 3600000);
        set->autostart = read_flag(ld, st, "autostart", false);
        read_text(ld, st, "wireguard_path", set->wireguard_path,
                  sizeof(set->wireguard_path));
        read_text(ld, st, "openvpn_path", set->openvpn_path,
                  sizeof(set->openvpn_path));
        const cJSON *ck = field(st, "check");
        if (ck != NULL) {
            read_text(ld, ck, "probe_host", set->check.probe_host,
                      sizeof(set->check.probe_host));
            if (set->check.probe_host[0] == '\0') {
                pmx_strlcpy(set->check.probe_host, "example.com",
                            sizeof(set->check.probe_host));
            }
            if (!read_port(ck, "probe_port", 443, &set->check.probe_port)) {
                set->check.probe_port = 443;
            }
            set->check.timeout_ms =
                clamp_int(pmx_json_int(ck, "timeout_ms", 5000), 500, 30000);
            set->check.measure_egress_ip =
                read_flag(ld, ck, "measure_egress_ip", false);
            set->check.measure_ping = read_flag(ld, ck, "measure_ping", true);
            read_text(ld, ck, "egress_service", set->check.egress_service,
                      sizeof(set->check.egress_service));
            read_text(ld, ck, "egress_path", set->check.egress_path,
                      sizeof(set->check.egress_path));
            if (set->check.egress_path[0] == '\0') {
                pmx_strlcpy(set->check.egress_path, "/",
                            sizeof(set->check.egress_path));
            }
        }
    }

    const cJSON *ldn = field(root, "lockdown");
    if (ldn != NULL) {
        int mode = read_enum(ldn, "mode", PMX_LOCKDOWN_MODE__COUNT);
        if (mode < 0) {
            repaired(ld, "the lockdown mode was not one this version knows; it "
                         "is now fail closed");
            mode = PMX_LOCKDOWN_FAIL_CLOSED;
        }
        pf->lockdown.mode = (pmx_lockdown_mode)mode;
        pf->lockdown.block_until_verified =
            read_flag(ld, ldn, "block_until_verified", true);
        pf->lockdown.block_dns_leak = read_flag(ld, ldn, "block_dns_leak", true);
        pf->lockdown.block_ipv6 = read_flag(ld, ldn, "block_ipv6", true);
        pf->lockdown.health_interval_ms =
            clamp_int(pmx_json_int(ldn, "health_interval_ms", 4000), 500, 600000);
        pf->lockdown.failures_before_trip =
            clamp_int(pmx_json_int(ldn, "failures_before_trip", 2), 1, 100);
        pf->lockdown.successes_before_restore =
            clamp_int(pmx_json_int(ldn, "successes_before_restore", 2), 1, 100);
    }

    /* Out of memory halfway is an error like any other: half a profile, saved on
     * exit, would replace the whole one. */
#define READ_LIST(key, type, append, read)                                      \
    do {                                                                        \
        const cJSON *arr = read_list(ld, root, key);                            \
        const cJSON *o = NULL;                                                  \
        cJSON_ArrayForEach(o, arr) {                                            \
            type *item = append(pf);                                            \
            if (item == NULL) {                                                 \
                return PMX_ERR_NO_MEMORY;                                       \
            }                                                                   \
            read(ld, o, item);                                                  \
        }                                                                       \
    } while (0)
    READ_LIST("proxies", pmx_proxy, append_proxy, proxy_from_json);
    READ_LIST("chains", pmx_chain, append_chain, chain_from_json);
    READ_LIST("vpns", pmx_vpn, append_vpn, vpn_from_json);
    READ_LIST("rules", pmx_rule, append_rule, rule_from_json);
#undef READ_LIST
    const cJSON *dr = field(root, "default_rule");
    if (dr != NULL) {
        rule_from_json(ld, dr, &pf->default_rule);
    }
    fix_ids(ld, pf);

    if (ld->bad_field != NULL) {
        PMX_LOGE("Profile refused: \"%s\" is too long or not of the expected "
                 "kind.",
                 ld->bad_field);
        return PMX_ERR_PARSE;
    }
    return PMX_OK;
}

pmx_status pmx_profile_from_json(pmx_profile *pf, const char *json) {
    if (pf == NULL || json == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    /* Text after the closing brace means the file is not what was written. */
    cJSON *root = cJSON_ParseWithOpts(json, NULL, true);
    if (root == NULL) {
        return PMX_ERR_PARSE;
    }
    loader ld = {0};
    pmx_profile tmp;
    pmx_profile_init(&tmp);
    pmx_status st = read_root(&ld, root, &tmp);
    cJSON_Delete(root);
    if (st != PMX_OK) {
        pmx_profile_free(&tmp);
        return st;
    }
    pmx_profile_free(pf);
    *pf = tmp;
    return PMX_OK;
}

void pmx_profile_string_free(char *s) { free(s); }

/* ------------------------------------------------------------ file I/O */

/* Rules with every pattern full come to a few MB at most. */
#define PMX_MAX_PROFILE_BYTES (64u * 1024u * 1024u)

/* On-disk container for a sealed profile:
 *   [0..7]   magic "PMXSEAL\0"      (trailing NUL: never mistaken for text JSON)
 *   [8..11]  uint32 LE format version
 *   [12..15] uint32 LE sealed-payload length N
 *   [16..]   N bytes of sealed blob (from pmx_protect_seal)
 * A legacy plaintext profile is raw JSON and starts with '{' (or whitespace),
 * so the magic distinguishes the two unambiguously on load. */
static const unsigned char PMX_SEAL_MAGIC[8] = {'P', 'M', 'X', 'S',
                                                'E', 'A', 'L', 0};
#define PMX_SEAL_HEADER 16u
#define PMX_SEAL_VERSION 1u

static void put_u32le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

static uint32_t get_u32le(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static bool looks_sealed(const unsigned char *buf, size_t len) {
    return buf != NULL && len >= PMX_SEAL_HEADER &&
           memcmp(buf, PMX_SEAL_MAGIC, sizeof(PMX_SEAL_MAGIC)) == 0;
}

pmx_status pmx_profile_save(const pmx_profile *pf, const char *path) {
    if (pf == NULL || path == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    char *json = NULL;
    pmx_status st = pmx_profile_to_json(pf, &json);
    if (st != PMX_OK) {
        return st;
    }
    size_t json_len = strlen(json);

    /* Read it back before it replaces the file. The JSON writer drops an item it
     * has no memory for without saying so, and a text this version would refuse
     * to load must not reach the disk either. */
    pmx_profile back;
    pmx_profile_init(&back);
    st = pmx_profile_from_json(&back, json);
    bool whole = st == PMX_OK && back.proxy_count == pf->proxy_count &&
                 back.rule_count == pf->rule_count &&
                 back.chain_count == pf->chain_count &&
                 back.vpn_count == pf->vpn_count;
    pmx_profile_free(&back);
    if (!whole) {
        pmx_protect_wipe(json, json_len);
        pmx_profile_string_free(json);
        PMX_LOGE("Profile '%s' did not survive being written out; nothing saved.",
                 pf->label);
        return st == PMX_OK ? PMX_ERR_NO_MEMORY : st;
    }

    if (pmx_protect_available()) {
        void *sealed = NULL;
        size_t sealed_len = 0;
        st = pmx_protect_seal(json, json_len, &sealed, &sealed_len);
        pmx_protect_wipe(json, json_len); /* scrub the cleartext copy */
        pmx_profile_string_free(json);
        if (st != PMX_OK) {
            PMX_LOGE("Sealing profile '%s' failed (%s); nothing written.",
                     pf->label, pmx_status_str(st));
            return st;
        }
        if (sealed_len > 0xFFFFFFFFu) {
            pmx_protect_free(sealed);
            return PMX_ERR_IO;
        }
        size_t total = PMX_SEAL_HEADER + sealed_len;
        unsigned char *container = (unsigned char *)malloc(total);
        if (container == NULL) {
            pmx_protect_free(sealed);
            return PMX_ERR_NO_MEMORY;
        }
        memcpy(container, PMX_SEAL_MAGIC, sizeof(PMX_SEAL_MAGIC));
        put_u32le(container + 8, PMX_SEAL_VERSION);
        put_u32le(container + 12, (uint32_t)sealed_len);
        memcpy(container + PMX_SEAL_HEADER, sealed, sealed_len);
        pmx_protect_free(sealed);

        st = pmx_fs_write_atomic(path, container, total);
        free(container);
        if (st != PMX_OK) {
            return st;
        }
        PMX_LOGI("Saved profile '%s' to %s (sealed at rest)", pf->label, path);
        return PMX_OK;
    }

    /* No at-rest crypto provider on this platform: write plaintext, loudly. */
    st = pmx_fs_write_atomic(path, json, json_len);
    pmx_protect_wipe(json, json_len);
    pmx_profile_string_free(json);
    if (st != PMX_OK) {
        return st;
    }
    PMX_LOGW("Saved profile '%s' to %s (PLAINTEXT: no at-rest encryption "
             "provider on this platform)",
             pf->label, path);
    return PMX_OK;
}

pmx_status pmx_profile_load(pmx_profile *pf, const char *path) {
    if (pf == NULL || path == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    char *buf = NULL;
    size_t len = 0;
    pmx_status st = pmx_fs_read(path, PMX_MAX_PROFILE_BYTES, &buf, &len);
    if (st != PMX_OK) {
        return st;
    }

    if (looks_sealed((const unsigned char *)buf, len)) {
        uint32_t ver = get_u32le((const unsigned char *)buf + 8);
        uint32_t plen = get_u32le((const unsigned char *)buf + 12);
        /* looks_sealed() guaranteed len >= PMX_SEAL_HEADER, so the subtraction
         * is safe and avoids overflowing plen + PMX_SEAL_HEADER (which on a
         * 32-bit size_t could wrap and let an over-long payload past the check
         * into pmx_protect_unseal). */
        if (ver != PMX_SEAL_VERSION || plen > len - PMX_SEAL_HEADER) {
            free(buf);
            PMX_LOGE("Profile %s has an unrecognized or truncated sealed header.",
                     path);
            return PMX_ERR_PARSE;
        }
        if (!pmx_protect_available()) {
            free(buf);
            PMX_LOGE("Profile %s is sealed but this build has no at-rest crypto "
                     "provider to open it.",
                     path);
            return PMX_ERR_UNSUPPORTED;
        }
        void *plain = NULL;
        size_t plain_len = 0;
        st = pmx_protect_unseal(buf + PMX_SEAL_HEADER, plen, &plain, &plain_len);
        free(buf);
        if (st != PMX_OK) {
            PMX_LOGE("Profile %s could not be decrypted (%s). It was likely "
                     "created by a different user or on another machine.",
                     path, pmx_status_str(st));
            return PMX_ERR_CRYPTO;
        }
        /* cJSON wants a NUL-terminated string; the sealed payload is not. */
        char *json = (char *)malloc(plain_len + 1);
        if (json == NULL) {
            pmx_protect_wipe(plain, plain_len);
            pmx_protect_free(plain);
            return PMX_ERR_NO_MEMORY;
        }
        memcpy(json, plain, plain_len);
        json[plain_len] = '\0';
        pmx_protect_wipe(plain, plain_len);
        pmx_protect_free(plain);

        st = pmx_profile_from_json(pf, json);
        pmx_protect_wipe(json, plain_len);
        free(json);
        if (st == PMX_OK) {
            pmx_strlcpy(pf->path, path, sizeof(pf->path));
            PMX_LOGI("Loaded profile '%s' from %s (sealed)", pf->label, path);
        }
        return st;
    }

    /* Plain text: from an old version, another system, or written by hand. Loading
     * leaves it as it is; the next save seals it. */
    st = pmx_profile_from_json(pf, buf);
    pmx_protect_wipe(buf, len);
    free(buf);
    if (st != PMX_OK) {
        return st;
    }
    pmx_strlcpy(pf->path, path, sizeof(pf->path));

    PMX_LOGI("Loaded profile '%s' from %s (plain text)", pf->label, path);
    if (pmx_protect_available()) {
        PMX_LOGW("The profile is not encrypted. Save it once to encrypt it.");
    }
    return PMX_OK;
}

int pmx_profile_first_match(const pmx_profile *pf, const pmx_conn_query *q) {
    if (pf == NULL || q == NULL) {
        return -1;
    }
    for (size_t i = 0; i < pf->rule_count; i++) {
        if (pf->rules[i].enabled && pmx_rule_matches(&pf->rules[i], q)) {
            return (int)i;
        }
    }
    return -1;
}

int pmx_profile_shadowed_by(const pmx_profile *pf, size_t index) {
    if (pf == NULL || index >= pf->rule_count) {
        return -1;
    }
    for (size_t i = 0; i < index; i++) {
        if (pf->rules[i].enabled &&
            pmx_rule_covers(&pf->rules[i], &pf->rules[index])) {
            return (int)i;
        }
    }
    return -1;
}

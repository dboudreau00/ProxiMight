#include "pmx_ruleset.h"
#include "pmx_pattern.h"

#include <stdlib.h>
#include <string.h>

/* What a list of patterns is compared with. */
typedef enum text_kind {
    TEXT_PATH,     /* the program's path                                */
    TEXT_PROGRAM,  /* its file name, or the path                        */
    TEXT_ADDRESS,  /* the destination address, short spellings          */
    TEXT_ADDRESS6, /* the same, and IPv6 written out                    */
    TEXT_NAME,     /* the destination's name as in DNS                  */
    TEXT_READABLE  /* the name as people read it                        */
} text_kind;

/* A glob over folded text. Nearly all patterns in real rules are a word, or a word
 * with a '*' at one end, and the ends decide without walking the text. */
typedef struct glob {
    uint32_t at, len;       /* in set->text */
    uint32_t least;         /* shortest text that can match, in bytes */
    uint32_t head, tail;    /* literal bytes before the first and after the last wildcard */
    uint8_t kind;           /* text_kind */
    bool exact;             /* no wildcard */
    bool ends_only;         /* one run of '*' and nothing else to check */
} glob;

typedef struct literal {
    unsigned char ip[16];
} literal;

typedef struct range {
    uint16_t lo, hi;
} range;

typedef struct span {
    uint32_t first, count;
} span;

typedef struct rule {
    int index; /* in the profile */
    int strict;
    bool any_port, any_app, any_host;
    span ports, apps, names, addresses, literals;
} rule;

struct pmx_ruleset {
    rule *rules;
    size_t rule_count;
    range *ports;
    glob *globs;
    literal *literals;
    char *text;
    size_t port_count, glob_count, literal_count, text_len;
    size_t port_cap, glob_cap, literal_cap, text_cap;
    bool readable; /* some pattern needs the readable name */
};

/* ---- building ------------------------------------------------------------ */

static bool grow(void **array, size_t *cap, size_t need, size_t size) {
    if (need <= *cap) {
        return true;
    }
    size_t nc = *cap ? *cap : 64;
    while (nc < need) {
        nc *= 2;
    }
    void *na = realloc(*array, nc * size);
    if (na == NULL) {
        return false;
    }
    *array = na;
    *cap = nc;
    return true;
}

/* Fold case (and slashes) into `out`, which has room for FOLDED(length) bytes. */
#define FOLDED(n) (2 * (n) + 1) /* a few letters get a byte longer */

static size_t fold(const char *p, const char *end, bool path, char *out) {
    char *w = out;
    while (p < end) {
        uint32_t c = pmx_next_char(&p, end);
        if (c >= PMX_STRAY_BYTE) {
            *w++ = (char)(c - PMX_STRAY_BYTE);
            continue;
        }
        c = (path && c == '/') ? '\\' : pmx_fold_char(c);
        if (c < 0x80) {
            *w++ = (char)c;
        } else if (c < 0x800) {
            *w++ = (char)(0xC0 | (c >> 6));
            *w++ = (char)(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            *w++ = (char)(0xE0 | (c >> 12));
            *w++ = (char)(0x80 | ((c >> 6) & 0x3F));
            *w++ = (char)(0x80 | (c & 0x3F));
        } else {
            *w++ = (char)(0xF0 | (c >> 18));
            *w++ = (char)(0x80 | ((c >> 12) & 0x3F));
            *w++ = (char)(0x80 | ((c >> 6) & 0x3F));
            *w++ = (char)(0x80 | (c & 0x3F));
        }
    }
    return (size_t)(w - out);
}

static bool add_glob(pmx_ruleset *set, const char *p, const char *end, text_kind kind) {
    size_t n = (size_t)(end - p);
    if (!grow((void **)&set->globs, &set->glob_cap, set->glob_count + 1, sizeof(glob)) ||
        !grow((void **)&set->text, &set->text_cap, set->text_len + FOLDED(n), 1)) {
        return false;
    }
    glob *g = &set->globs[set->glob_count++];
    char *t = set->text + set->text_len;
    memset(g, 0, sizeof(*g));
    g->at = (uint32_t)set->text_len;
    g->len = (uint32_t)fold(p, end, kind == TEXT_PATH, t);
    g->kind = (uint8_t)kind;
    set->text_len += g->len;

    uint32_t stars = 0, single = 0, last = 0;
    bool stray = false;
    for (const char *c = t; c < t + g->len;) {
        const char *start = c;
        uint32_t ch = pmx_next_char(&c, t + g->len);
        stray = stray || ch >= PMX_STRAY_BYTE;
        if (ch == '*' || ch == '?') {
            if (stars + single == 0) {
                g->head = (uint32_t)(start - t);
            }
            stars += ch == '*';
            single += ch == '?';
            last = (uint32_t)(c - t);
        }
    }
    g->exact = stars + single == 0;
    g->least = g->len - stars; /* '?' takes a byte at least */
    g->tail = g->exact ? 0 : g->len - last;
    g->ends_only = single == 0 && stars > 0 && g->head + stars + g->tail == g->len;
    if (stray) {
        /* A stray byte in the pattern equals only a stray byte in the text, which
         * comparing bytes cannot tell from the middle of a character. */
        g->exact = g->ends_only = false;
        g->head = g->tail = 0;
    }
    return true;
}

static bool add_rule(pmx_ruleset *set, const pmx_rule *src, int index) {
    port_kind ports = pmx_rule_ports(src);
    if (!src->enabled || ports == PORTS_NONE) {
        return true; /* never matches */
    }
    rule *r = &set->rules[set->rule_count];
    memset(r, 0, sizeof(*r));
    r->index = index;
    r->strict = pmx_strictness(src->action);
    r->any_port = ports == PORTS_ANY;
    r->any_app = src->app_pattern[0] == '\0';
    r->any_host = src->host_pattern[0] == '\0';

    r->ports.first = (uint32_t)set->port_count;
    const char *spec = src->port_spec;
    long lo, hi;
    while (!r->any_port && pmx_next_port_range(&spec, &lo, &hi)) {
        if (!grow((void **)&set->ports, &set->port_cap, set->port_count + 1, sizeof(range))) {
            return false;
        }
        set->ports[set->port_count].lo = (uint16_t)lo;
        set->ports[set->port_count++].hi = (uint16_t)hi;
        r->ports.count++;
    }

    segment s;
    r->apps.first = (uint32_t)set->glob_count;
    for (const char *list = src->app_pattern; pmx_next_segment(&list, &s);) {
        bool path = false;
        for (const char *p = s.p; p < s.end; p++) {
            path = path || pmx_is_path_sep(*p);
        }
        if (!add_glob(set, s.p, s.end, path ? TEXT_PATH : TEXT_PROGRAM)) {
            return false;
        }
        r->apps.count++;
    }

    /* Addresses first and names after them, because the names of a flow are asked
     * about one by one and its address only once. */
    r->literals.first = (uint32_t)set->literal_count;
    for (int names = 0; names < 2; names++) {
        span *to = names ? &r->names : &r->addresses;
        to->first = (uint32_t)set->glob_count;
        for (const char *list = src->host_pattern; pmx_next_segment(&list, &s);) {
            host_pattern p;
            pmx_read_host_pattern(&s, &p);
            const char *end = p.text + strlen(p.text);
            if (p.kind == HOST_ANY) {
                r->any_host = true;
            } else if (p.kind == HOST_LITERAL && !names) {
                if (!grow((void **)&set->literals, &set->literal_cap, set->literal_count + 1,
                          sizeof(literal))) {
                    return false;
                }
                memcpy(set->literals[set->literal_count++].ip, p.ip, 16);
                r->literals.count++;
            } else if ((p.kind == HOST_NAME) == (names == 1) && end > p.text &&
                       (p.kind == HOST_NAME || p.kind == HOST_ADDRESS)) {
                text_kind kind = p.kind == HOST_ADDRESS
                                     ? (strchr(p.text, ':') ? TEXT_ADDRESS6 : TEXT_ADDRESS)
                                     : (p.readable ? TEXT_READABLE : TEXT_NAME);
                set->readable = set->readable || p.readable;
                if (!add_glob(set, p.text, end, kind)) {
                    return false;
                }
                to->count++;
            }
        }
    }
    set->rule_count++;
    return true;
}

pmx_ruleset *pmx_ruleset_build(const pmx_rule *rules, size_t count) {
    pmx_ruleset *set = (pmx_ruleset *)calloc(1, sizeof(*set));
    if (set == NULL) {
        return NULL;
    }
    set->rules = (rule *)calloc(count ? count : 1, sizeof(rule));
    bool ok = set->rules != NULL;
    for (size_t i = 0; ok && i < count; i++) {
        ok = add_rule(set, &rules[i], (int)i);
    }
    if (!ok) {
        pmx_ruleset_free(set);
        return NULL;
    }
    return set;
}

void pmx_ruleset_free(pmx_ruleset *set) {
    if (set == NULL) {
        return;
    }
    free(set->rules);
    free(set->ports);
    free(set->globs);
    free(set->literals);
    free(set->text);
    free(set);
}

/* ---- asking -------------------------------------------------------------- */

typedef struct folded {
    size_t len;
    char text[FOLDED(PMX_MAX_PATH)];
} folded;

typedef struct name_view {
    bool given;
    size_t len, readable_len;
    char text[FOLDED(PMX_NAME_BUF)];
    char readable[FOLDED(PMX_NAME_BUF)];
} name_view;

static void fold_into(folded *f, const char *text, bool path) {
    size_t n = text != NULL ? strlen(text) : 0;
    if (n >= PMX_MAX_PATH) {
        n = 0; /* longer than a flow can report */
    }
    f->len = n > 0 ? fold(text, text + n, path, f->text) : 0;
}

static bool glob_matches(const pmx_ruleset *set, const glob *g, const char *text,
                         size_t len) {
    const char *p = set->text + g->at;
    if (g->exact) {
        return len == g->len && memcmp(p, text, len) == 0;
    }
    if (len < g->least || memcmp(p, text, g->head) != 0 ||
        memcmp(p + g->len - g->tail, text + len - g->tail, g->tail) != 0) {
        return false;
    }
    return g->ends_only || pmx_match_range(p, p + g->len, text, text + len, 0);
}

static const folded NOTHING = {0};

int pmx_strictness(pmx_action a) {
    return a == PMX_ACTION_DIRECT ? 0 : a == PMX_ACTION_PROXY ? 1 : 2;
}

/* Could a program with more to it than is known match this rule? A pattern without a
 * wildcard and without a folder is about the name alone, since a path has folders. */
static bool app_might(const pmx_ruleset *set, const rule *r, const pmx_conn_query *q) {
    for (uint32_t i = 0; i < r->apps.count; i++) {
        const glob *g = &set->globs[r->apps.first + i];
        if (g->kind == TEXT_PATH ? q->path_unsure
                                 : q->name_unsure || (q->path_unsure && !g->exact)) {
            return true;
        }
    }
    return false;
}

static bool app_ok(const pmx_ruleset *set, const rule *r, const folded *name,
                   const folded *base, const folded *path) {
    for (uint32_t i = 0; i < r->apps.count; i++) {
        const glob *g = &set->globs[r->apps.first + i];
        if (g->kind == TEXT_PATH) {
            if (glob_matches(set, g, path->text, path->len)) {
                return true;
            }
        } else if (glob_matches(set, g, name->text, name->len) ||
                   (path->len > 0 && (glob_matches(set, g, base->text, base->len) ||
                                      glob_matches(set, g, path->text, path->len)))) {
            return true;
        }
    }
    return false;
}

static bool address_ok(const pmx_ruleset *set, const rule *r, const host_address *a,
                       size_t n) {
    for (size_t k = 0; k < n; k++) {
        for (uint32_t i = 0; i < r->literals.count; i++) {
            if (memcmp(set->literals[r->literals.first + i].ip, a[k].ip, 16) == 0) {
                return true;
            }
        }
        for (uint32_t i = 0; i < r->addresses.count; i++) {
            const glob *g = &set->globs[r->addresses.first + i];
            size_t texts = g->kind == TEXT_ADDRESS6 ? a[k].count : a[k].plain;
            for (size_t t = 0; t < texts; t++) {
                if (glob_matches(set, g, a[k].text[t], strlen(a[k].text[t]))) {
                    return true;
                }
            }
        }
    }
    return false;
}

static bool name_ok(const pmx_ruleset *set, const rule *r, const name_view *v) {
    for (uint32_t i = 0; v->given && i < r->names.count; i++) {
        const glob *g = &set->globs[r->names.first + i];
        if (g->kind == TEXT_READABLE ? glob_matches(set, g, v->readable, v->readable_len)
                                     : glob_matches(set, g, v->text, v->len)) {
            return true;
        }
    }
    return false;
}

static void view_name(const pmx_ruleset *set, name_view *v, const char *host) {
    char plain[PMX_NAME_BUF], readable[PMX_NAME_BUF];
    v->given = false;
    if (host == NULL) {
        return;
    }
    pmx_plain_name(host, plain);
    v->given = plain[0] != '\0';
    v->len = fold(plain, plain + strlen(plain), false, v->text);
    if (set->readable) {
        pmx_readable_name(plain, readable);
        v->readable_len = fold(readable, readable + strlen(readable), false, v->readable);
    }
}

static void fold_address(host_address *a) {
    for (size_t t = 0; t < a->count; t++) {
        for (char *c = a->text[t]; *c != '\0'; c++) { /* ASCII by definition */
            *c = (char)pmx_fold_char((unsigned char)*c);
        }
    }
}

void pmx_ruleset_first_match(const pmx_ruleset *set, const pmx_conn_query *q,
                             const char *const *hosts, size_t host_count, int *first,
                             int *maybe) {
    if (host_count > PMX_MAX_NAMES) {
        host_count = PMX_MAX_NAMES;
    }
    const bool unsure = q->name_unsure || q->path_unsure;
    int strictest[PMX_MAX_NAMES];
    folded name, base, path;
    fold_into(&name, q->app_name, false);
    fold_into(&path, q->app_path, true);
    fold_into(&base, q->app_path != NULL ? pmx_base_name(q->app_path) : NULL, false);

    host_address shared, own[PMX_MAX_NAMES];
    bool has_own[PMX_MAX_NAMES];
    name_view names[PMX_MAX_NAMES];
    size_t shared_count = pmx_view_address(&shared, q->host_ip) ? 1 : 0;
    if (shared_count > 0) {
        fold_address(&shared);
    }
    for (size_t h = 0; h < host_count; h++) {
        first[h] = strictest[h] = -1;
        if (maybe != NULL) {
            maybe[h] = -1;
        }
        names[h].given = false;
        /* Without a known name the "host" is the address over again. */
        bool again = shared_count > 0 && hosts[h] != NULL && strcmp(hosts[h], q->host_ip) == 0;
        has_own[h] = !again && pmx_view_address(&own[h], hosts[h]);
        if (has_own[h]) {
            fold_address(&own[h]);
        } else if (!again) {
            view_name(set, &names[h], hosts[h]);
        }
    }

    size_t open = host_count;
    for (size_t i = 0; i < set->rule_count && open > 0; i++) {
        const rule *r = &set->rules[i];
        bool port = r->any_port;
        for (uint32_t k = 0; !port && k < r->ports.count; k++) {
            const range *p = &set->ports[r->ports.first + k];
            port = q->port >= p->lo && q->port <= p->hi;
        }
        if (!port) {
            continue;
        }
        /* What is known of an unsure program settles nothing: a cut name can look like
         * another program's. */
        const bool sure =
            r->any_app ||
            (!unsure ? app_ok(set, r, &name, &base, &path)
                     : !q->name_unsure && app_ok(set, r, &name, &name, &NOTHING));
        if (!sure && !(unsure && app_might(set, r, q))) {
            continue;
        }
        bool all = r->any_host || address_ok(set, r, &shared, shared_count);
        for (size_t h = 0; h < host_count; h++) {
            if (first[h] >= 0 || !(all || name_ok(set, r, &names[h]) ||
                                   (has_own[h] && address_ok(set, r, &own[h], 1)))) {
                continue;
            }
            if (sure) {
                first[h] = r->index;
                open--;
            } else if (r->strict > strictest[h]) {
                strictest[h] = r->strict;
                if (maybe != NULL) {
                    maybe[h] = r->index;
                }
            }
        }
    }
}

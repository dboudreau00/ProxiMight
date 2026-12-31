#include "proximight/pmx_rule.h"
#include "pmx_ip.h"
#include "pmx_pattern.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h> /* LCMapStringEx, IdnToAscii */
#endif

void pmx_rule_init(pmx_rule *r) {
    if (r == NULL) {
        return;
    }
    memset(r, 0, sizeof(*r));
    r->enabled = true;
    /* DIRECT, not PROXY. A fresh rule has empty patterns, so it matches EVERY
     * connection; defaulting to PROXY with target_kind == NONE resolved to a
     * verdict of "proxy via nothing" (via_count == 0), which the backend treats
     * as un-routable — blocking all traffic machine-wide under fail-closed, or
     * letting it out direct under fail-open, from the instant "Add rule" is
     * clicked and until the user finishes configuring it. Direct makes a new
     * rule inert (it is appended last, so it behaves like the default rule)
     * until the user deliberately gives it an action. */
    r->action = PMX_ACTION_DIRECT;
    r->target_kind = PMX_TARGET_NONE;
    pmx_strlcpy(r->name, "New rule", sizeof(r->name));
}

const char *pmx_action_str(pmx_action a) {
    switch (a) {
    case PMX_ACTION_DIRECT: return "Direct";
    case PMX_ACTION_PROXY:  return "Proxy";
    case PMX_ACTION_BLOCK:  return "Block";
    case PMX_ACTION__COUNT: break;
    }
    return "?";
}

/* ---- text ---------------------------------------------------------------- */

static bool is_blank(char c) {
    return c == ' ' || (c >= '\t' && c <= '\r');
}

bool pmx_is_path_sep(char c) { return c == '\\' || c == '/'; }

/* A byte that is not valid UTF-8 comes back as a value of its own, so it can only
 * ever equal the same stray byte. */
uint32_t pmx_next_char(const char **p, const char *end) {
    const unsigned char *s = (const unsigned char *)*p;
    size_t left = (size_t)(end - *p);
    uint32_t c = s[0];
    size_t n = 1;
    if (c >= 0xC2 && c < 0xE0) n = 2;
    else if (c >= 0xE0 && c < 0xF0) n = 3;
    else if (c >= 0xF0 && c < 0xF5) n = 4;
    if (n > 1 && n <= left) {
        uint32_t v = c & (0x7Fu >> n);
        size_t i = 1;
        while (i < n && (s[i] & 0xC0u) == 0x80u) {
            v = (v << 6) | (s[i++] & 0x3Fu);
        }
        bool overlong = (n == 3 && v < 0x800) || (n == 4 && v < 0x10000);
        if (i == n && !overlong && v <= 0x10FFFF && (v & ~0x7FFu) != 0xD800) {
            *p += n;
            return v;
        }
    }
    *p += 1;
    return c < 0x80 ? c : PMX_STRAY_BYTE + c;
}

/* tolower() only knows ASCII, and file names are not
 * ASCII everywhere: CAFÉ.EXE and café.exe are the same file. */
uint32_t pmx_fold_char(uint32_t c) {
    if (c < 0x80) {
        return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
    }
#if defined(_WIN32)
    /* Without a "linguistic" flag this uses the file system's own case table. */
    if (c < 0x10000) {
        WCHAR in = (WCHAR)c, out = 0;
        if (LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, &in, 1, &out, 1,
                          NULL, NULL, 0) == 1 &&
            out >= 0x80) {
            return out;
        }
    }
#else
    /* towupper() depends on the locale, so cover the common scripts here. */
    if ((c >= 0xE0 && c <= 0xFE && c != 0xF7) || (c >= 0x3B1 && c <= 0x3C9 && c != 0x3C2) ||
        (c >= 0x430 && c <= 0x44F)) {
        return c - 0x20;
    }
    if (c >= 0x450 && c <= 0x45F) {
        return c - 0x50;
    }
    if (c == 0xFF) {
        return 0x178;
    }
    if ((c >= 0x100 && c <= 0x137 && c != 0x131) || (c >= 0x14A && c <= 0x177) ||
        (c >= 0x460 && c <= 0x481) || (c >= 0x48A && c <= 0x4BF)) {
        return c & ~1u;
    }
    if ((c >= 0x139 && c <= 0x148) || (c >= 0x179 && c <= 0x17E)) {
        return (c & 1u) ? c : c - 1;
    }
#endif
    return c;
}

bool pmx_match_range(const char *p, const char *pe, const char *t,
                        const char *te, unsigned flags) {
    const char *star_p = NULL;
    const char *star_t = NULL;
    while (t < te) {
        const char *pn = p, *tn = t;
        uint32_t tc = pmx_next_char(&tn, te);
        if (p < pe) {
            uint32_t pc = pmx_next_char(&pn, pe);
            if (pc == '*') {
                star_p = p = pn;
                star_t = t;
                continue;
            }
            bool same;
            if (pc == '?') {
                same = !((flags & MATCH_PATTERN) && tc == '*');
            } else {
                same = pc == tc || ((flags & MATCH_CI) && pmx_fold_char(pc) == pmx_fold_char(tc)) ||
                       ((flags & MATCH_PATH) && (pc == '/' || pc == '\\') &&
                        (tc == '/' || tc == '\\'));
            }
            if (same) {
                p = pn;
                t = tn;
                continue;
            }
        }
        if (star_p == NULL) {
            return false;
        }
        pmx_next_char(&star_t, te); /* let the last '*' take one more */
        p = star_p;
        t = star_t;
    }
    while (p < pe && *p == '*') {
        p++;
    }
    return p == pe;
}

bool pmx_glob_match(const char *pattern, const char *text, bool ci) {
    if (pattern == NULL || text == NULL) {
        return false;
    }
    return pmx_match_range(pattern, pattern + strlen(pattern), text,
                       text + strlen(text), ci ? MATCH_CI : 0u);
}

bool pmx_next_segment(const char **list, segment *out) {
    const char *s = *list;
    while (*s != '\0') {
        const char *e = s;
        while (*e != '\0' && *e != ';') {
            e++;
        }
        *list = *e == ';' ? e + 1 : e;
        out->p = s;
        out->end = e;
        while (out->p < out->end && is_blank(*out->p)) out->p++;
        while (out->end > out->p && is_blank(out->end[-1])) out->end--;
        if (out->end > out->p) {
            return true;
        }
        s = *list;
    }
    return false;
}

static bool segment_matches(const segment *s, const char *text, unsigned flags) {
    return pmx_match_range(s->p, s->end, text, text + strlen(text), flags);
}

static bool segment_is_any(const segment *s) {
    for (const char *p = s->p; p < s->end; p++) {
        if (*p != '*') {
            return false;
        }
    }
    return true;
}

static bool segment_has(const segment *s, bool (*test)(char)) {
    for (const char *p = s->p; p < s->end; p++) {
        if (test(*p)) {
            return true;
        }
    }
    return false;
}

bool pmx_glob_list_match(const char *list, const char *text, bool ci) {
    if (list == NULL || list[0] == '\0') {
        return true; /* "any" */
    }
    segment s;
    while (pmx_next_segment(&list, &s)) {
        if (segment_matches(&s, text ? text : "", ci ? MATCH_CI : 0u)) {
            return true;
        }
    }
    return false;
}

/* ---- applications -------------------------------------------------------- */

const char *pmx_base_name(const char *path) {
    const char *name = path;
    for (const char *p = path; *p != '\0'; ++p) {
        if (pmx_is_path_sep(*p)) {
            name = p + 1;
        }
    }
    return name;
}

static bool app_matches(const char *list, const char *name, const char *path) {
    name = name ? name : "";
    path = path ? path : "";
    segment s;
    while (pmx_next_segment(&list, &s)) {
        if (segment_has(&s, pmx_is_path_sep)) {
            if (segment_matches(&s, path, MATCH_CI | MATCH_PATH)) {
                return true;
            }
        } else if (segment_matches(&s, name, MATCH_CI) ||
                   (path[0] != '\0' &&
                    /* app_name is a short buffer; the path has the whole name. */
                    (segment_matches(&s, pmx_base_name(path), MATCH_CI) ||
                     segment_matches(&s, path, MATCH_CI)))) {
            return true;
        }
    }
    return false;
}

/* An absolute path in the form the system reports for a running program. Any
 * other spelling (relative, "..", trailing dot) would never match one. */
static bool is_plain_path(const char *p) {
#if defined(_WIN32)
    if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
        p[1] == ':' && pmx_is_path_sep(p[2])) {
        p += 3;
    } else if (pmx_is_path_sep(p[0]) && pmx_is_path_sep(p[1])) {
        p += 2;
    } else {
        return false;
    }
#else
    if (*p++ != '/') {
        return false;
    }
#endif
    for (;;) {
        const char *start = p;
        while (*p != '\0' && !pmx_is_path_sep(*p)) {
            p++;
        }
        if (p == start || p[-1] == '.' || p[-1] == ' ') {
            return false;
        }
        if (*p++ == '\0') {
            return true;
        }
    }
}

static bool draft_from_apps(pmx_rule *out, int count, const char *const *paths,
                            bool exact) {
    if (!out || !paths || count <= 0) return false;
    pmx_rule draft;
    pmx_rule_init(&draft);
    size_t used = 0;
    int kept = 0;
    for (int i = 0; i < count; ++i) {
        if (!paths[i]) return false;
        const char *name = pmx_base_name(paths[i]);
        const char *want = exact ? paths[i] : name;
        size_t name_len = strlen(name), n = strlen(want);
        /* Paths are reported in PMX_MAX_PATH bytes. A cut-off one, a list
         * separator or a wildcard would change what the rule applies to. */
        if (name_len <= 4 || n >= PMX_MAX_PATH || is_blank(*name) ||
            !pmx_glob_match("*.exe", name, true) || (exact && !is_plain_path(want)))
            return false;
        for (const char *p = want; *p; ++p)
            if ((unsigned char)*p < 0x20 || *p == ';' || *p == '*' || *p == '?') return false;
        if (used && (exact ? app_matches(draft.app_pattern, NULL, want)
                           : app_matches(draft.app_pattern, want, NULL)))
            continue;
        if (used + (used ? 1u : 0u) + n >= sizeof(draft.app_pattern)) return false;
        if (used) draft.app_pattern[used++] = ';';
        memcpy(draft.app_pattern + used, want, n + 1);
        used += n;
        ++kept;
    }
    const char *title = pmx_base_name(draft.app_pattern);
    pmx_strlcpy(draft.name, kept > 1 ? "Application group"
                            : strlen(title) < sizeof(draft.name) ? title : "Application rule",
                sizeof(draft.name));
    draft.action = PMX_ACTION_PROXY;
    draft.target_kind = PMX_TARGET_PROXY;
    *out = draft;
    return true;
}

bool pmx_rule_from_apps(pmx_rule *out, int count, const char *const *paths) {
    return draft_from_apps(out, count, paths, false);
}

bool pmx_rule_from_app_paths(pmx_rule *out, int count, const char *const *paths) {
    return draft_from_apps(out, count, paths, true);
}

/* ---- hosts ---------------------------------------------------------------
 *
 * A pattern is about addresses or about names, never both. Whoever runs evil.com
 * picks the names under it, "10.evil.com" included; if "10.*" matched that text,
 * a rule that keeps the LAN direct would let any web site out of the proxy. And
 * "cafe*" is not meant for the address cafe::1. */

/* Characters a numeric address, or a pattern for some, can consist of. */
static bool is_v4_char(char c) {
    return (c >= '0' && c <= '9') || c == '.' || c == '*' || c == '?';
}
static bool is_v6_char(char c) {
    return is_v4_char(c) || c == ':' || c == '[' || c == ']' || c == '%' ||
           (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static bool not_v4_char(char c) { return !is_v4_char(c); }
static bool not_v6_char(char c) { return !is_v6_char(c); }
static bool is_colon(char c) { return c == ':'; }
static bool not_ascii(char c) { return ((unsigned char)c & 0x80u) != 0; }

static bool host_segment_is_any(const segment *s) {
    return segment_is_any(s) ||
           (s->end - s->p == 3 && memcmp(s->p, "*.*", 3) == 0);
}

static segment whole(const char *text) {
    segment s = {text, text + strlen(text)};
    return s;
}

/* An input method in full-width mode writes ten as "１０", and the ideographic full
 * stop is a dot in host names. Browsers read both, so rules do too. `out` is at
 * least as long as the segment. */
static void narrow(const segment *s, char *out) {
    const char *p = s->p;
    while (p < s->end) {
        const char *start = p;
        uint32_t c = pmx_next_char(&p, s->end);
        if (c >= 0xFF01 && c <= 0xFF5E) {
            *out++ = (char)(c - 0xFF01 + '!');
        } else if (c == 0x3002 || c == 0xFF61) {
            *out++ = '.';
        } else {
            memcpy(out, start, (size_t)(p - start));
            out += p - start;
        }
    }
    *out = '\0';
}

/* Names are compared the way DNS carries them, so "bücher.example" becomes
 * "xn--bcher-kva.example", label by label and with wildcards kept. False when a
 * label has no such form: a wildcard inside a non-ASCII label, a letter the old
 * and the new IDNA standard encode differently (Windows follows the old one, the
 * browsers the new), or a system without the conversion. */
static bool name_to_ascii(const char *name, char out[PMX_NAME_BUF]) {
    segment s = whole(name);
    if (!segment_has(&s, not_ascii)) {
        pmx_strlcpy(out, name, PMX_NAME_BUF);
        return strlen(name) < PMX_NAME_BUF;
    }
#if defined(_WIN32)
    size_t used = 0;
    for (const char *p = s.p;; p++) {
        segment label = {p, p};
        while (label.end < s.end && *label.end != '.') {
            label.end++;
        }
        p = label.end;
        char ascii[256];
        size_t n = (size_t)(label.end - label.p);
        const char *from = label.p;
        if (segment_has(&label, not_ascii)) {
            WCHAR wide[256], coded[256];
            for (const char *c = label.p; c < label.end; c++) {
                if (*c == '*' || *c == '?') {
                    return false;
                }
            }
            int w = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, label.p, (int)n,
                                        wide, 256);
            for (int i = 0; i < w; i++) {
                if (wide[i] == 0x00DF || wide[i] == 0x03C2 || wide[i] == 0x200C ||
                    wide[i] == 0x200D) {
                    return false;
                }
            }
            int c = w > 0 ? IdnToAscii(0, wide, w, coded, 256) : 0;
            for (int i = 0; i < c; i++) {
                /* The conversion can turn look-alikes into '*' or '?'. */
                bool plain = (coded[i] >= '0' && coded[i] <= '9') || coded[i] == '-' ||
                             (coded[i] >= 'a' && coded[i] <= 'z') || coded[i] == '_' ||
                             (coded[i] >= 'A' && coded[i] <= 'Z') || coded[i] == '.';
                if (!plain) {
                    return false;
                }
                ascii[i] = (char)coded[i];
            }
            if (c <= 0) {
                return false;
            }
            from = ascii;
            n = (size_t)c;
        }
        if (used + n + 2 > PMX_NAME_BUF) {
            return false;
        }
        memcpy(out + used, from, n);
        used += n;
        if (p == s.end) {
            out[used] = '\0';
            return true;
        }
        out[used++] = '.';
    }
#else
    return false;
#endif
}

/* "example.com." is example.com, spelled out to the root. */
static void drop_root_dot(char *name) {
    size_t n = strlen(name);
    if (n > 1 && name[n - 1] == '.') {
        name[n - 1] = '\0';
    }
}

void pmx_read_host_pattern(const segment *s, host_pattern *out) {
    char text[PMX_NAME_BUF];
    out->readable = false;
    out->text[0] = '\0';
    if ((size_t)(s->end - s->p) >= sizeof(text)) {
        out->kind = HOST_NAME; /* longer than a rule can hold: matches nothing */
        return;
    }
    narrow(s, text);
    segment t = whole(text);
    if (host_segment_is_any(&t)) {
        out->kind = HOST_ANY;
        return;
    }
    /* First the conversion, then the question what it is about: it can turn other
     * digits into plain ones as well. */
    bool ascii = name_to_ascii(text, out->text);
    if (!ascii) {
        pmx_strlcpy(out->text, text, sizeof(out->text));
    }
    pmx_strlcpy(text, out->text, sizeof(text));
    drop_root_dot(text);
    if (pmx_ip_mapped(text, out->ip)) {
        out->kind = HOST_LITERAL;
        return;
    }
    /* Letters may be hex digits, but only next to a colon. */
    t = whole(out->text);
    if (segment_has(&t, segment_has(&t, is_colon) ? not_v6_char : not_v4_char)) {
        out->kind = HOST_NAME;
        out->readable = !ascii;
        drop_root_dot(out->text);
    } else {
        out->kind = HOST_ADDRESS;
    }
}

/* An IPv6 address has many spellings, and "2001:db8:0:*" describes 2001:db8::5
 * although its usual text has no such beginning. So the groups are also written
 * out, without and with leading zeros, for patterns with a colon. */
bool pmx_view_address(host_address *a, const char *text) {
    if (text == NULL || !pmx_ip_mapped(text, a->ip) ||
        !pmx_ip_canonical(text, a->text[0], PMX_MAX_IP)) {
        return false;
    }
    a->count = 1;
    if (strcmp(text, a->text[0]) != 0 && strlen(text) < PMX_MAX_IP) {
        pmx_strlcpy(a->text[a->count++], text, PMX_MAX_IP);
    }
    a->plain = a->count;
    if (strchr(a->text[0], ':') != NULL) {
        for (int form = 0; form < 2; form++) {
            char *out = a->text[a->count++];
            size_t used = 0;
            for (int g = 0; g < 8; g++) {
                unsigned v = ((unsigned)a->ip[g * 2] << 8) | a->ip[g * 2 + 1];
                used += (size_t)snprintf(out + used, PMX_MAX_IP - used,
                                         form ? "%s%04x" : "%s%x", g ? ":" : "", v);
            }
        }
    }
    return true;
}

static bool address_matches(const host_pattern *p, const host_address *a) {
    segment s = whole(p->text);
    size_t n = segment_has(&s, is_colon) ? a->count : a->plain;
    for (size_t i = 0; i < n; i++) {
        if (segment_matches(&s, a->text[i], MATCH_CI)) {
            return true;
        }
    }
    return false;
}

void pmx_plain_name(const char *host, char out[PMX_NAME_BUF]) {
    char text[PMX_NAME_BUF];
    segment s = whole(host);
    if (strlen(host) >= sizeof(text)) {
        out[0] = '\0';
        return;
    }
    narrow(&s, text);
    if (!name_to_ascii(text, out)) {
        pmx_strlcpy(out, text, PMX_NAME_BUF);
    }
    drop_root_dot(out);
}

/* The way people read a name, for the patterns that have no other form. */
void pmx_readable_name(const char *plain, char out[PMX_NAME_BUF]) {
#if defined(_WIN32)
    if (pmx_glob_match("*xn--*", plain, true)) {
        WCHAR coded[PMX_NAME_BUF], wide[PMX_NAME_BUF];
        int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, plain, -1, coded,
                                    PMX_NAME_BUF);
        /* Raw: the checked variant applies the old standard and gives up. */
        n = n > 0 ? IdnToUnicode(IDN_RAW_PUNYCODE, coded, n, wide, PMX_NAME_BUF) : 0;
        if (n > 0 && WideCharToMultiByte(CP_UTF8, 0, wide, n, out, PMX_NAME_BUF, NULL,
                                         NULL) > 0) {
            return;
        }
    }
#endif
    pmx_strlcpy(out, plain, PMX_NAME_BUF);
}

static bool host_matches(const char *list, const char *host, const char *host_ip) {
    host_address a[2];
    size_t n = 0;
    char name[PMX_NAME_BUF] = "", readable[PMX_NAME_BUF];
    if (pmx_view_address(&a[n], host)) {
        n++;
    } else if (host != NULL) {
        pmx_plain_name(host, name);
    }
    if (pmx_view_address(&a[n], host_ip)) {
        n++;
    }
    segment s;
    while (pmx_next_segment(&list, &s)) {
        host_pattern p;
        pmx_read_host_pattern(&s, &p);
        if (p.kind == HOST_ANY) {
            return true;
        }
        if (p.kind == HOST_NAME && name[0] != '\0' && p.text[0] != '\0') {
            if (p.readable) {
                pmx_readable_name(name, readable);
            }
            if (pmx_glob_match(p.text, p.readable ? readable : name, true)) {
                return true;
            }
        }
        for (size_t i = 0; i < n; i++) {
            if ((p.kind == HOST_LITERAL && memcmp(p.ip, a[i].ip, 16) == 0) ||
                (p.kind == HOST_ADDRESS && address_matches(&p, &a[i]))) {
                return true;
            }
        }
    }
    return false;
}

/* ---- ports --------------------------------------------------------------- */

/* Read the next port or range of a spec that pmx_port_spec_validate accepts. Every
 * reader goes through here, so they cannot disagree. */
bool pmx_next_port_range(const char **spec, long *lo, long *hi) {
    const char *s = *spec;
    while (*s == ' ' || *s == ',') s++;
    char *end = NULL;
    long a = strtol(s, &end, 10);
    if (end == s) {
        return false;
    }
    s = end;
    long b = a;
    /* Spaces around the dash are fine: "8000 - 8080" is one range. */
    while (*s == ' ') s++;
    if (*s == '-') {
        s++;
        b = strtol(s, &end, 10);
        s = end;
    }
    *lo = a < b ? a : b;
    *hi = a < b ? b : a;
    *spec = s;
    return true;
}

port_kind pmx_rule_ports(const pmx_rule *r) {
    if (r->port_spec[0] == '\0') {
        return PORTS_ANY;
    }
    if (pmx_port_spec_validate(r->port_spec) == PMX_OK) {
        return PORTS_LISTED;
    }
    return r->action == PMX_ACTION_DIRECT ? PORTS_NONE : PORTS_ANY;
}

bool pmx_port_spec_match(const char *spec, pmx_port port) {
    if (spec == NULL || spec[0] == '\0') {
        return true;
    }
    if (pmx_port_spec_validate(spec) != PMX_OK) {
        return false;
    }
    long lo, hi;
    while (pmx_next_port_range(&spec, &lo, &hi)) {
        if ((long)port >= lo && (long)port <= hi) {
            return true;
        }
    }
    return false;
}

pmx_status pmx_port_spec_validate(const char *spec) {
    if (spec == NULL || spec[0] == '\0') {
        return PMX_OK;
    }
    const char *s = spec;
    bool saw_number = false;
    while (*s != '\0') {
        while (*s == ' ' || *s == ',') s++;
        if (*s == '\0') break;
        char *end = NULL;
        long a = strtol(s, &end, 10);
        if (end == s || a < 0 || a > 65535) {
            return PMX_ERR_PARSE;
        }
        s = end;
        while (*s == ' ') s++; /* "8000 - 8080" — must agree with match() */
        if (*s == '-') {
            s++;
            while (*s == ' ') s++;
            long b = strtol(s, &end, 10);
            if (end == s || b < 0 || b > 65535) {
                return PMX_ERR_PARSE;
            }
            s = end;
        }
        saw_number = true;
        while (*s == ' ') s++;
        if (*s != '\0' && *s != ',') {
            return PMX_ERR_PARSE;
        }
    }
    return saw_number ? PMX_OK : PMX_ERR_PARSE;
}

bool pmx_host_pattern_needs_names(const char *pattern) {
    if (pattern == NULL) {
        return false;
    }
    segment s;
    while (pmx_next_segment(&pattern, &s)) {
        host_pattern p;
        pmx_read_host_pattern(&s, &p);
        if (p.kind == HOST_NAME) {
            return true;
        }
    }
    return false;
}

bool pmx_rule_matches(const pmx_rule *r, const pmx_conn_query *q) {
    if (r == NULL || q == NULL) {
        return false;
    }
    port_kind ports = pmx_rule_ports(r);
    return ports != PORTS_NONE &&
           (ports == PORTS_ANY || pmx_port_spec_match(r->port_spec, q->port)) &&
           (r->app_pattern[0] == '\0' ||
            app_matches(r->app_pattern, q->app_name, q->app_path)) &&
           (r->host_pattern[0] == '\0' ||
            host_matches(r->host_pattern, q->host, q->host_ip));
}

/* ---- coverage ------------------------------------------------------------ */

static bool app_segment_covers(const segment *outer, const segment *inner) {
    bool outer_path = segment_has(outer, pmx_is_path_sep);
    bool inner_path = segment_has(inner, pmx_is_path_sep);
    if (outer_path && !inner_path) {
        return false; /* inner can match by name alone, outer cannot */
    }
    if (pmx_match_range(outer->p, outer->end, inner->p, inner->end,
                    MATCH_CI | MATCH_PATH | MATCH_PATTERN)) {
        return true;
    }
    if (outer_path || !inner_path) {
        return false;
    }
    /* "C:\Apps\x.exe" under "x.exe": a path that ends in a fixed file name also
     * matches by that name. */
    segment file = *inner;
    for (const char *p = inner->p; p < inner->end; p++) {
        if (pmx_is_path_sep(*p)) {
            file.p = p + 1;
        }
    }
    for (const char *p = file.p; p < file.end; p++) {
        if (*p == '*' || *p == '?') {
            return false;
        }
    }
    return file.p < file.end &&
           pmx_match_range(outer->p, outer->end, file.p, file.end, MATCH_CI);
}

static bool host_segment_covers(const segment *outer, const segment *inner) {
    host_pattern o, i;
    pmx_read_host_pattern(outer, &o);
    if (o.kind == HOST_ANY) {
        return true;
    }
    pmx_read_host_pattern(inner, &i);
    if (i.kind == HOST_LITERAL) {
        if (o.kind == HOST_LITERAL) {
            return memcmp(o.ip, i.ip, 16) == 0;
        }
        char text[2 * PMX_MAX_IP];
        size_t n = 0; /* any spelling: a flow may have another one than the rule */
        for (int b = 0; b < 16; b += 2) {
            n += (size_t)snprintf(text + n, sizeof(text) - n, "%s%02x%02x", b ? ":" : "",
                                  i.ip[b], i.ip[b + 1]);
        }
        host_address a;
        char usual[PMX_MAX_IP];
        return o.kind == HOST_ADDRESS && pmx_ip_canonical(text, usual, sizeof(usual)) &&
               pmx_view_address(&a, usual) && address_matches(&o, &a);
    }
    segment os = whole(o.text), is = whole(i.text);
    /* The written-out forms of an IPv6 address are only tried for a pattern with a
     * colon, so without one "*0*" can miss what "*:0:*" matches. */
    if (o.kind != i.kind || o.readable != i.readable || i.kind == HOST_ANY ||
        i.text[0] == '\0' ||
        (i.kind == HOST_ADDRESS && segment_has(&is, is_colon) &&
         !segment_has(&os, is_colon))) {
        return false;
    }
    return pmx_match_range(os.p, os.end, is.p, is.end, MATCH_CI | MATCH_PATTERN);
}

static bool host_is_any(const segment *s) {
    host_pattern p;
    pmx_read_host_pattern(s, &p);
    return p.kind == HOST_ANY;
}

/* Every inner pattern must be covered by a single outer one. */
static bool list_covers(const char *outer, const char *inner,
                        bool (*is_any)(const segment *),
                        bool (*covers)(const segment *, const segment *)) {
    segment o, i;
    const char *first = inner;
    if (inner[0] != '\0' && !pmx_next_segment(&first, &i)) {
        return false; /* "" is any, but " ; " is nothing */
    }
    if (outer[0] == '\0') {
        return true;
    }
    for (const char *l = outer; pmx_next_segment(&l, &o);) {
        if (is_any(&o)) {
            return true;
        }
    }
    if (inner[0] == '\0') {
        return false;
    }
    while (pmx_next_segment(&inner, &i)) {
        bool found = false;
        for (const char *l = outer; !found && pmx_next_segment(&l, &o);) {
            found = covers(&o, &i);
        }
        if (!found) {
            return false;
        }
    }
    return true;
}

#define PORT_WORDS (65536u / 32u)

static void port_set(const char *spec, uint32_t set[PORT_WORDS]) {
    memset(set, 0, PORT_WORDS * sizeof(set[0]));
    long lo, hi;
    while (pmx_next_port_range(&spec, &lo, &hi)) {
        for (long p = lo; p <= hi; p++) {
            set[p / 32] |= 1u << (p % 32);
        }
    }
}

static bool ports_cover(const pmx_rule *outer, const pmx_rule *inner) {
    port_kind ok = pmx_rule_ports(outer), ik = pmx_rule_ports(inner);
    if (ok != PORTS_LISTED || ik == PORTS_NONE) {
        return ok == PORTS_ANY && ik != PORTS_NONE;
    }
    uint32_t o[PORT_WORDS], i[PORT_WORDS];
    port_set(outer->port_spec, o);
    if (ik == PORTS_ANY) {
        memset(i, 0xFF, sizeof(i));
    } else {
        port_set(inner->port_spec, i);
    }
    for (size_t w = 0; w < PORT_WORDS; w++) {
        if ((i[w] & ~o[w]) != 0) {
            return false;
        }
    }
    return true;
}

bool pmx_rule_covers(const pmx_rule *outer, const pmx_rule *inner) {
    return outer != NULL && inner != NULL && ports_cover(outer, inner) &&
           list_covers(outer->app_pattern, inner->app_pattern, segment_is_any,
                       app_segment_covers) &&
           list_covers(outer->host_pattern, inner->host_pattern, host_is_any,
                       host_segment_covers);
}

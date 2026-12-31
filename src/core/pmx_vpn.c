#include "proximight/pmx_vpn.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_proc.h"
#include "pmx_fs.h"
#include "pmx_vpn_cmd.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

#if defined(_WIN32)
#include <windows.h>
#endif

/* ------------------------------------------------------------- helpers --- */

static void trim(char *s) {
    if (s == NULL) {
        return;
    }
    char *p = s;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (p != s) {
        memmove(s, p, strlen(p) + 1);
    }
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
}

static bool ci_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == *b;
}

/* Strip a trailing comment ('#' always; ';' only for INI-style configs). */
static void strip_comment(char *s, bool semicolon_too) {
    for (char *p = s; *p != '\0'; p++) {
        if (*p == '#' || (semicolon_too && *p == ';')) {
            *p = '\0';
            return;
        }
    }
}

/* "host:port" or "[v6::addr]:port". */
static bool parse_hostport(const char *s, char *host, size_t hcap,
                           pmx_port *port) {
    if (s == NULL || host == NULL || port == NULL) {
        return false;
    }
    if (*s == '[') {
        const char *end = strchr(s, ']');
        if (end == NULL || *(end + 1) != ':') {
            return false;
        }
        size_t n = (size_t)(end - s - 1);
        if (n >= hcap) {
            n = hcap - 1;
        }
        memcpy(host, s + 1, n);
        host[n] = '\0';
        long p = strtol(end + 2, NULL, 10);
        *port = (pmx_port)p;
        return p > 0 && p <= 65535;
    }
    const char *colon = strrchr(s, ':');
    if (colon == NULL) {
        return false;
    }
    size_t n = (size_t)(colon - s);
    if (n == 0) {
        return false;
    }
    if (n >= hcap) {
        n = hcap - 1;
    }
    memcpy(host, s, n);
    host[n] = '\0';
    long p = strtol(colon + 1, NULL, 10);
    *port = (pmx_port)p;
    return p > 0 && p <= 65535;
}

static void add_endpoint(pmx_vpn *v, const char *host, pmx_port port, bool udp) {
    if (host == NULL || host[0] == '\0') {
        return;
    }
    if (v->endpoint_count >= PMX_MAX_VPN_ENDPOINTS) {
        /* Commercial .ovpn files routinely list 10-20 failover remotes. A
         * dropped one is not cosmetic: lockdown allowlists these endpoints, so
         * if the client rotates to a remote we never recorded, the kill switch
         * blocks the tunnel's own handshake. Record it so the UI can say so. */
        v->endpoints_truncated = true;
        return;
    }
    pmx_vpn_endpoint *e = &v->endpoints[v->endpoint_count++];
    memset(e, 0, sizeof(*e));
    pmx_strlcpy(e->host, host, sizeof(e->host));
    e->port = port;
    e->udp = udp;
}

/* Editors on Windows love to save configs as UTF-8 *with BOM*. Those three
 * bytes are otherwise invisible and would glue themselves to the first token:
 * "\xEF\xBB\xBF[Interface]" never matches "[Interface]", so the whole section
 * was skipped and the file was rejected with a confusing "no PrivateKey". */
static const char *skip_bom(const char *text) {
    if (text != NULL && (unsigned char)text[0] == 0xEF &&
        (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) {
        return text + 3;
    }
    return text;
}

/* Does this AllowedIPs value route *everything*? Besides the obvious 0.0.0.0/0
 * and ::/0, the two-halves idiom (0.0.0.0/1 + 128.0.0.0/1, and ::/1 + 8000::/1)
 * also covers the whole address space — it is what many providers emit to beat
 * a default route on metric. Calling that "split tunnel" in the UI would be an
 * inverted privacy claim, which is worse than saying nothing. */
static bool allowed_ips_is_full_tunnel(const char *val) {
    if (val == NULL) {
        return false;
    }
    if (strstr(val, "0.0.0.0/0") != NULL || strstr(val, "::/0") != NULL) {
        return true;
    }
    if (strstr(val, "0.0.0.0/1") != NULL && strstr(val, "128.0.0.0/1") != NULL) {
        return true;
    }
    if (strstr(val, "::/1") != NULL && strstr(val, "8000::/1") != NULL) {
        return true;
    }
    return false;
}

/* ---------------------------------------------------------------- api ---- */

void pmx_vpn_init(pmx_vpn *v) {
    if (v == NULL) {
        return;
    }
    memset(v, 0, sizeof(*v));
    v->kind = PMX_VPN_WIREGUARD;
    v->enabled = true;
    pmx_strlcpy(v->label, "New VPN", sizeof(v->label));
}

const char *pmx_vpn_kind_str(pmx_vpn_kind k) {
    switch (k) {
    case PMX_VPN_WIREGUARD: return "WireGuard";
    case PMX_VPN_OPENVPN:   return "OpenVPN";
    case PMX_VPN_KIND__COUNT: break;
    }
    return "?";
}

pmx_status pmx_vpn_sniff(const char *text, pmx_vpn_kind *out_kind) {
    if (text == NULL || out_kind == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    text = skip_bom(text);
    /* WireGuard configs are INI with an [Interface] section. */
    if (strstr(text, "[Interface]") != NULL || strstr(text, "[interface]") != NULL) {
        *out_kind = PMX_VPN_WIREGUARD;
        return PMX_OK;
    }
    /* OpenVPN is directive based. */
    if (strstr(text, "remote ") != NULL || strstr(text, "\nclient") != NULL ||
        strncmp(text, "client", 6) == 0 || strstr(text, "dev tun") != NULL ||
        strstr(text, "dev tap") != NULL || strstr(text, "proto ") != NULL) {
        *out_kind = PMX_VPN_OPENVPN;
        return PMX_OK;
    }
    return PMX_ERR_PARSE;
}

/* --------------------------------------------------------- WireGuard ----- */

pmx_status pmx_vpn_parse_wireguard(const char *text, pmx_vpn *out) {
    if (text == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_vpn_init(out);
    out->kind = PMX_VPN_WIREGUARD;

    enum { SEC_NONE, SEC_IFACE, SEC_PEER } sec = SEC_NONE;
    const char *p = skip_bom(text);
    char line[1024];

    while (*p != '\0') {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len >= sizeof(line)) {
            len = sizeof(line) - 1;
        }
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + strlen(p);

        strip_comment(line, true);
        trim(line);
        if (line[0] == '\0') {
            continue;
        }

        if (line[0] == '[') {
            if (ci_eq(line, "[Interface]")) {
                sec = SEC_IFACE;
            } else if (ci_eq(line, "[Peer]")) {
                sec = SEC_PEER;
            } else {
                sec = SEC_NONE;
            }
            continue;
        }

        char *eq = strchr(line, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim(key);
        trim(val);
        if (key[0] == '\0') {
            continue;
        }

        if (sec == SEC_IFACE) {
            if (ci_eq(key, "PrivateKey")) {
                out->has_private_key = true; /* presence only — never stored */
            } else if (ci_eq(key, "Address")) {
                pmx_strlcpy(out->address, val, sizeof(out->address));
            } else if (ci_eq(key, "DNS")) {
                pmx_strlcpy(out->dns, val, sizeof(out->dns));
            } else if (ci_eq(key, "MTU")) {
                out->mtu = (int)strtol(val, NULL, 10);
            }
        } else if (sec == SEC_PEER) {
            if (ci_eq(key, "PublicKey")) {
                pmx_strlcpy(out->peer_public_key, val,
                            sizeof(out->peer_public_key));
            } else if (ci_eq(key, "PresharedKey")) {
                out->has_preshared_key = true; /* presence only */
            } else if (ci_eq(key, "AllowedIPs")) {
                pmx_strlcpy(out->allowed_ips, val, sizeof(out->allowed_ips));
                if (allowed_ips_is_full_tunnel(val)) {
                    out->full_tunnel = true;
                }
            } else if (ci_eq(key, "Endpoint")) {
                char host[PMX_MAX_HOST];
                pmx_port port = 0;
                if (parse_hostport(val, host, sizeof(host), &port)) {
                    add_endpoint(out, host, port, true); /* WG is always UDP */
                }
            } else if (ci_eq(key, "PersistentKeepalive")) {
                out->persistent_keepalive = (int)strtol(val, NULL, 10);
            }
        }
    }

    if (out->endpoint_count == 0) {
        return PMX_ERR_PARSE;
    }
    return PMX_OK;
}

/* ----------------------------------------------------------- OpenVPN ----- */

/* Inline blocks holding private material. Only their presence is recorded. */
static bool is_secret_tag(const char *tag) {
    static const char *const secrets[] = {"key",    "tls-auth",   "tls-crypt",
                                          "tls-crypt-v2", "secret", "pkcs12"};
    for (size_t i = 0; i < sizeof(secrets) / sizeof(secrets[0]); i++) {
        if (strcmp(tag, secrets[i]) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Reads a config the way OpenVPN 2.6 does (options.c: read_config_file,
 * parse_line, check_inline_file). It has to be the same reading: every remote we
 * find becomes a hole in the kill switch, so a line that OpenVPN takes for the
 * body of a certificate must not become one, and an option that OpenVPN sees must
 * not stay hidden from us.
 *
 *   - Words are separated by blanks, "" and '' keep them together, a backslash
 *     escapes. '#' and ';' start a comment where a word would begin.
 *   - The option name may have "--" in front and may be quoted.
 *   - A line that is one word like <tag> starts an inline file: everything up to a
 *     line starting with </tag> is data. Names are case-sensitive.
 *   - <connection> is the exception. Its body is configuration.
 *
 * Whatever OpenVPN would refuse to read is an error here too.
 */
#define OVPN_LINE 256 /* its line buffer; a longer line is an error */
#define OVPN_WORDS 16

typedef struct ovpn_line {
    int number;
    bool inline_file; /* word[0] is the tag, the body has been skipped */
    size_t count;
    char *word[OVPN_WORDS];
    char text[OVPN_LINE * 2];
} ovpn_line;

/* Return false to stop reading. */
typedef bool (*ovpn_visit)(void *ctx, ovpn_line *l);

static bool ovpn_blank(char c) { return isspace((unsigned char)c) != 0; }

/* What fgets() with a buffer of `size` would read next. */
static size_t ovpn_chunk(const char *p, const char *end, size_t size) {
    size_t n = 0;
    while (p + n < end && n + 1 < size) {
        if (p[n++] == '\n') {
            break;
        }
    }
    return n;
}

static bool ovpn_words(const char *p, const char *end, ovpn_line *l) {
    size_t used = 0;
    l->count = 0;
    for (;;) {
        while (p < end && ovpn_blank(*p)) {
            p++;
        }
        if (p == end || *p == '#' || *p == ';') {
            return true;
        }
        if (l->count == OVPN_WORDS) {
            return true; /* OpenVPN stops here as well */
        }
        char quote = (*p == '"' || *p == '\'') ? *p++ : '\0';
        l->word[l->count++] = l->text + used;
        for (;; p++) {
            if (p == end) {
                if (quote != '\0') {
                    return false; /* the quote is never closed */
                }
                break;
            }
            if (quote != '\0' ? *p == quote : ovpn_blank(*p)) {
                p++;
                break;
            }
            if (*p == '\\' && quote != '\'') {
                p++;
                if (p == end || !(*p == '\\' || *p == '"' || ovpn_blank(*p))) {
                    return false;
                }
            }
            l->text[used++] = *p;
        }
        l->text[used++] = '\0';
    }
}

/* False when the text is not a config OpenVPN would read; *number is the line. */
static bool ovpn_read(const char *p, const char *end, int *number, bool nested,
                      ovpn_visit visit, void *ctx) {
    while (p < end) {
        ovpn_line l;
        memset(&l, 0, sizeof(l));
        size_t n = ovpn_chunk(p, end, OVPN_LINE + 1);
        l.number = ++*number;
        if (n >= OVPN_LINE || !ovpn_words(p, p + n, &l)) {
            return false;
        }
        p += n;
        if (l.count == 0) {
            continue;
        }
        if (strncmp(l.word[0], "--", 2) == 0 && l.word[0][2] != '\0') {
            l.word[0] += 2;
        }
        size_t len = strlen(l.word[0]);
        if (l.count == 1 && len > 0 && l.word[0][0] == '<' &&
            l.word[0][len - 1] == '>') {
            char close[OVPN_LINE + 4];
            l.word[0][len - 1] = '\0';
            l.word[0]++;
            int cn = snprintf(close, sizeof(close), "</%s>", l.word[0]);
            const char *body = p;
            const char *body_end = NULL;
            int body_lines = 0;
            while (p < end && body_end == NULL) {
                size_t k = ovpn_chunk(p, end, OVPN_LINE);
                const char *q = p;
                while (q < p + k && ovpn_blank(*q)) {
                    q++;
                }
                if ((size_t)(p + k - q) >= (size_t)cn &&
                    memcmp(q, close, (size_t)cn) == 0) {
                    body_end = p;
                }
                body_lines++;
                p += k;
            }
            if (body_end == NULL) {
                return false; /* no end tag */
            }
            if (strcmp(l.word[0], "connection") == 0) {
                if (nested) {
                    return false;
                }
                int inner = *number;
                if (!ovpn_read(body, body_end, &inner, true, visit, ctx)) {
                    *number = inner;
                    return false;
                }
                *number += body_lines;
                continue;
            }
            *number += body_lines;
            l.inline_file = true;
        }
        if (!visit(ctx, &l)) {
            return true;
        }
    }
    return true;
}

typedef struct ovpn_parse {
    pmx_vpn *out;
    bool default_udp;
    pmx_port default_port;
} ovpn_parse;

static bool is_tcp(const char *proto) {
    return ci_eq(proto, "tcp") || ci_eq(proto, "tcp-client") ||
           ci_eq(proto, "tcp4") || ci_eq(proto, "tcp6");
}

static bool ovpn_take(void *ctx, ovpn_line *l) {
    ovpn_parse *c = (ovpn_parse *)ctx;
    pmx_vpn *out = c->out;
    char **tok = l->word;
    const size_t n = l->count;
    if (l->inline_file) {
        if (is_secret_tag(tok[0])) {
            out->has_inline_secrets = true;
        }
        return true;
    }
    if (strcmp(tok[0], "remote") == 0 && n >= 2) {
        pmx_port port = (n >= 3) ? (pmx_port)strtol(tok[2], NULL, 10) : 0;
        add_endpoint(out, tok[1], port, n >= 4 ? !is_tcp(tok[3]) : c->default_udp);
    } else if (strcmp(tok[0], "proto") == 0 && n >= 2) {
        c->default_udp = !is_tcp(tok[1]);
    } else if (strcmp(tok[0], "port") == 0 && n >= 2) {
        c->default_port = (pmx_port)strtol(tok[1], NULL, 10);
    } else if ((strcmp(tok[0], "cipher") == 0 ||
                strcmp(tok[0], "data-ciphers") == 0) && n >= 2) {
        if (out->cipher[0] == '\0') {
            pmx_strlcpy(out->cipher, tok[1], sizeof(out->cipher));
        }
    } else if (strcmp(tok[0], "auth") == 0 && n >= 2) {
        pmx_strlcpy(out->auth_digest, tok[1], sizeof(out->auth_digest));
    } else if (strcmp(tok[0], "dev") == 0 && n >= 2) {
        pmx_strlcpy(out->dev, tok[1], sizeof(out->dev));
    } else if (strcmp(tok[0], "auth-user-pass") == 0) {
        out->requires_user_pass = true;
    } else if (strcmp(tok[0], "redirect-gateway") == 0) {
        out->full_tunnel = true;
    } else if (strcmp(tok[0], "tun-mtu") == 0 && n >= 2) {
        out->mtu = (int)strtol(tok[1], NULL, 10);
    } else if (strcmp(tok[0], "dhcp-option") == 0 && n >= 3 &&
               ci_eq(tok[1], "DNS")) {
        pmx_strlcpy(out->dns, tok[2], sizeof(out->dns));
    }
    return true;
}

pmx_status pmx_vpn_parse_openvpn(const char *text, pmx_vpn *out) {
    if (text == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_vpn_init(out);
    out->kind = PMX_VPN_OPENVPN;

    ovpn_parse c = {out, true, 1194};
    int number = 0;
    text = skip_bom(text);
    if (!ovpn_read(text, text + strlen(text), &number, false, ovpn_take, &c)) {
        PMX_LOGW("Line %d of the OpenVPN config is not one OpenVPN can read.", number);
        return PMX_ERR_PARSE;
    }

    /* Apply the global proto/port to remotes that didn't specify one. */
    for (size_t i = 0; i < out->endpoint_count; i++) {
        if (out->endpoints[i].port == 0) {
            out->endpoints[i].port = c.default_port ? c.default_port : 1194;
        }
    }

    if (out->endpoint_count == 0) {
        return PMX_ERR_PARSE;
    }
    return PMX_OK;
}

typedef struct ovpn_find {
    char *what;
    size_t cap;
    int line;
} ovpn_find;

static bool ovpn_forbidden(void *ctx, ovpn_line *l) {
    ovpn_find *f = (ovpn_find *)ctx;
    const char *name = l->word[0];
    /* "config" would bring in lines nobody has looked at, also as <config>. */
    if (strcmp(name, "management") == 0 || strncmp(name, "management-", 11) == 0 ||
        strcmp(name, "config") == 0) {
        pmx_strlcpy(f->what, name, f->cap);
        f->line = l->number;
        return false;
    }
    return true;
}

int pmx_vpn_own_control(const char *text, char *what, size_t cap) {
    ovpn_find f = {what, cap, 0};
    int number = 0;
    what[0] = '\0';
    text = skip_bom(text);
    if (!ovpn_read(text, text + strlen(text), &number, false, ovpn_forbidden, &f)) {
        return number;
    }
    return f.line;
}

/* ------------------------------------------------------------- loading --- */

/* Real configs are a few kilobytes. */
#define CONFIG_MAX (4L * 1024 * 1024)

static pmx_status read_all(const char *path, char **out) {
    FILE *f = pmx_fs_open(path, "rb");
    if (f == NULL) {
        return PMX_ERR_IO;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0 || sz > CONFIG_MAX) {
        fclose(f);
        return sz < 0 ? PMX_ERR_IO : PMX_ERR_PARSE;
    }
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(f);
        return PMX_ERR_NO_MEMORY;
    }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    if (memchr(buf, '\0', rd) != NULL) {
        free(buf); /* we would stop reading there, and the client would not */
        return PMX_ERR_PARSE;
    }
    *out = buf;
    return PMX_OK;
}

static void basename_of(const char *path, char *out, size_t cap) {
    const char *slash = strrchr(path, '/');
    const char *bslash = strrchr(path, '\\');
    const char *base = path;
    if (slash != NULL && slash + 1 > base) {
        base = slash + 1;
    }
    if (bslash != NULL && bslash + 1 > base) {
        base = bslash + 1;
    }
    pmx_strlcpy(out, base, cap);
    char *dot = strrchr(out, '.');
    if (dot != NULL && dot != out) {
        *dot = '\0';
    }
}

pmx_status pmx_vpn_load_file(const char *path, pmx_vpn *out) {
    if (path == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    char *text = NULL;
    pmx_status st = read_all(path, &text);
    if (st != PMX_OK) {
        return st;
    }

    pmx_vpn_kind kind;
    st = pmx_vpn_sniff(text, &kind);
    if (st != PMX_OK) {
        free(text);
        return st;
    }
    st = (kind == PMX_VPN_WIREGUARD) ? pmx_vpn_parse_wireguard(text, out)
                                     : pmx_vpn_parse_openvpn(text, out);
    free(text);
    if (st != PMX_OK) {
        return st;
    }

    pmx_strlcpy(out->config_path, path, sizeof(out->config_path));
    basename_of(path, out->label, sizeof(out->label));
    if (out->label[0] == '\0') {
        pmx_strlcpy(out->label, pmx_vpn_kind_str(out->kind), sizeof(out->label));
    }
    /* Deliberately logs the endpoint COUNT but never the config body. */
    PMX_LOGI("Imported %s VPN '%s' (%zu endpoint(s))",
             pmx_vpn_kind_str(out->kind), out->label, out->endpoint_count);
    if (out->endpoints_truncated) {
        /* Not cosmetic: lockdown allowlists exactly these endpoints, so a
         * remote we dropped is one the tunnel can never reach once the kill
         * switch is armed — the client rotates to it and the handshake is
         * blocked, with nothing otherwise explaining why. */
        PMX_LOGW("VPN '%s' lists more remotes than ProxiMight tracks (%d); the "
                 "extra ones are NOT in the kill-switch allowlist, so if the "
                 "client fails over to one the tunnel will be blocked.",
                 out->label, PMX_MAX_VPN_ENDPOINTS);
    }
    return PMX_OK;
}

pmx_status pmx_vpn_check_control(const char *path, char *why, size_t cap) {
    char *text = NULL;
    pmx_status st = read_all(path, &text);
    if (st != PMX_OK) {
        snprintf(why, cap, "the config file cannot be read");
        return st;
    }
    char name[48];
    int line = pmx_vpn_own_control(text, name, sizeof(name));
    free(text);
    if (line == 0) {
        return PMX_OK;
    }
    if (name[0] == '\0') {
        snprintf(why, cap, "line %d of the config is not one OpenVPN can read", line);
    } else if (strcmp(name, "config") == 0) {
        snprintf(why, cap,
                 "line %d of the config includes another file. Put everything into "
                 "one file.",
                 line);
    } else {
        snprintf(why, cap,
                 "line %d of the config sets \"%s\". ProxiMight controls OpenVPN "
                 "itself, so remove that line.",
                 line, name);
    }
    return PMX_ERR_INVALID_ARG;
}

/* ------------------------------------------------- vendor client lookup --- */

static bool file_exists(const char *p) {
    if (p == NULL || p[0] == '\0') {
        return false;
    }
    FILE *f = pmx_fs_open(p, "rb");
    if (f != NULL) {
        fclose(f);
        return true;
    }
    return false;
}

pmx_status pmx_vpn_client_detect(pmx_vpn_kind kind, const char *override_path,
                                 pmx_vpn_client *out) {
    if (out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));

    if (file_exists(override_path)) {
        out->found = true;
        pmx_strlcpy(out->path, override_path, sizeof(out->path));
        return PMX_OK;
    }

    static const char *const wg_paths[] = {
        "C:\\Program Files\\WireGuard\\wireguard.exe",
        "C:\\Program Files (x86)\\WireGuard\\wireguard.exe",
        "/usr/bin/wg-quick",
        "/usr/local/bin/wg-quick",
        "/opt/homebrew/bin/wg-quick",
    };
    static const char *const ovpn_paths[] = {
        "C:\\Program Files\\OpenVPN\\bin\\openvpn.exe",
        "C:\\Program Files (x86)\\OpenVPN\\bin\\openvpn.exe",
        "/usr/sbin/openvpn",
        "/usr/bin/openvpn",
        "/opt/homebrew/sbin/openvpn",
    };

    const char *const *list = (kind == PMX_VPN_WIREGUARD) ? wg_paths : ovpn_paths;
    size_t n = (kind == PMX_VPN_WIREGUARD)
                   ? sizeof(wg_paths) / sizeof(wg_paths[0])
                   : sizeof(ovpn_paths) / sizeof(ovpn_paths[0]);

    for (size_t i = 0; i < n; i++) {
        if (file_exists(list[i])) {
            out->found = true;
            pmx_strlcpy(out->path, list[i], sizeof(out->path));
            return PMX_OK;
        }
    }
    return PMX_ERR_NOT_FOUND;
}

/* The program's own path is read by simpler rules than the arguments. */
static bool plain_exe(const char *exe) {
    size_t n = strlen(exe);
    return n > 0 && strchr(exe, '"') == NULL && exe[n - 1] != '\\';
}

pmx_status pmx_vpn_command(char *out, size_t cap, const char *exe,
                           const char *const *args, size_t count) {
    if (out == NULL || cap == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    out[0] = '\0';
    bool ok = plain_exe(exe) && pmx_cmdline_add(out, cap, exe);
    for (size_t i = 0; ok && i < count; i++) {
        ok = pmx_cmdline_add(out, cap, args[i]);
    }
    if (!ok) {
        out[0] = '\0';
        return PMX_ERR_INVALID_ARG;
    }
    return PMX_OK;
}

/* The client runs in another folder, so it gets the whole path. */
static bool full_path(const char *path, char *out, size_t cap) {
#if defined(_WIN32)
    wchar_t in[PMX_MAX_PATH], full[PMX_MAX_PATH];
    DWORD n = 0;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, in,
                            PMX_MAX_PATH) == 0 ||
        (n = GetFullPathNameW(in, PMX_MAX_PATH, full, NULL)) == 0 ||
        n >= PMX_MAX_PATH) {
        return false;
    }
    return WideCharToMultiByte(CP_UTF8, 0, full, -1, out, (int)cap, NULL, NULL) != 0;
#else
    if (path[0] != '/' || strlen(path) >= cap) {
        return false;
    }
    pmx_strlcpy(out, path, cap);
    return true;
#endif
}

pmx_status pmx_vpn_openvpn_command(char *out, size_t cap, const char *exe,
                                   const char *config, const char *port,
                                   const char *password_file) {
    char file[PMX_MAX_PATH], folder[PMX_MAX_PATH];
    if (!full_path(config, file, sizeof(file))) {
        if (out != NULL && cap > 0) {
            out[0] = '\0';
        }
        return PMX_ERR_INVALID_ARG;
    }
    pmx_strlcpy(folder, file, sizeof(folder));
    char *slash = strrchr(folder, '/');
    char *back = strrchr(folder, '\\');
    if (slash == NULL || (back != NULL && back > slash)) {
        slash = back;
    }
    if (slash != NULL) {
        slash[1] = '\0'; /* "C:\" needs it, the others do not mind */
    }
    /* --cd first: OpenVPN looks up "ca ca.crt" and the like in its own folder,
     * and without this that is ours. A program planting a file there would have it
     * read with our rights.
     * --management last: a later one wins, and the config cannot replace the port
     * or the password. */
    const char *const args[] = {"--cd", folder, "--config", file, "--management",
                                "127.0.0.1", port, password_file};
    return pmx_vpn_command(out, cap, exe, args, sizeof(args) / sizeof(args[0]));
}

pmx_status pmx_vpn_bringup_command(const pmx_vpn *v, const pmx_vpn_client *client,
                                   char *out, size_t cap) {
    if (v == NULL || out == NULL || cap == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    out[0] = '\0';
    const char *exe = (client != NULL && client->found) ? client->path
                                                        : "<vpn client>";
    if (v->config_path[0] == '\0') {
        return PMX_ERR_INVALID_ARG;
    }
    if (v->kind == PMX_VPN_WIREGUARD) {
        const char *const args[] = {"/installtunnelservice", v->config_path};
        return pmx_vpn_command(out, cap, exe, args, 2);
    }
    /* Port and password file are new for every start. */
    return pmx_vpn_openvpn_command(out, cap, exe, v->config_path, "<port>",
                                   "<password file>");
}

pmx_status pmx_vpn_validate(const pmx_vpn *v, char *why, size_t why_size) {
#define VFAIL(code, text)                                                       \
    do {                                                                        \
        if (why != NULL)                                                        \
            pmx_strlcpy(why, (text), why_size);                                 \
        return (code);                                                          \
    } while (0)

    if (v == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (v->endpoint_count == 0) {
        VFAIL(PMX_ERR_INVALID_ARG, "no remote endpoint in the config");
    }
    for (size_t i = 0; i < v->endpoint_count; i++) {
        if (v->endpoints[i].host[0] == '\0' || v->endpoints[i].port == 0) {
            VFAIL(PMX_ERR_INVALID_ARG, "an endpoint is missing a host or port");
        }
    }
    if (v->kind == PMX_VPN_WIREGUARD) {
        if (v->peer_public_key[0] == '\0') {
            VFAIL(PMX_ERR_INVALID_ARG, "WireGuard peer has no PublicKey");
        }
        if (!v->has_private_key) {
            VFAIL(PMX_ERR_INVALID_ARG,
                  "WireGuard [Interface] has no PrivateKey");
        }
    }
    if (v->config_path[0] == '\0') {
        VFAIL(PMX_ERR_INVALID_ARG,
              "no config file path. The VPN client needs the original file");
    }
    if (why != NULL && why_size > 0) {
        why[0] = '\0';
    }
    return PMX_OK;
#undef VFAIL
}

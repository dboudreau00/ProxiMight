/*
 * pmx_export.c — CSV rendering of the connections log.
 */
#include "proximight/pmx_export.h"
#include "pmx_fs.h"
#include "pmx_ip.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- tiny growable string ---------------------------------------------- */

typedef struct sbuf {
    char *data;
    size_t len, cap;
} sbuf;

static bool sb_reserve(sbuf *sb, size_t extra) {
    if (sb->len + extra + 1 <= sb->cap) {
        return true;
    }
    size_t want = sb->cap ? sb->cap : 256;
    while (want < sb->len + extra + 1) {
        want *= 2;
    }
    char *nd = (char *)realloc(sb->data, want);
    if (nd == NULL) {
        return false;
    }
    sb->data = nd;
    sb->cap = want;
    return true;
}

static bool sb_put(sbuf *sb, const char *s, size_t n) {
    if (!sb_reserve(sb, n)) {
        return false;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_puts(sbuf *sb, const char *s) { return sb_put(sb, s, strlen(s)); }

/* ---- CSV field escaping (RFC 4180) ------------------------------------- */

static bool field_needs_quotes(const char *s) {
    for (; *s; s++) {
        if (*s == ',' || *s == '"' || *s == '\n' || *s == '\r') {
            return true;
        }
    }
    return false;
}

/* Spreadsheets evaluate a cell starting with '=', '+', '-', '@' or a tab as a
 * formula — and app names ("=WEBSERVICE(...).exe" is a legal filename) and
 * imported-profile rule labels are attacker-influenced. The standard
 * neutralizer is a leading apostrophe, which spreadsheet apps display as a
 * text marker and drop. */
static bool field_needs_formula_guard(const char *s) {
    return s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' ||
           s[0] == '\t';
}

static bool sb_put_field(sbuf *sb, const char *s) {
    if (s == NULL) {
        s = "";
    }
    bool guard = field_needs_formula_guard(s);
    if (!guard && !field_needs_quotes(s)) {
        return sb_puts(sb, s);
    }
    if (!sb_put(sb, "\"", 1)) {
        return false;
    }
    if (guard && !sb_put(sb, "'", 1)) {
        return false;
    }
    for (; *s; s++) {
        if (*s == '"' && !sb_put(sb, "\"\"", 2)) {
            return false;
        }
        if (*s != '"' && !sb_put(sb, s, 1)) {
            return false;
        }
    }
    return sb_put(sb, "\"", 1);
}

/* ---- timestamps --------------------------------------------------------- */

static void format_event_time(uint64_t ts_ms, uint64_t now_mono_ms,
                              int64_t now_wall_s, char *out, size_t cap) {
    /* Age of the event on the monotonic clock; a ts from "the future" (clock
     * weirdness, hand-crafted input) counts as age 0 rather than underflowing. */
    uint64_t age_ms = (now_mono_ms > ts_ms) ? (now_mono_ms - ts_ms) : 0;
    int64_t wall = now_wall_s - (int64_t)(age_ms / 1000u);
    if (wall < 0) {
        wall = 0;
    }
    time_t t = (time_t)wall;
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
#if defined(_WIN32)
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

/* ---- public ------------------------------------------------------------- */

pmx_status pmx_events_to_csv(const pmx_conn_event *evs, size_t n,
                             uint64_t now_mono_ms, int64_t now_wall_s,
                             char **out) {
    if (out == NULL || (evs == NULL && n > 0)) {
        return PMX_ERR_INVALID_ARG;
    }
    *out = NULL;

    sbuf sb;
    memset(&sb, 0, sizeof(sb));
    bool ok = sb_puts(&sb, "time_utc,app,target_host,target_port,verdict,via,rule,"
                           "protocol,target_ip,source,outcome,detail\r\n");
    for (size_t i = 0; ok && i < n; i++) {
        const pmx_conn_event *e = &evs[i];
        char when[40];
        format_event_time(e->ts_ms, now_mono_ms, now_wall_s, when, sizeof(when));
        char port[16];
        snprintf(port, sizeof(port), "%u", (unsigned)e->port);
        ok = ok && sb_put_field(&sb, when);
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, e->app_name);
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, e->host);
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, port);
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, pmx_verdict_str(e->verdict));
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, e->via_label);
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, e->rule_name);
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, e->udp ? "UDP" : "TCP");
        ok = ok && sb_put(&sb, ",", 1);
        unsigned char ip[16];
        ok = ok && sb_put_field(&sb, e->host_ip[0] != '\0' ? e->host_ip
                                     : pmx_ip_mapped(e->host, ip) ? e->host
                                                                 : "");
        ok = ok && sb_put(&sb, ",", 1);
        /* A simulated row must not pass for a real one once it is in a file. */
        char source[PMX_MAX_LABEL + 16];
        snprintf(source, sizeof(source), "%s%s", e->source,
                 e->simulated ? " (simulated)" : "");
        ok = ok && sb_put_field(&sb, source);
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, pmx_outcome_str(e->outcome));
        ok = ok && sb_put(&sb, ",", 1);
        ok = ok && sb_put_field(&sb, e->outcome_detail);
        ok = ok && sb_put(&sb, "\r\n", 2);
    }
    if (!ok) {
        free(sb.data);
        return PMX_ERR_NO_MEMORY;
    }
    *out = sb.data;
    return PMX_OK;
}

pmx_status pmx_events_csv_save(const pmx_conn_event *evs, size_t n,
                               uint64_t now_mono_ms, int64_t now_wall_s,
                               const char *path) {
    if (path == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    char *csv = NULL;
    pmx_status st = pmx_events_to_csv(evs, n, now_mono_ms, now_wall_s, &csv);
    if (st != PMX_OK) {
        return st;
    }
    st = pmx_fs_write_atomic(path, csv, strlen(csv));
    free(csv);
    return st;
}

void pmx_export_string_free(char *s) { free(s); }

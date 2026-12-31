/* test_ruleset.c: the prepared rules give the same answers as the rules read one by
 * one, only sooner. */
#include "pmx_test.h"
#include "proximight/pmx.h"
#include "pmx_ruleset.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
static double now_us(void) {
    LARGE_INTEGER f, t;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (double)t.QuadPart * 1e6 / (double)f.QuadPart;
}
#else
#include <time.h>
static double now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}
#endif

static uint32_t g_rng = 88172645u;
static uint32_t rnd(uint32_t n) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng % n;
}

static void text_of(char *out, const char *const *parts, size_t n, uint32_t max) {
    out[0] = '\0';
    for (uint32_t left = rnd(max + 1); left > 0; left--) strcat(out, parts[rnd((uint32_t)n)]);
}

/* Small alphabets with everything that is treated specially: case, other scripts,
 * bytes that are not UTF-8, slashes, blanks, full-width digits, names that look like
 * addresses, every spelling of an address, ports nobody can read. */
static const char *const k_app[] = {"a", "B", "b", ".exe", "*", "?", "\\", "/", ";", " ", "\xC3\xA9",
                                    "\xC3\x89", "\xC3", "\xA9", "\xD0\xB6", "\xF0\x9F\x98\x80", "C:"};
static const char *const k_path[] = {"a", "b", "A", ".exe", "\\", "/", "\xC3\xA9", "\xC3\x89", "\xC3",
                                     "\xA9", "\xD0\x96", "\xF0\x9F\x98\x80", "C:", "*"};
static const char *const k_host[] = {"1", "2", "10", ".", "*", "?", ":", "::", ";", "x", "a", "A", "0",
                                     "1.2.1.2", "xn--4ca", "\xC3\xA4", "\xC3\x84", "\xEF\xBC\x91",
                                     "\xEF\xBC\x8E", "*.*", "stra\xC3\x9F" "e", " ", "\xC3", "db8:", "-"};
/* Parts of written-out IPv6 addresses, or those forms would hardly ever come up. */
static const char *const k_host6[] = {"*", ":0:", ":0", "0:", "1:", "2001:", "db8:", "0db8:", "0000:", ":0010",
                                      "*:0:*", "2", "a:", "?"};
static const char *const k_name[] = {"1", "2", "10", ".", "x", "a", "A", "0", "1.2.1.2", "xn--4ca",
                                     "\xC3\xA4", "xn--strae-oqa", "-", "\xEF\xBC\x91", "\xC3", ":"};
static const char *const k_ip[] = {"1.2.1.2", "10.1.1.1", "2.2.2.2", "::ffff:1.2.1.2", "1::2", "1:0::2",
                                   "0:0:0:0:0:0:1:2", "a::1", "2001:db8::10", "[1::2]", "fe80::1%12",
                                   "", "2001:0DB8:0:0::0010"};
static const char *const k_ports[] = {"", "", "1", "1-3", "2,3", "3-1", "0-65535", "2 - 2", "z", "1,", "5 6"};

static void random_rule(pmx_rule *r) {
    pmx_rule_init(r);
    r->enabled = rnd(8) != 0;
    r->action = (pmx_action)rnd(PMX_ACTION__COUNT);
    if (rnd(3) != 0) text_of(r->app_pattern, k_app, PMX_ARRAY_LEN(k_app), 6);
    if (rnd(4) == 0) text_of(r->host_pattern, k_host6, PMX_ARRAY_LEN(k_host6), 4);
    else if (rnd(3) != 0) text_of(r->host_pattern, k_host, PMX_ARRAY_LEN(k_host), 6);
    pmx_strlcpy(r->port_spec, k_ports[rnd(PMX_ARRAY_LEN(k_ports))], sizeof(r->port_spec));
}

static void random_name(char *out) {
    if (rnd(5) == 0) pmx_strlcpy(out, k_ip[rnd(PMX_ARRAY_LEN(k_ip))], PMX_MAX_HOST);
    else text_of(out, k_name, PMX_ARRAY_LEN(k_name), 4);
}

static void test_same_answers(void) {
    static pmx_rule rules[6];
    pmx_profile pf;
    pmx_profile_init(&pf);
    int hits = 0, compared = 0;
    for (int round = 0; round < 6000; round++) {
        size_t n = 1 + rnd(PMX_ARRAY_LEN(rules));
        pmx_profile_clear(&pf);
        for (size_t i = 0; i < n; i++) {
            random_rule(&rules[i]);
            *pmx_profile_add_rule(&pf) = rules[i];
        }
        pmx_ruleset *set = pmx_ruleset_build(pf.rules, pf.rule_count);
        CHECK(set != NULL);
        for (int t = 0; t < 40; t++) {
            char path[128], name[64], hosts[PMX_MAX_NAMES][PMX_MAX_HOST];
            const char *host[PMX_MAX_NAMES];
            text_of(path, k_path, PMX_ARRAY_LEN(k_path), 6);
            text_of(name, k_path, PMX_ARRAY_LEN(k_path), 2);
            pmx_conn_query q;
            memset(&q, 0, sizeof(q));
            q.app_name = rnd(8) ? name : NULL;
            q.app_path = rnd(4) ? path : NULL;
            q.port = (pmx_port)rnd(7);
            q.host_ip = rnd(6) ? k_ip[rnd(PMX_ARRAY_LEN(k_ip))] : NULL;
            size_t count = 1 + rnd(PMX_MAX_NAMES);
            for (size_t h = 0; h < count; h++) {
                random_name(hosts[h]);
                host[h] = rnd(12) == 0 ? NULL : rnd(6) == 0 && q.host_ip ? q.host_ip : hosts[h];
            }
            int first[PMX_MAX_NAMES];
            pmx_ruleset_first_match(set, &q, host, count, first, NULL);
            for (size_t h = 0; h < count; h++) {
                q.host = host[h];
                int want = pmx_profile_first_match(&pf, &q);
                hits += want >= 0;
                compared++;
                CHECK_EQ_INT(first[h], want);
                if (first[h] != want) {
                    const pmx_rule *r = &pf.rules[want >= 0 ? want : first[h]];
                    fprintf(stderr, "  [%s|%s|%s] and %s %s host %s ip %s port %u\n", r->app_pattern,
                            r->host_pattern, r->port_spec, q.app_name ? q.app_name : "-",
                            q.app_path ? q.app_path : "-", q.host ? q.host : "-",
                            q.host_ip ? q.host_ip : "-", (unsigned)q.port);
                }
            }
        }
        pmx_ruleset_free(set);
    }
    printf("%d comparisons, %d with a rule\n", compared, hits);
    CHECK(hits > compared / 5 && hits < compared * 4 / 5);
    pmx_profile_free(&pf);

    pmx_ruleset *none = pmx_ruleset_build(NULL, 0);
    const char *h = "x";
    int first = 7;
    pmx_conn_query q = {0};
    pmx_ruleset_first_match(none, &q, &h, 1, &first, NULL);
    CHECK_EQ_INT(first, -1);
    pmx_ruleset_free(none);
    pmx_ruleset_free(NULL);
}

/* 200 rules of 20 patterns each. `kind`: 0 programs, 1 names, 2 addresses, 3 paths. */
static void big_profile(pmx_profile *pf, int kind) {
    pmx_profile_clear(pf);
    for (int i = 0; i < 200; i++) {
        pmx_rule *r = pmx_profile_add_rule(pf);
        char *to = kind == 0 || kind == 3 ? r->app_pattern : r->host_pattern;
        size_t cap = kind == 0 || kind == 3 ? sizeof(r->app_pattern) : sizeof(r->host_pattern), n = 0;
        for (int k = 0; k < 20; k++) {
            const int v = i * 20 + k;
            const char *sep = k ? ";" : "";
            if (kind == 0) n += (size_t)snprintf(to + n, cap - n, "%sprogram%d.exe", sep, v);
            else if (kind == 1) n += (size_t)snprintf(to + n, cap - n, "%s*.site%d.example", sep, v);
            else if (kind == 2) n += (size_t)snprintf(to + n, cap - n, "%s10.%d.%d.*", sep, v / 250, v % 250);
            else n += (size_t)snprintf(to + n, cap - n, "%sC:\\Program Files\\App %d\\*.exe", sep, v);
        }
        CHECK(n < cap);
        r->action = PMX_ACTION_BLOCK;
    }
}

static void test_speed(void) {
    static const char *const what[] = {"programs", "names", "addresses", "paths"};
    pmx_engine *e = pmx_engine_create();
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_flow f;
    memset(&f, 0, sizeof(f));
    pmx_strlcpy(f.app_name, "firefox.exe", sizeof(f.app_name));
    pmx_strlcpy(f.app_path, "C:\\Program Files\\Mozilla Firefox\\firefox.exe", sizeof(f.app_path));
    pmx_strlcpy(f.dst_ip, "203.0.113.20", sizeof(f.dst_ip));
    f.dst_port = 443;
    pmx_name_list names = {0};
    for (int i = 0; i < PMX_MAX_NAMES; i++)
        snprintf(names.name[names.count++], PMX_MAX_HOST, "www%d.a-longer-name.example", i);
    for (int kind = 0; kind < 4; kind++) {
        big_profile(pf, kind);
        pmx_engine_pump(e);
        double best[3] = {1e9, 1e9, 1e9};
        pmx_decision d;
        /* The best of many: this is about the work, not about what else runs here. */
        for (int t = 0; t < 60; t++) {
            f.names = NULL;
            pmx_strlcpy(f.dst_host, names.name[0], sizeof(f.dst_host));
            double at = now_us();
            pmx_engine_decide(e, &f, &d);
            double took = now_us() - at;
            CHECK_EQ_INT(d.verdict, PMX_VERDICT_DIRECT);
            if (took < best[0]) best[0] = took;
            f.names = &names;
            at = now_us();
            pmx_engine_decide(e, &f, &d);
            took = now_us() - at;
            if (took < best[1]) best[1] = took;
            if (t % 20 == 0) {
                pmx_conn_query q = {f.app_name, f.app_path, f.dst_host, f.dst_port, f.dst_ip, NULL};
                at = now_us();
                CHECK_EQ_INT(pmx_profile_first_match(pf, &q), -1);
                took = now_us() - at;
                if (took < best[2]) best[2] = took;
            }
        }
        printf("4000 %-10s decide %5.0f us, with 8 names %5.0f us, one by one %6.0f us\n", what[kind],
               best[0], best[1], best[2]);
        /* Against the slow way on the same machine: a limit in microseconds only says how
         * fast the machine is. */
        CHECK(best[0] < best[2] / 4);
        CHECK(best[1] < best[2] / 2); /* eight names against one */
    }
    pmx_engine_destroy(e);
}

/* An edit has to reach the prepared rules, and nothing else may change them. */
static void test_edits_arrive(void) {
    pmx_engine *e = pmx_engine_create();
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_flow f;
    memset(&f, 0, sizeof(f));
    pmx_strlcpy(f.dst_host, "a.example", sizeof(f.dst_host));
    pmx_decision d;
    pmx_rule *r = pmx_profile_add_rule(pf);
    r->action = PMX_ACTION_BLOCK;
    pmx_strlcpy(r->host_pattern, "b.example", sizeof(r->host_pattern));
    pmx_engine_pump(e);
    pmx_engine_decide(e, &f, &d);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_DIRECT);
    r->host_pattern[0] = 'a'; /* one letter, in place, as the editor does it */
    pmx_engine_pump(e);
    pmx_engine_pump(e);
    pmx_engine_decide(e, &f, &d);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_BLOCK);
    CHECK_STR_EQ(d.host, "a.example");
    pmx_profile_remove_rule(pf, r->id);
    pmx_engine_pump(e);
    pmx_engine_decide(e, &f, &d);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_DIRECT);
    pmx_engine_destroy(e);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    test_same_answers();
    test_edits_arrive();
    test_speed();
    return pmx_test_report();
}

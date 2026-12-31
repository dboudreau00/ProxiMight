/*
 * test_unidentified.c: what the rules say about a program that is not known, or not all
 * of it. A program must never get further by not being recognised than under its own
 * rules, and a user without rules for programs must not notice at all.
 */
#include "pmx_test.h"
#include "proximight/pmx.h"
#include "proximight/pmx_procinfo.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static pmx_profile g_pf;

static pmx_rule *rule(const char *app, const char *host, const char *ports, pmx_action act) {
    pmx_rule *r = pmx_profile_add_rule(&g_pf);
    r->enabled = true;
    snprintf(r->name, sizeof(r->name), "r%u", (unsigned)g_pf.rule_count);
    pmx_strlcpy(r->app_pattern, app, sizeof(r->app_pattern));
    pmx_strlcpy(r->host_pattern, host, sizeof(r->host_pattern));
    pmx_strlcpy(r->port_spec, ports, sizeof(r->port_spec));
    r->action = act;
    return r;
}

static pmx_conn_query query(const char *name, const char *path, const char *host, int port) {
    pmx_conn_query q;
    memset(&q, 0, sizeof(q));
    q.app_name = name;
    q.app_path = path;
    q.host = host;
    q.host_ip = "203.0.113.10";
    q.port = (pmx_port)port;
    return q;
}

static const char *say(const pmx_conn_query *q) {
    static char text[64];
    pmx_decision d = pmx_resolve_with_profile(&g_pf, q);
    snprintf(text, sizeof(text), "%s by %s",
             d.verdict == PMX_VERDICT_BLOCK   ? "block"
             : d.verdict == PMX_VERDICT_PROXY ? "proxy"
                                              : "direct",
             d.rule_name);
    return text;
}

static const char *unknown(const char *host, int port) {
    pmx_conn_query q = query("", "", host, port);
    q.name_unsure = q.path_unsure = true;
    return say(&q);
}

static void fresh(pmx_action fallback) {
    pmx_profile_clear(&g_pf);
    pmx_strlcpy(g_pf.default_rule.name, "Default", sizeof(g_pf.default_rule.name));
    g_pf.default_rule.action = fallback;
}

static void by_hand(void) {
    /* Nobody who has no rules for programs sees a difference. */
    fresh(PMX_ACTION_DIRECT);
    CHECK_STR_EQ(unknown("a.test", 80), "direct by Default");
    rule("", "a.test", "", PMX_ACTION_PROXY);
    rule("", "", "25", PMX_ACTION_BLOCK);
    CHECK_STR_EQ(unknown("a.test", 80), "proxy by r1");
    CHECK_STR_EQ(unknown("b.test", 80), "direct by Default");
    CHECK_STR_EQ(unknown("b.test", 25), "block by r2");

    /* It might be the one a rule is meant for. */
    fresh(PMX_ACTION_DIRECT);
    rule("leak.exe", "", "", PMX_ACTION_BLOCK);
    CHECK_STR_EQ(unknown("a.test", 80), "block by r1");
    /* Only where that rule could apply. */
    fresh(PMX_ACTION_DIRECT);
    rule("leak.exe", "a.test", "80", PMX_ACTION_BLOCK);
    CHECK_STR_EQ(unknown("a.test", 80), "block by r1");
    CHECK_STR_EQ(unknown("a.test", 81), "direct by Default");
    CHECK_STR_EQ(unknown("b.test", 80), "direct by Default");
    g_pf.rules[0].enabled = false;
    CHECK_STR_EQ(unknown("a.test", 80), "direct by Default");

    /* The strictest of all it might get, up to the first that is certain. */
    fresh(PMX_ACTION_DIRECT);
    rule("a.exe", "", "", PMX_ACTION_DIRECT);
    rule("b.exe", "", "", PMX_ACTION_PROXY);
    rule("c.exe", "", "443", PMX_ACTION_BLOCK);
    rule("", "", "8080", PMX_ACTION_DIRECT);
    rule("d.exe", "", "", PMX_ACTION_BLOCK);
    CHECK_STR_EQ(unknown("a.test", 443), "block by r3");
    CHECK_STR_EQ(unknown("a.test", 8080), "proxy by r2"); /* r4 stops before r5 */
    CHECK_STR_EQ(unknown("a.test", 80), "block by r5");
    /* A rule that lets programs out never lets out one that may not be meant. */
    fresh(PMX_ACTION_BLOCK);
    rule("good.exe", "", "", PMX_ACTION_DIRECT);
    CHECK_STR_EQ(unknown("a.test", 80), "block by Default");
    /* Several names for the address: strictest over both questions. */
    fresh(PMX_ACTION_DIRECT);
    rule("leak.exe", "b.test", "", PMX_ACTION_BLOCK);
    pmx_name_list names;
    memset(&names, 0, sizeof(names));
    names.count = 2;
    pmx_strlcpy(names.name[0], "a.test", sizeof(names.name[0]));
    pmx_strlcpy(names.name[1], "b.test", sizeof(names.name[1]));
    pmx_conn_query q = query("", "", "a.test", 80);
    q.names = &names;
    CHECK_STR_EQ(say(&q), "direct by Default");
    q.name_unsure = q.path_unsure = true;
    CHECK_STR_EQ(say(&q), "block by r1");

    /* The name is known and the path is not: a very long one, for instance. */
    fresh(PMX_ACTION_DIRECT);
    rule("leakl.exe", "", "", PMX_ACTION_BLOCK);
    q = query("leakl.exe", "", "a.test", 80);
    q.path_unsure = true;
    CHECK_STR_EQ(say(&q), "block by r1");
    q.app_name = "good.exe"; /* and it is certainly not leakl.exe */
    CHECK_STR_EQ(say(&q), "direct by Default");
    rule("C:\\Apps\\good.exe", "", "", PMX_ACTION_PROXY);
    CHECK_STR_EQ(say(&q), "proxy by r2");
    fresh(PMX_ACTION_DIRECT);
    rule("*leak*", "", "", PMX_ACTION_BLOCK); /* also matches a folder of the path */
    CHECK_STR_EQ(say(&q), "block by r1");
    /* What is left of a name that was cut proves nothing. */
    fresh(PMX_ACTION_BLOCK);
    rule("good*", "", "", PMX_ACTION_DIRECT);
    q.name_unsure = true;
    CHECK_STR_EQ(say(&q), "block by Default");
}

static int strict(const pmx_conn_query *q) {
    pmx_verdict v = pmx_resolve_with_profile(&g_pf, q).verdict;
    return v == PMX_VERDICT_DIRECT ? 0 : v == PMX_VERDICT_PROXY ? 1 : 2;
}

/* Random rules, and every program of a small world: the answer for the unidentified one
 * is at least as strict as for each of them, also when a part of it is known. */
static void whatever_the_rules(void) {
    static const char *const APPS[] = {"", "a.exe", "b.exe", "a.exe;b.exe", "*.exe", "a*",
                                       "C:\\x\\a.exe", "*\\y\\*", "C:\\*", "?.exe", "*x*"};
    static const char *const HOSTS[] = {"", "a.test", "*.test", "203.0.*", "b.test"};
    static const char *const PORTS[] = {"", "80", "443", "1-100"};
    static const char *const NAME[] = {"a.exe", "b.exe", "c.com", "ax.exe"};
    static const char *const DIR[] = {"C:\\x\\", "D:\\y\\z\\", "C:\\"};
    int looser = 0, tried = 0, same = 0;
    srand(5);
    for (int round = 0; round < 3000; round++) {
        fresh((pmx_action)(rand() % 3));
        for (int i = rand() % 5; i >= 0; i--) {
            rule(APPS[rand() % PMX_ARRAY_LEN(APPS)], HOSTS[rand() % PMX_ARRAY_LEN(HOSTS)],
                 PORTS[rand() % PMX_ARRAY_LEN(PORTS)], (pmx_action)(rand() % 3))
                ->enabled = rand() % 8 != 0;
        }
        const char *host = rand() % 2 ? "a.test" : "203.0.113.10";
        int port = rand() % 2 ? 80 : 443;
        pmx_conn_query none = query("", "", host, port);
        none.name_unsure = none.path_unsure = true;
        const int least = strict(&none);
        int most = 0;
        for (size_t n = 0; n < PMX_ARRAY_LEN(NAME); n++) {
            for (size_t p = 0; p < PMX_ARRAY_LEN(DIR); p++) {
                char path[64];
                snprintf(path, sizeof(path), "%s%s", DIR[p], NAME[n]);
                pmx_conn_query one = query(NAME[n], path, host, port);
                pmx_conn_query half = query(NAME[n], "", host, port);
                half.path_unsure = true;
                const int its = strict(&one), known = strict(&half);
                looser += least < its || known < its || least < known;
                most = its > most ? its : most;
                tried++;
            }
        }
        same += most == least;
    }
    CHECK_EQ_INT(looser, 0);
    CHECK_EQ_INT(tried, 36000);
    CHECK(same > 2000); /* and it is not simply always the strictest there is */
}

/* Started from `path` and still there. */
static void both(pmx_proc_info *i, const wchar_t *path) {
    static wchar_t native[33100];
    swprintf(native, 33100, L"\\Device\\HarddiskVolume2%ls", path + 2);
    memset(i, 0, sizeof(*i));
    pmx_procinfo_from_paths(i, native, path);
}

/* From what Windows says to what the rules get. */
static void names(void) {
    static wchar_t path[33000];
    static pmx_proc_info i;
    memset(&i, 0, sizeof(i));
    pmx_procinfo_from_paths(&i, L"\\Device\\HarddiskVolume2\\Apps\\\x00FC\x4E2D.exe",
                            L"C:\\Apps\\\x00FC\x4E2D.exe");
    CHECK_STR_EQ(i.name, "\xC3\xBC\xE4\xB8\xAD.exe");
    CHECK_STR_EQ(i.path, "C:\\Apps\\\xC3\xBC\xE4\xB8\xAD.exe");
    CHECK(!i.name_unsure && !i.path_unsure && i.now_name[0] == '\0');

    /* Renamed while it runs, as updaters do. */
    memset(&i, 0, sizeof(i));
    pmx_procinfo_from_paths(&i, L"\\Device\\HarddiskVolume12\\App\\chrome.exe",
                            L"D:\\App\\old_chrome.exe");
    CHECK_STR_EQ(i.name, "chrome.exe");
    CHECK_STR_EQ(i.path, "D:\\App\\chrome.exe");
    CHECK_STR_EQ(i.now_name, "old_chrome.exe");
    CHECK_STR_EQ(i.now_path, "D:\\App\\old_chrome.exe");
    CHECK(!i.name_unsure && !i.path_unsure);
    /* The same file, however it is written. */
    static const struct {
        const wchar_t *started, *now;
        const char *path;
    } SAME[] = {{L"\\Device\\HarddiskVolume2\\APP\\X.exe", L"c:\\App\\x.EXE", "c:\\App\\x.EXE"},
                {L"\\Device\\Mup\\srv\\sh\\x.exe", L"\\\\srv\\sh\\x.exe", "\\\\srv\\sh\\x.exe"}};
    for (size_t n = 0; n < PMX_ARRAY_LEN(SAME); n++) {
        memset(&i, 0, sizeof(i));
        pmx_procinfo_from_paths(&i, SAME[n].started, SAME[n].now);
        CHECK_STR_EQ(i.path, SAME[n].path);
        CHECK(!i.name_unsure && !i.path_unsure && i.now_name[0] == '\0');
    }
    /* One half of the answer is missing. */
    memset(&i, 0, sizeof(i));
    pmx_procinfo_from_paths(&i, NULL, L"C:\\x.exe");
    CHECK(i.name_unsure && i.path_unsure && i.name[0] == '\0');
    memset(&i, 0, sizeof(i));
    pmx_procinfo_from_paths(&i, L"\\Device\\HarddiskVolume2\\x.exe", NULL);
    CHECK_STR_EQ(i.name, "x.exe");
    CHECK(!i.name_unsure && i.path_unsure);

    /* Five folders of 80 Chinese characters: 1200 bytes in UTF-8. */
    wcscpy(path, L"C:");
    for (int d = 0; d < 5; d++) {
        wcscat(path, L"\\");
        for (int c = 0; c < 80; c++) {
            const wchar_t one[2] = {(wchar_t)(0x4E00 + c), 0};
            wcscat(path, one);
        }
    }
    wcscat(path, L"\\leakl.exe");
    both(&i, path);
    CHECK_STR_EQ(i.name, "leakl.exe");
    CHECK(!i.name_unsure && i.path_unsure);
    CHECK_STR_EQ(i.path, "");

    /* The longest name there is fits, one byte more than a name can have does not. */
    wcscpy(path, L"C:\\");
    for (int c = 0; c < 255; c++) path[3 + c] = 0x4E00;
    path[258] = 0;
    both(&i, path);
    CHECK_EQ_INT(strlen(i.name), 765);
    CHECK(!i.name_unsure && !i.path_unsure);
    for (int c = 0; c < 32000; c++) path[3 + c] = 0x4E00;
    path[32003] = 0;
    both(&i, path);
    CHECK(i.name_unsure && i.path_unsure);
    CHECK_STR_EQ(i.name, "");

    /* Half a character, which Windows allows in a name and UTF-8 does not have. */
    wcscpy(path, L"C:\\x\\leak_.exe");
    path[9] = 0xD800;
    both(&i, path);
    CHECK(i.name_unsure && i.path_unsure);
}

int main(void) {
    pmx_profile_init(&g_pf);
    by_hand();
    whatever_the_rules();
#if defined(_WIN32)
    names();
#else
    (void)names;
#endif
    pmx_profile_clear(&g_pf);
    return pmx_test_report();
}

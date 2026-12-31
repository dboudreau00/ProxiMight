#include "pmx_test.h"
#include "proximight/pmx_rule.h"
#include "proximight/pmx_profile.h"
#include "proximight/pmx_engine.h"
#include "proximight/pmx_log.h"

#include <string.h>

/* ---- UTF-8 ---------------------------------------------------------------- */

#define CAFE_UP "CAF\xC3\x89.EXE"   /* CAFÉ.EXE */
#define CAFE_LO "caf\xC3\xA9.exe"   /* café.exe */
#define KINO_UP "\xD0\x9A\xD0\x98\xD0\x9D\xD0\x9E.exe" /* КИНО.exe */
#define KINO_LO "\xD0\xBA\xD0\xB8\xD0\xBD\xD0\xBE.exe" /* кино.exe */

static void test_unicode_names(void) {
    CHECK(pmx_glob_match(CAFE_UP, CAFE_LO, true));
    CHECK(pmx_glob_match(CAFE_LO, CAFE_UP, true));
    CHECK(!pmx_glob_match(CAFE_LO, CAFE_UP, false));
    CHECK(pmx_glob_match(KINO_UP, KINO_LO, true));
    CHECK(pmx_glob_match("\xC5\xBB*.exe", "\xC5\xBC" "aba.EXE", true)); /* Ż ż */
    CHECK(!pmx_glob_match("cafe.exe", CAFE_LO, true)); /* another file */
    CHECK(!pmx_glob_match(CAFE_LO, "caf\xC3\xA8.exe", true)); /* é is not è */
    /* '?' is one character, not one byte. */
    CHECK(pmx_glob_match("caf?.exe", CAFE_LO, true));
    CHECK(!pmx_glob_match("caf??.exe", CAFE_LO, true));
    CHECK(pmx_glob_match("?.exe", "\xF0\x9F\x98\x80.exe", true));
    /* Stray bytes only equal themselves and never swallow what follows. */
    CHECK(pmx_glob_match("a\xC3.exe", "A\xC3.exe", true));
    CHECK(!pmx_glob_match("a\xC3.exe", "a\xE3.exe", true));
    CHECK(pmx_glob_match("a?", "a\xC3", true));
    CHECK(!pmx_glob_match("a", "a\xC3", true));
    CHECK(!pmx_glob_match("a\xC0\xAE" "b", "a.b", true)); /* overlong '.' */

    pmx_rule r;
    const char *dropped[] = {"C:\\Tools\\" CAFE_UP, "D:\\x\\" CAFE_LO};
    CHECK(pmx_rule_from_apps(&r, 2, dropped));
    CHECK_STR_EQ(r.app_pattern, CAFE_UP); /* the same name twice */
    pmx_conn_query q = {CAFE_LO, NULL, "h", 1, NULL};
    CHECK(pmx_rule_matches(&r, &q));
}

/* ---- file name or path ---------------------------------------------------- */

static bool app_match(const char *pattern, const char *name, const char *path) {
    pmx_rule r;
    pmx_rule_init(&r);
    pmx_strlcpy(r.app_pattern, pattern, sizeof(r.app_pattern));
    pmx_conn_query q = {name, path, "h", 1, NULL};
    return pmx_rule_matches(&r, &q);
}

/* An absolute path, as each system writes one. */
#if defined(_WIN32)
#define ROOT "C:\\"
#define ROOT_LOWER "c:\\"
#define SHARE "\\\\server\\apps"
#else
#define ROOT "/"
#define ROOT_LOWER "/"
#define SHARE "/server/apps"
#endif

static void test_app_scope(void) {
    const char *path = "C:\\Program Files\\Steam\\steam.exe";
    CHECK(app_match("steam.exe", "steam.exe", path));
    CHECK(app_match("steam.exe", "", path));
    CHECK(app_match("*Program Files*", "steam.exe", path)); /* as it always did */
    CHECK(app_match("c:\\program files\\steam\\STEAM.EXE", "steam.exe", path));
    CHECK(app_match("C:/Program Files/Steam/*", "steam.exe", path));
    CHECK(app_match("*\\steam\\*.exe", "steam.exe", path));
    CHECK(!app_match("D:\\Program Files\\Steam\\steam.exe", "steam.exe", path));
    /* A path pattern never settles for the name, whatever the name looks like. */
    CHECK(!app_match("*\\steam.exe", "x\\steam.exe", NULL));
    CHECK(!app_match("C:\\a\\steam.exe", "steam.exe", NULL));
    /* app_name is cut to PMX_MAX_NAME, the path is not. */
    char name[160], full[200], cut[PMX_MAX_NAME];
    memset(name, 'n', 150);
    memcpy(name + 150, ".exe", 5);
    snprintf(full, sizeof(full), "C:\\%s", name);
    pmx_strlcpy(cut, name, sizeof(cut));
    CHECK(app_match(name, cut, full));

    pmx_rule r;
    path = ROOT "Program Files\\Steam\\steam.exe";
    const char *one[] = {path};
    CHECK(pmx_rule_from_app_paths(&r, 1, one));
    CHECK_STR_EQ(r.app_pattern, path);
    CHECK_STR_EQ(r.name, "steam.exe");
    CHECK_EQ_INT(r.action, PMX_ACTION_PROXY);
    pmx_conn_query q = {"steam.exe", ROOT_LOWER "program files\\steam\\Steam.exe", "h", 1, NULL};
    CHECK(pmx_rule_matches(&r, &q));
    q.app_path = ROOT "Users\\me\\Downloads\\steam.exe";
    CHECK(!pmx_rule_matches(&r, &q));
    const char *two[] = {path, ROOT "PROGRAM FILES\\STEAM\\steam.exe",
                         SHARE "\\tool.exe"};
    CHECK(pmx_rule_from_app_paths(&r, 3, two));
    CHECK_STR_EQ(r.app_pattern, ROOT "Program Files\\Steam\\steam.exe;"
                                SHARE "\\tool.exe");
    CHECK_STR_EQ(r.name, "Application group");

    /* Anything that is not one exact file is refused, and `r` stays. */
    char huge[PMX_MAX_PATH + 40];
    memset(huge, 'd', sizeof(huge));
    memcpy(huge, ROOT, strlen(ROOT));
    memcpy(huge + sizeof(huge) - 5, ".exe", 5);
    const char *bad[] = {"steam.exe", "Steam\\steam.exe", "\\Steam\\steam.exe", "C:steam.exe",
                         ROOT "a;b\\steam.exe", ROOT "a*\\steam.exe", ROOT "a\\st?am.exe",
                         "\\\\?\\C:\\a\\steam.exe", ROOT "a\\..\\steam.exe",
                         ROOT "a\\\\steam.exe", ROOT "a.\\steam.exe", ROOT "a\\steam.lnk",
                         ROOT "a\\.exe", ROOT "a\nb\\steam.exe", "", huge, NULL};
    for (size_t i = 0; i < PMX_ARRAY_LEN(bad); i++) {
        const char *batch[] = {path, bad[i]};
        CHECK(!pmx_rule_from_app_paths(&r, 2, batch));
        CHECK_STR_EQ(r.name, "Application group");
    }
    /* A long path that fits is kept whole. */
    huge[1000] = '\0';
    memcpy(huge + 996, ".exe", 4);
    const char *longest[] = {huge};
    CHECK(pmx_rule_from_app_paths(&r, 1, longest));
    CHECK_STR_EQ(r.app_pattern, huge);
}

/* ---- host name and address ------------------------------------------------ */

static bool host_match(const char *pattern, const char *host, const char *ip) {
    pmx_rule r;
    pmx_rule_init(&r);
    pmx_strlcpy(r.host_pattern, pattern, sizeof(r.host_pattern));
    pmx_conn_query q = {"a.exe", NULL, host, 1, ip};
    return pmx_rule_matches(&r, &q);
}

static void test_host_scope(void) {
    CHECK(host_match("*.lab.test", "alpha.lab.test", "203.0.113.10"));
    CHECK(host_match("203.0.113.*", "alpha.lab.test", "203.0.113.10"));
    CHECK(host_match("10.*;*.lab.test", "alpha.lab.test", "203.0.113.10"));
    CHECK(!host_match("*.lab.test", "203.0.113.10", "203.0.113.10"));
    CHECK(!host_match("203.0.113.*", "alpha.lab.test", NULL));
    CHECK(!host_match("10.*", "alpha.lab.test", "203.0.113.10"));
    CHECK(host_match("203.0.113.10", "203.0.113.10", ""));
    /* However the address is spelled. */
    CHECK(host_match("2001:db8:113::10", "2001:0DB8:0113:0:0:0:0:0010", NULL));
    CHECK(host_match("2001:DB8:113:0::10", "alpha.lab.test", "2001:db8:113::10"));
    CHECK(host_match("2001:db8:*", "2001:0DB8:0113:0:0:0:0:0010", NULL));
    CHECK(host_match("[2001:db8:113::10]", "2001:db8:113::10", NULL));
    CHECK(host_match("203.0.113.10", "::ffff:203.0.113.10", NULL));
    CHECK(host_match("203.0.*", "::ffff:203.0.113.10", NULL));
    CHECK(!host_match("2001:db8:113::1", "2001:db8:113::10", NULL));
    CHECK(host_match("*", NULL, NULL));
    CHECK(!host_match("a", NULL, NULL));

    CHECK(pmx_host_pattern_needs_names("\xE6\x97\xA5\xE6\x9C\xAC.*"));
    CHECK(pmx_host_pattern_needs_names("1-2-3.*"));
    CHECK(pmx_host_pattern_needs_names("http://example.com"));
    CHECK(pmx_host_pattern_needs_names(" ; localhost "));
    CHECK(!pmx_host_pattern_needs_names("[fe80::1%12]; 10.? "));
}

/* Whoever runs evil.com chooses the names under it. A pattern for addresses must
 * not take one of those for an address, or "10.* direct" sends a proxied browser
 * straight to them. */
static void test_names_are_not_addresses(void) {
    static const struct { const char *pattern, *name; } fake[] = {
        {"10.*", "10.tracker.example.com"},     {"127.*", "127.evil.com"},
        {"192.168.*", "192.168.evil.com"},      {"192.168.*", "192.168.1.1.evil.com"},
        {"172.16.*", "172.16.evil.com"},        {"10.0.0.?", "10.0.0.x"},
        {"*.10", "evil.10"},                    {"1*", "1evil.com"},
        {"10.*;127.*", "127.0.0.1.evil.com"},   {"10.*.*.*", "10.b.c.evil.com"},
        {"10.*", "10.1.2.3.4"},                 {"fc??:*", "fc00:evil.com"},
    };
    for (size_t i = 0; i < PMX_ARRAY_LEN(fake); i++) {
        CHECK(!host_match(fake[i].pattern, fake[i].name, "203.0.113.66"));
        CHECK(!host_match(fake[i].pattern, fake[i].name, "2001:db8::66"));
        CHECK(!host_match(fake[i].pattern, fake[i].name, NULL));
    }
    /* The other way round: a private address does not hide behind a name. */
    CHECK(host_match("10.*", "innocent.example.com", "10.0.0.5"));
    CHECK(host_match("10.*", "innocent.example.com", "::ffff:10.0.0.5"));
    CHECK(host_match("10.*", "innocent.example.com", "::ffff:a00:5"));
    CHECK(host_match("*.*.*.*", "innocent.example.com", "10.0.0.5"));
    CHECK(!host_match("*.*.*.*", "a.b.c.evil.com", "2001:db8::66"));
    /* Nor behind the many ways to write an IPv6 address. */
    CHECK(host_match("2001:db8:0:*", "x.example", "2001:db8::5"));
    CHECK(host_match("2001:0db8:*", "x.example", "2001:db8::5"));
    CHECK(host_match("2001:db8::*", "x.example", "2001:0db8:0000:0000:0000:0000:0000:0005"));
    CHECK(!host_match("2001:db8:1:*", "x.example", "2001:db8::5"));

    /* A pattern for names leaves addresses alone, hex digits or not. */
    CHECK(!host_match("*a*", "2001:db8::a", "2001:db8::a"));
    CHECK(!host_match("cafe*", "x.example", "cafe::1"));
    CHECK(!host_match("*.x", "::1%x.x", NULL));
    CHECK(host_match("cafe*", "cafe.example", "cafe::1"));

    /* "*" and "*.*" are any destination, known or not. */
    static const char *const any[] = {"*", "**", "*.*", " *.* ", "10.*;*"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(any); i++) {
        CHECK(host_match(any[i], "localhost", NULL));
        CHECK(host_match(any[i], "10.evil.com", "203.0.113.66"));
        CHECK(host_match(any[i], "2001:db8::1", "2001:db8::1"));
        CHECK(host_match(any[i], NULL, NULL));
        CHECK(!pmx_host_pattern_needs_names(any[i]));
    }
    CHECK(!pmx_host_pattern_needs_names("fe80::1%eth0"));

    /* The seeded rule, end to end. */
    pmx_profile pf;
    pmx_profile_seed_defaults(&pf);
    for (size_t i = 0; i < PMX_ARRAY_LEN(fake); i++) {
        pmx_conn_query q = {"chrome.exe", NULL, fake[i].name, 443, "203.0.113.66"};
        CHECK_EQ_INT(pmx_profile_first_match(&pf, &q), -1);
    }
    pmx_profile_free(&pf);
}

/* DNS carries non-ASCII names as xn--; people type them as they read. */
static void test_international_names(void) {
#define BUECHER "b\xC3\xBC" "cher"  /* bücher */
#define BUECHER_X "xn--bcher-kva"
#define STRASSE "stra\xC3\x9F" "e"  /* straße */
#if defined(_WIN32)
    CHECK(host_match(BUECHER ".example", BUECHER_X ".example", NULL));
    CHECK(host_match("*." BUECHER ".example", "www." BUECHER_X ".example", "203.0.113.9"));
    CHECK(host_match("B\xC3\x9C" "CHER.*", BUECHER_X ".example", NULL));
    CHECK(host_match("*.\xD1\x80\xD1\x84", "a.XN--P1AI", NULL)); /* рф */
    CHECK(!host_match(BUECHER ".example", "bucher.example", NULL));
    CHECK(!host_match(BUECHER ".example", "a" BUECHER_X ".example", NULL));
    /* A wildcard inside such a label has no xn-- form of its own. */
    CHECK(host_match("b\xC3\xBC" "ch*.example", BUECHER_X ".example", NULL));
    CHECK(!host_match("b\xC3\xBC" "ch*.example", "bucher.example", NULL));
    /* Old and new IDNA disagree on this letter. Never the other site. */
    CHECK(host_match(STRASSE ".example", "xn--strae-oqa.example", NULL));
    CHECK(!host_match(STRASSE ".example", "strasse.example", NULL));
    /* Typed into the rule tester instead of seen in DNS. */
    CHECK(host_match(BUECHER_X ".example", BUECHER ".example", NULL));
    CHECK(host_match("b*.example", "bucher.example", NULL));
#endif
    CHECK(host_match(BUECHER ".example", BUECHER ".example", NULL));
    CHECK(!host_match(BUECHER ".example", "203.0.113.9", "203.0.113.9"));
    CHECK(!host_match("*.\xC3", "a.example", NULL)); /* not even UTF-8 */
}

/* ---- ports nobody can read -------------------------------------------------- */

static void test_unreadable_ports(void) {
    static const char *const typos[] = {"80x", "80,,443-", "https", "80;443", "70000", "443 80", "-", ","};
    pmx_profile pf;
    pmx_profile_init(&pf);
    pmx_rule *r = pmx_profile_add_rule(&pf);
    pmx_rule all;
    pmx_rule_init(&all);
    for (size_t i = 0; i < PMX_ARRAY_LEN(typos); i++) {
        CHECK(pmx_port_spec_validate(typos[i]) != PMX_OK);
        pmx_strlcpy(r->port_spec, typos[i], sizeof(r->port_spec));
        for (unsigned port = 1; port < 65536; port += 79) {
            pmx_conn_query q = {"a.exe", NULL, "h", (pmx_port)port, NULL};
            r->action = PMX_ACTION_DIRECT; /* never lets something out */
            CHECK(!pmx_rule_matches(r, &q));
            CHECK_EQ_INT(pmx_profile_first_match(&pf, &q), -1);
            r->action = PMX_ACTION_BLOCK; /* stops everything it could mean */
            CHECK(pmx_rule_matches(r, &q));
            r->action = PMX_ACTION_PROXY;
            CHECK(pmx_rule_matches(r, &q));
            CHECK_EQ_INT(pmx_resolve_with_profile(&pf, &q).verdict, PMX_VERDICT_PROXY);
        }
        CHECK(pmx_rule_covers(r, &all)); /* so it hides what follows */
        CHECK(pmx_rule_covers(&all, r));
        r->action = PMX_ACTION_DIRECT;
        CHECK(!pmx_rule_covers(r, &all));
        CHECK(!pmx_rule_covers(&all, r)); /* matches nothing: nobody hides it */
    }
    pmx_profile_free(&pf);
}

/* ---- shadowed rules ------------------------------------------------------- */

static bool covers(const char *oa, const char *oh, const char *op, const char *ia,
                   const char *ih, const char *ip) {
    pmx_rule o, i;
    pmx_rule_init(&o);
    pmx_rule_init(&i);
    pmx_strlcpy(o.app_pattern, oa, sizeof(o.app_pattern));
    pmx_strlcpy(o.host_pattern, oh, sizeof(o.host_pattern));
    pmx_strlcpy(o.port_spec, op, sizeof(o.port_spec));
    pmx_strlcpy(i.app_pattern, ia, sizeof(i.app_pattern));
    pmx_strlcpy(i.host_pattern, ih, sizeof(i.host_pattern));
    pmx_strlcpy(i.port_spec, ip, sizeof(i.port_spec));
    return pmx_rule_covers(&o, &i);
}

/* Ways to write a host that mean the same to a browser. */
static void test_host_spelling(void) {
    /* A dot at the end. */
    CHECK(host_match("example.com.", "example.com", NULL));
    CHECK(host_match("*.example.com.", "www.example.com", NULL));
    CHECK(host_match("example.com", "example.com.", NULL));
    CHECK(host_match("203.0.113.9.", "x.example", "203.0.113.9"));
    CHECK(!host_match("example.com.", "example.com.evil", NULL));
    CHECK(!host_match("*.", "a.example", "203.0.113.9")); /* not "any" by accident */
    CHECK(!host_match("example.com..", "example.com", NULL));
    /* Typed with an input method that is still in full-width mode. */
#define FW1 "\xEF\xBC\x91"  /* １ */
#define FW0 "\xEF\xBC\x90"  /* ０ */
#define FWDOT "\xEF\xBC\x8E" /* ． */
#define FWSTAR "\xEF\xBC\x8A" /* ＊ */
    static const char *const ten[] = {FW1 FW0 ".*", FW1 FW0 FWDOT FWSTAR, "10" FWDOT "*",
                                      FW1 FW0 ".0.0.5", "10\xE3\x80\x82" "0.0.5"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(ten); i++) {
        CHECK(host_match(ten[i], "x.example", "10.0.0.5"));
        CHECK(!host_match(ten[i], "10.evil.example", "203.0.113.9"));
        CHECK(!pmx_host_pattern_needs_names(ten[i]));
    }
    CHECK(host_match("\xEF\xBD\x81.example", "a.example", NULL)); /* ａ */
    CHECK(covers("", "10.*", "", "", FW1 FW0 ".0.0.5", ""));
    CHECK(covers("", "example.com", "", "", "example.com.", ""));
#if defined(_WIN32)
    CHECK(host_match("\xC2\xB9" "0.0.0.5", "x.example", "10.0.0.5")); /* superscript 1 */
#endif
}

static void test_covers(void) {
    CHECK(covers("", "", "", "a.exe", "*.x", "80"));
    CHECK(covers("", "", "", "", "", ""));
    CHECK(!covers("a.exe", "", "", "", "", ""));
    CHECK(covers("*", "*", "0-65535", "", "", ""));
    CHECK(!covers("*", "*", "1-65535", "", "", ""));
    /* Applications. */
    CHECK(covers("*.exe", "", "", "chrome.exe;FIREFOX.EXE", "", ""));
    CHECK(!covers("*.exe", "", "", "chrome.exe;firefox", "", ""));
    CHECK(covers("b.exe; A.exe", "", "", "a.exe", "", ""));
    CHECK(covers("c*", "", "", "chr?me*", "", ""));
    CHECK(!covers("c?", "", "", "c*", "", ""));
    CHECK(!covers("chrome", "", "", "chr?me", "", ""));
    CHECK(covers("chrome.exe", "", "", "C:\\Apps\\Chrome.exe", "", ""));
    CHECK(covers("C:/apps/*", "", "", "C:\\Apps\\Chrome.exe", "", ""));
    CHECK(!covers("C:\\Apps\\*", "", "", "chrome.exe", "", ""));
    CHECK(!covers("chrome.exe", "", "", "C:\\Apps\\*", "", ""));
    CHECK(!covers("chrome.exe", "", "", "C:\\Apps\\*chrome.exe", "", ""));
    CHECK(covers(CAFE_UP, "", "", CAFE_LO, "", ""));
    CHECK(!covers("", "", "", " ; ", "", "")); /* matches nothing, blame nobody */
    /* Hosts. */
    CHECK(covers("", "*.example.com", "", "", "www.example.com;*.a.example.com", ""));
    CHECK(!covers("", "*.example.com", "", "", "example.com", ""));
    CHECK(covers("", "10.*", "", "", "10.1.2.3", ""));
    CHECK(covers("", "2001:db8:*", "", "", "2001:0DB8:0::1", ""));
    CHECK(covers("", "::1", "", "", "0:0:0:0:0:0:0:1", ""));
    CHECK(!covers("", "10.1.2.3", "", "", "10.1.2.*", ""));
    CHECK(covers("", "2001:db8:0:*", "", "", "2001:db8::1", ""));
    CHECK(covers("", "*.*", "", "", "localhost;::1;10.*", ""));
    CHECK(covers("", "*", "", "", "*.*", ""));
    CHECK(covers("", "10.*", "", "", "10.1.*", ""));
    CHECK(covers("", "*:*", "", "", "*:0:*", ""));
    /* Names and addresses never cover each other. */
    CHECK(!covers("", "1*", "", "", "1.example", ""));
    CHECK(!covers("", "1*", "", "", "1*.example", ""));
    CHECK(!covers("", "*a*", "", "", "2001:db8::a", ""));
    CHECK(!covers("", "*.*.*.*", "", "", "a.b.c.d", ""));
    CHECK(!covers("", "*.*.*.*", "", "", "*", ""));
    /* Ports. */
    CHECK(covers("", "", "80,443,8000-8080", "", "", "443, 8010 - 8020"));
    CHECK(covers("", "", "1-100,101-200", "", "", "50-150"));
    CHECK(!covers("", "", "80,443", "", "", "80-443"));
    CHECK(!covers("", "", "80", "", "", ""));
    CHECK(!covers("", "", "", "", "", "x"));

    pmx_profile pf;
    pmx_profile_init(&pf);
    for (int i = 0; i < 4; i++) pmx_profile_add_rule(&pf);
    pmx_strlcpy(pf.rules[0].app_pattern, "x.exe", sizeof(pf.rules[0].app_pattern));
    pf.rules[1].enabled = false; /* matches everything, but is off */
    pmx_strlcpy(pf.rules[3].app_pattern, "y.exe", sizeof(pf.rules[3].app_pattern));
    CHECK_EQ_INT(pmx_profile_shadowed_by(&pf, 0), -1);
    CHECK_EQ_INT(pmx_profile_shadowed_by(&pf, 1), -1);
    CHECK_EQ_INT(pmx_profile_shadowed_by(&pf, 2), -1);
    CHECK_EQ_INT(pmx_profile_shadowed_by(&pf, 3), 2);
    pf.rules[1].enabled = true;
    CHECK_EQ_INT(pmx_profile_shadowed_by(&pf, 3), 1);
    CHECK_EQ_INT(pmx_profile_shadowed_by(&pf, 4), -1);
    CHECK_EQ_INT(pmx_profile_shadowed_by(NULL, 0), -1);

    pmx_conn_query q = {"y.exe", NULL, "alpha.lab.test", 443, "203.0.113.10"};
    CHECK_EQ_INT(pmx_profile_first_match(&pf, &q), 1);
    for (int i = 0; i < 4; i++) pf.rules[i].enabled = false;
    CHECK_EQ_INT(pmx_profile_first_match(&pf, &q), -1);
    pf.rules[2].enabled = true;
    pmx_strlcpy(pf.rules[2].host_pattern, "203.0.113.*", sizeof(pf.rules[2].host_pattern));
    CHECK_EQ_INT(pmx_profile_first_match(&pf, &q), 2);
    CHECK_EQ_INT(pmx_profile_first_match(&pf, NULL), -1);
    pmx_profile_free(&pf);
}

static uint32_t g_rng = 2463534242u;
static uint32_t rnd(uint32_t n) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng % n;
}

static void random_text(char *out, const char *const *parts, size_t n, size_t max) {
    out[0] = '\0';
    for (size_t left = rnd((uint32_t)max + 1); left > 0; left--) strcat(out, parts[rnd((uint32_t)n)]);
}

/* Random rules against random connections: a claimed cover must hold for every
 * connection that is tried. Small alphabets, so that matches are common. */
static void test_covers_is_never_wrong(void) {
    static const char *const pat[] = {"a", "b", "A", "*", "?", "\\", "/", ";", " "};
    static const char *const txt[] = {"a", "b", "B", "\\"};
    static const char *const hpat[] = {"1", "2", ".", "*", "?", ":", "::", ";", "x", "1.2.1.2",
                                       "a", "xn--4ca", "\xC3\xA4", "*.*", "0"}; /* ä */
    /* Addresses, names, and names that try to pass for addresses. */
    static const char *const hosts[] = {"x", "1.2.1.2", "::ffff:1.2.1.2", "1::2", "1:0::2",
                                        "0:0:0:0:0:0:1:2", "x.1", "", "2.1.1.1", "::1",
                                        "1.x", "1.2.1.2.x", "1.2", "1", "a", "a::1", "1.a", "a.1",
                                        "xn--4ca", "xn--4ca.1", "\xC3\xA4", "1.xn--4ca", "1:x"};
    static const char *const ports[] = {"", "1", "1-3", "2,3", "3-1", "0-65535", "2 - 2", "z"};
    int claimed = 0, matched = 0;
    for (int i = 0; i < 40000; i++) {
        pmx_rule r[2];
        memset(r, 0, sizeof(r));
        for (int k = 0; k < 2; k++) {
            random_text(r[k].app_pattern, pat, PMX_ARRAY_LEN(pat), 4);
            random_text(r[k].host_pattern, hpat, PMX_ARRAY_LEN(hpat), 4);
            pmx_strlcpy(r[k].port_spec, ports[rnd(PMX_ARRAY_LEN(ports))], sizeof(r[k].port_spec));
            r[k].action = (pmx_action)rnd(PMX_ACTION__COUNT);
        }
        /* Two of the three equal, or almost nothing would ever be covered. */
        uint32_t keep = rnd(4);
        if (keep != 0) r[1].app_pattern[0] = r[0].app_pattern[0] = '\0';
        if (keep != 1) r[1].host_pattern[0] = r[0].host_pattern[0] = '\0';
        if (keep != 2) r[1].port_spec[0] = r[0].port_spec[0] = '\0';
        if (!pmx_rule_covers(&r[0], &r[1])) continue;
        claimed++;
        for (int t = 0; t < 60; t++) {
            char path[64], name[64];
            random_text(path, txt, PMX_ARRAY_LEN(txt), 5);
            const char *base = strrchr(path, '\\');
            pmx_strlcpy(name, rnd(4) ? (base ? base + 1 : path) : "b", sizeof(name));
            pmx_conn_query q = {name, rnd(3) ? path : NULL, hosts[rnd(PMX_ARRAY_LEN(hosts))],
                                (pmx_port)rnd(5), hosts[rnd(PMX_ARRAY_LEN(hosts))]};
            if (pmx_rule_matches(&r[1], &q)) {
                matched++;
                bool also = pmx_rule_matches(&r[0], &q);
                CHECK(also);
                if (!also)
                    fprintf(stderr, "  [%s|%s|%s] does not cover [%s|%s|%s] for %s %s %s %s %u\n",
                            r[0].app_pattern, r[0].host_pattern, r[0].port_spec,
                            r[1].app_pattern, r[1].host_pattern, r[1].port_spec, q.app_name,
                            q.app_path ? q.app_path : "-", q.host, q.host_ip, (unsigned)q.port);
            }
        }
    }
    CHECK(claimed > 2000);
    CHECK(matched > 10000);
}

/* Every host pattern of up to four characters against every other. What each one
 * matches is known, so each claim is checked, not sampled. */
static void test_host_covers_exhaustively(const char *alphabet) {
    static const char *const hosts[] = {
        "1::1", "::1", "1::", "0:1::10", "1:0:1:0:1:0:1:0", "a::1", "::a", "1.1.1.1", "1.0.0.1",
        "::ffff:1.0.0.1", "11.1.0.10", "1.a", "a", "a.1", "1.1.a", "1.1", "1", "1a1", "0.a.1", "a.a.a.a"};
    static pmx_rule r[340];
    static uint32_t hit[340];
    size_t n = 0, claims = 0, wrong = 0;
    for (int len = 1; len <= 4; len++) {
        int total = 1;
        for (int i = 0; i < len; i++) total *= 4;
        for (int v = 0; v < total; v++, n++) {
            pmx_rule_init(&r[n]);
            for (int i = 0, x = v; i < len; i++, x /= 4) r[n].host_pattern[i] = alphabet[x % 4];
            hit[n] = 0;
            for (size_t h = 0; h < PMX_ARRAY_LEN(hosts); h++) {
                pmx_conn_query q = {"a.exe", NULL, hosts[h], 1, NULL};
                if (pmx_rule_matches(&r[n], &q)) hit[n] |= 1u << h;
            }
        }
    }
    CHECK_EQ_INT(n, 340);
    for (size_t o = 0; o < n; o++) {
        for (size_t i = 0; i < n; i++) {
            if (!pmx_rule_covers(&r[o], &r[i])) continue;
            claims++;
            if ((hit[i] & ~hit[o]) != 0 && wrong++ < 5)
                fprintf(stderr, "  \"%s\" does not cover \"%s\"\n", r[o].host_pattern, r[i].host_pattern);
        }
    }
    CHECK_EQ_INT(wrong, 0);
    CHECK(claims > 5000);
}

/* The property behind the leak, over random patterns: without the two "any"
 * forms, a pattern for addresses gives the same answer whatever the name is, and
 * a pattern for names the same answer whatever the address is. */
static void test_names_and_addresses_stay_apart(void) {
    static const char *const digits[] = {"1", "2", "10", ".", "*", "?", ":", "0", "a:", ".*"};
    static const char *const letters[] = {"x", "a", "1", ".", "*", "?", "-", ".*"};
    static const char *const names[] = {"1.x", "10.1.x", "1.2.1.2.x", "x", "a", "1", "10.1", "1.a",
                                        "10.x", "a.1", "1.2.1.2.1", "x-1", "2:x", "a:1"};
    static const char *const ips[] = {"1.2.1.2", "10.1.1.1", "a::1", "1::2", "::ffff:10.0.0.1"};
    int hits[2] = {0, 0};
    for (int i = 0; i < 30000; i++) {
        char p[64];
        random_text(p, digits, PMX_ARRAY_LEN(digits), 5);
        const char *ip = ips[rnd(PMX_ARRAY_LEN(ips))], *name = names[rnd(PMX_ARRAY_LEN(names))];
        bool any = strcmp(p, "*.*") == 0 || strspn(p, "*") == strlen(p);
        if (!any && !pmx_host_pattern_needs_names(p)) {
            bool alone = host_match(p, ip, NULL);
            CHECK_EQ_INT(host_match(p, name, ip), alone);
            CHECK(!host_match(p, name, NULL));
            hits[0] += alone;
        }
        random_text(p, letters, PMX_ARRAY_LEN(letters), 5);
        if (pmx_host_pattern_needs_names(p)) {
            bool alone = host_match(p, name, NULL);
            CHECK_EQ_INT(host_match(p, name, ip), alone);
            CHECK(!host_match(p, ip, ip));
            hits[1] += alone;
        }
    }
    CHECK(hits[0] > 500);
    CHECK(hits[1] > 200);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    test_unicode_names();
    test_app_scope();
    test_host_scope();
    test_names_are_not_addresses();
    test_international_names();
    test_host_spelling();
    test_unreadable_ports();
    test_covers();
    test_covers_is_never_wrong();
    test_host_covers_exhaustively(":*01");
    test_host_covers_exhaustively(".*1a");
    test_host_covers_exhaustively("?*:a");
    test_names_and_addresses_stay_apart();

    /* Glob matching. */
    CHECK(pmx_glob_match("*.exe", "chrome.exe", true));
    CHECK(!pmx_glob_match("*.exe", "chrome.com", true));
    CHECK(pmx_glob_match("chrome.exe", "CHROME.EXE", true));
    CHECK(!pmx_glob_match("chrome.exe", "CHROME.EXE", false));
    CHECK(pmx_glob_match("ch?ome*", "chrome-beta", true));
    CHECK(pmx_glob_match("*", "anything", true));

    /* Glob lists. */
    CHECK(pmx_glob_list_match("a; b ; *.exe", "notepad.exe", true));
    CHECK(pmx_glob_list_match("", "anything", true)); /* empty = any */
    CHECK(!pmx_glob_list_match("firefox.exe;msedge.exe", "chrome.exe", true));

    /* Explorer and file picker share one atomic draft path. */
    pmx_rule drop;
    const char *paths[] = {"C:\\Apps\\Media Player.exe", "/apps/Code.EXE", "code.exe"};
    CHECK(pmx_rule_from_apps(&drop, 3, paths));
    CHECK_STR_EQ(drop.app_pattern, "Media Player.exe;Code.EXE");
    pmx_conn_query qdrop = {"media player.exe", NULL, "example.com", 443, NULL};
    CHECK(pmx_rule_matches(&drop, &qdrop));
    qdrop.app_name = "different.exe";
    CHECK(!pmx_rule_matches(&drop, &qdrop));
    const char *bad[] = {"ok.exe", "invalid.lnk", "*.exe", "one;two.exe", " app.exe"};
    CHECK(!pmx_rule_from_apps(&drop, 2, bad));
    for (size_t i = 1; i < PMX_ARRAY_LEN(bad); ++i)
        CHECK(!pmx_rule_from_apps(&drop, 1, &bad[i]));
    static char names[60][PMX_MAX_NAME];
    const char *large[60];
    for (int i = 0; i < 60; ++i) {
        memset(names[i], 'a' + i % 26, 86);
        names[i][0] = (char)('a' + i / 26);
        memcpy(names[i] + 86, ".exe", 5);
        large[i] = names[i];
    }
    CHECK(!pmx_rule_from_apps(&drop, 60, large)); /* 5400 bytes do not fit */
    CHECK_STR_EQ(drop.app_pattern, "Media Player.exe;Code.EXE");
    CHECK(pmx_rule_from_apps(&drop, 40, large));
    pmx_conn_query qlarge = {large[39], NULL, "example.com", 443, NULL};
    CHECK(pmx_rule_matches(&drop, &qlarge));

    /* Port specs. */
    CHECK(pmx_port_spec_match("80,443,1000-2000", 443));
    CHECK(pmx_port_spec_match("80,443,1000-2000", 1500));
    CHECK(!pmx_port_spec_match("80,443,1000-2000", 3000));
    CHECK(pmx_port_spec_match("", 12345)); /* empty = any */
    CHECK(pmx_port_spec_validate("80,443,1000-2000") == PMX_OK);
    CHECK(pmx_port_spec_validate("80,,-bad") == PMX_ERR_PARSE);

    /* Spaces around the dash must still mean a RANGE. Regression: "8000 - 8080"
     * used to match only the two endpoints, so a Block rule on that spec let
     * :8050 straight out. match() and validate() must agree. */
    CHECK(pmx_port_spec_match("8000 - 8080", 8050));
    CHECK(pmx_port_spec_match("8000 - 8080", 8000));
    CHECK(pmx_port_spec_match("8000 - 8080", 8080));
    CHECK(!pmx_port_spec_match("8000 - 8080", 8081));
    CHECK(pmx_port_spec_validate("8000 - 8080") == PMX_OK);
    CHECK(pmx_port_spec_match("8000- 8080", 8050));
    CHECK(pmx_port_spec_match("8000 -8080", 8050));
    CHECK(pmx_port_spec_validate("8000 -8080") == PMX_OK);
    CHECK(pmx_port_spec_match("80, 443, 1000 - 2000", 1500));

    /* Host patterns that can only ever match a NAME. A backend reporting just
     * numeric addresses can never satisfy these, so the UI/engine warn instead
     * of letting the rule fail silently. */
    CHECK(pmx_host_pattern_needs_names("*.example.com"));
    CHECK(pmx_host_pattern_needs_names("localhost"));
    CHECK(pmx_host_pattern_needs_names("*.local"));
    CHECK(pmx_host_pattern_needs_names("10.*;*.evil.net")); /* any segment */
    CHECK(!pmx_host_pattern_needs_names("10.*"));
    CHECK(!pmx_host_pattern_needs_names("192.168.1.5"));
    CHECK(!pmx_host_pattern_needs_names("127.*;10.*;192.168.*"));
    CHECK(!pmx_host_pattern_needs_names("*"));
    CHECK(!pmx_host_pattern_needs_names(""));
    CHECK(!pmx_host_pattern_needs_names(NULL));
    /* IPv6 literals are hex, so letters there are not a name. */
    CHECK(!pmx_host_pattern_needs_names("fe80::*"));
    CHECK(!pmx_host_pattern_needs_names("2001:db8::1"));

    /* A freshly created rule must be INERT: it has empty patterns, so it
     * matches every connection. Defaulting to PROXY with no target made it
     * resolve to "proxy via nothing" the moment it was added. */
    pmx_rule fresh;
    pmx_rule_init(&fresh);
    CHECK_EQ_INT(fresh.action, PMX_ACTION_DIRECT);
    CHECK_EQ_INT(fresh.target_kind, PMX_TARGET_NONE);

    /* Rule matching. */
    pmx_rule r;
    pmx_rule_init(&r);
    pmx_strlcpy(r.app_pattern, "chrome.exe", sizeof(r.app_pattern));
    pmx_conn_query q1 = {"chrome.exe", "C:\\x\\chrome.exe", "example.com", 443, NULL};
    pmx_conn_query q2 = {"firefox.exe", "C:\\x\\firefox.exe", "example.com", 443, NULL};
    CHECK(pmx_rule_matches(&r, &q1));
    CHECK(!pmx_rule_matches(&r, &q2));

    /* End-to-end resolution against a profile. */
    pmx_profile pf;
    pmx_profile_init(&pf);
    pmx_proxy *p = pmx_profile_add_proxy(&pf);
    pmx_strlcpy(p->label, "P1", sizeof(p->label));
    pmx_rule *ru = pmx_profile_add_rule(&pf);
    pmx_strlcpy(ru->name, "browsers", sizeof(ru->name));
    pmx_strlcpy(ru->app_pattern, "chrome.exe", sizeof(ru->app_pattern));
    ru->action = PMX_ACTION_PROXY;
    ru->target_kind = PMX_TARGET_PROXY;
    ru->target_id = p->id;
    pf.default_rule.action = PMX_ACTION_DIRECT;

    pmx_decision d1 = pmx_resolve_with_profile(&pf, &q1);
    CHECK_EQ_INT(d1.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d1.target_id, p->id);
    CHECK_STR_EQ(d1.rule_name, "browsers");

    pmx_decision d2 = pmx_resolve_with_profile(&pf, &q2);
    CHECK_EQ_INT(d2.verdict, PMX_VERDICT_DIRECT);
    CHECK_STR_EQ(d2.rule_name, "Default");

    /* A disabled rule is skipped. */
    ru->enabled = false;
    pmx_decision d3 = pmx_resolve_with_profile(&pf, &q1);
    CHECK_EQ_INT(d3.verdict, PMX_VERDICT_DIRECT);

    pmx_profile_free(&pf);
    return pmx_test_report();
}

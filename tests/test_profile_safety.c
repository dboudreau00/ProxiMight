/* test_profile_safety.c: a profile file is never lost and never misread, and a
 * first run changes nothing on the machine. */
#include "pmx_test.h"
#include "proximight/pmx.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

#define PATH "test_safety.pmxprofile"
#define HEAD "{\"format\":\"pmxprofile\",\"version\":1,"

static void put_file(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (f != NULL) {
        fwrite(text, 1, strlen(text), f);
        fclose(f);
    }
}

static size_t get_file(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    size_t n = 0;
    if (f != NULL) {
        n = fread(buf, 1, cap, f);
        fclose(f);
    }
    return n;
}

static bool exists(const char *path) {
    char c;
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return false;
    }
    (void)fread(&c, 1, 1, f);
    fclose(f);
    return true;
}

/* ---- files ---------------------------------------------------------------- */

static void test_unreadable_is_never_overwritten(void) {
    pmx_engine *e = pmx_engine_create();
    remove(PATH);
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_NOT_FOUND);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_OK); /* a first run saves */
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_OK);

    static const char *const broken[] = {
        "", "{", "not a profile", "[]", "{\"format\":\"other\"}",
        HEAD "\"label\":\"cut off here",
        HEAD "\"rules\":[]} and then some",
        "{\"format\":\"pmxprofile\",\"version\":2}", /* from a newer version */
        HEAD "\"rules\":{\"id\":1}}",
        HEAD "\"rules\":[null]}",
        HEAD "\"rules\":[{\"id\":1,\"action\":0,\"app\":5}]}",
        HEAD "\"rules\":[{\"id\":1,\"action\":0,\"enabled\":0}]}",
        HEAD "\"chains\":[{\"id\":1,\"mode\":0,\"hops\":7}]}",
        HEAD "\"chains\":[{\"id\":1,\"mode\":0,\"hops\":[4,4,4,4,4,4,4,4,4]}]}",
        HEAD "\"chains\":[{\"id\":1,\"mode\":1,\"hops\":[4,4,4,4,4,4,4,4,4]}]}",
    };
    static char before[8192], after[8192];
    for (size_t i = 0; i < PMX_ARRAY_LEN(broken); i++) {
        put_file(PATH, broken[i]);
        pmx_status st = pmx_engine_load_profile(e, PATH);
        CHECK_EQ_INT(st, i == 7 ? PMX_ERR_UNSUPPORTED : PMX_ERR_PARSE);
        CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_ERR_STATE);
        size_t n = get_file(PATH, after, sizeof(after));
        CHECK(n == strlen(broken[i]) && memcmp(after, broken[i], n) == 0);
    }

    /* Opening another profile does not make the broken one fair game. */
    pmx_profile good;
    pmx_profile_init(&good);
    CHECK_EQ_INT(pmx_profile_save(&good, PATH ".2"), PMX_OK);
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH ".2"), PMX_OK);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_ERR_STATE);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH ".2"), PMX_OK);
    CHECK_EQ_INT(pmx_profile_save(&good, PATH), PMX_OK); /* repaired by hand */
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_OK);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_OK);

#if defined(_WIN32)
    /* Another program has the file open. It is there, so this is no first run. */
    size_t n = get_file(PATH, before, sizeof(before));
    HANDLE h = CreateFileA(PATH, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_IO);
    CloseHandle(h);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_ERR_STATE);
    CHECK(get_file(PATH, after, sizeof(after)) == n && memcmp(before, after, n) == 0);
#endif
    pmx_profile_free(&good);
    pmx_engine_destroy(e);
    remove(PATH);
    remove(PATH ".2");
}

/* Loading is reading. A plain-text profile is only sealed by a save. */
static void test_loading_does_not_write(void) {
    static const char text[] = HEAD "\"label\":\"By hand\",\"proxies\":[{\"id\":1,"
        "\"type\":\"socks5\",\"host\":\"p\",\"port\":1080,\"password\":\"plain\"}]}";
    static char buf[65536];
    put_file(PATH, text);
    pmx_engine *e = pmx_engine_create();
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_OK);
    CHECK_STR_EQ(pmx_engine_profile(e)->label, "By hand");
    size_t n = get_file(PATH, buf, sizeof(buf));
    CHECK(n == strlen(text) && memcmp(buf, text, n) == 0);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_OK);
    n = get_file(PATH, buf, sizeof(buf));
    if (pmx_protect_available()) CHECK(n > 8 && memcmp(buf, "PMXSEAL", 7) == 0);
    pmx_engine_destroy(e);
    remove(PATH);
}

/* The unreadable file was deleted and "reload" pressed: nothing left to protect. */
static void test_deleted_file_unlocks(void) {
    pmx_engine *e = pmx_engine_create();
    put_file(PATH, "broken");
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_PARSE);
    CHECK_EQ_INT(pmx_engine_load_profile(e, "test_safety_other"), PMX_ERR_NOT_FOUND);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_ERR_STATE); /* another file is */
    remove(PATH);
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_NOT_FOUND);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_OK);
    pmx_engine_destroy(e);
    remove(PATH);
}

/* With an unreadable profile the examples are loaded, and those send everything
 * direct. Nobody asked for that, so nothing may start with it unasked. */
static void test_no_autostart_with_the_examples(void) {
    pmx_engine *e = pmx_engine_create();
    pmx_backend_caps *caps = &pmx_engine_backend(e)->caps;
    CHECK(pmx_engine_may_autostart(e));
    put_file(PATH, "broken");
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_PARSE);
    CHECK(pmx_engine_may_autostart(e)); /* the simulation harms nobody */
    caps->simulated = false;
    CHECK(!pmx_engine_may_autostart(e));
    char kept[PMX_MAX_PATH];
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, kept, sizeof(kept)), PMX_OK);
    remove(kept);
    CHECK(pmx_engine_may_autostart(e)); /* now they are the user's choice */
    caps->simulated = true;
    pmx_engine_destroy(e);
    CHECK(!pmx_engine_may_autostart(NULL));
    remove(PATH);
}

/* The user's way out of an unreadable profile. */
static void test_set_aside(void) {
    char name[PMX_MAX_PATH], second[PMX_MAX_PATH], buf[64];
    pmx_engine *e = pmx_engine_create();
    remove(PATH);
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_NOT_FOUND);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, name, sizeof(name)), PMX_ERR_STATE);

    put_file(PATH, "broken one");
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_PARSE);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, "other", name, sizeof(name)), PMX_ERR_STATE);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, buf, 8), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(NULL, PATH, NULL, 0), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_ERR_STATE); /* still locked */
    pmx_strlcpy(pmx_engine_profile(e)->label, "in memory", PMX_MAX_LABEL);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, name, sizeof(name)), PMX_OK);
    CHECK(!exists(PATH));
    CHECK(strncmp(name, PATH ".unreadable-20", strlen(PATH) + 14) == 0);
    CHECK_EQ_INT(strlen(name), strlen(PATH) + strlen(".unreadable-2026-12-30"));
    CHECK(get_file(name, buf, sizeof(buf)) == 10 && memcmp(buf, "broken one", 10) == 0);
    CHECK_STR_EQ(pmx_engine_profile(e)->label, "in memory");
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, NULL, 0), PMX_ERR_STATE); /* done */
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_OK);

    /* The same day again: the first one is not replaced. */
    put_file(PATH, "broken two");
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_PARSE);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, second, sizeof(second)), PMX_OK);
    CHECK(strcmp(name, second) != 0);
    CHECK(get_file(name, buf, sizeof(buf)) == 10 && memcmp(buf, "broken one", 10) == 0);
    CHECK(get_file(second, buf, sizeof(buf)) == 10 && memcmp(buf, "broken two", 10) == 0);
    remove(name);
    remove(second);

    /* Deleted by hand meanwhile: nothing to rename, saving works. */
    put_file(PATH, "broken three");
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_PARSE);
    remove(PATH);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, name, sizeof(name)), PMX_OK);
    CHECK_STR_EQ(name, "");
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_OK);

#if defined(_WIN32)
    /* Only busy while it was loaded: a good profile is not pushed aside. */
    HANDLE h = CreateFileA(PATH, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_ERR_IO);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, name, sizeof(name)), PMX_ERR_IO);
    CloseHandle(h);
    CHECK_EQ_INT(pmx_engine_set_profile_aside(e, PATH, name, sizeof(name)), PMX_ERR_STATE);
    CHECK(exists(PATH));
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_ERR_STATE);
    CHECK_EQ_INT(pmx_engine_load_profile(e, PATH), PMX_OK);
    CHECK_EQ_INT(pmx_engine_save_profile(e, PATH), PMX_OK);
#endif
    pmx_engine_destroy(e);
    remove(PATH);
}

static void test_save_is_all_or_nothing(void) {
    static char before[65536], after[65536];
    pmx_profile a, b;
    pmx_profile_init(&a);
    pmx_strlcpy(a.label, "First", sizeof(a.label));
    CHECK_EQ_INT(pmx_profile_save(&a, PATH), PMX_OK);
    CHECK(!exists(PATH ".tmp"));
    size_t n = get_file(PATH, before, sizeof(before));
    CHECK(n > 0);

    /* The power went during a save: half a temporary file, the old profile. */
    put_file(PATH ".tmp", "PMXSEAL half of it");
    pmx_profile_init(&b);
    CHECK_EQ_INT(pmx_profile_load(&b, PATH), PMX_OK);
    CHECK_STR_EQ(b.label, "First");
    pmx_strlcpy(b.label, "Second", sizeof(b.label));

#if defined(_WIN32)
    /* The replacement is refused: old content, an error, and nothing left over. */
    HANDLE h = CreateFileA(PATH, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ_INT(pmx_profile_save(&b, PATH), PMX_ERR_IO);
    CloseHandle(h);
    CHECK(get_file(PATH, after, sizeof(after)) == n && memcmp(before, after, n) == 0);
    CHECK(!exists(PATH ".tmp"));
    /* A second instance is writing its temporary file right now. */
    h = CreateFileA(PATH ".tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK_EQ_INT(pmx_profile_save(&b, PATH), PMX_ERR_IO);
    CloseHandle(h);
    CHECK(get_file(PATH, after, sizeof(after)) == n && memcmp(before, after, n) == 0);
#endif
    CHECK_EQ_INT(pmx_profile_save(&b, PATH), PMX_OK);
    CHECK(!exists(PATH ".tmp"));
    pmx_profile_free(&a);
    pmx_profile_init(&a);
    CHECK_EQ_INT(pmx_profile_load(&a, PATH), PMX_OK);
    CHECK_STR_EQ(a.label, "Second");

    /* A failed load leaves what is in memory alone. */
    put_file(PATH, "junk");
    CHECK_EQ_INT(pmx_profile_load(&a, PATH), PMX_ERR_PARSE);
    CHECK_STR_EQ(a.label, "Second");
    pmx_profile_free(&a);
    pmx_profile_free(&b);
    remove(PATH);
    CHECK_EQ_INT(pmx_profile_save(&a, "no-such-folder/x.pmxprofile"), PMX_ERR_IO);
}

/* C:\Users\<name in any script>, whatever code page the process has. */
static void test_unicode_path(void) {
#define UNI_DIR "test_\xC3\xA9_\xD0\x96_\xE6\x97\xA5" /* é Ж 日 */
#if defined(_WIN32)
    static const wchar_t wdir[] = L"test_\u00E9_\u0416_\u65E5";
    static const wchar_t wfile[] = L"test_\u00E9_\u0416_\u65E5\\p.pmxprofile";
    CreateDirectoryW(wdir, NULL);
#else
    mkdir(UNI_DIR, 0700);
#endif
    pmx_engine *e = pmx_engine_create();
    CHECK_EQ_INT(pmx_engine_load_profile(e, UNI_DIR "/p.pmxprofile"), PMX_ERR_NOT_FOUND);
    pmx_strlcpy(pmx_engine_profile(e)->label, "Unicode", PMX_MAX_LABEL);
    CHECK_EQ_INT(pmx_engine_save_profile(e, UNI_DIR "/p.pmxprofile"), PMX_OK);
#if defined(_WIN32)
    CHECK(GetFileAttributesW(wfile) != INVALID_FILE_ATTRIBUTES);
#endif
    pmx_strlcpy(pmx_engine_profile(e)->label, "Changed", PMX_MAX_LABEL);
    CHECK_EQ_INT(pmx_engine_load_profile(e, UNI_DIR "/p.pmxprofile"), PMX_OK);
    CHECK_STR_EQ(pmx_engine_profile(e)->label, "Unicode");
    CHECK_STR_EQ(pmx_engine_profile(e)->path, UNI_DIR "/p.pmxprofile");
    CHECK_EQ_INT(pmx_events_csv_save(NULL, 0, 0, 0, UNI_DIR "/e.csv"), PMX_OK);
    pmx_engine_destroy(e);
#if defined(_WIN32)
    CHECK(DeleteFileW(wfile));
    CHECK(DeleteFileW(L"test_\u00E9_\u0416_\u65E5\\e.csv"));
    CHECK(RemoveDirectoryW(wdir));
#else
    remove(UNI_DIR "/p.pmxprofile");
    remove(UNI_DIR "/e.csv");
    rmdir(UNI_DIR);
#endif
}

/* ---- hand-edited content --------------------------------------------------- */

static bool parse(pmx_profile *pf, const char *json) {
    pmx_status st = pmx_profile_from_json(pf, json);
    CHECK_EQ_INT(st, PMX_OK);
    return st == PMX_OK;
}

static void test_unknown_values(void) {
    pmx_profile pf;
    pmx_profile_init(&pf);
    parse(&pf, HEAD
          "\"lockdown\":{\"mode\":9},"
          "\"proxies\":[{\"id\":1,\"type\":\"quic\",\"host\":\"p\",\"port\":1080},"
          "{\"id\":2,\"type\":\"socks5\",\"host\":\"p\",\"port\":70000},"
          "{\"id\":3,\"type\":\"socks5\",\"host\":\"p\",\"port\":-1},"
          "{\"id\":4,\"type\":\"socks5\",\"host\":\"p\",\"port\":1080}],"
          "\"chains\":[{\"id\":5,\"mode\":7,\"hops\":[4]},"
          "{\"id\":6,\"mode\":0,\"hops\":[4,\"4\",4]},"
          "{\"id\":7,\"mode\":0,\"hops\":[4,4,4,4,4,4,4,4]}],"
          "\"vpns\":[{\"id\":9,\"kind\":5}],"
          "\"rules\":[{\"id\":10,\"action\":3},{\"id\":11,\"action\":\"proxy\"},{\"id\":12},"
          "{\"id\":13,\"action\":-1},{\"id\":14,\"action\":1.5},"
          "{\"id\":15,\"action\":1,\"target_kind\":8,\"target_id\":4}],"
          "\"default_rule\":{\"action\":99}}");
    CHECK_EQ_INT(pf.lockdown.mode, PMX_LOCKDOWN_FAIL_CLOSED);
    CHECK(!pf.proxies[0].enabled && !pf.proxies[1].enabled && !pf.proxies[2].enabled);
    CHECK_EQ_INT(pf.proxies[1].port, 0); /* not 70000 - 65536 */
    CHECK(pf.proxies[3].enabled);
    CHECK(!pf.chains[0].enabled);
    CHECK_EQ_INT(pf.chains[1].hop_count, 3); /* broken, not shorter */
    CHECK_EQ_INT(pf.chains[1].hops[1], PMX_ID_NONE);
    CHECK(pf.chains[2].enabled); /* eight is the most there can be */
    CHECK_EQ_INT(pf.chains[2].hop_count, 8);
    CHECK(!pf.vpns[0].enabled);
    for (size_t i = 0; i < 5; i++) {
        CHECK_EQ_INT(pf.rules[i].action, PMX_ACTION_BLOCK);
    }
    CHECK_EQ_INT(pf.default_rule.action, PMX_ACTION_BLOCK);
    /* A proxy rule without a usable target refuses. It does not go direct. */
    for (size_t i = 0; i < 5; i++) pf.rules[i].enabled = false;
    pmx_conn_query q = {"a.exe", NULL, "h", 1, NULL};
    pmx_decision d = pmx_resolve_with_profile(&pf, &q);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 0);
    CHECK(d.block_if_unroutable);
    pmx_profile_free(&pf);
}

static void test_ids(void) {
    pmx_profile pf;
    pmx_profile_init(&pf);
    parse(&pf, HEAD "\"next_id\":-4,"
          "\"proxies\":[{\"id\":3,\"label\":\"A\",\"type\":\"socks5\"},"
          "{\"id\":3,\"label\":\"B\",\"type\":\"socks5\"},{\"id\":-1,\"type\":\"socks5\"},"
          "{\"type\":\"socks5\"},{\"id\":1e300,\"type\":\"socks5\"},{\"id\":2.5,\"type\":\"socks5\"}],"
          "\"vpns\":[{\"id\":40,\"kind\":0}],"
          "\"chains\":[{\"id\":4,\"mode\":0,\"hops\":[3,77]}],"
          "\"rules\":[{\"id\":5,\"action\":1,\"target_kind\":1,\"target_id\":3},"
          "{\"id\":6,\"action\":1,\"target_kind\":1,\"target_id\":41},"
          "{\"id\":7,\"action\":1,\"target_kind\":2,\"target_id\":4},"
          "{\"id\":8,\"action\":1,\"target_kind\":2,\"target_id\":-9}]}");
    CHECK_EQ_INT(pf.proxy_count, 6);
    CHECK_EQ_INT(pf.proxies[0].id, 3); /* the first one keeps it */
    for (size_t i = 0; i < pf.proxy_count; i++) {
        CHECK(pf.proxies[i].id != PMX_ID_NONE);
        CHECK(pf.next_id > pf.proxies[i].id);
        for (size_t j = 0; j < i; j++) CHECK(pf.proxies[i].id != pf.proxies[j].id);
    }
    CHECK(pf.next_id > 40); /* VPN ids count too */
    CHECK_EQ_INT(pf.rules[0].target_id, 3);
    CHECK_EQ_INT(pf.rules[1].target_id, PMX_ID_NONE);
    CHECK_EQ_INT(pf.rules[2].target_id, 4);
    CHECK_EQ_INT(pf.rules[3].target_id, PMX_ID_NONE);
    CHECK_EQ_INT(pf.chains[0].hop_count, 2);
    CHECK_EQ_INT(pf.chains[0].hops[1], PMX_ID_NONE);
    /* The rule that pointed at 41 must not adopt whatever gets that number. */
    for (int i = 0; i < 5; i++) pmx_profile_add_proxy(&pf);
    CHECK_EQ_INT(pf.rules[1].target_id, PMX_ID_NONE);
    pmx_profile_free(&pf);
}

static void test_text_limits(void) {
    static char big[PMX_MAX_APP_PATTERN + 200], json[PMX_MAX_APP_PATTERN + 600];
    pmx_profile pf;
    pmx_profile_init(&pf);
    pmx_strlcpy(pf.label, "kept", sizeof(pf.label));
    memset(big, 'a', sizeof(big));
    big[PMX_MAX_APP_PATTERN - 1] = '\0';
    snprintf(json, sizeof(json), HEAD "\"rules\":[{\"id\":1,\"action\":2,\"app\":\"%s\"}]}", big);
    CHECK_EQ_INT(pmx_profile_from_json(&pf, json), PMX_OK);
    CHECK_STR_EQ(pf.rules[0].app_pattern, big);
    /* One more would be cut, and a cut pattern is a different pattern. */
    snprintf(json, sizeof(json), HEAD "\"rules\":[{\"id\":1,\"action\":2,\"app\":\"%sa\"}]}", big);
    pmx_strlcpy(pf.label, "kept", sizeof(pf.label));
    CHECK_EQ_INT(pmx_profile_from_json(&pf, json), PMX_ERR_PARSE);
    CHECK_STR_EQ(pf.label, "kept");
    CHECK_EQ_INT(pf.rule_count, 1);

    /* A label may be shortened, but not into half a character. */
    char label[200] = "";
    for (int i = 0; i < 40; i++) strcat(label, "\xC3\xA9");
    snprintf(json, sizeof(json), HEAD "\"label\":\"x%s\"}", label);
    CHECK_EQ_INT(pmx_profile_from_json(&pf, json), PMX_OK);
    CHECK_EQ_INT(strlen(pf.label), 63);
    snprintf(json, sizeof(json), HEAD "\"label\":\"%s\"}", label);
    CHECK_EQ_INT(pmx_profile_from_json(&pf, json), PMX_OK);
    CHECK_EQ_INT(strlen(pf.label), 62);

    /* What 2.1 wrote still loads, rule by rule. */
    CHECK_EQ_INT(pmx_profile_from_json(&pf, HEAD "\"label\":\"Default profile\",\"next_id\":5,"
          "\"settings\":{\"dns_through_proxy\":true,\"demo_traffic\":true,"
          "\"demo_interval_ms\":1500,\"autostart\":false,\"check\":{\"probe_host\":"
          "\"example.com\",\"probe_port\":443,\"timeout_ms\":5000}},"
          "\"lockdown\":{\"mode\":1,\"block_until_verified\":true},"
          "\"proxies\":[{\"id\":1,\"label\":\"Local Tor (SOCKS5)\",\"type\":\"socks5\","
          "\"host\":\"127.0.0.1\",\"port\":9050,\"use_auth\":false,\"enabled\":true}],"
          "\"chains\":[],\"vpns\":[],\"rules\":[{\"id\":4,\"name\":\"Browsers via Tor\","
          "\"enabled\":true,\"app\":\"chrome.exe;firefox\",\"action\":1,\"target_kind\":1,"
          "\"target_id\":1}],\"default_rule\":{\"id\":0,\"name\":\"Default\",\"enabled\":true,"
          "\"action\":0,\"target_kind\":0,\"target_id\":0}}"), PMX_OK);
    CHECK_EQ_INT(pf.lockdown.mode, PMX_LOCKDOWN_FAIL_CLOSED); /* the user's, untouched */
    CHECK(pf.proxies[0].enabled && pf.rules[0].enabled);
    CHECK_EQ_INT(pf.rules[0].target_id, 1);
    CHECK_EQ_INT(pf.next_id, 5);
    pmx_profile_free(&pf);
}

/* ---- first run -------------------------------------------------------------- */

static void test_first_run_is_harmless(void) {
    pmx_engine *e = pmx_engine_create();
    pmx_profile *pf = pmx_engine_profile(e);
    CHECK_EQ_INT(pmx_profile_validate(pf, NULL, 0), PMX_OK);
    CHECK_EQ_INT(pf->lockdown.mode, PMX_LOCKDOWN_OFF);
    CHECK(!pf->settings.autostart);
    for (size_t i = 0; i < pf->proxy_count; i++) {
        const char *h = pf->proxies[i].host;
        CHECK(!pf->proxies[i].enabled);
        CHECK(strlen(h) > 8 && strcmp(h + strlen(h) - 8, ".example") == 0);
    }
    /* Untouched, no program gets anything but a direct connection. */
    static const char *const apps[] = {"chrome.exe", "firefox.exe", "svchost.exe", "x.exe"};
    static const char *const hosts[] = {"203.0.113.10", "10.0.0.1", "example.com", "::1", "fd77::1"};
    for (size_t a = 0; a < PMX_ARRAY_LEN(apps); a++) {
        for (size_t h = 0; h < PMX_ARRAY_LEN(hosts); h++) {
            pmx_conn_query q = {apps[a], NULL, hosts[h], 443, NULL};
            CHECK_EQ_INT(pmx_engine_resolve(e, &q).verdict, PMX_VERDICT_DIRECT);
        }
    }
    /* The LAN rule covers the private ranges and not their neighbours. */
    static const char *const lan[] = {"127.0.0.1", "10.9.8.7", "192.168.1.1", "169.254.1.1",
                                      "172.16.0.1", "172.31.255.254", "::1", "fe80::1%4",
                                      "fd77::50", "fc00::1", "::ffff:10.0.0.1"};
    static const char *const wan[] = {"172.15.0.1", "172.32.0.1", "192.169.0.1", "11.0.0.1",
                                      "2001:db8::1", "fdic.example", "::2"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(lan); i++) {
        pmx_conn_query q = {"a.exe", NULL, lan[i], 1, NULL};
        CHECK_EQ_INT(pmx_profile_first_match(pf, &q), 0);
    }
    for (size_t i = 0; i < PMX_ARRAY_LEN(wan); i++) {
        pmx_conn_query q = {"a.exe", NULL, wan[i], 1, NULL};
        CHECK_EQ_INT(pmx_profile_first_match(pf, &q), -1);
    }
    /* Started, it arms nothing. This engine has the stub firewall. */
    CHECK_STR_EQ(pmx_lockdown_firewall_name(pmx_engine_lockdown(e)), "stub");
    pf->settings.demo_traffic = false;
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    pmx_engine_pump(e);
    CHECK_EQ_INT(pmx_lockdown_get_state(pmx_engine_lockdown(e)), PMX_LD_INACTIVE);
    /* Switching the example rule on without a proxy refuses, still not direct. */
    for (size_t i = 0; i < pf->rule_count; i++) pf->rules[i].enabled = true;
    pmx_conn_query q = {"chrome.exe", NULL, "203.0.113.10", 443, NULL};
    pmx_decision d = pmx_engine_resolve(e, &q);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_PROXY);
    CHECK_EQ_INT(d.via_count, 0);
    CHECK(d.block_if_unroutable);
    pmx_engine_destroy(e);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    test_unreadable_is_never_overwritten();
    test_loading_does_not_write();
    test_deleted_file_unlocks();
    test_no_autostart_with_the_examples();
    test_set_aside();
    test_save_is_all_or_nothing();
    test_unicode_path();
    test_unknown_values();
    test_ids();
    test_text_limits();
    test_first_run_is_harmless();
    return pmx_test_report();
}

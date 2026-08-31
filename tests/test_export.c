/* test_export.c — CSV rendering of the connections log.
 *
 * The interesting properties: RFC 4180 escaping (a hostile app name must not
 * smuggle extra columns or rows into the file), and the monotonic→wall clock
 * translation (ts_ms has no epoch; the caller supplies the pairing).
 */
#include "proximight/pmx.h"
#include "pmx_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pmx_conn_event make_event(const char *app, const char *host,
                                 unsigned port, pmx_verdict v, const char *via,
                                 const char *rule, uint64_t ts_ms) {
    pmx_conn_event e;
    memset(&e, 0, sizeof(e));
    pmx_strlcpy(e.app_name, app, sizeof(e.app_name));
    pmx_strlcpy(e.host, host, sizeof(e.host));
    e.port = (pmx_port)port;
    e.verdict = v;
    pmx_strlcpy(e.via_label, via, sizeof(e.via_label));
    pmx_strlcpy(e.rule_name, rule, sizeof(e.rule_name));
    e.ts_ms = ts_ms;
    return e;
}

static int count_lines(const char *s) {
    int n = 0;
    for (; *s; s++) {
        if (*s == '\n') {
            n++;
        }
    }
    return n;
}

static void test_header_only(void) {
    char *csv = NULL;
    CHECK_EQ_INT(pmx_events_to_csv(NULL, 0, 1000, 1000, &csv), PMX_OK);
    CHECK(csv != NULL);
    CHECK_STR_EQ(csv, "time_utc,app,target_host,target_port,verdict,via,rule\r\n");
    pmx_export_string_free(csv);
}

static void test_plain_rows(void) {
    pmx_conn_event evs[2];
    /* now_mono = 100000ms; event 0 is 5000ms old, event 1 is current.
     * now_wall = 2026-08-30T12:00:00Z == 1788091200. */
    evs[0] = make_event("chrome.exe", "142.250.74.36", 443, PMX_VERDICT_PROXY,
                        "Tor (local)", "Browsers via Tor", 95000);
    evs[1] = make_event("ssh.exe", "10.0.0.7", 22, PMX_VERDICT_DIRECT, "", "LAN",
                        100000);
    char *csv = NULL;
    CHECK_EQ_INT(pmx_events_to_csv(evs, 2, 100000, 1788091200, &csv), PMX_OK);
    CHECK_EQ_INT(count_lines(csv), 3);
    CHECK(strstr(csv, "2026-08-30T11:59:55Z,chrome.exe,142.250.74.36,443,Proxy,"
                      "Tor (local),Browsers via Tor\r\n") != NULL);
    CHECK(strstr(csv, "2026-08-30T12:00:00Z,ssh.exe,10.0.0.7,22,Direct,,LAN\r\n") !=
          NULL);
    pmx_export_string_free(csv);
}

static void test_escaping(void) {
    pmx_conn_event evs[4];
    evs[0] = make_event("weird, app.exe", "host.example", 80, PMX_VERDICT_BLOCK,
                        "via \"quoted\"", "rule", 0);
    evs[1] = make_event("line\nbreak.exe", "h", 1, PMX_VERDICT_DIRECT, "", "", 0);
    evs[2] = make_event("tab\tok.exe", "h", 1, PMX_VERDICT_DIRECT, "", "", 0);
    evs[3] = make_event("bare\rreturn.exe", "h", 1, PMX_VERDICT_DIRECT, "", "", 0);
    char *csv = NULL;
    CHECK_EQ_INT(pmx_events_to_csv(evs, 4, 0, 0, &csv), PMX_OK);
    /* Comma-bearing field is quoted; embedded quotes are doubled. */
    CHECK(strstr(csv, "\"weird, app.exe\"") != NULL);
    CHECK(strstr(csv, "\"via \"\"quoted\"\"\"") != NULL);
    /* Newline-bearing field is quoted, so the row count on real newlines still
     * adds up (header + 4 rows + the embedded one). */
    CHECK(strstr(csv, "\"line\nbreak.exe\"") != NULL);
    CHECK_EQ_INT(count_lines(csv), 6);
    /* A tab needs no quoting. */
    CHECK(strstr(csv, ",tab\tok.exe,") != NULL);
    /* A bare CR is half a row delimiter — it must be quoted too. */
    CHECK(strstr(csv, "\"bare\rreturn.exe\"") != NULL);
    pmx_export_string_free(csv);
}

static void test_formula_injection_guard(void) {
    /* "=1+2.exe" is a legal Windows filename; opened in a spreadsheet the
     * bare field would EVALUATE. The export must neutralize a leading
     * '=', '+', '-', '@' or tab with a quoted apostrophe prefix. */
    pmx_conn_event evs[3];
    evs[0] = make_event("=WEBSERVICE(1).exe", "h", 1, PMX_VERDICT_DIRECT, "",
                        "", 0);
    evs[1] = make_event("@evil.exe", "h", 1, PMX_VERDICT_DIRECT, "+r", "-x", 0);
    evs[2] = make_event("plain.exe", "h", 1, PMX_VERDICT_DIRECT, "", "", 0);
    char *csv = NULL;
    CHECK_EQ_INT(pmx_events_to_csv(evs, 3, 0, 0, &csv), PMX_OK);
    CHECK(strstr(csv, "\"'=WEBSERVICE(1).exe\"") != NULL);
    CHECK(strstr(csv, "\"'@evil.exe\"") != NULL);
    CHECK(strstr(csv, "\"'+r\"") != NULL);
    CHECK(strstr(csv, "\"'-x\"") != NULL);
    /* No stray '=' reaches a cell start; a harmless name stays untouched. */
    CHECK(strstr(csv, ",=") == NULL);
    CHECK(strstr(csv, ",plain.exe,") != NULL);
    pmx_export_string_free(csv);
}

static void test_future_timestamp_clamps(void) {
    /* An event stamped "after" now (clock weirdness) must not underflow. */
    pmx_conn_event e = make_event("a.exe", "h", 1, PMX_VERDICT_DIRECT, "", "",
                                  999999999);
    char *csv = NULL;
    CHECK_EQ_INT(pmx_events_to_csv(&e, 1, 1000, 1788091200, &csv), PMX_OK);
    CHECK(strstr(csv, "2026-08-30T12:00:00Z") != NULL);
    pmx_export_string_free(csv);

    /* And an event older than the wall clock itself clamps to the epoch
     * rather than going negative into time_t. */
    pmx_conn_event old = make_event("b.exe", "h", 1, PMX_VERDICT_DIRECT, "", "",
                                    0);
    CHECK_EQ_INT(pmx_events_to_csv(&old, 1, 10000, 3, &csv), PMX_OK);
    CHECK(strstr(csv, "1970-01-01T00:00:00Z") != NULL);
    pmx_export_string_free(csv);
}

static void test_save_to_file(void) {
    const char *path = "test_export_tmp.csv";
    pmx_conn_event e = make_event("app.exe", "example.com", 443,
                                  PMX_VERDICT_PROXY, "SOCKS", "r1", 0);
    CHECK_EQ_INT(pmx_events_csv_save(&e, 1, 0, 0, path), PMX_OK);
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    if (f != NULL) {
        char buf[512];
        size_t got = fread(buf, 1, sizeof(buf) - 1, f);
        buf[got] = '\0';
        fclose(f);
        CHECK(strstr(buf, "app.exe,example.com,443,Proxy,SOCKS,r1") != NULL);
    }
    remove(path);
}

static void test_invalid_args(void) {
    char *csv = NULL;
    CHECK_EQ_INT(pmx_events_to_csv(NULL, 3, 0, 0, &csv), PMX_ERR_INVALID_ARG);
    pmx_conn_event e = make_event("a", "h", 1, PMX_VERDICT_DIRECT, "", "", 0);
    CHECK_EQ_INT(pmx_events_to_csv(&e, 1, 0, 0, NULL), PMX_ERR_INVALID_ARG);
    CHECK_EQ_INT(pmx_events_csv_save(&e, 1, 0, 0, NULL), PMX_ERR_INVALID_ARG);
}

int main(void) {
    test_header_only();
    test_plain_rows();
    test_escaping();
    test_formula_injection_guard();
    test_future_timestamp_clamps();
    test_save_to_file();
    test_invalid_args();
    return pmx_test_report();
}

/* test_log.c: the log file has a size, and what was written last survives. */
#include "pmx_test.h"
#include "proximight/pmx_log.h"

#include <stdio.h>
#include <string.h>

#define FILE_NOW "test_log.tmp"
#define FILE_OLD "test_log.tmp.old"

static long size_of(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) return -1;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fclose(f);
    return n;
}

static bool has(const char *path, const char *text) {
    static char buf[65536];
    FILE *f = fopen(path, "rb");
    if (f == NULL) return false;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    return strstr(buf, text) != NULL;
}

int main(void) {
    remove(FILE_NOW);
    remove(FILE_OLD);
    pmx_log_set_max_bytes(10000);
    CHECK_EQ_INT(pmx_log_init(FILE_NOW, PMX_LOG_INFO), PMX_OK);
    for (int i = 0; i < 1000; i++) {
        PMX_LOGI("line number %d, padded to a common length ...........", i);
        long now = size_of(FILE_NOW), old = size_of(FILE_OLD);
        if (now > 10000 || old > 10000) {
            CHECK(now <= 10000 && old <= 10000);
            break;
        }
    }
    CHECK(has(FILE_NOW, "line number 999,"));
    CHECK(size_of(FILE_OLD) > 5000); /* one full file before it, not a stub */
    CHECK(!has(FILE_OLD, "line number 0,"));
    pmx_log_shutdown();

    /* A file that is too large already, from a version without a limit. */
    remove(FILE_OLD);
    FILE *f = fopen(FILE_NOW, "wb");
    CHECK(f != NULL);
    if (f != NULL) {
        for (int i = 0; i < 2000; i++) fputs("from an older version\n", f);
        fclose(f);
    }
    CHECK_EQ_INT(pmx_log_init(FILE_NOW, PMX_LOG_INFO), PMX_OK);
    PMX_LOGI("first line");
    CHECK(size_of(FILE_NOW) < 200);
    CHECK(has(FILE_OLD, "from an older version"));
    pmx_log_shutdown();

    /* A short one is continued. */
    CHECK_EQ_INT(pmx_log_init(FILE_NOW, PMX_LOG_INFO), PMX_OK);
    PMX_LOGI("second line");
    CHECK(has(FILE_NOW, "first line") && has(FILE_NOW, "second line"));
    pmx_log_shutdown();
    remove(FILE_NOW);
    remove(FILE_OLD);
    return pmx_test_report();
}

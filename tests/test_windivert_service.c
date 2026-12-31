/*
 * test_windivert_service.c: which driver Windows is allowed to start.
 *
 * Runs on a service table made up here. The real one is never touched, not even to
 * look: tests/live/redirect.ps1 plants entries in a lab machine for that.
 */
#include "pmx_test.h"
#include "pmx_windivert_service.h"
#include "proximight/pmx_log.h"

#include <string.h>

#define OURS L"C:\\Program Files\\ProxiMight\\WinDivert64.sys"
#define OURS_NT L"\\??\\C:\\Program Files\\ProxiMight\\WinDivert64.sys"
#define THEIRS_NT L"\\??\\C:\\Users\\x\\AppData\\Local\\Temp\\_MEI42\\WinDivert64.sys"

typedef struct fake_table {
    pmx_wd_entry e;
    pmx_wd_image image; /* what the file of the entry turns out to be */
    bool query_fails, correct_fails, correct_ignored, correct_deletes;
    int queries, corrections, inspections;
} fake_table;

static bool fake_query(void *user, pmx_wd_entry *out) {
    fake_table *t = (fake_table *)user;
    t->queries++;
    *out = t->e;
    return !t->query_fails;
}

static bool fake_correct(void *user, const wchar_t *image) {
    fake_table *t = (fake_table *)user;
    t->corrections++;
    CHECK(wcscmp(image, OURS) == 0);
    CHECK(t->e.exists && t->e.stopped); /* never while it runs */
    if (t->correct_fails) {
        return false;
    }
    if (t->correct_deletes) {
        memset(&t->e, 0, sizeof(t->e));
    } else if (!t->correct_ignored) {
        wcscpy_s(t->e.image, PMX_WD_PATH, OURS_NT); /* as Windows stores it */
        t->e.plain = true;
        t->image = PMX_WD_IMAGE_RELEASE;
    }
    return true;
}

static pmx_wd_image fake_inspect(void *user, const wchar_t *image) {
    fake_table *t = (fake_table *)user;
    t->inspections++;
    CHECK(wcscmp(image, t->e.image) == 0);
    return t->image;
}

static fake_table g_t;
static pmx_wd_table table(const wchar_t *image, bool stopped, pmx_wd_image is) {
    memset(&g_t, 0, sizeof(g_t));
    if (image != NULL) {
        g_t.e.exists = true;
        g_t.e.plain = true;
        g_t.e.stopped = stopped;
        g_t.image = is;
        wcscpy_s(g_t.e.image, PMX_WD_PATH, image);
    }
    pmx_wd_table t = {&g_t, fake_query, fake_correct, fake_inspect};
    return t;
}

static char g_log[512];
static int g_lines;
static void sink(void *user, pmx_log_level level, uint64_t ts, const char *line) {
    (void)user;
    (void)ts;
    if (level >= PMX_LOG_INFO) {
        g_lines++;
        pmx_strlcpy(g_log, line, sizeof(g_log));
    }
}

static bool prepare(const pmx_wd_table *t, char *why, size_t size) {
    why[0] = g_log[0] = '\0';
    g_lines = 0;
    return pmx_wd_entry_prepare(t, OURS, why, size);
}

static void paths(void) {
    static const struct {
        const wchar_t *image, *want;
    } CASE[] = {
        {L"\\??\\C:\\a b\\WinDivert64.sys", L"C:\\a b\\WinDivert64.sys"},
        {L"\\\\?\\C:\\a\\x.sys", L"C:\\a\\x.sys"},
        {L"C:\\a\\x.sys", L"C:\\a\\x.sys"},
        {L"\\SystemRoot\\System32\\drivers\\x.sys", L"D:\\Win\\System32\\drivers\\x.sys"},
        {L"\\systemroot\\x.sys", L"D:\\Win\\x.sys"},
        {L"%SystemRoot%\\x.sys", L"D:\\Win\\x.sys"},
        {L"System32\\drivers\\x.sys", L"D:\\Win\\System32\\drivers\\x.sys"},
        {L"\\Device\\HarddiskVolume3\\x.sys", L"\\Device\\HarddiskVolume3\\x.sys"},
        {L"", L""},
    };
    wchar_t out[PMX_WD_PATH];
    for (size_t i = 0; i < PMX_ARRAY_LEN(CASE); i++) {
        CHECK(pmx_wd_image_path(CASE[i].image, L"D:\\Win", out, PMX_WD_PATH));
        if (wcscmp(out, CASE[i].want) != 0) {
            fprintf(stderr, "  case %zu gives %ls\n", i, out);
            CHECK(false);
        }
    }
    wchar_t small[8];
    CHECK(pmx_wd_image_path(L"\\??\\C:\\abcd", L"D:\\Win", small, PMX_ARRAY_LEN(small)));
    CHECK(!pmx_wd_image_path(L"\\??\\C:\\abcde", L"D:\\Win", small, PMX_ARRAY_LEN(small)));
    CHECK(!pmx_wd_image_path(L"abc.sys", L"D:\\Win", small, PMX_ARRAY_LEN(small)));
}

int main(void) {
    char why[PMX_MAX_MSG];
    pmx_wd_table t;
    pmx_log_set_sink(sink, NULL);
    paths();

    /* No entry: the DLL makes one for the file beside it, which is ours. */
    t = table(NULL, false, PMX_WD_IMAGE_GONE);
    CHECK(prepare(&t, why, sizeof(why)));
    CHECK_EQ_INT(g_t.corrections, 0);

    /* Our own from last time, however its path is written. */
    static const wchar_t *const OURS_AS[] = {
        OURS_NT, OURS, L"\\??\\c:\\PROGRAM FILES\\proximight\\windivert64.SYS"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(OURS_AS); i++) {
        t = table(OURS_AS[i], true, PMX_WD_IMAGE_RELEASE);
        CHECK(prepare(&t, why, sizeof(why)));
        CHECK_EQ_INT(g_t.corrections, 0);
        CHECK_EQ_INT(g_lines, 0);
    }

    /* Left behind by a program that is long gone: corrected, with one line. */
    t = table(THEIRS_NT, true, PMX_WD_IMAGE_GONE);
    CHECK(prepare(&t, why, sizeof(why)));
    CHECK_EQ_INT(g_t.corrections, 1);
    CHECK_EQ_INT(g_lines, 1);
    CHECK(strstr(g_log, "_MEI42") != NULL && strstr(g_log, "does not exist") != NULL);
    CHECK(wcscmp(g_t.e.image, OURS_NT) == 0);

    /* Somebody else's file, whatever it is: also the same release may be swapped for
     * another one between the look and the start. */
    static const pmx_wd_image ANY[] = {PMX_WD_IMAGE_RELEASE, PMX_WD_IMAGE_OTHER,
                                       PMX_WD_IMAGE_UNREADABLE};
    for (size_t i = 0; i < PMX_ARRAY_LEN(ANY); i++) {
        t = table(L"\\??\\C:\\evil\\WinDivert64.sys", true, ANY[i]);
        CHECK(prepare(&t, why, sizeof(why)));
        CHECK_EQ_INT(g_t.corrections, 1);
        CHECK(strstr(g_log, "does not exist") == NULL);
    }
    /* A folder that only looks like ours, and one that starts like ours. */
    t = table(L"\\??\\C:\\Program Files\\ProxiMight2\\WinDivert64.sys", true,
              PMX_WD_IMAGE_OTHER);
    CHECK(prepare(&t, why, sizeof(why)) && g_t.corrections == 1);
    t = table(L"\\SystemRoot\\System32\\drivers\\WinDivert64.sys", true, PMX_WD_IMAGE_OTHER);
    CHECK(prepare(&t, why, sizeof(why)) && g_t.corrections == 1);
    t = table(L"", true, PMX_WD_IMAGE_GONE);
    CHECK(prepare(&t, why, sizeof(why)) && g_t.corrections == 1);

    /* Our file, but not as a driver started on demand: it might be an ordinary
     * program, or start with Windows. */
    t = table(OURS_NT, true, PMX_WD_IMAGE_RELEASE);
    g_t.e.plain = false;
    CHECK(prepare(&t, why, sizeof(why)));
    CHECK_EQ_INT(g_t.corrections, 1);

    /* The entry of an ordinary program cannot become a driver's, so it is removed and
     * the DLL makes a new one. */
    t = table(L"C:\\Windows\\notepad.exe", true, PMX_WD_IMAGE_OTHER);
    g_t.e.plain = false;
    g_t.correct_deletes = true;
    CHECK(prepare(&t, why, sizeof(why)));
    CHECK(g_lines == 1 && strstr(g_log, "notepad.exe") != NULL);

    /* It cannot be corrected, or Windows said yes and kept the old one. */
    for (int silent = 0; silent < 2; silent++) {
        t = table(THEIRS_NT, true, PMX_WD_IMAGE_GONE);
        g_t.correct_fails = silent == 0;
        g_t.correct_ignored = silent == 1;
        CHECK(!prepare(&t, why, sizeof(why)));
        CHECK(strstr(why, "could not be corrected") != NULL);
        CHECK_EQ_INT(g_lines, 0); /* the caller says it, once */
    }
    t = table(OURS_NT, true, PMX_WD_IMAGE_RELEASE);
    g_t.query_fails = true;
    CHECK(!prepare(&t, why, sizeof(why)));
    CHECK(why[0] != '\0' && g_t.corrections == 0);

    /* Running: shared when it is the same release, refused otherwise, never changed.
     * Our own path is no excuse: the file may have been replaced since. */
    static const wchar_t *const RUNNING[] = {THEIRS_NT, OURS_NT};
    for (size_t i = 0; i < PMX_ARRAY_LEN(RUNNING); i++) {
        t = table(RUNNING[i], false, PMX_WD_IMAGE_RELEASE);
        CHECK(prepare(&t, why, sizeof(why)));
        CHECK(strstr(g_log, "already running") != NULL);
        CHECK(pmx_wd_entry_clear(&t, OURS, why, sizeof(why)));

        t = table(RUNNING[i], false, PMX_WD_IMAGE_OTHER);
        CHECK(!prepare(&t, why, sizeof(why)));
        CHECK(strstr(why, "Another program is using a different WinDivert version") == why);
        CHECK(!pmx_wd_entry_clear(&t, OURS, why, sizeof(why)));
        CHECK(strstr(why, "Another program is using a different WinDivert version") == why);

        t = table(RUNNING[i], false, PMX_WD_IMAGE_GONE);
        CHECK(!prepare(&t, why, sizeof(why)));
        CHECK(strstr(why, "cannot be checked") != NULL);
        CHECK(!pmx_wd_entry_clear(&t, OURS, why, sizeof(why)));

        /* Out of reach: refused at Start. The look beforehand has no rights to read it
         * and does not claim what it does not know. */
        t = table(RUNNING[i], false, PMX_WD_IMAGE_UNREADABLE);
        CHECK(!prepare(&t, why, sizeof(why)));
        CHECK(pmx_wd_entry_clear(&t, OURS, why, sizeof(why)));
        CHECK_EQ_INT(g_t.corrections, 0);
    }

    /* The look beforehand changes nothing and lets everything pass that Start can put
     * right. */
    t = table(THEIRS_NT, true, PMX_WD_IMAGE_OTHER);
    CHECK(pmx_wd_entry_clear(&t, OURS, why, sizeof(why)));
    CHECK_EQ_INT(g_t.corrections, 0);
    t = table(NULL, false, PMX_WD_IMAGE_GONE);
    CHECK(pmx_wd_entry_clear(&t, OURS, why, sizeof(why)));
    g_t.query_fails = true;
    CHECK(pmx_wd_entry_clear(&t, OURS, why, sizeof(why)));

    /* After the open: only the release will do, and it must be this entry that runs. A
     * driver that was loaded under another name leaves no entry, or a stopped one. */
    t = table(OURS_NT, false, PMX_WD_IMAGE_RELEASE);
    CHECK(pmx_wd_entry_confirm(&t, why, sizeof(why)));
    t = table(THEIRS_NT, false, PMX_WD_IMAGE_RELEASE);
    CHECK(pmx_wd_entry_confirm(&t, why, sizeof(why)));
    t = table(OURS_NT, false, PMX_WD_IMAGE_OTHER);
    CHECK(!pmx_wd_entry_confirm(&t, why, sizeof(why)));
    CHECK(strstr(why, "not the one that was checked") != NULL);
    t = table(OURS_NT, false, PMX_WD_IMAGE_UNREADABLE);
    CHECK(!pmx_wd_entry_confirm(&t, why, sizeof(why)));
    t = table(OURS_NT, true, PMX_WD_IMAGE_RELEASE);
    CHECK(!pmx_wd_entry_confirm(&t, why, sizeof(why)));
    t = table(NULL, false, PMX_WD_IMAGE_GONE);
    CHECK(!pmx_wd_entry_confirm(&t, why, sizeof(why)));
    t = table(OURS_NT, false, PMX_WD_IMAGE_RELEASE);
    g_t.query_fails = true;
    CHECK(!pmx_wd_entry_confirm(&t, why, sizeof(why)));
    CHECK(!pmx_wd_entry_confirm(&t, NULL, 0));

    pmx_log_set_sink(NULL, NULL);
    return pmx_test_report();
}

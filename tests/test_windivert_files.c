/*
 * test_windivert_files.c: which files beside the program are accepted as the driver.
 *
 * Works on folders of its own and never loads anything. That the genuine release is
 * accepted is shown by tests/live/redirect.ps1, which has the files.
 */
#include "pmx_test.h"
#include "pmx_windivert_api.h"

#include <stdio.h>
#include <string.h>

static wchar_t g_dir[MAX_PATH];

static void path_of(wchar_t *out, const wchar_t *name) {
    _snwprintf_s(out, MAX_PATH, _TRUNCATE, L"%s\\%s", g_dir, name);
}

static void put(const wchar_t *name, const char *text) {
    wchar_t p[MAX_PATH];
    path_of(p, name);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    CHECK(h != INVALID_HANDLE_VALUE);
    WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
}

int main(void) {
    char detail[PMX_MAX_MSG] = "";
    wchar_t tmp[MAX_PATH], p[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf_s(g_dir, MAX_PATH, _TRUNCATE, L"%spmxwd%lu", tmp, GetCurrentProcessId());
    CHECK(CreateDirectoryW(g_dir, NULL));

    pmx_platform_state st = pmx_wd_check(g_dir, detail, sizeof(detail));
    if (st == PMX_PLATFORM_UNSUPPORTED) {
        CHECK(detail[0] != '\0');
    } else {
        CHECK_EQ_INT(st, PMX_PLATFORM_NO_DRIVER);
        CHECK(strstr(detail, "WinDivert.dll") != NULL);
        CHECK(strstr(detail, "WinDivert64.sys") != NULL);

        put(L"WinDivert.dll", "not a library");
        CHECK_EQ_INT(pmx_wd_check(g_dir, detail, sizeof(detail)), PMX_PLATFORM_NO_DRIVER);
        CHECK(strstr(detail, "WinDivert.dll") == NULL);
        CHECK(strstr(detail, "WinDivert64.sys") != NULL);

        put(L"WinDivert64.sys", "not a driver");
        CHECK_EQ_INT(pmx_wd_check(g_dir, detail, sizeof(detail)), PMX_PLATFORM_BAD_DRIVER);
        CHECK(strstr(detail, "WinDivert.dll") != NULL);

        /* An empty file, a missing buffer and a tiny one are all fine. */
        put(L"WinDivert.dll", "");
        CHECK_EQ_INT(pmx_wd_check(g_dir, NULL, 0), PMX_PLATFORM_BAD_DRIVER);
        char tiny[8];
        CHECK_EQ_INT(pmx_wd_check(g_dir, tiny, sizeof(tiny)), PMX_PLATFORM_BAD_DRIVER);
        CHECK(strlen(tiny) == sizeof(tiny) - 1);

        /* Checking leaves the files free again. */
        path_of(p, L"WinDivert.dll");
        CHECK(DeleteFileW(p));
        path_of(p, L"WinDivert64.sys");
        CHECK(DeleteFileW(p));
    }
    RemoveDirectoryW(g_dir);

    /* The public question answers for the folder this runs in. The driver may well
     * be there: docs/SETUP-WINDIVERT.md tells people with a source checkout to put
     * it beside the program they built. */
    st = pmx_backend_platform_probe(detail, sizeof(detail));
    CHECK((int)st >= PMX_PLATFORM_READY && st <= PMX_PLATFORM_UNSUPPORTED);
    CHECK(detail[0] != '\0' && detail[strlen(detail) - 1] == '.');

    /* The real backend exists without the driver, and says no instead of failing
     * in some other way when it is started. Never tried where it could start: no
     * test may touch this machine's traffic. */
    pmx_backend *b = pmx_backend_platform_create();
    CHECK(b != NULL);
    if (b != NULL && !b->caps.simulated) {
        CHECK_STR_EQ(b->name, "windivert");
        CHECK(b->caps.per_app && b->caps.can_block);
        CHECK(b->caps.real && b->caps.killswitch);
        if (st == PMX_PLATFORM_NO_DRIVER || st == PMX_PLATFORM_BAD_DRIVER) {
            CHECK(b->start(b, NULL) != PMX_OK);
            CHECK(!b->is_active(b));
            CHECK(b->stop(b) == PMX_OK);
        }
    }
    if (b != NULL) {
        b->destroy(b);
    }
    return pmx_test_report();
}

#include "pmx_windivert_service.h"

#include "pmx_windivert_api.h"
#include "proximight/pmx_log.h"

#include <winsvc.h>

#include <stdlib.h>
#include <string.h>

#define SERVICE L"WinDivert"
#define LOCK_WAIT_MS 5000

/* ---- the decision ------------------------------------------------------- */

static bool same_path(const wchar_t *a, const wchar_t *b) {
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

static bool copy(wchar_t *out, size_t cap, const wchar_t *a, const wchar_t *b) {
    size_t n = wcslen(a), m = wcslen(b);
    if (n + m + 1 > cap) {
        return false;
    }
    memcpy(out, a, n * sizeof(wchar_t));
    memcpy(out + n, b, (m + 1) * sizeof(wchar_t));
    return true;
}

bool pmx_wd_image_path(const wchar_t *image, const wchar_t *windows_folder,
                       wchar_t *out, size_t cap) {
    if (_wcsnicmp(image, L"\\??\\", 4) == 0 || _wcsnicmp(image, L"\\\\?\\", 4) == 0) {
        return copy(out, cap, image + 4, L"");
    }
    if (_wcsnicmp(image, L"\\SystemRoot\\", 12) == 0) {
        return copy(out, cap, windows_folder, image + 11);
    }
    if (_wcsnicmp(image, L"%SystemRoot%\\", 13) == 0) {
        return copy(out, cap, windows_folder, image + 12);
    }
    if (image[0] != L'\0' && image[0] != L'\\' && image[1] != L':') {
        wchar_t base[PMX_WD_PATH];
        return copy(base, PMX_ARRAY_LEN(base), windows_folder, L"\\") &&
               copy(out, cap, base, image);
    }
    return copy(out, cap, image, L"");
}

static bool names_ours(const pmx_wd_entry *e, const wchar_t *ours) {
    wchar_t path[PMX_WD_PATH];
    return pmx_wd_image_path(e->image, L"", path, PMX_ARRAY_LEN(path)) &&
           same_path(path, ours);
}

pmx_wd_plan pmx_wd_judge_entry(const pmx_wd_entry *e, const wchar_t *ours,
                               pmx_wd_image image) {
    if (!e->exists) {
        return PMX_WD_PLAN_FINE;
    }
    if (e->stopped) {
        return e->plain && names_ours(e, ours) ? PMX_WD_PLAN_FINE
                                               : PMX_WD_PLAN_CORRECT;
    }
    /* Also when it names our file: that file may have been replaced since the driver
     * was loaded from it. */
    return image == PMX_WD_IMAGE_RELEASE ? PMX_WD_PLAN_SHARE : PMX_WD_PLAN_REFUSE;
}

static void say(char *detail, size_t size, const char *text) {
    if (detail != NULL && size > 0) {
        pmx_strlcpy(detail, text, size);
    }
}

static void say_in_use(char *detail, size_t size, pmx_wd_image image) {
    say(detail, size,
        image == PMX_WD_IMAGE_OTHER
            ? "Another program is using a different WinDivert version; close it and "
              "restart the computer."
            : "Another program's WinDivert driver is running and cannot be checked; "
              "close that program and restart the computer.");
}

bool pmx_wd_entry_prepare(const pmx_wd_table *t, const wchar_t *ours, char *detail,
                          size_t size) {
    pmx_wd_entry e;
    memset(&e, 0, sizeof(e));
    if (!t->query(t->user, &e)) {
        say(detail, size, "Windows' entry for the WinDivert driver could not be read.");
        return false;
    }
    pmx_wd_image image = e.exists ? t->inspect(t->user, e.image) : PMX_WD_IMAGE_GONE;
    switch (pmx_wd_judge_entry(&e, ours, image)) {
    case PMX_WD_PLAN_FINE:
        return true;
    case PMX_WD_PLAN_SHARE:
        PMX_LOGI("[backend:windivert] using the WinDivert driver that is already "
                 "running");
        return true;
    case PMX_WD_PLAN_CORRECT: {
        pmx_wd_entry now;
        memset(&now, 0, sizeof(now));
        /* Read back: what counts is what Windows will start, not what it was told. */
        if (!t->correct(t->user, ours) || !t->query(t->user, &now) ||
            pmx_wd_judge_entry(&now, ours, image) != PMX_WD_PLAN_FINE) {
            say(detail, size, "Windows' entry for the WinDivert driver belongs to "
                              "another program and could not be corrected; restart the "
                              "computer.");
            return false;
        }
        PMX_LOGW("[backend:windivert] corrected Windows' entry for the WinDivert "
                 "driver, left by another program: it named \"%ls\"%s",
                 e.image,
                 image == PMX_WD_IMAGE_GONE ? ", which does not exist" : "");
        return true;
    }
    case PMX_WD_PLAN_REFUSE:
        break;
    }
    say_in_use(detail, size, image);
    return false;
}

bool pmx_wd_entry_confirm(const pmx_wd_table *t, char *detail, size_t size) {
    pmx_wd_entry e;
    memset(&e, 0, sizeof(e));
    /* No entry although a driver answers: it was loaded under another name, and nobody
     * can say from which file. */
    if (t->query(t->user, &e) && e.exists && !e.stopped &&
        t->inspect(t->user, e.image) == PMX_WD_IMAGE_RELEASE) {
        return true;
    }
    say(detail, size, "The WinDivert driver that is running is not the one that was "
                      "checked; restart the computer.");
    return false;
}

bool pmx_wd_entry_clear(const pmx_wd_table *t, const wchar_t *ours, char *detail,
                        size_t size) {
    pmx_wd_entry e;
    memset(&e, 0, sizeof(e));
    if (!t->query(t->user, &e) || !e.exists || e.stopped) {
        return true;
    }
    pmx_wd_image image = t->inspect(t->user, e.image);
    /* Without administrator rights the file may be out of reach. That proves
     * nothing; Start looks again. */
    if (image == PMX_WD_IMAGE_UNREADABLE ||
        pmx_wd_judge_entry(&e, ours, image) != PMX_WD_PLAN_REFUSE) {
        return true;
    }
    say_in_use(detail, size, image);
    return false;
}

/* ---- the real table ----------------------------------------------------- */

static bool table_query(void *user, pmx_wd_entry *out) {
    (void)user;
    memset(out, 0, sizeof(*out));
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (m == NULL) {
        return false;
    }
    SC_HANDLE s = OpenServiceW(m, SERVICE, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    if (s == NULL) {
        bool none = GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
        CloseServiceHandle(m);
        return none;
    }
    SERVICE_STATUS status;
    DWORD need = 0;
    bool ok = QueryServiceStatus(s, &status) != 0;
    QueryServiceConfigW(s, NULL, 0, &need);
    QUERY_SERVICE_CONFIGW *c = need > 0 ? (QUERY_SERVICE_CONFIGW *)malloc(need) : NULL;
    ok = ok && c != NULL && QueryServiceConfigW(s, c, need, &need);
    if (ok) {
        const wchar_t *image = c->lpBinaryPathName != NULL ? c->lpBinaryPathName : L"";
        out->exists = true;
        out->stopped = status.dwCurrentState == SERVICE_STOPPED;
        out->plain = c->dwServiceType == SERVICE_KERNEL_DRIVER &&
                     c->dwStartType == SERVICE_DEMAND_START;
        /* One that is too long for us names something else, whatever it is. */
        if (!copy(out->image, PMX_ARRAY_LEN(out->image), image, L"")) {
            out->image[0] = L'\0';
        }
    }
    free(c);
    CloseServiceHandle(s);
    CloseServiceHandle(m);
    return ok;
}

static bool table_correct(void *user, const wchar_t *image) {
    (void)user;
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE s =
        m != NULL ? OpenServiceW(m, SERVICE, SERVICE_CHANGE_CONFIG | DELETE) : NULL;
    /* Everything an entry can hold that has a say in what is loaded, not just the
     * file: it might as well describe an ordinary program that runs as SYSTEM. */
    bool ok = s != NULL &&
              ChangeServiceConfigW(s, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                   SERVICE_ERROR_NORMAL, image, L"", NULL, L"", NULL,
                                   NULL, SERVICE);
    if (!ok && s != NULL && GetLastError() == ERROR_INVALID_PARAMETER) {
        ok = DeleteService(s) != 0;
    }
    if (!ok) {
        PMX_LOGE("[backend:windivert] the driver entry could not be changed (error %lu)",
                 (unsigned long)GetLastError());
    }
    if (s != NULL) {
        CloseServiceHandle(s);
    }
    if (m != NULL) {
        CloseServiceHandle(m);
    }
    return ok;
}

static pmx_wd_image table_inspect(void *user, const wchar_t *image) {
    (void)user;
    wchar_t windows[MAX_PATH], path[PMX_WD_PATH];
    UINT n = GetSystemWindowsDirectoryW(windows, MAX_PATH);
    if (n == 0 || n >= MAX_PATH ||
        !pmx_wd_image_path(image, windows, path, PMX_ARRAY_LEN(path)) ||
        path[0] == L'\0') {
        return PMX_WD_IMAGE_GONE;
    }
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ||
                       e == ERROR_INVALID_NAME || e == ERROR_BAD_PATHNAME
                   ? PMX_WD_IMAGE_GONE
                   : PMX_WD_IMAGE_UNREADABLE;
    }
    bool release = pmx_wd_is_release_driver(h);
    CloseHandle(h);
    return release ? PMX_WD_IMAGE_RELEASE : PMX_WD_IMAGE_OTHER;
}

const pmx_wd_table pmx_wd_service_table = {NULL, table_query, table_correct,
                                           table_inspect};

static HANDLE g_lock; /* used by the thread that starts the backend */

bool pmx_wd_service_lock(char *detail, size_t size) {
    HANDLE m = CreateMutexW(NULL, FALSE, L"WinDivertDriverInstallMutex");
    DWORD r = m != NULL ? WaitForSingleObject(m, LOCK_WAIT_MS) : WAIT_FAILED;
    if (r != WAIT_OBJECT_0 && r != WAIT_ABANDONED) {
        if (m != NULL) {
            CloseHandle(m);
        }
        /* The DLL would wait for it for ever. */
        say(detail, size, "Another program is busy with the WinDivert driver; try again "
                          "in a moment.");
        return false;
    }
    g_lock = m;
    return true;
}

void pmx_wd_service_unlock(void) {
    if (g_lock != NULL) {
        ReleaseMutex(g_lock);
        CloseHandle(g_lock);
        g_lock = NULL;
    }
}

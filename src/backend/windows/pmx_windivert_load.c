/*
 * pmx_windivert_load.c: finds, verifies and loads the WinDivert library, and
 * answers whether real interception could start right now.
 */
#include "pmx_windivert_api.h"
#include "pmx_windivert_service.h"

#include "proximight/pmx_log.h"
#include "proximight/pmx_net.h"

#include <bcrypt.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FILE (4u * 1024 * 1024)

typedef struct wd_file {
    const wchar_t *name;
    const char *label;
    UINT8 sha256[32];
} wd_file;

/* The official WinDivert 2.2.2-A release, x64. */
static const wd_file FILES[2] = {
    {L"WinDivert.dll",
     "WinDivert.dll",
     {0xc1, 0xe0, 0x60, 0xee, 0x19, 0x44, 0x4a, 0x25, 0x9b, 0x21, 0x62,
      0xf8, 0xaf, 0x0f, 0x3f, 0xe8, 0xc4, 0x42, 0x8a, 0x1c, 0x6f, 0x69,
      0x4d, 0xce, 0x20, 0xde, 0x19, 0x4a, 0xc8, 0xd7, 0xd9, 0xa2}},
    {L"WinDivert64.sys",
     "WinDivert64.sys",
     {0x8d, 0xa0, 0x85, 0x33, 0x27, 0x82, 0x70, 0x8d, 0x87, 0x67, 0xbc,
      0xac, 0xe5, 0x32, 0x7a, 0x6e, 0xc7, 0x28, 0x3c, 0x17, 0xcf, 0xb8,
      0x5e, 0x40, 0xb0, 0x3c, 0xd2, 0x32, 0x3a, 0x90, 0xdd, 0xc2}},
};

static void say(char *detail, size_t size, const char *text) {
    if (detail != NULL && size > 0) {
        pmx_strlcpy(detail, text, size);
    }
}

static bool own_folder(wchar_t *out, size_t cap) {
    DWORD n = GetModuleFileNameW(NULL, out, (DWORD)cap);
    if (n == 0 || n >= cap) {
        return false;
    }
    wchar_t *slash = wcsrchr(out, L'\\');
    if (slash == NULL) {
        return false;
    }
    *slash = L'\0';
    return true;
}

static bool join(wchar_t *out, size_t cap, const wchar_t *dir,
                 const wchar_t *name) {
    size_t a = wcslen(dir), b = wcslen(name);
    if (a + 1 + b + 1 > cap) {
        return false;
    }
    memcpy(out, dir, a * sizeof(wchar_t));
    out[a] = L'\\';
    memcpy(out + a + 1, name, (b + 1) * sizeof(wchar_t));
    return true;
}

static bool hash_matches(HANDLE file, const UINT8 want[32]) {
    LARGE_INTEGER size;
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > MAX_FILE) {
        return false;
    }
    DWORD len = (DWORD)size.QuadPart, got = 0;
    UINT8 *data = (UINT8 *)malloc(len);
    UINT8 digest[32];
    bool ok = data != NULL && ReadFile(file, data, len, &got, NULL) && got == len;
    if (ok) {
        BCRYPT_ALG_HANDLE alg = NULL;
        ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) >= 0;
        if (ok) {
            BCRYPT_HASH_HANDLE h = NULL;
            ok = BCryptCreateHash(alg, &h, NULL, 0, NULL, 0, 0) >= 0;
            if (ok) {
                ok = BCryptHashData(h, data, len, 0) >= 0 &&
                     BCryptFinishHash(h, digest, sizeof(digest), 0) >= 0;
                BCryptDestroyHash(h);
            }
            BCryptCloseAlgorithmProvider(alg, 0);
        }
    }
    free(data);
    return ok && memcmp(digest, want, sizeof(digest)) == 0;
}

bool pmx_wd_is_release_driver(HANDLE file) {
    return hash_matches(file, FILES[1].sha256);
}

/* Where an open file really is. The way to it may lead through links that somebody can
 * point elsewhere between the check and the load; this path has none. False for a file
 * on another computer, which can show different bytes each time it is asked. */
static bool real_path(HANDLE file, wchar_t *out, size_t cap) {
    wchar_t p[PMX_WD_PATH];
    DWORD n = GetFinalPathNameByHandleW(file, p, (DWORD)PMX_ARRAY_LEN(p),
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (n < 7 || n >= PMX_ARRAY_LEN(p) || wcsncmp(p, L"\\\\?\\", 4) != 0 || p[5] != L':' ||
        n - 4 >= cap) {
        return false;
    }
    memcpy(out, p + 4, (n - 4 + 1) * sizeof(wchar_t));
    return true;
}

/* The driver is an x64 kernel binary, whatever this process runs as. */
static bool system_can_load_it(void) {
#if defined(_M_X64)
    USHORT process = 0, native = 0;
    return IsWow64Process2(GetCurrentProcess(), &process, &native) &&
           native == IMAGE_FILE_MACHINE_AMD64;
#else
    return false;
#endif
}

static bool is_elevated(void) {
    HANDLE t = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) {
        return false;
    }
    TOKEN_ELEVATION e = {0};
    DWORD n = 0;
    bool ok = GetTokenInformation(t, TokenElevation, &e, sizeof(e), &n) &&
              e.TokenIsElevated != 0;
    CloseHandle(t);
    return ok;
}

/* Open both files so that nobody can replace them, then hash them. When everything
 * matches, the handles are left open in `held` and `real` has the real paths. */
static pmx_platform_state verify(const wchar_t *dir, HANDLE held[2],
                                 wchar_t real[2][PMX_WD_PATH], char *detail,
                                 size_t size) {
    held[0] = held[1] = INVALID_HANDLE_VALUE;
    if (!system_can_load_it()) {
        say(detail, size, "This version of Windows cannot load the WinDivert "
                          "driver, which needs 64-bit x64 Windows.");
        return PMX_PLATFORM_UNSUPPORTED;
    }
    wchar_t own[MAX_PATH * 4], path[MAX_PATH * 4];
    if (dir == NULL) {
        if (!own_folder(own, PMX_ARRAY_LEN(own))) {
            say(detail, size, "The program folder could not be determined.");
            return PMX_PLATFORM_NO_DRIVER;
        }
        dir = own;
    }
    pmx_platform_state st = PMX_PLATFORM_READY;
    int missing = 0;
    const char *which = "";
    for (int i = 0; i < 2; i++) {
        if (join(path, PMX_ARRAY_LEN(path), dir, FILES[i].name)) {
            held[i] = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        if (held[i] == INVALID_HANDLE_VALUE) {
            missing++;
            which = FILES[i].label;
        }
    }
    char line[PMX_MAX_MSG];
    if (missing == 2) {
        say(detail, size, "WinDivert.dll and WinDivert64.sys are not in the "
                          "program folder.");
        st = PMX_PLATFORM_NO_DRIVER;
    } else if (missing == 1) {
        snprintf(line, sizeof(line), "%s is missing from the program folder.",
                 which);
        say(detail, size, line);
        st = PMX_PLATFORM_NO_DRIVER;
    } else {
        for (int i = 0; i < 2 && st == PMX_PLATFORM_READY; i++) {
            if (!hash_matches(held[i], FILES[i].sha256)) {
                snprintf(line, sizeof(line),
                         "%s is not the file from the official WinDivert 2.2.2 "
                         "release.",
                         FILES[i].label);
                say(detail, size, line);
                st = PMX_PLATFORM_BAD_DRIVER;
            }
        }
    }
    if (st == PMX_PLATFORM_READY) {
        /* The DLL looks for the driver beside itself, so that is where it must be. */
        size_t folder = 0;
        bool local = real_path(held[0], real[0], PMX_WD_PATH) &&
                     real_path(held[1], real[1], PMX_WD_PATH);
        if (local) {
            folder = (size_t)(wcsrchr(real[0], L'\\') - real[0]) + 1;
        }
        if (!local) {
            say(detail, size, "The program folder is not on a drive of this PC; copy "
                              "ProxiMight here to use the driver.");
            st = PMX_PLATFORM_BAD_DRIVER;
        } else if (_wcsicmp(real[0] + folder, FILES[0].name) != 0 ||
                   _wcsnicmp(real[0], real[1], folder) != 0 ||
                   _wcsicmp(real[1] + folder, FILES[1].name) != 0) {
            say(detail, size, "The WinDivert files are links to another place; put the "
                              "files themselves in the program folder.");
            st = PMX_PLATFORM_BAD_DRIVER;
        }
    }
    if (st != PMX_PLATFORM_READY) {
        for (int i = 0; i < 2; i++) {
            if (held[i] != INVALID_HANDLE_VALUE) {
                CloseHandle(held[i]);
                held[i] = INVALID_HANDLE_VALUE;
            }
        }
    }
    return st;
}

pmx_platform_state pmx_wd_check(const wchar_t *dir, char *detail, size_t size) {
    HANDLE held[2];
    wchar_t real[2][PMX_WD_PATH];
    pmx_platform_state st = verify(dir, held, real, detail, size);
    if (st != PMX_PLATFORM_READY) {
        return st;
    }
    CloseHandle(held[0]);
    CloseHandle(held[1]);
    /* Looks, and changes nothing. Before the rights, because an administrator would
     * meet the same obstacle. */
    if (!pmx_wd_entry_clear(&pmx_wd_service_table, real[1], detail, size)) {
        return PMX_PLATFORM_OTHER_DRIVER;
    }
    if (!is_elevated()) {
        say(detail, size, "Real traffic needs administrator rights.");
        return PMX_PLATFORM_NOT_ADMIN;
    }
    say(detail, size, "The WinDivert 2.2.2 driver is ready.");
    return PMX_PLATFORM_READY;
}

pmx_platform_state pmx_backend_platform_probe(char *detail, size_t detail_size) {
    return pmx_wd_check(NULL, detail, detail_size);
}

static wchar_t g_driver[PMX_WD_PATH]; /* set before the library is loaded */

const wchar_t *pmx_wd_driver_path(void) { return g_driver; }

static HANDLE copy_handle(HANDLE h) {
    HANDLE copy = NULL;
    const HANDLE self = GetCurrentProcess();
    return DuplicateHandle(self, h, self, &copy, 0, FALSE, DUPLICATE_SAME_ACCESS) ? copy : NULL;
}

const pmx_wd_api *pmx_wd_load(pmx_platform_state *state, char *detail,
                              size_t size) {
    static SRWLOCK lock = SRWLOCK_INIT;
    static pmx_wd_api api;
    static bool loaded;

    AcquireSRWLockExclusive(&lock);
    pmx_platform_state st = PMX_PLATFORM_READY;
    if (!is_elevated()) {
        /* Ask the files first so the answer names the first thing to fix. */
        st = pmx_wd_check(NULL, detail, size);
        if (st == PMX_PLATFORM_READY) {
            st = PMX_PLATFORM_NOT_ADMIN;
        }
    } else if (!loaded) {
        HANDLE held[2];
        wchar_t real[2][PMX_WD_PATH];
        st = verify(NULL, held, real, detail, size);
        if (st == PMX_PLATFORM_READY) {
            memcpy(g_driver, real[1], sizeof(g_driver));
            /* The full path names the library, and its own imports may only come from
             * the system folder. */
            HMODULE dll = LoadLibraryExW(real[0], NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (dll != NULL) {
#define WD_GET(field, name) \
    *(FARPROC *)&api.field = GetProcAddress(dll, name)
                WD_GET(open, "WinDivertOpen");
                WD_GET(recv_ex, "WinDivertRecvEx");
                WD_GET(send_ex, "WinDivertSendEx");
                WD_GET(shutdown, "WinDivertShutdown");
                WD_GET(close, "WinDivertClose");
                WD_GET(set_param, "WinDivertSetParam");
                WD_GET(get_param, "WinDivertGetParam");
#undef WD_GET
            }
            api.copy = copy_handle;
            loaded = dll != NULL && api.open && api.recv_ex && api.send_ex &&
                     api.shutdown && api.close && api.set_param && api.get_param;
            if (!loaded) {
                PMX_LOGE("[backend:windivert] WinDivert.dll did not load "
                         "(error %lu)", (unsigned long)GetLastError());
                say(detail, size, "WinDivert.dll could not be loaded.");
                st = PMX_PLATFORM_BAD_DRIVER;
                if (dll != NULL) {
                    FreeLibrary(dll);
                }
                CloseHandle(held[0]);
                CloseHandle(held[1]);
            }
            /* When it did load, both handles stay open on purpose: the library
             * installs the driver from the .sys file on the first open. */
        }
    }
    bool ok = loaded && st == PMX_PLATFORM_READY;
    ReleaseSRWLockExclusive(&lock);
    if (state != NULL) {
        *state = st;
    }
    return ok ? &api : NULL;
}

#define LOST_MS 2000u

bool pmx_wd_is_over(DWORD error, uint64_t *failing_ms) {
    const uint64_t now = pmx_now_ms();
    if (*failing_ms == 0) {
        *failing_ms = now;
    }
    return error == ERROR_NO_DATA || error == ERROR_INVALID_HANDLE ||
           error == ERROR_INVALID_FUNCTION || error == ERROR_BAD_COMMAND ||
           now - *failing_ms >= LOST_MS;
}

const char *pmx_wd_open_error(DWORD error) {
    switch (error) {
    case ERROR_ACCESS_DENIED:
        return "Windows refused access to the driver; administrator rights are "
               "needed.";
    case ERROR_FILE_NOT_FOUND:
        return "WinDivert64.sys was not found beside WinDivert.dll.";
    case ERROR_INVALID_PARAMETER:
        return "The driver rejected the request; another version of it may be "
               "loaded.";
    case ERROR_INVALID_IMAGE_HASH:
        return "Windows did not accept the driver's signature.";
    case ERROR_DRIVER_FAILED_PRIOR_UNLOAD:
        return "Another version of the WinDivert driver is still loaded; restart "
               "the computer.";
    case ERROR_SERVICE_DOES_NOT_EXIST:
        return "The WinDivert driver service could not be installed.";
    case ERROR_DRIVER_BLOCKED:
        return "Windows or security software blocked the WinDivert driver.";
    case EPT_S_NOT_REGISTERED:
        return "The Base Filtering Engine service is not running.";
    default:
        return "The WinDivert driver could not be opened.";
    }
}

/*
 * test_version.c: one version everywhere, and one manifest.
 *
 * usage: test_version <proximight.exe> <CHANGELOG.md>
 */
#include "pmx_test.h"
#include "proximight/pmx.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winver.h>

#include <stdlib.h>
#include <string.h>

static void check_version_block(const char *exe) {
    DWORD ignored = 0;
    DWORD size = GetFileVersionInfoSizeA(exe, &ignored);
    CHECK(size > 0);
    void *data = size > 0 ? malloc(size) : NULL;
    if (data == NULL) {
        return;
    }
    CHECK(GetFileVersionInfoA(exe, 0, size, data));

    VS_FIXEDFILEINFO *fixed = NULL;
    UINT len = 0;
    CHECK(VerQueryValueA(data, "\\", (void **)&fixed, &len) && fixed != NULL);
    if (fixed != NULL) {
        DWORD ms = MAKELONG(PMX_VERSION_MINOR, PMX_VERSION_MAJOR);
        DWORD ls = MAKELONG(0, PMX_VERSION_PATCH);
        CHECK_EQ_INT(fixed->dwFileVersionMS, ms);
        CHECK_EQ_INT(fixed->dwFileVersionLS, ls);
        CHECK_EQ_INT(fixed->dwProductVersionMS, ms);
        CHECK_EQ_INT(fixed->dwProductVersionLS, ls);
    }

    static const struct {
        const char *key, *want;
    } strings[] = {
        {"FileVersion", PMX_VERSION_STRING},
        {"ProductVersion", PMX_VERSION_STRING},
        {"ProductName", PMX_APP_NAME},
        {"OriginalFilename", "proximight.exe"},
        {"CompanyName", "elemosecurity"},
    };
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++) {
        char path[64];
        char *value = NULL;
        snprintf(path, sizeof(path), "\\StringFileInfo\\040904B0\\%s",
                 strings[i].key);
        CHECK(VerQueryValueA(data, path, (void **)&value, &len) && value != NULL);
        if (value != NULL) {
            CHECK_STR_EQ(value, strings[i].want);
        }
    }
    free(data);
}

static BOOL CALLBACK count_name(HMODULE mod, LPCSTR type, LPSTR name, LONG_PTR user) {
    (void)mod;
    (void)type;
    CHECK(name == MAKEINTRESOURCEA(1)); /* the id the loader reads for an exe */
    (*(int *)user)++;
    return TRUE;
}

static bool text_has(const char *hay, size_t n, const char *needle) {
    size_t k = strlen(needle);
    for (size_t i = 0; i + k <= n; i++) {
        if (memcmp(hay + i, needle, k) == 0) {
            return true;
        }
    }
    return false;
}

static void check_manifest(const char *exe) {
    HMODULE mod = LoadLibraryExA(exe, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(mod != NULL);
    if (mod == NULL) {
        return;
    }
    int count = 0;
    EnumResourceNamesA(mod, (LPCSTR)RT_MANIFEST, count_name, (LONG_PTR)&count);
    CHECK_EQ_INT(count, 1);

    HRSRC res = FindResourceA(mod, MAKEINTRESOURCEA(1), (LPCSTR)RT_MANIFEST);
    HGLOBAL mem = res != NULL ? LoadResource(mod, res) : NULL;
    const char *xml = mem != NULL ? (const char *)LockResource(mem) : NULL;
    CHECK(xml != NULL);
    if (xml != NULL) {
        size_t n = SizeofResource(mod, res);
        static const char *const want[] = {
            "level=\"asInvoker\"",
            "PerMonitorV2",
            "UTF-8</",
            "longPathAware",
            "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}",
            "Microsoft.Windows.Common-Controls",
            "version=\"" PMX_VERSION_STRING ".0\"",
        };
        for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
            if (!text_has(xml, n, want[i])) {
                fprintf(stderr, "  manifest lacks: %s\n", want[i]);
            }
            CHECK(text_has(xml, n, want[i]));
        }
        CHECK(!text_has(xml, n, "requireAdministrator"));
    }
    FreeLibrary(mod);
}

/* The newest entry in the changelog must be the version being built. */
static void check_changelog(const char *path) {
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    if (f == NULL) {
        return;
    }
    char line[512];
    bool found = false;
    while (!found && fgets(line, sizeof(line), f) != NULL) {
        if (strncmp(line, "## [", 4) == 0) {
            const char *want = "## [" PMX_VERSION_STRING "]";
            found = true;
            line[strlen(want)] = '\0';
            CHECK_STR_EQ(line, want);
        }
    }
    CHECK(found);
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: test_version <proximight.exe> <CHANGELOG.md>\n");
        return 2;
    }
    check_version_block(argv[1]);
    check_manifest(argv[1]);
    check_changelog(argv[2]);
    return pmx_test_report();
}

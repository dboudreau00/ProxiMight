#include "pmx_fs.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <share.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if defined(_WIN32)

#define FS_MAX_WPATH (PMX_MAX_PATH + 16)

static bool widen(const char *path, wchar_t out[FS_MAX_WPATH]) {
    return path != NULL && path[0] != '\0' &&
           (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, out,
                                FS_MAX_WPATH) > 0 ||
            (GetLastError() == ERROR_NO_UNICODE_TRANSLATION &&
             MultiByteToWideChar(CP_ACP, 0, path, -1, out, FS_MAX_WPATH) > 0));
}

FILE *pmx_fs_open(const char *path, const char *mode) {
    wchar_t wpath[FS_MAX_WPATH], wmode[8];
    if (!widen(path, wpath) ||
        MultiByteToWideChar(CP_UTF8, 0, mode, -1, wmode, 8) <= 0) {
        return NULL;
    }
    return _wfsopen(wpath, wmode, _SH_DENYNO);
}

bool pmx_fs_remove(const char *path) {
    wchar_t wpath[FS_MAX_WPATH];
    return widen(path, wpath) && DeleteFileW(wpath);
}

pmx_status pmx_fs_rename_new(const char *from, const char *to) {
    wchar_t wfrom[FS_MAX_WPATH], wto[FS_MAX_WPATH];
    if (!widen(from, wfrom) || !widen(to, wto)) {
        return PMX_ERR_INVALID_ARG;
    }
    if (MoveFileExW(wfrom, wto, MOVEFILE_WRITE_THROUGH)) {
        return PMX_OK;
    }
    switch (GetLastError()) {
    case ERROR_ALREADY_EXISTS:
    case ERROR_FILE_EXISTS:    return PMX_ERR_EXISTS;
    case ERROR_FILE_NOT_FOUND: return PMX_ERR_NOT_FOUND;
    default:                   return PMX_ERR_IO;
    }
}

pmx_status pmx_fs_replace(const char *from, const char *to) {
    wchar_t wfrom[FS_MAX_WPATH], wto[FS_MAX_WPATH];
    if (!widen(from, wfrom) || !widen(to, wto)) {
        return PMX_ERR_INVALID_ARG;
    }
    return MoveFileExW(wfrom, wto, MOVEFILE_REPLACE_EXISTING) ? PMX_OK : PMX_ERR_IO;
}

pmx_status pmx_fs_read(const char *path, size_t max, char **out,
                       size_t *out_len) {
    wchar_t wpath[FS_MAX_WPATH];
    if (out == NULL || !widen(path, wpath)) {
        return PMX_ERR_INVALID_ARG;
    }
    HANDLE f = CreateFileW(wpath, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        /* A missing folder is not "no file": a network or roaming folder that is
         * not there right now may well have one. */
        return GetLastError() == ERROR_FILE_NOT_FOUND ? PMX_ERR_NOT_FOUND
                                                      : PMX_ERR_IO;
    }
    LARGE_INTEGER size;
    pmx_status st = PMX_OK;
    char *buf = NULL;
    if (!GetFileSizeEx(f, &size)) {
        st = PMX_ERR_IO;
    } else if (size.QuadPart < 0 || (uint64_t)size.QuadPart > max ||
               size.QuadPart > 0x7FFFFFFF) {
        st = PMX_ERR_PARSE;
    } else if ((buf = (char *)malloc((size_t)size.QuadPart + 1)) == NULL) {
        st = PMX_ERR_NO_MEMORY;
    }
    DWORD want = (st == PMX_OK) ? (DWORD)size.QuadPart : 0;
    DWORD have = 0;
    while (st == PMX_OK && have < want) {
        DWORD got = 0;
        if (!ReadFile(f, buf + have, want - have, &got, NULL) || got == 0) {
            st = PMX_ERR_IO; /* a part of a file is not the file */
        }
        have += got;
    }
    CloseHandle(f);
    if (st != PMX_OK) {
        free(buf);
        return st;
    }
    buf[have] = '\0';
    *out = buf;
    if (out_len != NULL) {
        *out_len = have;
    }
    return PMX_OK;
}

pmx_status pmx_fs_write_atomic(const char *path, const void *bytes, size_t len) {
    wchar_t wpath[FS_MAX_WPATH], wtmp[FS_MAX_WPATH];
    if (!widen(path, wpath) || wcslen(wpath) + 5 > FS_MAX_WPATH ||
        len > 0x7FFFFFFF) {
        return PMX_ERR_INVALID_ARG;
    }
    wcscpy_s(wtmp, FS_MAX_WPATH, wpath);
    wcscat_s(wtmp, FS_MAX_WPATH, L".tmp");

    /* No sharing: a second instance saving at the same moment fails here
     * instead of mixing its bytes into ours. */
    HANDLE f = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        return PMX_ERR_IO;
    }
    DWORD put = 0;
    bool ok = WriteFile(f, bytes, (DWORD)len, &put, NULL) && put == (DWORD)len;
    /* The rename can reach the disk before the data does, which after a power
     * cut leaves a renamed file full of zeros. */
    ok = ok && FlushFileBuffers(f);
    ok = CloseHandle(f) && ok;
    if (ok) {
        /* A virus scanner or the indexer may hold either file for a moment. */
        for (int i = 0;; i++) {
            ok = MoveFileExW(wtmp, wpath,
                             MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
            DWORD e = ok ? 0 : GetLastError();
            if (ok || i >= 10 ||
                (e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED)) {
                break;
            }
            Sleep(20);
        }
    }
    if (!ok) {
        DeleteFileW(wtmp); /* the caller still has the content */
        return PMX_ERR_IO;
    }
    return PMX_OK;
}

#else /* POSIX paths are bytes */

FILE *pmx_fs_open(const char *path, const char *mode) {
    return path != NULL ? fopen(path, mode) : NULL;
}

bool pmx_fs_remove(const char *path) { return path != NULL && remove(path) == 0; }

pmx_status pmx_fs_rename_new(const char *from, const char *to) {
    if (from == NULL || to == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    /* rename() would replace; link() refuses an existing name. */
    if (link(from, to) != 0) {
        return errno == EEXIST ? PMX_ERR_EXISTS
               : errno == ENOENT ? PMX_ERR_NOT_FOUND : PMX_ERR_IO;
    }
    if (unlink(from) != 0) {
        unlink(to);
        return PMX_ERR_IO;
    }
    return PMX_OK;
}

pmx_status pmx_fs_replace(const char *from, const char *to) {
    return from != NULL && to != NULL && rename(from, to) == 0 ? PMX_OK : PMX_ERR_IO;
}

pmx_status pmx_fs_read(const char *path, size_t max, char **out,
                       size_t *out_len) {
    if (path == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return errno == ENOENT ? PMX_ERR_NOT_FOUND : PMX_ERR_IO;
    }
    pmx_status st = PMX_OK;
    char *buf = NULL;
    long size = -1;
    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        st = PMX_ERR_IO;
    } else if ((unsigned long)size > max) {
        st = PMX_ERR_PARSE;
    } else if ((buf = (char *)malloc((size_t)size + 1)) == NULL) {
        st = PMX_ERR_NO_MEMORY;
    } else if (fread(buf, 1, (size_t)size, f) != (size_t)size) {
        st = PMX_ERR_IO;
    }
    fclose(f);
    if (st != PMX_OK) {
        free(buf);
        return st;
    }
    buf[size] = '\0';
    *out = buf;
    if (out_len != NULL) {
        *out_len = (size_t)size;
    }
    return PMX_OK;
}

pmx_status pmx_fs_write_atomic(const char *path, const void *bytes, size_t len) {
    char tmp[PMX_MAX_PATH + 8];
    if (path == NULL || strlen(path) >= PMX_MAX_PATH) {
        return PMX_ERR_INVALID_ARG;
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return PMX_ERR_IO;
    }
    const char *p = (const char *)bytes;
    size_t left = len;
    bool ok = true;
    while (ok && left > 0) {
        ssize_t n = write(fd, p, left);
        if (n > 0) {
            p += n;
            left -= (size_t)n;
        } else {
            ok = n < 0 && errno == EINTR;
        }
    }
    ok = ok && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    if (!ok || rename(tmp, path) != 0) {
        remove(tmp);
        return PMX_ERR_IO;
    }
    return PMX_OK;
}

#endif

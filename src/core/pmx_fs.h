/*
 * pmx_fs.h: PRIVATE. File access by UTF-8 path.
 *
 * On Windows the narrow C and Win32 calls read a path in the process code page,
 * so a profile under C:\Users\<non-ASCII name> opens or not depending on a line
 * in the manifest. These helpers go through the wide API instead. A path that is
 * not valid UTF-8 (an old caller passing getenv output) is taken as ANSI.
 */
#ifndef PMX_INTERNAL_FS_H
#define PMX_INTERNAL_FS_H

#include "proximight/pmx_error.h"

#include <stdio.h>

FILE *pmx_fs_open(const char *path, const char *mode); /* fopen */
bool pmx_fs_remove(const char *path);

/* Rename without ever replacing: PMX_ERR_EXISTS when `to` is taken,
 * PMX_ERR_NOT_FOUND when `from` is not there, else PMX_ERR_IO. */
pmx_status pmx_fs_rename_new(const char *from, const char *to);

/* Rename, replacing `to`. */
pmx_status pmx_fs_replace(const char *from, const char *to);

/* Read a whole file; *out is NUL-terminated and freed with free().
 *   PMX_ERR_NOT_FOUND  there is no such file
 *   PMX_ERR_IO         there is one, or may be, and it could not be read
 *   PMX_ERR_PARSE      larger than `max` bytes, so not one of ours */
pmx_status pmx_fs_read(const char *path, size_t max, char **out, size_t *out_len);

/* Replace a file in one step: write "<path>.tmp", flush it to the disk, rename
 * it over the target. Whatever goes wrong, and whenever the power goes, `path`
 * holds either the old content or the new, never a part. */
pmx_status pmx_fs_write_atomic(const char *path, const void *bytes, size_t len);

#endif /* PMX_INTERNAL_FS_H */

/*
 * pmx_windivert_service.h: which driver will Windows start?
 *
 * WinDivert.dll does not simply load the file beside it. If Windows has a service
 * entry called "WinDivert" it starts that one as it stands, and only without one does
 * it create an entry for its own folder (2.2.2, WinDivertDriverInstall). So an entry
 * that some program left behind decides what gets loaded into the kernel. Mostly its
 * file is long gone and the start fails although our files are fine; at worst it is a
 * file that nobody has checked. Before the first open the entry is therefore judged:
 *
 *   none                          fine, the DLL creates one for our file
 *   stopped, our file             fine
 *   stopped, anything else        corrected, so that it names our file
 *   running, the pinned release   shared with the program that runs it
 *   running, anything else        refused: it is in use, and not ours to touch
 *
 * Changed rather than deleted: a deleted entry stays as long as any program has it
 * open, and until then the DLL can neither use it nor create a new one. Only the entry
 * of an ordinary program has to be deleted, because Windows does not let one become a
 * driver's. The DLL marks the entry for deletion itself once the driver runs.
 */
#ifndef PROXIMIGHT_PMX_WINDIVERT_SERVICE_H
#define PROXIMIGHT_PMX_WINDIVERT_SERVICE_H

#include "proximight/pmx_types.h"

#include <wchar.h>

PMX_BEGIN_DECLS

#define PMX_WD_PATH 1040

typedef struct pmx_wd_entry {
    bool exists;
    bool stopped; /* not running, and not on the way there or back             */
    bool plain;   /* a kernel driver that is started on demand, as it should be */
    wchar_t image[PMX_WD_PATH]; /* as Windows has it, see pmx_wd_image_path    */
} pmx_wd_entry;

/* What a driver file turned out to be. */
typedef enum pmx_wd_image {
    PMX_WD_IMAGE_RELEASE = 0, /* the pinned release, by hash */
    PMX_WD_IMAGE_OTHER,
    PMX_WD_IMAGE_GONE,
    PMX_WD_IMAGE_UNREADABLE
} pmx_wd_image;

typedef enum pmx_wd_plan {
    PMX_WD_PLAN_FINE = 0,
    PMX_WD_PLAN_CORRECT,
    PMX_WD_PLAN_SHARE,
    PMX_WD_PLAN_REFUSE
} pmx_wd_plan;

/* The decision and nothing else. `ours` is the full path of the verified file;
 * `image` says what the entry's file is and only matters when it is running. */
pmx_wd_plan pmx_wd_judge_entry(const pmx_wd_entry *e, const wchar_t *ours,
                               pmx_wd_image image);

/* An entry's image as an ordinary path: Windows stores drivers as \??\C:\..., as
 * \SystemRoot\... or relative to the Windows folder. False when it does not fit. */
bool pmx_wd_image_path(const wchar_t *image, const wchar_t *windows_folder,
                       wchar_t *out, size_t cap);

/* The service table, or a test's idea of one. */
typedef struct pmx_wd_table {
    void *user;
    /* False when the table cannot be read. */
    bool (*query)(void *user, pmx_wd_entry *out);
    /* Make the entry name this file, or remove it. */
    bool (*correct)(void *user, const wchar_t *image);
    pmx_wd_image (*inspect)(void *user, const wchar_t *image);
} pmx_wd_table;

/* Before the first open: judge the entry and correct it if that is the plan. False
 * with one plain sentence in `detail` when the driver must not be used. */
bool pmx_wd_entry_prepare(const pmx_wd_table *t, const wchar_t *ours, char *detail,
                          size_t size);

/* After it: the driver that runs now is the pinned release, whoever started it. */
bool pmx_wd_entry_confirm(const pmx_wd_table *t, char *detail, size_t size);

/* Reads only: false with the sentence when another program's driver is in the way. */
bool pmx_wd_entry_clear(const pmx_wd_table *t, const wchar_t *ours, char *detail,
                        size_t size);

/* The real table. Needs administrator rights to correct, not to look. */
extern const pmx_wd_table pmx_wd_service_table;

/* While held, no other WinDivert program can create or start an entry. It is the
 * mutex WinDivert.dll takes for that itself, so the first open must happen on the
 * same thread. False when another program does not let go of it. */
bool pmx_wd_service_lock(char *detail, size_t size);
void pmx_wd_service_unlock(void);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_WINDIVERT_SERVICE_H */

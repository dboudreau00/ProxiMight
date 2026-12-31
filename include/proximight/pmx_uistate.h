/*
 * pmx_uistate.h: machine-local UI preferences (window geometry, theme, last
 * panel, simulation or real traffic). Deliberately NOT part of the profile: the profile is portable,
 * sealed policy; this is per-machine convenience that must survive a profile
 * swap and must never gate on the profile being readable. Stored as tiny
 * plain JSON ("ui.json") next to the profile — it holds nothing sensitive.
 */
#ifndef PROXIMIGHT_PMX_UISTATE_H
#define PROXIMIGHT_PMX_UISTATE_H

#include "proximight/pmx_types.h"
#include "proximight/pmx_error.h"

PMX_BEGIN_DECLS

/* win_x/win_y == PMX_UISTATE_POS_UNSET means "let the OS place the window".
 * The GUI additionally validates a saved position against the connected
 * monitors before applying it, so a window last seen on an unplugged display
 * doesn't restore off-screen. */
#define PMX_UISTATE_POS_UNSET INT32_MIN

#define PMX_UISTATE_MIN_W 640
#define PMX_UISTATE_MIN_H 480
#define PMX_UISTATE_MAX_DIM 16384
#define PMX_UISTATE_MAX_NAV 63

typedef struct pmx_uistate {
    bool dark;             /* theme                                     */
    int nav;               /* last active panel index (GUI validates)   */
    int win_w, win_h;      /* window size, screen coordinates           */
    int win_x, win_y;      /* window position, or PMX_UISTATE_POS_UNSET */
    bool maximized;
    bool log_autoscroll;
    bool minimize_to_tray; /* minimizing hides to the tray icon         */
    bool real_traffic;     /* the user chose real traffic over simulation.
                              Machine-local because the driver and the rights
                              it needs belong to this PC, not to a profile. */
    bool real_reviewed;    /* the first real start of this profile was confirmed */
} pmx_uistate;

void pmx_uistate_defaults(pmx_uistate *st);

/* Load `path` (UTF-8) over defaults. Missing file: PMX_ERR_NOT_FOUND and *st ==
 * defaults. A save replaces the file in one step.
 * Unparseable file: PMX_ERR_PARSE and *st == defaults. Unknown fields are
 * ignored, missing fields keep their defaults, numeric fields are clamped —
 * a hand-edited or truncated file can degrade only to defaults, never crash. */
pmx_status pmx_uistate_load(pmx_uistate *st, const char *path);
pmx_status pmx_uistate_save(const pmx_uistate *st, const char *path);

/* String forms (used by save/load and the tests). Caller frees *out with
 * pmx_uistate_string_free. */
pmx_status pmx_uistate_to_json(const pmx_uistate *st, char **out);
pmx_status pmx_uistate_from_json(pmx_uistate *st, const char *json);
void pmx_uistate_string_free(char *s);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_UISTATE_H */

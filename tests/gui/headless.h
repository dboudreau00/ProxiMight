/*
 * headless.h: runs the real interface without a window or a graphics card.
 *
 * Implements the window half of the guix_ bridge with plain variables, feeds
 * Dear ImGui input events, and knows where every control ended up, so a test can
 * say "click Create rule". Pictures come from a small software rasterizer.
 */
#ifndef PMX_TESTS_GUI_HEADLESS_H
#define PMX_TESTS_GUI_HEADLESS_H

#include "proximight/pmx.h"

#ifdef __cplusplus
extern "C" {
#endif

#include "gui_app.h"

/* What the fake operating system answers and what it was asked for. */
typedef struct hl_os {
    const char *choose_app;   /* path "picked" in the file dialog, or NULL */
    const char *choose_file;
    const char *shortcut_target;
    bool no_script; /* get-windivert.ps1 is not in the program folder */
    int elevate_result;
    int elevate_calls;
    char last_url[256];
    char last_args[2048]; /* handed to the elevated copy */
    char last_folder[1024];
} hl_os;
extern hl_os hl;

void hl_init(int w, int h, float scale); /* logical size */
void hl_resize(int w, int h, float scale);
void hl_shutdown(void);

/* Build `n` frames. */
void hl_frames(gui_app *app, int n);

/* Controls are found by the label or id they were created with. `nth` counts
 * matches from the top of the frame; -1 is the last one, which is the one in
 * the dialog when a dialog is open. */
bool hl_has(const char *label);
int hl_count(const char *label);
bool hl_click(gui_app *app, const char *label, int nth);
bool hl_double_click(gui_app *app, const char *label, int nth);
/* Press `from`, move to `to`, release. */
bool hl_drag(gui_app *app, const char *from, int nth_from, const char *to, int nth_to);
/* Replace the text of a field and leave it with Tab, or stay in it. */
bool hl_type(gui_app *app, const char *label, int nth, const char *text, bool leave);
void hl_key(gui_app *app, int imgui_key, bool ctrl, bool shift);
/* The control that has the keyboard focus, "" when none. */
const char *hl_focused(void);

/* Text that was really drawn in the last frame, read back from the glyphs, so it
 * also holds for text painted without a control. Spaces do not count. */
bool hl_sees(const char *text);
/* The same inside one control, as UTF-8 without spaces. */
const char *hl_text_in(const char *label, int nth);
/* Characters drawn as boxes because no font has them. */
int hl_missing_glyphs(void);

/* Problems of the last frame: controls cut off at the side, or on top of each
 * other. Prints each and returns how many there are. */
int hl_layout_problems(const char *where);

/* Write the last frame as a binary PPM. */
bool hl_picture(const char *path);

/* Dear ImGui reported a programming error since the last call. */
int hl_take_errors(void);

#ifdef __cplusplus
}
#endif

#endif

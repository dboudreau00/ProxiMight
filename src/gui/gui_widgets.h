/*
 * gui_widgets.h: reusable, theme-aware widgets built on cimgui + guix + icons.
 * Panels use these so the whole app looks like one system.
 */
#ifndef PMX_GUI_WIDGETS_H
#define PMX_GUI_WIDGETS_H

#include <stdbool.h>
#include <stddef.h>
#include "gui_icons.h"

struct gui_theme;

typedef enum gui_btn_kind {
    GUI_BTN_PRIMARY = 0, /* accent-filled call to action     */
    GUI_BTN_SECONDARY,   /* subtle surface button            */
    GUI_BTN_GHOST,       /* text-only until hovered          */
    GUI_BTN_DANGER       /* destructive                      */
} gui_btn_kind;

void gui_widgets_use_theme(const struct gui_theme *t);
const struct gui_theme *gui_widgets_theme(void);

/* Full custom button (icon optional). `id` must be unique; `label` is drawn. */
bool gui_button(const char *id, gui_icon_id icon, bool has_icon,
                const char *label, gui_btn_kind kind, float min_width);

/* Exactly the width gui_button() will occupy for this label, so a caller can
 * right-align one without guessing. Shares gui_button's metrics, so the two
 * cannot disagree. Only valid while a frame is in progress (it measures text). */
float gui_button_width(const char *label, bool has_icon, float min_width);

/* Convenience wrappers. */
bool gui_primary_button(const char *label, gui_icon_id icon);
bool gui_secondary_button(const char *label, gui_icon_id icon);
bool gui_ghost_button(const char *label, gui_icon_id icon);
bool gui_danger_button(const char *label, gui_icon_id icon);

/* Square icon-only button with a hover tooltip. */
bool gui_icon_button(const char *id, gui_icon_id icon, const char *tooltip,
                     gui_btn_kind kind);

/* iOS-style toggle switch (just the control; add your own label). */
bool gui_toggle(const char *id, bool *value);

/* A rounded pill. Colors are packed IM_COL32. */
void gui_badge(const char *label, unsigned fill, unsigned text_col);
/* A status pill: bordered translucent chip with a colored dot + label. */
void gui_status_pill(const char *label, const float color[4]);
/* Same, with a soft expanding pulse ring on the dot while `live` is true. */
void gui_status_pill_live(const char *label, const float color[4], bool live);
/* ---- cards and rows ------------------------------------------------------ */

/* Title of a card. With `actions_w` > 0 the cursor is left on the same line so
 * that buttons of that total width end flush right. */
void gui_card_title(const char *title, float actions_w);
/* A smaller heading inside a card. */
void gui_subtitle(const char *title);
/* Wrapped secondary text. */
void gui_paragraph(const char *text);
/* strlcpy that never leaves half a character at the end, also when the source was
 * already cut that way. */
void gui_copy(char *dst, const char *src, size_t cap);
/* An engine message as a sentence: capital letter first, period last. */
void gui_sentence(char *out, size_t cap, const char *text);
/* Thin rule across the card. */
void gui_rule(void);

/* One settings row: label (and optional detail) on the left, a control of the
 * given size on the right. Put the control between begin and end. */
void gui_row_begin(const char *label, const char *detail, float control_w,
                   float control_h);
void gui_row_end(void);
bool gui_toggle_row(const char *id, const char *label, const char *detail,
                    bool *value);

/* List beside editor, or above it when the window is narrow. Heights are 0 when
 * the card should fit its content and the panel scrolls instead. */
typedef struct gui_split {
    bool stacked;
    float list_w, list_h, edit_h;
} gui_split;
gui_split gui_split_layout(size_t rows);
/* Between the two cards. */
void gui_split_next(const gui_split *sp);

/* A selectable list row: draws the background, reports its rectangle and
 * returns true when picked by mouse or keyboard. */
bool gui_list_row(const char *id, bool selected, float h, float *x, float *y,
                  float *w);

/* Centered icon and text for a list or panel with nothing in it yet. Pass a
 * button label to offer the obvious next step; true when pressed. */
bool gui_empty(gui_icon_id icon, const char *text, const char *button);

/* Columns of a form, as relative widths. gui_grid_next() before each field; it
 * wraps to a new line after the last column. */
bool gui_grid_begin(const char *id, int cols, const float *weights);
void gui_grid_next(void);
void gui_grid_end(void);

/* Column headings of a data table, after igTableSetupColumn calls. */
void gui_table_headers(void);
/* One line of table text, shortened to its column, with the whole text as a
 * tooltip when it was cut. */
void gui_cell(const char *text, const float color[4], int face);

/* Wrapped tooltip for the last item, for text of any length. */
void gui_item_tooltip(const char *text);

/* igBeginTable whose scrolling body takes part in Tab and arrow keys. */
bool gui_table_begin(const char *id, int cols, int flags, float height);

/* Keep the next control on this line if `next_w` fits, else wrap. */
void gui_flow(float next_w);

/* ---- dialogs ------------------------------------------------------------- */

void gui_dialog_title(gui_icon_id icon, const char *title);
/* Enter, unless the keyboard focus is on another button. */
bool gui_dialog_accept(void);
/* Esc, unless a list inside the dialog is open or a field has the focus: there it
 * only takes back what was typed. */
bool gui_dialog_cancel(void);

/* A small count chip for the sidebar nav (e.g. "14"). */
void gui_count_badge(const char *text, const float color[4], bool active,
                     float x, float y_center);
float gui_count_badge_width(const char *text);

/* Compact, text-labelled verdict for table cells. */
void gui_verdict_chip(const char *label, const float color[4]);

/* A search field: rounded, dark inset, magnifier glyph inside the left edge.
 * `width` in logical px. Returns true while the text changed. */
bool gui_search_input(const char *id, const char *hint, char *buf, size_t cap,
                      float width);

void gui_vspace(float h);

/* ---- form helpers ------------------------------------------------------ */

/* A dim field label (put above an input). */
void gui_field_label(const char *text);
/* Full-width drop-down. begin/end follow igBeginCombo. */
bool gui_combo_begin(const char *id, const char *preview, float width);
void gui_combo_end(void);
bool gui_combo(const char *id, int *current, const char *const *items, int count,
               float width);
/* A short row of exclusive choices. `colors` (optional) tints each one.
 * `width` <= 0 fills the line. True when the choice changed. */
bool gui_segmented(const char *id, const char *const *labels, int count,
                   int *current, const float *const *colors, float width);
float gui_segmented_height(void);

/* A bordered card region (a styled child). width 0 fills the line; height 0
 * fits the content, otherwise the content scrolls inside. */
void gui_card_begin(const char *id, float width, float height);
void gui_card_end(void);

/* A tinted note/banner: left accent bar, icon, wrapped text. `color` RGBA. */
void gui_note(gui_icon_id icon, const char *text, const float color[4]);
/* The same with a button on the right. True when pressed. */
bool gui_note_button(gui_icon_id icon, const char *text, const char *button,
                     const float color[4]);

#endif /* PMX_GUI_WIDGETS_H */

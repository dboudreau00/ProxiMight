#include "gui_widgets.h"
#include "gui_theme.h"
#include "gui_backend.h"
#include "gui_imgui.h"
#include "proximight/pmx_types.h"

#include <math.h>
#include <string.h>
#include <stdio.h>

static const gui_theme *g_theme = NULL;
static const float kWhite[4] = {1.0f, 1.0f, 1.0f, 1.0f};

void gui_widgets_use_theme(const gui_theme *t) { g_theme = t; }
const gui_theme *gui_widgets_theme(void) { return g_theme; }

static unsigned mixpack(const float a[4], const float b[4], float m, float alpha) {
    float o[4];
    gui_theme_mix(a, b, m, o);
    return guix_rgbaf(o[0], o[1], o[2], alpha);
}

/* Button metrics in one place so gui_button() and gui_button_width() can never
 * drift apart — a caller that right-aligns a button needs its exact width. */
static void button_metrics(float *pad_x, float *pad_y, float *gap,
                           float *iconsz) {
    const float s = guix_dpi_scale();
    if (pad_x != NULL) {
        *pad_x = 13.0f * s;
    }
    if (pad_y != NULL) {
        *pad_y = 8.0f * s;
    }
    if (gap != NULL) {
        *gap = 8.0f * s;
    }
    if (iconsz != NULL) {
        *iconsz = 15.0f * s;
    }
}

float gui_button_width(const char *label, bool has_icon, float min_width) {
    float pad_x = 0, gap = 0, iconsz = 0;
    button_metrics(&pad_x, NULL, &gap, &iconsz);
    float tw = 0, th = 0;
    guix_calc_text(label != NULL ? label : "", &tw, &th);
    float w = pad_x * 2.0f + (has_icon ? iconsz + gap : 0.0f) + tw;
    return w < min_width ? min_width : w;
}

bool gui_button(const char *id, gui_icon_id icon, bool has_icon,
                const char *label, gui_btn_kind kind, float min_width) {
    const gui_theme *t = g_theme;
    if (t == NULL) {
        return false;
    }
    const float s = guix_dpi_scale();
    float pad_y = 0, gap = 0, iconsz = 0;
    button_metrics(NULL, &pad_y, &gap, &iconsz);

    float tw = 0, th = 0;
    guix_calc_text(label, &tw, &th);
    float w = gui_button_width(label, has_icon, min_width);
    float h = (th > iconsz ? th : iconsz) + pad_y * 2;

    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);
    bool pressed = igInvisibleButton(id, v2(w, h), ImGuiButtonFlags_EnableNav);
    bool hovered = igIsItemHovered(0);
    if (hovered) igSetMouseCursor(ImGuiMouseCursor_Hand);
    bool active = igIsItemActive();
    /* Hover eases in/out instead of snapping — the "reactive" feel. */
    float m = guix_anim_toward(id, hovered ? 1.0f : 0.0f, 14.0f);

    /* The whole face nudges down a pixel while held. */
    y0 += active ? 1.0f * s : 0.0f;

    unsigned bg = 0, border = 0, fg = 0;
    const float r = 7.0f * s;
    switch (kind) {
    case GUI_BTN_PRIMARY: {
        float face[4];
        gui_theme_mix(t->accent, kWhite, (t->dark ? 0.16f : 0.10f) * m, face);
        if (active) {
            gui_theme_mix(t->accent, t->bg, 0.22f, face);
        }
        bg = guix_rgbaf(face[0], face[1], face[2], 1.0f);
        fg = gui_theme_u32(t->accent_text);
        break;
    }
    case GUI_BTN_SECONDARY: {
        float base_a = t->surface2[3];
        bg = active ? gui_theme_u32a(t->surface2, base_a * 2.6f)
                    : gui_theme_u32a(t->surface2, base_a * (1.0f + 0.8f * m));
        float bc[4];
        gui_theme_mix(t->border, t->accent, 0.45f * m, bc);
        border = guix_rgbaf(bc[0], bc[1], bc[2],
                            t->border[3] + (0.35f - t->border[3]) * m);
        fg = gui_theme_u32(t->text);
        break;
    }
    case GUI_BTN_GHOST:
        bg = active ? gui_theme_u32a(t->accent, 0.18f)
                    : gui_theme_u32a(t->surface2, t->surface2[3] * m);
        fg = mixpack(t->text_dim, t->text, m, 1.0f);
        break;
    case GUI_BTN_DANGER:
        bg = active ? gui_theme_u32a(t->danger, 0.42f)
                    : gui_theme_u32a(t->danger, 0.14f + 0.13f * m);
        border = gui_theme_u32a(t->danger, 0.45f + 0.25f * m);
        fg = gui_theme_u32(t->danger);
        break;
    }

    if ((bg >> 24) != 0) {
        guix_draw_rect_filled(x0, y0, x0 + w, y0 + h, bg, r);
    }
    if (border != 0) {
        guix_draw_rect(x0, y0, x0 + w, y0 + h, border, r, 1.2f * s);
    }
    const float group = tw + (has_icon ? iconsz + (tw > 0 ? gap : 0) : 0);
    float cx = x0 + (w - group) * 0.5f;
    float cyc = y0 + h * 0.5f;
    if (has_icon) {
        gui_icon(icon, cx, cyc - iconsz * 0.5f, iconsz, fg);
        cx += iconsz + gap;
    }
    guix_draw_text(cx, cyc - th * 0.5f, fg, label);
    return pressed;
}

bool gui_primary_button(const char *label, gui_icon_id icon) {
    return gui_button(label, icon, true, label, GUI_BTN_PRIMARY, 0);
}
bool gui_secondary_button(const char *label, gui_icon_id icon) {
    return gui_button(label, icon, true, label, GUI_BTN_SECONDARY, 0);
}
bool gui_ghost_button(const char *label, gui_icon_id icon) {
    return gui_button(label, icon, true, label, GUI_BTN_GHOST, 0);
}
bool gui_danger_button(const char *label, gui_icon_id icon) {
    return gui_button(label, icon, true, label, GUI_BTN_DANGER, 0);
}

bool gui_icon_button(const char *id, gui_icon_id icon, const char *tooltip,
                     gui_btn_kind kind) {
    const gui_theme *t = g_theme;
    if (t == NULL) {
        return false;
    }
    const float s = guix_dpi_scale();
    const float sz = 30.0f * s, iconsz = 17.0f * s;
    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);
    bool pressed = igInvisibleButton(id, v2(sz, sz), ImGuiButtonFlags_EnableNav);
    bool hovered = igIsItemHovered(0);
    if (hovered) igSetMouseCursor(ImGuiMouseCursor_Hand);
    bool active = igIsItemActive();

    unsigned bg = 0, fg = gui_theme_u32(t->text_dim);
    if (kind == GUI_BTN_DANGER) {
        fg = gui_theme_u32(t->danger);
        bg = active ? gui_theme_u32a(t->danger, 0.36f)
                    : (hovered ? gui_theme_u32a(t->danger, 0.22f) : 0);
    } else {
        if (hovered) {
            fg = gui_theme_u32(t->text);
        }
        bg = active ? gui_theme_u32(t->border)
                    : (hovered ? gui_theme_u32(t->surface2) : 0);
    }
    if ((bg >> 24) != 0) {
        guix_draw_rect_filled(x0, y0, x0 + sz, y0 + sz, bg, 7.0f * s);
    }
    gui_icon(icon, x0 + (sz - iconsz) * 0.5f, y0 + (sz - iconsz) * 0.5f, iconsz,
             fg);
    if (hovered && tooltip != NULL && tooltip[0] != '\0') {
        igSetTooltip("%s", tooltip);
    }
    return pressed;
}

bool gui_toggle(const char *id, bool *value) {
    const gui_theme *t = g_theme;
    if (t == NULL || value == NULL) {
        return false;
    }
    const float s = guix_dpi_scale();
    const float w = 42.0f * s, h = 23.0f * s, r = h * 0.5f;
    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);
    bool pressed = igInvisibleButton(id, v2(w, h), ImGuiButtonFlags_EnableNav);
    if (pressed) {
        *value = !*value;
    }
    bool hovered = igIsItemHovered(0);
    if (hovered) igSetMouseCursor(ImGuiMouseCursor_Hand);
    /* The knob glides and the track cross-fades. */
    float m = guix_anim_toward(id, *value ? 1.0f : 0.0f, 16.0f);

    float off_track[4] = {t->surface2[0], t->surface2[1], t->surface2[2],
                          t->dark ? 0.10f : 0.12f};
    float track[4];
    gui_theme_mix(off_track, t->accent, m, track);
    if (hovered && m > 0.5f) {
        gui_theme_mix(track, kWhite, 0.10f, track);
    }
    if (m > 0.4f && t->dark) {
        guix_draw_glow_rect(x0, y0, x0 + w, y0 + h,
                            gui_theme_u32a(t->accent, 0.30f * m), r, 6.0f * s);
    }
    guix_draw_rect_filled(x0, y0, x0 + w, y0 + h,
                          guix_rgbaf(track[0], track[1], track[2], track[3]), r);
    guix_draw_rect(x0, y0, x0 + w, y0 + h,
                   gui_theme_u32a(t->border, t->border[3] * (1.0f - m)), r,
                   1.2f * s);
    float knob_r = (h - 6.0f * s) * 0.5f;
    float knob_cx = x0 + r + (w - 2.0f * r) * m;
    unsigned knob = t->dark ? mixpack(t->text_dim, kWhite, m, 1.0f)
                            : mixpack(t->text_faint, kWhite, m, 1.0f);
    guix_draw_circle_filled(knob_cx, y0 + h * 0.5f, knob_r, knob, 20);
    return pressed;
}

void gui_badge(const char *label, unsigned fill, unsigned text_col) {
    const float s = guix_dpi_scale();
    const float px = 8.0f * s, py = 3.0f * s;
    float tw = 0, th = 0;
    guix_calc_text(label, &tw, &th);
    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);
    float w = tw + px * 2, h = th + py * 2;
    guix_draw_rect_filled(x0, y0, x0 + w, y0 + h, fill, h * 0.5f);
    guix_draw_text(x0 + px, y0 + py, text_col, label);
    igDummy(v2(w, h));
}

void gui_status_pill_live(const char *label, const float color[4], bool live) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    const float dot = 6.5f * s, gap = 6.0f * s;
    const float px = 9.0f * s, py = 4.0f * s;
    float tw = 0, th = 0;
    guix_calc_text(label, &tw, &th);
    float w = px * 2 + dot + gap + tw;
    float h = th + py * 2;
    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);

    bool dark = (t == NULL) || t->dark;
    guix_draw_rect_filled(x0, y0, x0 + w, y0 + h,
                          gui_theme_u32a(color, dark ? 0.10f : 0.08f), 7.0f * s);
    guix_draw_rect(x0, y0, x0 + w, y0 + h, gui_theme_u32a(color, 0.28f),
                   7.0f * s, 1.0f * s);

    float dcx = x0 + px + dot * 0.5f, dcy = y0 + h * 0.5f;
    if (live) {
        /* Expanding, fading ring — 2s period, eased like the reference. */
        float phase = (float)fmod(guix_time(), 2.0) / 2.0f;
        float eased = 1.0f - (1.0f - phase) * (1.0f - phase);
        float ring_r = dot * 0.5f * (1.0f + 1.6f * eased);
        float ring_a = 0.55f * (1.0f - eased);
        if (ring_a > 0.01f) {
            guix_draw_circle(dcx, dcy, ring_r, gui_theme_u32a(color, ring_a),
                             1.6f * s, 20);
        }
    }
    guix_draw_circle_filled(dcx, dcy, dot * 0.5f, gui_theme_u32(color), 16);

    float tc[4];
    if (t != NULL) {
        gui_theme_mix(color, t->text, dark ? 0.35f : 0.55f, tc);
    } else {
        tc[0] = tc[1] = tc[2] = tc[3] = 1.0f;
    }
    guix_draw_text(x0 + px + dot + gap, y0 + py,
                   guix_rgbaf(tc[0], tc[1], tc[2], 1.0f), label);
    igDummy(v2(w, h));
}

void gui_status_pill(const char *label, const float color[4]) {
    gui_status_pill_live(label, color, false);
}

/* ---- cards and rows ------------------------------------------------------ */

static void push_text(const float c[4]) {
    igPushStyleColor_Vec4(ImGuiCol_Text, v4(c[0], c[1], c[2], c[3]));
}

void gui_card_title(const char *title, float actions_w) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_draw_text_fit(x, y + 3 * s, gui_theme_u32(t->text), title, 21,
                       GUIX_BOLD, w - actions_w - (actions_w > 0 ? 12 * s : 0));
    if (actions_w > 0) {
        igDummy(v2(w - actions_w, 32 * s));
        igSameLine(0, 0);
        igSetCursorScreenPos(v2(x + w - actions_w, y));
    } else {
        igDummy(v2(1, 30 * s));
    }
}

void gui_subtitle(const char *title) {
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_draw_text_fit(x, y + 2 * s, gui_theme_u32(g_theme->text), title, 17,
                       GUIX_BOLD, w);
    igDummy(v2(1, 23 * s));
}

void gui_paragraph(const char *text) {
    push_text(g_theme->text_dim);
    igTextWrapped("%s", text);
    igPopStyleColor(1);
}

void gui_copy(char *dst, const char *src, size_t cap) {
    pmx_strlcpy(dst, src, cap);
    const size_t n = strlen(dst);
    size_t lead = n;
    while (lead > 0 && ((unsigned char)dst[lead - 1] & 0xC0) == 0x80) lead--;
    if (lead == 0) return;
    const unsigned char c = (unsigned char)dst[--lead];
    const size_t need = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1;
    if (n - lead < need) dst[lead] = '\0';
}

void gui_sentence(char *out, size_t cap, const char *text) {
    pmx_strlcpy(out, text, cap);
    const size_t n = strlen(out);
    if (n == 0) return;
    if (out[0] >= 'a' && out[0] <= 'z') out[0] = (char)(out[0] - 'a' + 'A');
    if (n + 1 < cap && strchr(".!?", out[n - 1]) == NULL) memcpy(out + n, ".", 2);
}

void gui_rule(void) {
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    guix_draw_line(x, y + 1 * s, x + w, y + 1 * s, gui_theme_u32(g_theme->border), 1);
    igDummy(v2(1, 3 * s));
}

static struct {
    float x, y, w, bottom;
} g_row;

void gui_row_begin(const char *label, const char *detail, float control_w,
                   float control_h) {
    const float s = guix_dpi_scale();
    guix_cursor_screen(&g_row.x, &g_row.y);
    guix_content_avail(&g_row.w, NULL);
    const float text_w = g_row.w - control_w - 18 * s;
    float th, dh = 0;
    guix_calc_text_wrapped(label, text_w, NULL, &th);
    if (detail != NULL && detail[0] != '\0') {
        guix_push_font_px(15);
        guix_calc_text_wrapped(detail, text_w, NULL, &dh);
        guix_pop_font();
        dh += 1 * s;
    }
    if (th + dh < control_h)
        igSetCursorScreenPos(v2(g_row.x, g_row.y + (control_h - th - dh) * 0.5f));
    igBeginGroup();
    igPushTextWrapPos(igGetCursorPosX() + text_w);
    igPushStyleVar_Vec2(ImGuiStyleVar_ItemSpacing, v2(0, 1 * s));
    igTextUnformatted(label, NULL);
    if (detail != NULL && detail[0] != '\0') {
        push_text(g_theme->text_dim);
        guix_push_font_px(15);
        igTextUnformatted(detail, NULL);
        guix_pop_font();
        igPopStyleColor(1);
    }
    igPopStyleVar(1);
    igPopTextWrapPos();
    igEndGroup();
    float x1, y1;
    guix_item_max(&x1, &y1);
    const float h = y1 - g_row.y > control_h ? y1 - g_row.y : control_h;
    g_row.bottom = g_row.y + h;
    igSetCursorScreenPos(v2(g_row.x + g_row.w - control_w,
                            g_row.y + (h - control_h) * 0.5f));
}

void gui_row_end(void) {
    const float s = guix_dpi_scale();
    igSetCursorScreenPos(v2(g_row.x, g_row.bottom));
    igDummy(v2(g_row.w, 3 * s));
}

bool gui_toggle_row(const char *id, const char *label, const char *detail,
                    bool *value) {
    const float s = guix_dpi_scale();
    gui_row_begin(label, detail, 42 * s, 23 * s);
    const bool changed = gui_toggle(id, value);
    gui_row_end();
    return changed;
}

gui_split gui_split_layout(size_t rows) {
    const float s = guix_dpi_scale();
    float w, h;
    guix_content_avail(&w, &h);
    gui_split sp = {0};
    sp.stacked = w < 640 * s;
    if (sp.stacked) {
        const float shown = rows > 4 ? 4.5f : rows < 1 ? 2.2f : (float)rows;
        sp.list_h = 74 * s + shown * 54 * s;
        return sp;
    }
    sp.list_w = w * 0.33f;
    if (sp.list_w < 246 * s) sp.list_w = 246 * s;
    if (sp.list_w > 350 * s) sp.list_w = 350 * s;
    sp.list_h = sp.edit_h = h;
    return sp;
}

void gui_split_next(const gui_split *sp) {
    const float s = guix_dpi_scale();
    if (sp->stacked) gui_vspace(4 * s);
    else igSameLine(0, 14 * s);
}

bool gui_list_row(const char *id, bool selected, float h, float *x, float *y,
                  float *w) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    guix_cursor_screen(x, y);
    guix_content_avail(w, NULL);
    const bool pressed = igInvisibleButton(id, v2(*w, h), ImGuiButtonFlags_EnableNav);
    const bool hovered = igIsItemHovered(0);
    if (hovered) igSetMouseCursor(ImGuiMouseCursor_Hand);
    if (selected || hovered)
        guix_draw_rect_filled(*x, *y, *x + *w, *y + h,
                              selected ? gui_theme_u32a(t->accent, t->dark ? 0.15f : 0.11f)
                                       : gui_theme_u32(t->surface2), 8 * s);
    if (selected)
        guix_draw_rect_filled(*x, *y + 10 * s, *x + 3 * s, *y + h - 10 * s,
                              gui_theme_u32(t->accent), 2 * s);
    return pressed;
}

bool gui_empty(gui_icon_id icon, const char *text, const char *button) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    float x, y, w, h, tw, th;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, &h);
    const float wrap = w - 24 * s < 420 * s ? w - 24 * s : 420 * s;
    guix_calc_text_wrapped(text, wrap, &tw, &th);
    const float need = 52 * s + th + (button ? 52 * s : 0);
    const float top = h > need + 24 * s ? (h - need) * 0.42f : 12 * s;
    gui_icon(icon, x + w * 0.5f - 18 * s, y + top, 36 * s, gui_theme_u32(t->accent));
    igSetCursorScreenPos(v2(x + (w - tw) * 0.5f, y + top + 48 * s));
    igPushTextWrapPos(igGetCursorPosX() + wrap + 1);
    push_text(t->text_dim);
    igTextUnformatted(text, NULL);
    igPopStyleColor(1);
    igPopTextWrapPos();
    if (button == NULL) return false;
    const float bw = gui_button_width(button, true, 0);
    igSetCursorScreenPos(v2(x + (w - bw) * 0.5f, y + top + 60 * s + th));
    return gui_primary_button(button, GUI_ICON_PLUS);
}

bool gui_grid_begin(const char *id, int cols, const float *weights) {
    /* Stretch columns on purpose: inside an auto-height card a table defaults to
     * fit-to-content, where a full-width input has nothing to fill. */
    if (!igBeginTable(id, cols, ImGuiTableFlags_NoPadOuterX |
                                ImGuiTableFlags_SizingStretchProp, v2(0, 0), 0))
        return false;
    for (int i = 0; i < cols; i++)
        igTableSetupColumn("", ImGuiTableColumnFlags_WidthStretch, weights[i], 0);
    return true;
}
void gui_grid_next(void) {
    igTableNextColumn();
    /* A table lines up the text of a row on one baseline, so after a framed field
     * the label at the top of the next column would sit lower. */
    igGetCurrentWindow()->DC.CurrLineTextBaseOffset = 0;
}
void gui_grid_end(void) { igEndTable(); }

void gui_table_headers(void) {
    push_text(g_theme->text_dim);
    guix_push_font_px(16);
    igTableHeadersRow();
    guix_pop_font();
    igPopStyleColor(1);
}

void gui_cell(const char *text, const float color[4], int face) {
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    const bool cut = guix_draw_text_fit(x, y + (face == GUIX_MONO ? 5 : 3) * s,
                                        gui_theme_u32(color), text,
                                        face == GUIX_MONO ? 15.0f : 17.0f, face, w);
    igDummy(v2(w > 1 ? w : 1, 24 * s));
    if (cut) gui_item_tooltip(text);
}

void gui_item_tooltip(const char *text) {
    if (!igBeginItemTooltip()) return;
    igPushTextWrapPos(520 * guix_dpi_scale());
    igTextUnformatted(text, NULL);
    igPopTextWrapPos();
    igEndTooltip();
}

bool gui_table_begin(const char *id, int cols, int flags, float height) {
    ImGuiContext *g = igGetCurrentContext();
    g->NextWindowData.ChildFlags = ImGuiChildFlags_NavFlattened;
    g->NextWindowData.HasFlags |= ImGuiNextWindowDataFlags_HasChildFlags;
    const bool open = igBeginTable(id, cols, flags, v2(0, height), 0);
    /* Not every table uses it, and the next window must not inherit it. */
    g->NextWindowData.HasFlags &= ~ImGuiNextWindowDataFlags_HasChildFlags;
    return open;
}

void gui_flow(float next_w) {
    const float s = guix_dpi_scale();
    float x, w, ix;
    guix_cursor_screen(&x, NULL);
    guix_content_avail(&w, NULL);
    guix_item_max(&ix, NULL);
    if (ix + 8 * s + next_w <= x + w + 0.5f) igSameLine(0, 8 * s);
}

/* ---- dialogs ------------------------------------------------------------- */

void gui_dialog_title(gui_icon_id icon, const char *title) {
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    gui_icon(icon, x, y + 2 * s, 22 * s, gui_theme_u32(g_theme->accent));
    guix_draw_text_fit(x + 33 * s, y + 1 * s, gui_theme_u32(g_theme->text), title, 21,
                       GUIX_BOLD, w - 33 * s);
    igDummy(v2(1, 32 * s));
}

/* False while a drop-down inside the dialog has the focus. */
static bool dialog_focused(void) {
    return igIsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows |
                             ImGuiFocusedFlags_NoPopupHierarchy);
}

bool gui_dialog_accept(void) {
    const ImGuiIO *io = igGetIO_Nil();
    return dialog_focused() && !igIsWindowAppearing() &&
           (igIsKeyPressed_Bool(ImGuiKey_Enter, false) ||
            igIsKeyPressed_Bool(ImGuiKey_KeypadEnter, false)) &&
           (io->WantTextInput || !io->NavVisible);
}

bool gui_dialog_cancel(void) {
    return dialog_focused() && !igGetIO_Nil()->WantTextInput &&
           igIsKeyPressed_Bool(ImGuiKey_Escape, false);
}

/* ---- nav count chip ----------------------------------------------------- */

float gui_count_badge_width(const char *text) {
    const float s = guix_dpi_scale();
    float w = 0;
    guix_calc_text_px(text, 14.0f, GUIX_BODY, &w, NULL);
    return w + 11.0f * s;
}

void gui_count_badge(const char *text, const float color[4], bool active,
                     float x, float y_center) {
    const gui_theme *t = g_theme;
    if (t == NULL || text == NULL || text[0] == '\0') {
        return;
    }
    const float s = guix_dpi_scale();
    float tw = 0, th = 0;
    guix_calc_text_px(text, 14.0f, GUIX_BODY, &tw, &th);
    const float w = tw + 11.0f * s;
    const float h = th + 3.0f * s;
    const float y0 = y_center - h * 0.5f;
    guix_draw_rect_filled(x, y0, x + w, y0 + h,
                          active ? gui_theme_u32a(color, 0.15f)
                                 : gui_theme_u32a(t->surface2, 0.06f),
                          5.0f * s);
    guix_draw_text_px(x + 5.5f * s, y0 + 1.5f * s,
                      active ? gui_theme_u32(color)
                             : gui_theme_u32(t->text_faint),
                      text, 14.0f, GUIX_BODY);
}

/* ---- verdict chip ------------------------------------------------------- */

void gui_verdict_chip(const char *label, const float color[4]) {
    const float s = guix_dpi_scale();
    float x, y, tw;
    guix_cursor_screen(&x, &y);
    guix_calc_text_px(label, 15, GUIX_BODY, &tw, NULL);
    const float w = tw + 26 * s, h = 23 * s;
    guix_draw_rect_filled(x, y, x + w, y + h, gui_theme_u32a(color, 0.12f), 6 * s);
    guix_draw_circle_filled(x + 10 * s, y + h / 2, 2.7f * s, gui_theme_u32(color), 12);
    guix_draw_text_px(x + 18 * s, y + 4 * s, gui_theme_u32(color), label, 15, GUIX_BODY);
    igDummy(v2(w, h));
}

/* ---- search field ------------------------------------------------------- */

bool gui_search_input(const char *id, const char *hint, char *buf, size_t cap,
                      float width) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);

    /* Darker inset than a normal frame, plus room for the magnifier. */
    if (t != NULL) {
        igPushStyleColor_Vec4(ImGuiCol_FrameBg,
                              v4(0, 0, 0, t->dark ? 0.30f : 0.04f));
    }
    igPushStyleVar_Vec2(ImGuiStyleVar_FramePadding,
                        v2(26.0f * s, 6.0f * s));
    igSetNextItemWidth(width);
    bool changed = igInputTextWithHint(id, hint ? hint : "", buf, cap, 0, NULL,
                                       NULL);
    igPopStyleVar(1);
    if (t != NULL) {
        igPopStyleColor(1);
    }

    float iy0 = 0, iy1 = 0, ix0 = 0, ix1 = 0;
    guix_item_min(&ix0, &iy0);
    guix_item_max(&ix1, &iy1);
    gui_icon(GUI_ICON_SEARCH, ix0 + 8.0f * s,
             iy0 + ((iy1 - iy0) - 13.0f * s) * 0.5f, 13.0f * s,
             t ? gui_theme_u32(t->text_faint) : 0xFFFFFFFFu);
    (void)x0;
    (void)y0;
    return changed;
}

void gui_vspace(float h) { igDummy(v2(0.0f, h)); }

void gui_field_label(const char *text) {
    const gui_theme *t = g_theme;
    if (t != NULL) {
        igPushStyleColor_Vec4(ImGuiCol_Text,
                              v4(t->text_dim[0], t->text_dim[1], t->text_dim[2], 1));
    }
    igTextUnformatted(text, NULL);
    if (t != NULL) {
        igPopStyleColor(1);
    }
}

static void fit_string(char *dst, size_t cap, const char *text, float max_w) {
    pmx_strlcpy(dst, text, cap);
    float w;
    guix_calc_text(dst, &w, NULL);
    size_t n = strlen(dst);
    while (w > max_w && n > 0) {
        do n--; while (n > 0 && ((unsigned char)dst[n] & 0xC0) == 0x80);
        if (n + 4 > cap) continue;
        memcpy(dst + n, "\xE2\x80\xA6", 4);
        guix_calc_text(dst, &w, NULL);
    }
}

bool gui_combo_begin(const char *id, const char *preview, float width) {
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    if (width > 0) w = width;
    const float cx = x + w - 18 * s, cy = y + igGetFrameHeight() * 0.5f;
    const unsigned c = gui_theme_u32(g_theme->text_dim);
    guix_draw_line(cx - 4 * s, cy - 2 * s, cx, cy + 2.5f * s, c, 1.6f * s);
    guix_draw_line(cx, cy + 2.5f * s, cx + 4 * s, cy - 2 * s, c, 1.6f * s);
    char fitted[PMX_MAX_NAME + 64];
    fit_string(fitted, sizeof(fitted), preview, w - 44 * s);
    igSetNextItemWidth(w);
    return igBeginCombo(id, fitted, ImGuiComboFlags_NoArrowButton);
}
void gui_combo_end(void) { igEndCombo(); }

bool gui_combo(const char *id, int *current, const char *const *items, int count,
               float width) {
    bool changed = false;
    const char *now = *current >= 0 && *current < count ? items[*current] : "";
    if (gui_combo_begin(id, now, width)) {
        for (int i = 0; i < count; i++) {
            igPushID_Int(i);
            const bool sel = i == *current;
            if (igSelectable_Bool(items[i], sel, 0, v2(0, 0)) && !sel) {
                *current = i;
                changed = true;
            }
            if (sel) igSetItemDefaultFocus();
            igPopID();
        }
        gui_combo_end();
    }
    return changed;
}

float gui_segmented_height(void) { return 34.0f * guix_dpi_scale(); }

bool gui_segmented(const char *id, const char *const *labels, int count,
                   int *current, const float *const *colors, float width) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    float x, y, w;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    if (width > 0) w = width;
    const float h = gui_segmented_height(), pad = 3 * s;
    const float cw = (w - 2 * pad) / (float)count;
    bool changed = false;
    guix_draw_rect_filled(x, y, x + w, y + h, gui_theme_u32(t->bg), 8 * s);
    if (!t->dark)
        guix_draw_rect(x, y, x + w, y + h, gui_theme_u32(t->border), 8 * s, 1);
    igPushID_Str(id);
    for (int i = 0; i < count; i++) {
        const float xx = x + pad + cw * (float)i;
        const float *c = colors != NULL ? colors[i] : t->accent;
        igPushID_Int(i);
        igSetCursorScreenPos(v2(xx, y + pad));
        if (igInvisibleButton(labels[i], v2(cw, h - 2 * pad), ImGuiButtonFlags_EnableNav) &&
            *current != i) {
            *current = i;
            changed = true;
        }
        const bool sel = *current == i, hover = igIsItemHovered(0);
        if (hover) igSetMouseCursor(ImGuiMouseCursor_Hand);
        if (sel || hover)
            guix_draw_rect_filled(xx, y + pad, xx + cw, y + h - pad,
                                  sel ? gui_theme_u32a(c, t->tint)
                                      : gui_theme_u32(t->surface2), 6 * s);
        float tw;
        guix_calc_text_px(labels[i], 15, GUIX_BODY, &tw, NULL);
        const float room = cw - 10 * s;
        guix_draw_text_fit(xx + (cw - (tw < room ? tw : room)) * 0.5f, y + h * 0.5f - 8 * s,
                           gui_theme_u32(sel ? c : t->text_dim), labels[i], 15,
                           GUIX_BODY, room);
        igPopID();
    }
    igPopID();
    igSetCursorScreenPos(v2(x, y));
    igDummy(v2(w, h));
    return changed;
}

void gui_card_begin(const char *id, float width, float height) {
    const gui_theme *t = g_theme;
    igPushStyleColor_Vec4(ImGuiCol_ChildBg, v4(t->glass[0], t->glass[1],
                                               t->glass[2], t->glass[3]));
    igPushStyleColor_Vec4(ImGuiCol_Border, v4(t->border[0], t->border[1],
                                              t->border[2], t->border[3]));
    ImGuiChildFlags flags =
        ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding |
        ImGuiChildFlags_NavFlattened;
    if (height <= 0) {
        flags |= ImGuiChildFlags_AutoResizeY;
    }
    /* The return value is ignored on purpose: EndChild() is required either way,
     * and an auto-height card needs its content submitted to be measured. */
    igBeginChild_Str(id, v2(width, height <= 0 ? 0.0f : height), flags, 0);
    /* The colors are for the card itself, not for anything opened inside it. */
    igPopStyleColor(2);
}

void gui_card_end(void) { igEndChild(); }

bool gui_note_button(gui_icon_id icon, const char *text, const char *button,
                     const float color[4]) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    float x, y, w, th;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    const float bw = button != NULL ? gui_button_width(button, false, 0) : 0;
    const float bh = 33 * s, pad = 12 * s, left = 46 * s;
    const float room = w - left - pad - (bw > 0 ? bw + 14 * s : 0);
    guix_calc_text_wrapped(text, room, NULL, &th);
    const float inner = th > bh && bw > 0 ? th : bw > 0 ? bh : th;
    const float h = inner + 2 * (bw > 0 ? 8 * s : pad);
    guix_draw_rect_filled(x, y, x + w, y + h, gui_theme_u32a(color, t->dark ? 0.10f : 0.08f), 8 * s);
    guix_draw_rect(x, y, x + w, y + h, gui_theme_u32a(color, 0.38f), 8 * s, 1);
    gui_icon(icon, x + 15 * s, y + h * 0.5f - 9.5f * s, 19 * s, gui_theme_u32(color));
    igSetCursorScreenPos(v2(x + left, y + (h - th) * 0.5f));
    igPushTextWrapPos(igGetCursorPosX() + room + 1);
    igTextUnformatted(text, NULL);
    igPopTextWrapPos();
    bool pressed = false;
    if (bw > 0) {
        igSetCursorScreenPos(v2(x + w - bw - 9 * s, y + (h - bh) * 0.5f));
        pressed = gui_button(button, GUI_ICON_DOT, false, button, GUI_BTN_SECONDARY, 0);
    }
    igSetCursorScreenPos(v2(x, y));
    igDummy(v2(w, h));
    return pressed;
}

void gui_note(gui_icon_id icon, const char *text, const float color[4]) {
    gui_note_button(icon, text, NULL, color);
}

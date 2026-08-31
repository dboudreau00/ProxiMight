#include "gui_widgets.h"
#include "gui_theme.h"
#include "gui_backend.h"
#include "gui_imgui.h"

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
    float pad_x = 0, pad_y = 0, gap = 0, iconsz = 0;
    button_metrics(&pad_x, &pad_y, &gap, &iconsz);

    float tw = 0, th = 0;
    guix_calc_text(label, &tw, &th);
    float w = gui_button_width(label, has_icon, min_width);
    float h = (th > iconsz ? th : iconsz) + pad_y * 2;

    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);
    bool pressed = igInvisibleButton(id, v2(w, h), 0);
    bool hovered = igIsItemHovered(0);
    bool active = igIsItemActive();
    /* Hover eases in/out instead of snapping — the "reactive" feel. */
    float m = guix_anim_toward(id, hovered ? 1.0f : 0.0f, 14.0f);

    /* The whole face nudges down a pixel while held. */
    y0 += active ? 1.0f * s : 0.0f;

    unsigned bg = 0, border = 0, fg = 0;
    const float r = 8.0f * s;
    switch (kind) {
    case GUI_BTN_PRIMARY: {
        /* Cyan halo that breathes with hover; suppressed while pressed. */
        if (!active) {
            float glow_a = t->dark ? (0.26f + 0.22f * m) : (0.14f + 0.12f * m);
            guix_draw_glow_rect(x0, y0, x0 + w, y0 + h,
                                gui_theme_u32a(t->accent, glow_a), r, 9.0f * s);
        }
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
    float cx = x0 + pad_x;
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
    bool pressed = igInvisibleButton(id, v2(sz, sz), 0);
    bool hovered = igIsItemHovered(0);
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
    bool pressed = igInvisibleButton(id, v2(w, h), 0);
    if (pressed) {
        *value = !*value;
    }
    bool hovered = igIsItemHovered(0);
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

void gui_section_header(gui_icon_id icon, const char *title,
                        const char *subtitle) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();
    guix_push_heading_font();
    float hh = igGetTextLineHeight();
    unsigned accent = t ? gui_theme_u32(t->accent) : 0xFFFFFFFFu;
    gui_icon_inline(icon, hh, accent);
    igSameLine(0, 10.0f * s);
    igTextUnformatted(title, NULL);
    guix_pop_font();
    if (subtitle != NULL && subtitle[0] != '\0') {
        if (t) {
            igPushStyleColor_Vec4(ImGuiCol_Text, v4(t->text_dim[0], t->text_dim[1],
                                                    t->text_dim[2], 1.0f));
        }
        igTextUnformatted(subtitle, NULL);
        if (t) {
            igPopStyleColor(1);
        }
    }
}

void gui_stat_tile_spark(gui_icon_id icon, const char *label, const char *value,
                         const float accent[4], float width, const float *spark,
                         int spark_n) {
    const gui_theme *t = g_theme;
    if (t == NULL) {
        return;
    }
    const float s = guix_dpi_scale();
    const float h = 86.0f * s;
    const float r = 11.0f * s;
    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);

    /* Glassy face: translucent wash over the gradient, hairline border, and a
     * 1px light "top edge" — the reference design's inset highlight. */
    unsigned face = t->dark ? gui_theme_u32a(t->glass, t->glass[3])
                            : gui_theme_u32(t->surface);
    guix_draw_rect_filled(x0, y0, x0 + width, y0 + h, face, r);
    guix_draw_rect(x0, y0, x0 + width, y0 + h, gui_theme_u32(t->border), r,
                   1.0f);
    if (t->dark) {
        guix_draw_line(x0 + r * 0.7f, y0 + 1.0f, x0 + width - r * 0.7f,
                       y0 + 1.0f, guix_rgbaf(1, 1, 1, 0.06f), 1.0f);
    }

    gui_icon(icon, x0 + width - 26.0f * s, y0 + 12.0f * s, 15.0f * s,
             gui_theme_u32a(accent, 0.75f));
    guix_draw_text(x0 + 14.0f * s, y0 + 11.0f * s, gui_theme_u32(t->text_faint),
                   label);
    guix_draw_text_sized(x0 + 14.0f * s, y0 + 28.0f * s, gui_theme_u32(t->text),
                         value, 26.0f * s);
    if (spark != NULL && spark_n >= 2) {
        float sw = width * 0.42f;
        guix_draw_sparkline(x0 + width - sw - 12.0f * s, y0 + h - 34.0f * s, sw,
                            24.0f * s, spark, spark_n, gui_theme_u32(accent),
                            gui_theme_u32a(accent, 0.10f));
    }
    igDummy(v2(width, h));
}

void gui_stat_tile(gui_icon_id icon, const char *label, const char *value,
                   const float accent[4], float width) {
    gui_stat_tile_spark(icon, label, value, accent, width, NULL, 0);
}

void gui_help_marker(const char *text) {
    igTextDisabled("(?)");
    if (igIsItemHovered(0)) {
        igSetTooltip("%s", text);
    }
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

bool gui_input_text(const char *id, const char *hint, char *buf, size_t cap,
                    bool password) {
    igSetNextItemWidth(-1.0f);
    ImGuiInputTextFlags flags = password ? ImGuiInputTextFlags_Password : 0;
    if (hint != NULL && hint[0] != '\0') {
        return igInputTextWithHint(id, hint, buf, cap, flags, NULL, NULL);
    }
    return igInputText(id, buf, cap, flags, NULL, NULL);
}

bool gui_combo(const char *id, int *current, const char *const *items,
               int count) {
    igSetNextItemWidth(-1.0f);
    return igCombo_Str_arr(id, current, items, count, -1);
}

bool gui_input_int(const char *id, int *value, int minv, int maxv) {
    igSetNextItemWidth(-1.0f);
    bool changed = igInputInt(id, value, 1, 100, 0);
    if (*value < minv) {
        *value = minv;
    }
    if (*value > maxv) {
        *value = maxv;
    }
    return changed;
}

bool gui_card_begin(const char *id, float height) {
    const gui_theme *t = g_theme;
    if (t != NULL) {
        /* Dark cards are translucent "glass" over the window's background
         * gradient; light cards stay solid white. */
        const float *face = t->dark ? t->glass : t->surface;
        igPushStyleColor_Vec4(ImGuiCol_ChildBg,
                              v4(face[0], face[1], face[2], face[3]));
        igPushStyleColor_Vec4(ImGuiCol_Border,
                              v4(t->border[0], t->border[1], t->border[2],
                                 t->border[3]));
    }
    ImGuiChildFlags flags =
        ImGuiChildFlags_Borders | ImGuiChildFlags_AlwaysUseWindowPadding;
    if (height <= 0) {
        flags |= ImGuiChildFlags_AutoResizeY;
    }
    igBeginChild_Str(id, v2(0.0f, height <= 0 ? 0.0f : height), flags, 0);
    /* The 1px light top edge that sells the glass. Anchored to the child's
     * frame (window pos, not cursor), so scrolling content doesn't move it. */
    if (t != NULL && t->dark) {
        float wx = 0, wy = 0, ww = 0;
        guix_window_pos(&wx, &wy);
        guix_window_size(&ww, NULL);
        float r = 10.0f * guix_dpi_scale();
        guix_draw_line(wx + r * 0.7f, wy + 1.0f, wx + ww - r * 0.7f, wy + 1.0f,
                       guix_rgbaf(1, 1, 1, 0.06f), 1.0f);
    }
    /* Always return true. imgui requires EndChild() to be called even when
     * BeginChild() reports the child as culled, and callers use the
     * `if (gui_card_begin(...)) { ... gui_card_end(); }` shape — returning
     * false there would skip gui_card_end() and desync the child stack
     * (symptom: every card after the first renders empty). Content drawn into
     * a culled child is clipped by imgui anyway, and AutoResizeY needs the
     * content emitted in order to measure the height. */
    return true;
}

void gui_card_end(void) {
    igEndChild();
    if (g_theme != NULL) {
        igPopStyleColor(2);
    }
}

void gui_note(gui_icon_id icon, const char *text, const float color[4]) {
    const gui_theme *t = g_theme;
    const float s = guix_dpi_scale();

    float x0 = 0, y0 = 0;
    guix_cursor_screen(&x0, &y0);

    /* Derive a stable, unique id from the text so two notes in the same window
     * don't collide on a shared "##note" id. */
    unsigned h = 2166136261u;
    for (const char *p = text; p != NULL && *p != '\0'; ++p) {
        h = (h ^ (unsigned char)*p) * 16777619u;
    }
    char note_id[32];
    snprintf(note_id, sizeof(note_id), "##note%08x", h);

    igPushStyleColor_Vec4(ImGuiCol_ChildBg,
                          v4(color[0], color[1], color[2], t && t->dark ? 0.12f : 0.10f));
    igPushStyleColor_Vec4(ImGuiCol_Border, v4(color[0], color[1], color[2], 0.45f));
    igBeginChild_Str(note_id, v2(0, 0),
                     ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY |
                         ImGuiChildFlags_AlwaysUseWindowPadding,
                     0);
    float iconsz = 18.0f * s;
    gui_icon_inline(icon, iconsz, gui_theme_u32(color));
    igSameLine(0, 10.0f * s);
    if (t != NULL) {
        igPushStyleColor_Vec4(ImGuiCol_Text, v4(t->text[0], t->text[1], t->text[2], 1));
    }
    igTextWrapped("%s", text);
    if (t != NULL) {
        igPopStyleColor(1);
    }
    igEndChild();
    igPopStyleColor(2);

    /* Left accent bar over the child's left edge. */
    float x1 = 0, y1 = 0;
    guix_item_max(&x1, &y1);
    guix_draw_rect_filled(x0, y0 + 4.0f * s, x0 + 3.5f * s, y1 - 4.0f * s,
                          gui_theme_u32(color), 2.0f * s);
}

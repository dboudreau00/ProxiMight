#include "gui_theme.h"
#include "gui_imgui.h"
#include "gui_backend.h"

#include <string.h>

static void rgb(float dst[4], unsigned hex, float alpha) {
    dst[0] = (float)(hex >> 16) / 255.0f;
    dst[1] = (float)((hex >> 8) & 255) / 255.0f;
    dst[2] = (float)(hex & 255) / 255.0f;
    dst[3] = alpha;
}

/* The same three colors identify verdicts in the diagram, tables and rules. */
void gui_theme_dark(gui_theme *t) {
    if (t == NULL) return;
    t->dark = true;
    rgb(t->bg,          0x101116, 1.0f);
    rgb(t->bg_mid,      0x111218, 1.0f);
    rgb(t->bg_top,      0x12131a, 1.0f);
    rgb(t->surface,     0x181920, 1.0f);
    rgb(t->glass,       0x1a1b24, 1.0f);
    rgb(t->surface2,    0xf0eeff, 0.06f);
    rgb(t->border,      0xc4c6ea, 0.13f);
    rgb(t->text,        0xf4f4fc, 1.0f);
    rgb(t->text_dim,    0xc0c1d2, 1.0f);
    rgb(t->text_faint,  0x999bb1, 1.0f);
    rgb(t->text_mute,   0x9496aa, 1.0f);
    rgb(t->accent,      0xae9bff, 1.0f);
    rgb(t->accent_dim,  0x8470dc, 1.0f);
    rgb(t->accent_text, 0x19132e, 1.0f);
    rgb(t->ok,          0x51dabb, 1.0f);
    rgb(t->warn,        0xfbc16b, 1.0f);
    rgb(t->danger,      0xff808c, 1.0f);
    t->tint = 0.18f;
}

void gui_theme_light(gui_theme *t) {
    if (t == NULL) return;
    t->dark = false;
    rgb(t->bg,          0xf3f4fa, 1.0f);
    rgb(t->bg_mid,      0xf4f5fb, 1.0f);
    rgb(t->bg_top,      0xf5f6fa, 1.0f);
    rgb(t->surface,     0xffffff, 1.0f);
    rgb(t->glass,       0xffffff, 1.0f);
    rgb(t->surface2,    0x343353, 0.055f);
    rgb(t->border,      0x333056, 0.15f);
    rgb(t->text,        0x1c1c32, 1.0f);
    rgb(t->text_dim,    0x48495f, 1.0f);
    rgb(t->text_faint,  0x5e6179, 1.0f);
    rgb(t->text_mute,   0x61637a, 1.0f);
    rgb(t->accent,      0x6046cc, 1.0f);
    rgb(t->accent_dim,  0x5136b5, 1.0f);
    rgb(t->accent_text, 0xffffff, 1.0f);
    rgb(t->ok,          0x007058, 1.0f);
    rgb(t->warn,        0x965604, 1.0f);
    rgb(t->danger,      0xbb2b45, 1.0f);
    t->tint = 0.10f;
}

unsigned gui_theme_u32(const float c[4]) {
    return guix_rgbaf(c[0], c[1], c[2], c[3]);
}
unsigned gui_theme_u32a(const float c[4], float alpha) {
    return guix_rgbaf(c[0], c[1], c[2], alpha);
}

void gui_theme_mix(const float a[4], const float b[4], float t, float out[4]) {
    for (int i = 0; i < 4; i++) {
        out[i] = a[i] + (b[i] - a[i]) * t;
    }
}

static ImVec4 V(const float c[4]) { return v4(c[0], c[1], c[2], c[3]); }
static ImVec4 Va(const float c[4], float a) { return v4(c[0], c[1], c[2], a); }

void gui_theme_apply(const gui_theme *t) {
    if (t == NULL) {
        return;
    }
    /* Start from imgui's own dark/light defaults so every color slot (including
     * version-specific ones like the tab colors) is sane, then override the
     * long-stable slots with our palette. */
    if (t->dark) {
        igStyleColorsDark(NULL);
    } else {
        igStyleColorsLight(NULL);
    }

    ImGuiStyle *st = igGetStyle();
    ImVec4 *c = st->Colors;

    c[ImGuiCol_Text]                 = V(t->text);
    c[ImGuiCol_TextDisabled]         = V(t->text_faint);
    c[ImGuiCol_WindowBg]             = V(t->bg);
    c[ImGuiCol_ChildBg]              = v4(0, 0, 0, 0);
    c[ImGuiCol_PopupBg]              = V(t->surface);
    c[ImGuiCol_Border]               = V(t->border);
    c[ImGuiCol_BorderShadow]         = v4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg]              = V(t->surface2);
    c[ImGuiCol_FrameBgHovered]       = Va(t->accent, t->dark ? 0.22f : 0.16f);
    c[ImGuiCol_FrameBgActive]        = Va(t->accent, t->dark ? 0.32f : 0.24f);
    c[ImGuiCol_TitleBg]              = V(t->surface);
    c[ImGuiCol_TitleBgActive]        = V(t->surface);
    c[ImGuiCol_TitleBgCollapsed]     = V(t->surface);
    c[ImGuiCol_MenuBarBg]            = V(t->surface);
    c[ImGuiCol_ScrollbarBg]          = v4(0, 0, 0, 0);
    /* t->border may be translucent now — too faint for a grab handle. */
    c[ImGuiCol_ScrollbarGrab]        = Va(t->text_faint, 0.35f);
    c[ImGuiCol_ScrollbarGrabHovered] = Va(t->text_faint, 0.60f);
    c[ImGuiCol_ScrollbarGrabActive]  = V(t->text_dim);
    c[ImGuiCol_CheckMark]            = V(t->accent);
    c[ImGuiCol_SliderGrab]           = V(t->accent);
    c[ImGuiCol_SliderGrabActive]     = V(t->accent_dim);
    c[ImGuiCol_Button]               = Va(t->accent, t->dark ? 0.18f : 0.12f);
    c[ImGuiCol_ButtonHovered]        = Va(t->accent, t->dark ? 0.32f : 0.22f);
    c[ImGuiCol_ButtonActive]         = Va(t->accent, t->dark ? 0.45f : 0.32f);
    c[ImGuiCol_Header]               = Va(t->accent, t->dark ? 0.22f : 0.15f);
    c[ImGuiCol_HeaderHovered]        = Va(t->accent, t->dark ? 0.34f : 0.24f);
    c[ImGuiCol_HeaderActive]         = Va(t->accent, t->dark ? 0.46f : 0.32f);
    c[ImGuiCol_Separator]            = V(t->border);
    c[ImGuiCol_SeparatorHovered]     = V(t->accent);
    c[ImGuiCol_SeparatorActive]      = V(t->accent);
    c[ImGuiCol_ResizeGrip]           = Va(t->accent, 0.20f);
    c[ImGuiCol_ResizeGripHovered]    = Va(t->accent, 0.55f);
    c[ImGuiCol_ResizeGripActive]     = Va(t->accent, 0.85f);
    /* Sticky table headers scroll rows underneath themselves, so the header
     * background must be (near-)opaque — a translucent surface2 would let the
     * rows ghost through. */
    c[ImGuiCol_Tab]                  = V(t->surface2);
    c[ImGuiCol_TabHovered]           = Va(t->accent, 0.15f);
    c[ImGuiCol_TabSelected]          = Va(t->accent, 0.22f);
    c[ImGuiCol_TabSelectedOverline]  = V(t->accent);
    c[ImGuiCol_TableHeaderBg]        = t->dark ? v4(0.13f, 0.135f, 0.18f, 1)
                                               : v4(0.95f, 0.95f, 0.98f, 1);
    c[ImGuiCol_TableBorderStrong]    = V(t->border);
    c[ImGuiCol_TableBorderLight]     = Va(t->border, t->border[3] * 0.65f);
    c[ImGuiCol_TableRowBg]           = v4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt]        = Va(t->text, 0.016f);
    c[ImGuiCol_TextSelectedBg]       = Va(t->accent, 0.35f);
    c[ImGuiCol_ModalWindowDimBg]     = v4(0.02f, 0.02f, 0.06f, t->dark ? 0.65f : 0.35f);
    c[ImGuiCol_NavCursor]            = V(t->accent);
    c[ImGuiCol_DragDropTarget]       = V(t->accent);

    /* Metrics (DPI-scaled). */
    const float s = guix_dpi_scale();
    st->WindowRounding    = 10.0f * s;
    st->ChildRounding     = 10.0f * s;
    st->FrameRounding     = 7.0f * s;
    st->PopupRounding     = 7.0f * s;
    st->GrabRounding      = 7.0f * s;
    st->ScrollbarRounding = 9.0f * s;
    st->TabRounding       = 7.0f * s;

    st->WindowPadding     = v2(16 * s, 16 * s);
    st->FramePadding      = v2(11 * s, 7 * s);
    st->ItemSpacing       = v2(10 * s, 7 * s);
    st->ItemInnerSpacing  = v2(8 * s, 6 * s);
    st->CellPadding       = v2(8 * s, 6 * s);
    st->IndentSpacing     = 18 * s;
    st->ScrollbarSize     = 10 * s;
    st->GrabMinSize       = 11 * s;

    st->WindowBorderSize  = 1.0f;
    st->ChildBorderSize   = 1.0f;
    st->FrameBorderSize   = 1.0f;
    st->PopupBorderSize   = 1.0f;

    st->WindowTitleAlign  = v2(0.0f, 0.5f);
}

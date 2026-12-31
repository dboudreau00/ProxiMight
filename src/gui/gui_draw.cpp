// gui_draw.cpp: fonts, text and shapes behind the guix_ C API.
//
// Everything here needs only Dear ImGui, no window and no GL context, so the
// headless GUI test links the same drawing code the application ships.

#include "gui_backend.h"
#include "gui_draw.h"

#include "imgui.h"
#include "imgui_internal.h" // ImFontBaked bookkeeping, to notice missing glyphs

#if defined(_WIN32)
#include <windows.h>
#endif

#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {
ImFont *g_font_body = nullptr;
ImFont *g_font_h1 = nullptr;
ImFont *g_font_mono = nullptr;
float g_scale = 1.0f;

// Try a few well-known system fonts so the UI looks native instead of the
// pixelated imgui default. Returns true if a TTF was loaded.
bool load_system_fonts(float px_body, float px_h1) {
    ImGuiIO &io = ImGui::GetIO();
    static const char *candidates[] = {
#if defined(_WIN32)
        "C:\\Windows\\Fonts\\segoeui.ttf",
        "C:\\Windows\\Fonts\\tahoma.ttf",
        "C:\\Windows\\Fonts\\arial.ttf",
#elif defined(__APPLE__)
        "/System/Library/Fonts/SFNS.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/Library/Fonts/Arial.ttf",
#else
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
#endif
    };
    const char *chosen = nullptr;
    for (const char *path : candidates) {
        std::FILE *f = std::fopen(path, "rb");
        if (f) {
            std::fclose(f);
            chosen = path;
            break;
        }
    }
    if (!chosen) {
        return false;
    }
    g_font_body = io.Fonts->AddFontFromFileTTF(chosen, px_body);
#if defined(_WIN32)
    const char *bold = "C:\\Windows\\Fonts\\seguisb.ttf";
    std::FILE *bf = std::fopen(bold, "rb");
    if (bf) {
        std::fclose(bf);
        g_font_h1 = io.Fonts->AddFontFromFileTTF(bold, px_h1);
    }
#endif
    if (!g_font_h1) {
        g_font_h1 = io.Fonts->AddFontFromFileTTF(chosen, px_h1);
    }

    // A real monospace face for the columns the design sets in mono: times,
    // pids, hosts, byte counts and the log strip. Falling back to the UI face
    // would lose the column alignment those are there to provide.
    static const char *mono_candidates[] = {
#if defined(_WIN32)
        "C:\\Windows\\Fonts\\consola.ttf",
        "C:\\Windows\\Fonts\\lucon.ttf",
        "C:\\Windows\\Fonts\\cour.ttf",
#elif defined(__APPLE__)
        "/System/Library/Fonts/SFNSMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
#else
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
#endif
    };
    for (const char *path : mono_candidates) {
        std::FILE *f = std::fopen(path, "rb");
        if (f) {
            std::fclose(f);
            g_font_mono = io.Fonts->AddFontFromFileTTF(path, px_body);
            break;
        }
    }
    if (!g_font_mono) {
        g_font_mono = g_font_body; // degrade to the UI face rather than fail
    }
    return g_font_body != nullptr;
}

constexpr float kBodyPx = 17.0f;    // Segoe UI has generous ascenders
constexpr float kHeadingPx = 21.0f;

ImFont *face_font(int face) {
    ImFont *f = face == GUIX_MONO ? g_font_mono
              : face == GUIX_BOLD ? g_font_h1 : g_font_body;
    return f ? f : ImGui::GetFont();
}

// Push `f` at a logical size, DPI-scaled. imgui 1.92 rasterizes on demand, so
// any size is valid; a null font falls back to the current one.
// Widgets painted by hand still have to look disabled inside BeginDisabled.
ImU32 fade(unsigned col) {
    const float a = ImGui::GetStyle().Alpha;
    if (a >= 1.0f) return (ImU32)col;
    return (ImU32)((col & 0x00FFFFFFu) |
                   ((unsigned)((float)(col >> 24) * a) << 24));
}

void push_font_sized(ImFont *f, float px) {
    ImFont *use = f ? f : ImGui::GetFont();
    ImGui::PushFont(use, px * g_scale);
}
} // namespace

namespace {
struct Script {
    ImWchar ranges[8]; // pairs, 0-terminated
    const char *files[4];
    bool tried;
};
Script g_scripts[] = {
    {{0x2E80, 0x31FF, 0x3400, 0x9FFF, 0xF900, 0xFAFF, 0},
#if defined(_WIN32)
     {"C:\\Windows\\Fonts\\msyh.ttc", "C:\\Windows\\Fonts\\YuGothR.ttc",
      "C:\\Windows\\Fonts\\msgothic.ttc", "C:\\Windows\\Fonts\\simsun.ttc"},
#elif defined(__APPLE__)
     {"/System/Library/Fonts/PingFang.ttc", "/System/Library/Fonts/Hiragino Sans GB.ttc"},
#else
     {"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"},
#endif
     false},
    {{0x1100, 0x11FF, 0xAC00, 0xD7FF, 0},
#if defined(_WIN32)
     {"C:\\Windows\\Fonts\\malgun.ttf"},
#elif defined(__APPLE__)
     {"/System/Library/Fonts/AppleSDGothicNeo.ttc"},
#else
     {"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"},
#endif
     false},
};

// How many characters of a script were looked up and not found.
int missing(const Script &sc) {
    ImFontAtlasBuilder *builder = ImGui::GetIO().Fonts->Builder;
    int n = 0;
    for (int i = 0; builder != nullptr && i < builder->BakedPool.Size; i++) {
        const ImFontBaked &baked = builder->BakedPool[i];
        if (baked.WantDestroy) continue;
        for (const ImWchar *p = sc.ranges; *p; p += 2)
            // The table only reaches as far as the highest character ever used, so
            // without such text there is nothing to walk through.
            for (int c = p[0]; c <= p[1] && c < baked.IndexLookup.Size; c++)
                n += baked.IndexLookup[c] == (ImU16)-2; // "not found"
    }
    return n;
}

// The whole file as memory that Windows only reads where glyphs are.
const void *map_file(const char *path, size_t *size) {
#if defined(_WIN32)
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return nullptr;
    LARGE_INTEGER len = {};
    const void *view = nullptr;
    if (GetFileSizeEx(f, &len) && len.QuadPart > 0 && len.QuadPart < (1 << 28)) {
        if (HANDLE m = CreateFileMappingW(f, nullptr, PAGE_READONLY, 0, 0, nullptr)) {
            view = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
            CloseHandle(m); // the view keeps it
        }
    }
    CloseHandle(f);
    *size = (size_t)len.QuadPart;
    return view;
#else
    return ImFileLoadToMemory(path, "rb", size);
#endif
}

bool add_script(Script &sc) {
    for (const char *path : sc.files) {
        size_t size = 0;
        const void *data = path ? map_file(path, &size) : nullptr;
        if (data == nullptr) continue;
        // One mapping serves all three faces and lives as long as the program.
        ImFont *const faces[] = {g_font_body, g_font_h1, g_font_mono};
        for (ImFont *f : faces) {
            if (f == nullptr) continue;
            ImFontConfig cfg;
            cfg.MergeMode = true;
            cfg.DstFont = f;
            cfg.FontData = const_cast<void *>(data);
            cfg.FontDataSize = (int)size;
            cfg.FontDataOwnedByAtlas = false;
            cfg.SizePixels = f->LegacySize;
            ImGui::GetIO().Fonts->AddFont(&cfg);
        }
        return true;
    }
    return false;
}
} // namespace

int gui_draw_missing_glyphs() {
    int n = 0;
    for (const Script &sc : g_scripts) n += missing(sc);
    return n;
}

void gui_draw_before_frame() {
    if (g_font_body == nullptr) return;
    for (Script &sc : g_scripts) {
        if (sc.tried || missing(sc) == 0) continue;
        sc.tried = true; // also when there is no such font: asking again finds none
        add_script(sc);
    }
}

void gui_draw_set_scale(float scale) {
    g_scale = scale > 0.0f ? scale : 1.0f;
    // Takes effect at the next NewFrame, so this is safe from an event callback.
    ImGui::GetStyle()._NextFrameFontSizeBase = kBodyPx * g_scale;
}

void gui_draw_init(float scale) {
    g_scale = scale > 0.0f ? scale : 1.0f;
    g_font_body = g_font_h1 = g_font_mono = nullptr;
    for (Script &sc : g_scripts) sc.tried = false;
    if (!load_system_fonts(kBodyPx * g_scale, kHeadingPx * g_scale)) {
        ImGui::GetIO().Fonts->AddFontDefault();
    }
    gui_draw_set_scale(g_scale);
}

extern "C" {

float guix_dpi_scale(void) { return g_scale; }

void guix_push_heading_font(void) { push_font_sized(g_font_h1, kHeadingPx); }
void guix_pop_font(void) { ImGui::PopFont(); }
void guix_push_font_px(float px) { push_font_sized(g_font_body, px); }
void guix_push_bold_px(float px) { push_font_sized(g_font_h1, px); }
void guix_push_mono_px(float px) { push_font_sized(g_font_mono, px); }

void guix_calc_text_px(const char *text, float px, int face, float *w,
                       float *h) {
    ImVec2 v = face_font(face)->CalcTextSizeA(px * g_scale, FLT_MAX, 0.0f,
                                              text ? text : "");
    if (w) *w = v.x;
    if (h) *h = v.y;
}

void guix_draw_text_px(float x, float y, unsigned col, const char *text,
                       float px, int face) {
    ImGui::GetWindowDrawList()->AddText(face_font(face), px * g_scale,
                                        ImVec2(x, y), fade(col), text ? text : "");
}

// Letter-spacing has no imgui equivalent, so the small uppercase labels the
// design leans on are drawn a glyph at a time with `tracking` px between them.
// Length in bytes of the UTF-8 sequence starting at `p`. Stepping one BYTE at
// a time here would split multi-byte characters (the design's "·" is two
// bytes) and draw each half as a missing-glyph box.
static int utf8_seq_len(const char *p) {
    unsigned char c = (unsigned char)*p;
    if (c < 0x80) return 1;
    if ((c >> 5) == 0x06) return 2;
    if ((c >> 4) == 0x0E) return 3;
    if ((c >> 3) == 0x1E) return 4;
    return 1; // malformed: consume one byte rather than loop forever
}

bool guix_draw_text_fit(float x, float y, unsigned col, const char *text,
                        float px, int face, float max_w) {
    if (text == nullptr || *text == '\0' || max_w <= 0.0f) {
        return false;
    }
    ImFont *f = face_font(face);
    ImDrawList *dl = ImGui::GetWindowDrawList();
    const float size = px * g_scale;
    // Measuring stops at max_w, so a pattern of several thousand characters costs
    // no more than what is visible of it.
    const char *end = nullptr;
    f->CalcTextSizeA(size, max_w, 0.0f, text, nullptr, &end);
    if (*end == '\0') {
        dl->AddText(f, size, ImVec2(x, y), fade(col), text, end);
        return false;
    }
    static const char dots[] = "\xE2\x80\xA6";
    const float room = max_w - f->CalcTextSizeA(size, FLT_MAX, 0.0f, dots).x;
    float used = 0.0f;
    end = text;
    if (room > 0.0f) {
        used = f->CalcTextSizeA(size, room, 0.0f, text, nullptr, &end).x;
    }
    dl->AddText(f, size, ImVec2(x, y), fade(col), text, end);
    dl->AddText(f, size, ImVec2(x + used, y), fade(col), dots);
    return true;
}

void guix_draw_text_tracked(float x, float y, unsigned col, const char *text,
                            float px, float tracking) {
    if (text == nullptr) {
        return;
    }
    ImFont *f = g_font_body ? g_font_body : ImGui::GetFont();
    ImDrawList *dl = ImGui::GetWindowDrawList();
    const float size = px * g_scale;
    const float track = tracking * g_scale;
    char glyph[5];
    for (const char *p = text; *p;) {
        int n = utf8_seq_len(p);
        std::memcpy(glyph, p, (size_t)n);
        glyph[n] = '\0';
        dl->AddText(f, size, ImVec2(x, y), fade(col), glyph);
        x += f->CalcTextSizeA(size, FLT_MAX, 0.0f, glyph).x + track;
        p += n;
    }
}

float guix_calc_text_tracked_w(const char *text, float px, float tracking) {
    if (text == nullptr || *text == '\0') {
        return 0.0f;
    }
    ImFont *f = g_font_body ? g_font_body : ImGui::GetFont();
    const float size = px * g_scale;
    const float track = tracking * g_scale;
    float w = 0.0f;
    char glyph[5];
    for (const char *p = text; *p;) {
        int n = utf8_seq_len(p);
        std::memcpy(glyph, p, (size_t)n);
        glyph[n] = '\0';
        w += f->CalcTextSizeA(size, FLT_MAX, 0.0f, glyph).x + track;
        p += n;
    }
    return w - track; // no trailing gap after the last glyph
}

// ---- geometry ------------------------------------------------------------
void guix_content_avail(float *w, float *h) {
    ImVec2 v = ImGui::GetContentRegionAvail();
    if (w) *w = v.x;
    if (h) *h = v.y;
}
void guix_cursor_screen(float *x, float *y) {
    ImVec2 v = ImGui::GetCursorScreenPos();
    if (x) *x = v.x;
    if (y) *y = v.y;
}
void guix_item_min(float *x, float *y) {
    ImVec2 v = ImGui::GetItemRectMin();
    if (x) *x = v.x;
    if (y) *y = v.y;
}
void guix_item_max(float *x, float *y) {
    ImVec2 v = ImGui::GetItemRectMax();
    if (x) *x = v.x;
    if (y) *y = v.y;
}
void guix_window_pos(float *x, float *y) {
    ImVec2 v = ImGui::GetWindowPos();
    if (x) *x = v.x;
    if (y) *y = v.y;
}
void guix_window_size(float *w, float *h) {
    ImVec2 v = ImGui::GetWindowSize();
    if (w) *w = v.x;
    if (h) *h = v.y;
}
void guix_mouse_pos(float *x, float *y) {
    ImVec2 v = ImGui::GetIO().MousePos;
    if (x) *x = v.x;
    if (y) *y = v.y;
}
void guix_calc_text(const char *text, float *w, float *h) {
    ImVec2 v = ImGui::CalcTextSize(text ? text : "");
    if (w) *w = v.x;
    if (h) *h = v.y;
}

void guix_calc_text_wrapped(const char *text, float wrap, float *w, float *h) {
    ImVec2 v = ImGui::CalcTextSize(text ? text : "", nullptr, false, wrap);
    if (w) *w = v.x;
    if (h) *h = v.y;
}

// ---- drawing -------------------------------------------------------------
void guix_draw_route(float x0, float y0, float x1, float y1, float bend,
                     unsigned col, float thickness) {
    float dx = (x1 - x0) * bend;
    ImGui::GetWindowDrawList()->AddBezierCubic(
        ImVec2(x0, y0), ImVec2(x0 + dx, y0), ImVec2(x1 - dx, y1),
        ImVec2(x1, y1), fade(col), thickness, 40);
}

void guix_draw_line(float x0, float y0, float x1, float y1, unsigned col,
                    float thickness) {
    ImGui::GetWindowDrawList()->AddLine(ImVec2(x0, y0), ImVec2(x1, y1),
                                        fade(col), thickness);
}
void guix_draw_rect(float x0, float y0, float x1, float y1, unsigned col,
                    float rounding, float thickness) {
    // imgui 1.92: AddRect param order is (rounding, thickness, flags).
    ImGui::GetWindowDrawList()->AddRect(ImVec2(x0, y0), ImVec2(x1, y1),
                                        fade(col), rounding, thickness);
}
void guix_draw_rect_filled(float x0, float y0, float x1, float y1, unsigned col,
                           float rounding) {
    ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(x0, y0), ImVec2(x1, y1),
                                              fade(col), rounding, 0);
}
void guix_draw_rect_gradient_v(float x0, float y0, float x1, float y1,
                               unsigned col_top, unsigned col_bottom) {
    ImGui::GetWindowDrawList()->AddRectFilledMultiColor(
        ImVec2(x0, y0), ImVec2(x1, y1), fade(col_top), fade(col_top),
        fade(col_bottom), fade(col_bottom));
}
void guix_draw_circle(float cx, float cy, float r, unsigned col, float thickness,
                      int segments) {
    ImGui::GetWindowDrawList()->AddCircle(ImVec2(cx, cy), r, fade(col),
                                          segments, thickness);
}
void guix_draw_circle_filled(float cx, float cy, float r, unsigned col,
                             int segments) {
    ImGui::GetWindowDrawList()->AddCircleFilled(ImVec2(cx, cy), r, fade(col),
                                                segments);
}
void guix_draw_triangle_filled(float x0, float y0, float x1, float y1, float x2,
                               float y2, unsigned col) {
    ImGui::GetWindowDrawList()->AddTriangleFilled(
        ImVec2(x0, y0), ImVec2(x1, y1), ImVec2(x2, y2), fade(col));
}
void guix_draw_triangle(float x0, float y0, float x1, float y1, float x2,
                        float y2, unsigned col, float thickness) {
    ImGui::GetWindowDrawList()->AddTriangle(ImVec2(x0, y0), ImVec2(x1, y1),
                                            ImVec2(x2, y2), fade(col), thickness);
}
void guix_draw_ngon_filled(float cx, float cy, float r, unsigned col, int sides) {
    ImGui::GetWindowDrawList()->AddNgonFilled(ImVec2(cx, cy), r, fade(col),
                                              sides);
}
void guix_draw_text(float x, float y, unsigned col, const char *text) {
    ImGui::GetWindowDrawList()->AddText(ImVec2(x, y), fade(col), text);
}
void guix_draw_text_sized(float x, float y, unsigned col, const char *text,
                          float px) {
    ImGui::GetWindowDrawList()->AddText(face_font(GUIX_BOLD), px, ImVec2(x, y), fade(col), text);
}
void guix_push_clip(float x0, float y0, float x1, float y1, bool intersect) {
    ImGui::GetWindowDrawList()->PushClipRect(ImVec2(x0, y0), ImVec2(x1, y1),
                                             intersect);
}
void guix_pop_clip(void) { ImGui::GetWindowDrawList()->PopClipRect(); }

static void ring_rrect(ImDrawList *dl, float x0, float y0, float x1, float y1,
                       float rounding, ImU32 col, float thick) {
    dl->AddRect(ImVec2(x0, y0), ImVec2(x1, y1), col, rounding, thick);
}

void guix_draw_sparkline(float x, float y, float w, float h,
                         const float *values, int count, unsigned col_line,
                         unsigned col_fill) {
    if (values == nullptr || count < 2 || w <= 0.0f || h <= 0.0f) {
        return;
    }
    float vmin = values[0], vmax = values[0];
    for (int i = 1; i < count; i++) {
        if (values[i] < vmin) vmin = values[i];
        if (values[i] > vmax) vmax = values[i];
    }
    float span = vmax - vmin;
    if (span <= 0.0f) {
        span = 1.0f; // flat series draws a flat line, not a divide-by-zero
    }
    const float pad = 2.0f;
    ImDrawList *dl = ImGui::GetWindowDrawList();
    float px = 0.0f, py = 0.0f;
    for (int i = 0; i < count; i++) {
        float cx = x + ((float)i / (float)(count - 1)) * w;
        float cy = y + h - pad - ((values[i] - vmin) / span) * (h - pad * 2.0f);
        if (i > 0) {
            if ((col_fill >> 24) != 0) {
                // Trapezoid per segment: two top corners on the line, flat
                // bottom — always convex, so AddQuadFilled is safe.
                dl->AddQuadFilled(ImVec2(px, py), ImVec2(cx, cy),
                                  ImVec2(cx, y + h), ImVec2(px, y + h),
                                  fade(col_fill));
            }
            dl->AddLine(ImVec2(px, py), ImVec2(cx, cy), fade(col_line), 1.5f);
        }
        px = cx;
        py = cy;
    }
    dl->AddCircleFilled(ImVec2(px, py), 2.0f, fade(col_line), 8);
}

void guix_draw_glow_rect(float x0, float y0, float x1, float y1, unsigned col,
                         float rounding, float spread) {
    if (spread <= 0.0f) {
        return;
    }
    ImDrawList *dl = ImGui::GetWindowDrawList();
    const unsigned peak_a = (col >> 24) & 0xFFu;
    const unsigned rgb = col & 0x00FFFFFFu;
    const int layers = 4;
    for (int i = layers; i >= 1; i--) {
        float e = spread * (float)i / (float)layers;
        // Outer layers are the faintest; the halo overlaps toward the center.
        unsigned a = (unsigned)((float)peak_a * (1.0f - (float)i / (layers + 1)) /
                                (float)layers);
        if (a == 0) {
            continue;
        }
        dl->AddRectFilled(ImVec2(x0 - e, y0 - e), ImVec2(x1 + e, y1 + e),
                          (ImU32)((a << 24) | rgb), rounding + e);
    }
}

float guix_anim_toward(const char *id, float target, float speed) {
    ImGuiStorage *st = ImGui::GetStateStorage();
    ImGuiID key = ImGui::GetID(id);
    // First sighting starts AT the target: widgets must not all animate from
    // zero the frame a panel first appears.
    float cur = st->GetFloat(key, target);
    float dt = ImGui::GetIO().DeltaTime;
    if (dt > 0.1f) {
        dt = 0.1f; // a long hitch (window drag) must not overshoot
    }
    cur += (target - cur) * (1.0f - std::exp(-speed * dt));
    if (std::fabs(cur - target) < 0.002f) {
        cur = target;
    }
    st->SetFloat(key, cur);
    return cur;
}

// The brand mark: two overlapping HORIZONTAL rounded links with a bar through
// the overlap. Geometry mirrors the reference SVG's 32x32 viewBox exactly --
// rects at x=2.6 and x=12.4, y=9.4, 17x13.2, rx 6.6, stroke 2.4, with the
// trailing link at reduced opacity and a 2.4-wide bar from y=12.4 to 19.6.
// `scale` is the size of that viewBox in pixels / 32.
void guix_draw_chain_mark(float cx, float cy, float scale, unsigned col_a,
                          unsigned col_b, float thickness) {
    ImDrawList *dl = ImGui::GetWindowDrawList();
    (void)thickness; // the mark's stroke is part of its geometry, not a knob

    // viewBox (0,0)-(32,32) -> screen, centred on (cx, cy).
    const float u = scale;                 // one viewBox unit in px
    const float ox = cx - 16.0f * u;
    const float oy = cy - 16.0f * u;
    const float th = 2.4f * u;
    const float rx = 6.6f * u;

    // Back link (drawn dimmer, like strokeOpacity 0.55).
    ring_rrect(dl, ox + 2.6f * u, oy + 9.4f * u, ox + 19.6f * u, oy + 22.6f * u,
               rx, fade(col_b), th);
    // Front link.
    ring_rrect(dl, ox + 12.4f * u, oy + 9.4f * u, ox + 29.4f * u,
               oy + 22.6f * u, rx, fade(col_a), th);
    // The bar through the overlap that reads as the joint.
    dl->AddLine(ImVec2(ox + 16.0f * u, oy + 12.4f * u),
                ImVec2(ox + 16.0f * u, oy + 19.6f * u), fade(col_a), th);
}

} // extern "C"

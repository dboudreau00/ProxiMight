#include "headless.h"
#include "gui_backend.h"
#include "gui_draw.h"

#include "imgui.h"
#include "imgui_internal.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

hl_os hl = {};

namespace {
struct Item {
    ImGuiID id;
    std::string label;
    ImRect box, clip;
    ImGuiWindow *window;
    ImGuiItemFlags flags;
};
std::vector<Item> g_items; // of the frame being built, then of the last one
float g_w = 1200, g_h = 780;
double g_time = 0;
bool g_close = false;
int g_errors = 0;

const Item *find(const char *label, int nth) {
    const Item *last = nullptr;
    int seen = 0;
    for (const Item &it : g_items) {
        if (it.label != label) continue;
        ImRect r = it.box;
        r.ClipWith(it.clip);
        if (r.GetWidth() <= 1 || r.GetHeight() <= 1) continue; // scrolled away
        if (seen++ == nth) return &it;
        last = &it;
    }
    return nth < 0 ? last : nullptr;
}

ImVec2 middle(const Item *it) {
    ImRect r = it->box;
    r.ClipWith(it->clip);
    // Near the left: rows that span a table have other controls on the right.
    return ImVec2(r.Min.x + ImMin(r.GetWidth() * 0.5f, 60.0f * guix_dpi_scale()),
                  r.GetCenter().y);
}
} // namespace

// Every glyph quad carries the corner of its picture in the font texture, and that
// says which character it is.
static std::string read_glyphs(const ImRect *only) {
    std::map<std::pair<float, float>, unsigned> known;
    ImFontAtlasBuilder *builder = ImGui::GetIO().Fonts->Builder;
    for (int i = 0; i < builder->BakedPool.Size; i++) {
        const ImFontBaked &baked = builder->BakedPool[i];
        if (baked.WantDestroy) continue;
        for (const ImFontGlyph &g : baked.Glyphs)
            if (g.Visible) known[{g.U0, g.V0}] = g.Codepoint;
    }
    std::string out;
    for (const ImDrawList *dl : ImGui::GetDrawData()->CmdLists) {
        for (const ImDrawCmd &cmd : dl->CmdBuffer) {
            const ImRect clip(cmd.ClipRect);
            for (unsigned i = 0; i + 5 < cmd.ElemCount;) {
                const ImDrawIdx *ix = &dl->IdxBuffer[(int)(cmd.IdxOffset + i)];
                if (ix[3] != ix[0] || ix[5] != (ImDrawIdx)(ix[0] + 3)) {
                    i += 3;
                    continue;
                }
                i += 6;
                const ImDrawVert &a = dl->VtxBuffer[(int)(ix[0] + cmd.VtxOffset)];
                const ImDrawVert &c = dl->VtxBuffer[(int)(ix[2] + cmd.VtxOffset)];
                auto it = known.find({a.uv.x, a.uv.y});
                if (it == known.end() || a.uv.x == c.uv.x || (a.col >> 24) == 0) continue;
                const ImVec2 mid((a.pos.x + c.pos.x) * 0.5f, (a.pos.y + c.pos.y) * 0.5f);
                if (!clip.Contains(mid) || (only != nullptr && !only->Contains(mid))) continue;
                char utf8[5];
                ImTextCharToUtf8(utf8, it->second);
                out += utf8;
            }
        }
    }
    return out;
}

// Called by Dear ImGui itself (IMGUI_ENABLE_TEST_ENGINE).
void ImGuiTestEngineHook_ItemAdd(ImGuiContext *ctx, ImGuiID id, const ImRect &bb,
                                 const ImGuiLastItemData *data) {
    if (id == 0) return;
    ImGuiWindow *w = ctx->CurrentWindow;
    g_items.push_back({id, "", bb, w->ClipRect, w, data ? data->ItemFlags : 0});
}
void ImGuiTestEngineHook_ItemInfo(ImGuiContext *, ImGuiID id, const char *label,
                                  ImGuiItemStatusFlags) {
    for (size_t i = g_items.size(); i-- > 0;)
        if (g_items[i].id == id) {
            g_items[i].label = label ? label : "";
            return;
        }
}
void ImGuiTestEngineHook_Log(ImGuiContext *, const char *, ...) {}
const char *ImGuiTestEngine_FindItemDebugLabel(ImGuiContext *, ImGuiID) { return nullptr; }

extern "C" {

/* ---- the window half of the bridge ---------------------------------------- */

bool guix_init(const char *, int, int, float) { return true; }
void guix_shutdown(void) {}
bool guix_should_close(void) { return g_close; }
void guix_request_close(void) { g_close = true; }
void guix_cancel_close(void) { g_close = false; }
void guix_set_window_title(const char *) {}
void guix_poll_events(void) {}
bool guix_wait_events(int) { return false; }
void guix_set_vsync(bool) {}
void guix_set_tick_handler(void (*)(void *), void *) {}
void guix_set_session_end_handler(void (*)(void *), void *) {}
void guix_listen_for_show(unsigned) {}
void guix_ask_other_to_show(unsigned) {}
void guix_set_drop_handler(guix_drop_fn, void *) {}
bool guix_window_visible(void) { return true; }
bool guix_window_minimized(void) { return false; }
void guix_window_set_size(int, int) {}
void guix_window_hide(void) {}
void guix_window_show(void) {}
void guix_window_get_geometry(int *, int *, int *, int *, bool *) {}
void guix_window_apply_geometry(int, int, int, int, bool, bool) {}
bool guix_tray_init(void) { return false; }
bool guix_tray_available(void) { return false; }
void guix_tray_set_state(int, const char *) {}
int guix_tray_poll(void) { return GUIX_TRAY_NONE; }
void guix_tray_shutdown(void) {}
void guix_open_folder(const char *dir) { snprintf(hl.last_folder, sizeof(hl.last_folder), "%s", dir); }
void guix_open_url(const char *url) { snprintf(hl.last_url, sizeof(hl.last_url), "%s", url); }
bool guix_program_dir(char *out, size_t cap) {
    snprintf(out, cap, "%s", "C:\\Program Files\\ProxiMight");
    return true;
}
int guix_restart_elevated(const char *args) {
    snprintf(hl.last_args, sizeof(hl.last_args), "%s", args);
    hl.elevate_calls++;
    return hl.elevate_result;
}
bool guix_remove_file(const char *path) { return std::remove(path) == 0; }
int guix_path_kind(const char *path) {
    if (FILE *f = std::fopen(path, "rb")) {
        std::fclose(f);
        return GUIX_PATH_FILE;
    }
    if (hl.no_script && std::strstr(path, "get-windivert.ps1")) return GUIX_PATH_MISSING;
    // Drive paths belong to the pretend PC: a name with an extension is a file.
    if (path[0] == '\0' || path[1] != ':') return GUIX_PATH_MISSING;
    const char *dot = std::strrchr(path, '.');
    return dot && std::strchr(dot, '\\') == nullptr ? GUIX_PATH_FILE : GUIX_PATH_FOLDER;
}
bool guix_resolve_shortcut(const char *, char *out, size_t cap) {
    if (!hl.shortcut_target) return false;
    snprintf(out, cap, "%s", hl.shortcut_target);
    return true;
}
void guix_set_window_icon(const guix_icon_image *, int) {}
void guix_set_titlebar_theme(bool, unsigned, unsigned, unsigned) {}
void guix_save_picture(const char *) {}
bool guix_choose_app(char *out, size_t cap) {
    if (!hl.choose_app) return false;
    snprintf(out, cap, "%s", hl.choose_app);
    return true;
}
bool guix_open_file_dialog(const char *, const char *, const char *, char *out, size_t cap) {
    if (!hl.choose_file) return false;
    snprintf(out, cap, "%s", hl.choose_file);
    return true;
}
double guix_time(void) { return g_time; }

/* ---- frames ---------------------------------------------------------------- */

void hl_init(int w, int h, float scale) {
    ImGui::CreateContext();
    ImGuiIO &io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.ConfigInputTrickleEventQueue = true;
    io.BackendFlags |= ImGuiBackendFlags_RendererHasTextures |
                       ImGuiBackendFlags_RendererHasVtxOffset;
    // Misuse is counted and reported by the test instead of stopping it.
    io.ConfigErrorRecovery = true;
    io.ConfigErrorRecoveryEnableAssert = false;
    io.ConfigErrorRecoveryEnableTooltip = false;
    io.ConfigErrorRecoveryEnableDebugLog = false;
    ImGuiContext &g = *ImGui::GetCurrentContext();
    g.TestEngineHookItems = true;
    g.ErrorCallback = [](ImGuiContext *, void *, const char *msg) {
        g_errors++;
        fprintf(stderr, "  imgui: %s\n", msg);
    };
    gui_draw_init(scale);
    hl_resize(w, h, scale);
}

void hl_resize(int w, int h, float scale) {
    g_w = (float)w * scale;
    g_h = (float)h * scale;
    gui_draw_set_scale(scale);
}

void hl_shutdown(void) {
    for (ImTextureData *tex : ImGui::GetPlatformIO().Textures) {
        tex->SetTexID(ImTextureID_Invalid);
        tex->SetStatus(ImTextureStatus_Destroyed);
    }
    ImGui::DestroyContext();
    g_items.clear();
}

void guix_begin_frame(void) {
    ImGuiIO &io = ImGui::GetIO();
    io.DisplaySize = ImVec2(g_w, g_h);
    io.DeltaTime = 1.0f / 60.0f;
    g_time += 1.0 / 60.0;
    g_items.clear();
    gui_draw_before_frame();
    ImGui::NewFrame();
}

void guix_end_frame(float, float, float) {
    ImGui::Render();
    // Texture memory stays in Dear ImGui; the rasterizer reads it from there.
    for (ImTextureData *tex : *ImGui::GetDrawData()->Textures) {
        if (tex->Status == ImTextureStatus_WantDestroy) {
            tex->SetTexID(ImTextureID_Invalid);
            tex->SetStatus(ImTextureStatus_Destroyed);
        } else if (tex->Status != ImTextureStatus_OK) {
            tex->SetTexID((ImTextureID)(intptr_t)tex->UniqueID + 1);
            tex->SetStatus(ImTextureStatus_OK);
        }
    }
}

static void frame(gui_app *app) {
    gui_app_pump(app);
    guix_begin_frame();
    gui_app_frame(app);
    guix_end_frame(0, 0, 0);
    gui_app_post_frame(app);
}

void hl_frames(gui_app *app, int n) {
    while (n-- > 0) frame(app);
}

/* ---- input ------------------------------------------------------------------ */

bool hl_has(const char *label) { return find(label, -1) != nullptr; }
int hl_count(const char *label) {
    int n = 0;
    while (find(label, n) != nullptr) n++;
    return n;
}

static bool press(gui_app *app, const char *label, int nth, int times) {
    const Item *it = find(label, nth);
    if (it == nullptr) {
        fprintf(stderr, "  no control \"%s\" on screen\n", label);
        return false;
    }
    ImGuiIO &io = ImGui::GetIO();
    const ImVec2 at = middle(it);
    io.AddMousePosEvent(at.x, at.y);
    hl_frames(app, 2);
    for (int i = 0; i < times; i++) {
        io.AddMouseButtonEvent(0, true);
        hl_frames(app, 1);
        io.AddMouseButtonEvent(0, false);
        hl_frames(app, 1);
    }
    hl_frames(app, 2);
    return true;
}

bool hl_click(gui_app *app, const char *label, int nth) { return press(app, label, nth, 1); }
bool hl_double_click(gui_app *app, const char *label, int nth) {
    return press(app, label, nth, 2);
}

bool hl_drag(gui_app *app, const char *from, int nth_from, const char *to, int nth_to) {
    const Item *a = find(from, nth_from);
    const Item *b = find(to, nth_to);
    if (a == nullptr || b == nullptr) return false;
    const ImVec2 pa = middle(a), pb = middle(b);
    ImGuiIO &io = ImGui::GetIO();
    io.AddMousePosEvent(pa.x, pa.y);
    hl_frames(app, 2);
    io.AddMouseButtonEvent(0, true);
    hl_frames(app, 2);
    for (int i = 1; i <= 8; i++) {
        const float k = (float)i / 8.0f;
        io.AddMousePosEvent(pa.x + (pb.x - pa.x) * k, pa.y + (pb.y - pa.y) * k);
        hl_frames(app, 1);
    }
    io.AddMouseButtonEvent(0, false);
    hl_frames(app, 3);
    return true;
}

void hl_key(gui_app *app, int key, bool ctrl, bool shift) {
    ImGuiIO &io = ImGui::GetIO();
    if (ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, true);
    if (shift) io.AddKeyEvent(ImGuiMod_Shift, true);
    io.AddKeyEvent((ImGuiKey)key, true);
    hl_frames(app, 2);
    io.AddKeyEvent((ImGuiKey)key, false);
    if (ctrl) io.AddKeyEvent(ImGuiMod_Ctrl, false);
    if (shift) io.AddKeyEvent(ImGuiMod_Shift, false);
    hl_frames(app, 2);
}

bool hl_type(gui_app *app, const char *label, int nth, const char *text, bool leave) {
    if (!hl_click(app, label, nth)) return false;
    hl_key(app, ImGuiKey_A, true, false);
    if (text[0] == '\0') hl_key(app, ImGuiKey_Delete, false, false);
    ImGui::GetIO().AddInputCharactersUTF8(text);
    hl_frames(app, 3);
    if (leave) hl_key(app, ImGuiKey_Tab, false, false);
    return true;
}

const char *hl_focused(void) {
    const ImGuiContext &g = *ImGui::GetCurrentContext();
    if (g.NavId == 0) return "";
    for (const Item &it : g_items)
        if (it.id == g.NavId) return it.label.c_str();
    return "";
}

int hl_take_errors(void) {
    const int n = g_errors;
    g_errors = 0;
    return n;
}

/* ---- reading the screen ------------------------------------------------------- */

bool hl_sees(const char *text) {
    std::string want;
    for (const char *p = text; *p; p++)
        if (*p != ' ' && *p != '\n') want += *p;
    return read_glyphs(nullptr).find(want) != std::string::npos;
}

const char *hl_text_in(const char *label, int nth) {
    static std::string text;
    const Item *it = find(label, nth);
    text = it != nullptr ? read_glyphs(&it->box) : "";
    return text.c_str();
}

int hl_missing_glyphs(void) { return gui_draw_missing_glyphs(); }

/* ---- layout ------------------------------------------------------------------ */

int hl_layout_problems(const char *where) {
    int bad = 0;
    std::vector<const Item *> seen;
    for (const Item &it : g_items) {
        if (it.label.empty() || (it.flags & ImGuiItemFlags_AllowOverlap)) continue;
        if (it.window->Flags & ImGuiWindowFlags_Tooltip) continue;
        if (it.label == it.window->Name) continue;
        // Table rows lie under everything in them, on purpose.
        if (it.label == "##row" || it.label == "##pick") continue;
        ImRect vis = it.box;
        vis.ClipWith(it.clip);
        if (vis.GetHeight() <= 1 || vis.GetWidth() <= 0) {
            // Scrolled out is fine, pushed out at the side is not.
            if (it.box.Min.x >= it.clip.Max.x && it.box.Max.y > it.clip.Min.y &&
                it.box.Min.y < it.clip.Max.y) {
                printf("  %s: \"%s\" is outside its panel\n", where, it.label.c_str());
                bad++;
            }
            continue;
        }
        if (it.box.Max.x > it.clip.Max.x + 1.5f || it.box.Min.x < it.clip.Min.x - 1.5f) {
            printf("  %s: \"%s\" is cut off at the side (%.0f..%.0f in %.0f..%.0f)\n", where,
                   it.label.c_str(), it.box.Min.x, it.box.Max.x, it.clip.Min.x, it.clip.Max.x);
            bad++;
        }
        for (const Item *o : seen) {
            if (o->window != it.window || o->id == it.id) continue;
            ImRect cut = o->box;
            cut.ClipWith(vis);
            if (cut.GetWidth() > 1.5f && cut.GetHeight() > 1.5f) {
                printf("  %s: \"%s\" and \"%s\" overlap\n", where, o->label.c_str(),
                       it.label.c_str());
                bad++;
            }
        }
        seen.push_back(&it);
    }
    // The way to every panel and the start button are in view without scrolling.
    for (const ImGuiWindow *win : ImGui::GetCurrentContext()->Windows) {
        if (win->WasActive && std::strstr(win->Name, "##sidebar") && win->ScrollMax.y > 0) {
            printf("  %s: the sidebar is %.0f too tall\n", where, win->ScrollMax.y);
            bad++;
        }
    }
    return bad;
}

/* ---- pictures ---------------------------------------------------------------- */

struct Rgba { float r, g, b, a; };

static Rgba unpack(ImU32 c) {
    return {(float)(c & 255), (float)((c >> 8) & 255), (float)((c >> 16) & 255),
            (float)(c >> 24) / 255.0f};
}

static Rgba texel(const ImTextureData *t, int x, int y) {
    x = ImClamp(x, 0, t->Width - 1);
    y = ImClamp(y, 0, t->Height - 1);
    const unsigned char *p = t->Pixels + (x + y * t->Width) * t->BytesPerPixel;
    if (t->BytesPerPixel == 1) return {1, 1, 1, p[0] / 255.0f};
    return {p[0] / 255.0f, p[1] / 255.0f, p[2] / 255.0f, p[3] / 255.0f};
}

static Rgba sample(const ImTextureData *t, float u, float v) {
    const float fx = u * (float)t->Width - 0.5f, fy = v * (float)t->Height - 0.5f;
    const int x = (int)std::floor(fx), y = (int)std::floor(fy);
    const float ax = fx - (float)x, ay = fy - (float)y;
    const Rgba c[4] = {texel(t, x, y), texel(t, x + 1, y), texel(t, x, y + 1),
                       texel(t, x + 1, y + 1)};
    const float w[4] = {(1 - ax) * (1 - ay), ax * (1 - ay), (1 - ax) * ay, ax * ay};
    Rgba o = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        o.r += c[i].r * w[i];
        o.g += c[i].g * w[i];
        o.b += c[i].b * w[i];
        o.a += c[i].a * w[i];
    }
    return o;
}

bool hl_picture(const char *path) {
    const ImDrawData *dd = ImGui::GetDrawData();
    const int W = (int)g_w, H = (int)g_h;
    if (dd == nullptr || W <= 0 || H <= 0) return false;
    std::vector<float> px((size_t)W * (size_t)H * 3, 0.0f);
    for (const ImDrawList *dl : dd->CmdLists) {
        for (const ImDrawCmd &cmd : dl->CmdBuffer) {
            if (cmd.UserCallback != nullptr) continue;
            const ImTextureData *tex = cmd.TexRef._TexData;
            const int cx0 = ImMax(0, (int)cmd.ClipRect.x), cy0 = ImMax(0, (int)cmd.ClipRect.y);
            const int cx1 = ImMin(W, (int)cmd.ClipRect.z), cy1 = ImMin(H, (int)cmd.ClipRect.w);
            for (unsigned i = 0; i + 2 < cmd.ElemCount; i += 3) {
                const ImDrawVert *v[3];
                for (unsigned k = 0; k < 3; k++)
                    v[k] = &dl->VtxBuffer[(int)(dl->IdxBuffer[(int)(cmd.IdxOffset + i + k)] +
                                                cmd.VtxOffset)];
                const float area = (v[1]->pos.x - v[0]->pos.x) * (v[2]->pos.y - v[0]->pos.y) -
                                   (v[2]->pos.x - v[0]->pos.x) * (v[1]->pos.y - v[0]->pos.y);
                if (area == 0.0f) continue;
                const float minx = ImMin(v[0]->pos.x, ImMin(v[1]->pos.x, v[2]->pos.x));
                const float maxx = ImMax(v[0]->pos.x, ImMax(v[1]->pos.x, v[2]->pos.x));
                const float miny = ImMin(v[0]->pos.y, ImMin(v[1]->pos.y, v[2]->pos.y));
                const float maxy = ImMax(v[0]->pos.y, ImMax(v[1]->pos.y, v[2]->pos.y));
                const Rgba c[3] = {unpack(v[0]->col), unpack(v[1]->col), unpack(v[2]->col)};
                if (c[0].a <= 0 && c[1].a <= 0 && c[2].a <= 0) continue;
                for (int y = ImMax(cy0, (int)miny); y < ImMin(cy1, (int)maxy + 1); y++) {
                    for (int x = ImMax(cx0, (int)minx); x < ImMin(cx1, (int)maxx + 1); x++) {
                        const float qx = (float)x + 0.5f, qy = (float)y + 0.5f;
                        float b[3];
                        bool in = true;
                        for (int k = 0; k < 3 && in; k++) {
                            const ImVec2 &p = v[(k + 1) % 3]->pos, &q = v[(k + 2) % 3]->pos;
                            b[k] = ((q.x - p.x) * (qy - p.y) - (q.y - p.y) * (qx - p.x)) / area;
                            // Shared edges belong to one side only.
                            const bool top_left = area > 0
                                ? (q.y < p.y || (q.y == p.y && q.x > p.x))
                                : (q.y > p.y || (q.y == p.y && q.x < p.x));
                            in = b[k] > 0 || (b[k] == 0 && top_left);
                        }
                        if (!in) continue;
                        Rgba o = {0, 0, 0, 0};
                        float u = 0, w = 0;
                        for (int k = 0; k < 3; k++) {
                            o.r += c[k].r * b[k];
                            o.g += c[k].g * b[k];
                            o.b += c[k].b * b[k];
                            o.a += c[k].a * b[k];
                            u += v[k]->uv.x * b[k];
                            w += v[k]->uv.y * b[k];
                        }
                        if (tex != nullptr && tex->Pixels != nullptr) {
                            const Rgba m = sample(tex, u, w);
                            o.r *= m.r;
                            o.g *= m.g;
                            o.b *= m.b;
                            o.a *= m.a;
                        }
                        float *d = &px[((size_t)y * (size_t)W + (size_t)x) * 3];
                        d[0] += (o.r - d[0]) * o.a;
                        d[1] += (o.g - d[1]) * o.a;
                        d[2] += (o.b - d[2]) * o.a;
                    }
                }
            }
        }
    }
    FILE *f = std::fopen(path, "wb");
    if (f == nullptr) return false;
    std::fprintf(f, "P6\n%d %d\n255\n", W, H);
    std::vector<unsigned char> row((size_t)W * 3);
    for (int y = 0; y < H; y++) {
        for (size_t x = 0; x < row.size(); x++)
            row[x] = (unsigned char)ImClamp(px[(size_t)y * (size_t)W * 3 + x] + 0.5f, 0.0f, 255.0f);
        std::fwrite(row.data(), 1, row.size(), f);
    }
    return std::fclose(f) == 0;
}

} // extern "C"

// gui_backend.cpp — GLFW + OpenGL3 + Dear ImGui plumbing behind a C API.
//
// This is the ONLY C++ translation unit in the app (besides the imgui core &
// backends). It keeps the C side free of C++ and of cimgui-version ABI quirks.

#include "gui_backend.h"

#include "imgui.h"
#include "backends/imgui_impl_glfw.h"
#include "backends/imgui_impl_opengl3.h"

#include <GLFW/glfw3.h>

#if defined(_WIN32)
#include <windows.h>
#include <commdlg.h>  /* GetOpenFileNameA — windows.h omits it under LEAN_AND_MEAN */
#include <dwmapi.h>   /* DwmSetWindowAttribute — title-bar tinting */
#include <shellapi.h> /* Shell_NotifyIconW (tray), ShellExecuteW (open folder) */
#define GLFW_EXPOSE_NATIVE_WIN32
#include <GLFW/glfw3native.h> /* glfwGetWin32Window */

extern "C" {
#include "gui_icons.h" /* gui_icon_chain_rgba — tray icon pixels (C linkage) */
}

/* Present since the Windows 11 SDK; spelled out so an older SDK still builds.
 * DWMWA_USE_IMMERSIVE_DARK_MODE was 19 on Windows 10 builds 18985-19040 and 20
 * from 19041 on — we only send 20, so on those few pre-19041 builds the caption
 * simply stays light instead of us poking an unrelated attribute. */
#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef DWMWA_CAPTION_COLOR
#define DWMWA_CAPTION_COLOR 35
#endif
#ifndef DWMWA_TEXT_COLOR
#define DWMWA_TEXT_COLOR 36
#endif
#else
#include <sys/wait.h> /* waitpid — guix_open_folder's shell-free launcher */
#include <unistd.h>   /* fork/execlp */
#endif

#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstddef>
#include <cstdlib>
#include <cstring>

namespace {
GLFWwindow *g_window = nullptr;
ImFont *g_font_body = nullptr;
ImFont *g_font_h1 = nullptr;
ImFont *g_font_mono = nullptr;
float g_scale = 1.0f;

void glfw_error_cb(int code, const char *desc) {
    std::fprintf(stderr, "[glfw] error %d: %s\n", code, desc);
}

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
    const char *bold = "C:\\Windows\\Fonts\\segoeuib.ttf";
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

// Push `f` at a logical size, DPI-scaled. imgui 1.92 rasterizes on demand, so
// any size is valid; a null font falls back to the current one.
void push_font_sized(ImFont *f, float px) {
    ImFont *use = f ? f : ImGui::GetFont();
    ImGui::PushFont(use, px * g_scale);
}
} // namespace

extern "C" {

bool guix_init(const char *title, int width, int height) {
    glfwSetErrorCallback(glfw_error_cb);
    if (!glfwInit()) {
        return false;
    }

    const char *glsl_version = "#version 150";
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 2);
    glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);
#if defined(__APPLE__)
    glfwWindowHint(GLFW_OPENGL_FORWARD_COMPAT, GL_TRUE);
#endif
    glfwWindowHint(GLFW_SCALE_TO_MONITOR, GLFW_TRUE);

    g_window = glfwCreateWindow(width, height, title ? title : "ProxiMight",
                                nullptr, nullptr);
    if (!g_window) {
        glfwTerminate();
        return false;
    }
    glfwMakeContextCurrent(g_window);
    glfwSwapInterval(1); // vsync

    float sx = 1.0f, sy = 1.0f;
    glfwGetWindowContentScale(g_window, &sx, &sy);
    g_scale = (sx > 0.0f) ? sx : 1.0f;

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO &io = ImGui::GetIO();
    io.IniFilename = nullptr; // don't litter an imgui.ini
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    // The design is dense: 13px UI text, 16px panel titles, 10-12px for the
    // small labels and monospace columns. These are the BASELINE sizes; any
    // other size is reachable through guix_push_font_px (imgui 1.92 sizes
    // fonts dynamically).
    float px_body = 13.0f * g_scale;
    float px_h1 = 16.0f * g_scale;
    if (!load_system_fonts(px_body, px_h1)) {
        io.Fonts->AddFontDefault();
        g_font_body = nullptr;
        g_font_h1 = nullptr;
    }

    if (!ImGui_ImplGlfw_InitForOpenGL(g_window, true)) {
        return false;
    }
    if (!ImGui_ImplOpenGL3_Init(glsl_version)) {
        return false;
    }
    return true;
}

void guix_shutdown(void) {
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    if (g_window) {
        glfwDestroyWindow(g_window);
        g_window = nullptr;
    }
    glfwTerminate();
}

bool guix_should_close(void) {
    return g_window ? glfwWindowShouldClose(g_window) : true;
}
void guix_request_close(void) {
    if (g_window) {
        glfwSetWindowShouldClose(g_window, GLFW_TRUE);
    }
}
void guix_set_window_title(const char *title) {
    if (g_window && title) {
        glfwSetWindowTitle(g_window, title);
    }
}

void guix_poll_events(void) { glfwPollEvents(); }

/* ---- window state ------------------------------------------------------- */

bool guix_window_visible(void) {
    return g_window && glfwGetWindowAttrib(g_window, GLFW_VISIBLE) == GLFW_TRUE;
}
bool guix_window_minimized(void) {
    return g_window && glfwGetWindowAttrib(g_window, GLFW_ICONIFIED) == GLFW_TRUE;
}
void guix_window_hide(void) {
    if (g_window) {
        glfwHideWindow(g_window);
    }
}
void guix_window_show(void) {
    if (g_window) {
        glfwShowWindow(g_window);
        glfwRestoreWindow(g_window);
        glfwFocusWindow(g_window);
    }
}

void guix_window_get_geometry(int *x, int *y, int *w, int *h, bool *maximized) {
    int px = 0, py = 0, pw = 0, ph = 0;
    bool maxed = false;
    if (g_window) {
        glfwGetWindowPos(g_window, &px, &py);
        glfwGetWindowSize(g_window, &pw, &ph);
        maxed = glfwGetWindowAttrib(g_window, GLFW_MAXIMIZED) == GLFW_TRUE;
    }
    if (x) *x = px;
    if (y) *y = py;
    if (w) *w = pw;
    if (h) *h = ph;
    if (maximized) *maximized = maxed;
}

void guix_window_apply_geometry(int x, int y, int w, int h, bool has_pos,
                                bool maximized) {
    if (g_window == nullptr) {
        return;
    }
    if (w > 0 && h > 0) {
        glfwSetWindowSize(g_window, w, h);
    }
    if (has_pos) {
        // Only restore a position that still lands somewhere grabbable: the
        // title-bar region must intersect a connected monitor's work area, or
        // a window last seen on an unplugged display comes back unreachable.
        int count = 0;
        GLFWmonitor **mons = glfwGetMonitors(&count);
        bool on_screen = false;
        for (int i = 0; i < count && !on_screen; i++) {
            int mx = 0, my = 0, mw = 0, mh = 0;
            glfwGetMonitorWorkarea(mons[i], &mx, &my, &mw, &mh);
            const int margin = 50;
            if (x + margin < mx + mw && x + w - margin > mx && y >= my - 8 &&
                y + margin < my + mh) {
                on_screen = true;
            }
        }
        if (on_screen) {
            glfwSetWindowPos(g_window, x, y);
        }
    }
    if (maximized) {
        glfwMaximizeWindow(g_window);
    }
}

/* ---- system tray --------------------------------------------------------- */

#if defined(_WIN32)
namespace {
constexpr UINT kTrayMsg = WM_APP + 41;
constexpr UINT kTrayId = 1;
constexpr UINT kCmdShow = 1, kCmdToggle = 2, kCmdQuit = 3;

WNDPROC g_prev_wndproc = nullptr;
UINT g_taskbar_created_msg = 0;
HICON g_tray_hicon = nullptr;
bool g_tray_active = false;
bool g_tray_running = false;

// WndProc and poller run on the same thread (glfwPollEvents dispatches), so a
// plain ring needs no lock.
int g_tray_queue[16];
int g_tray_queue_n = 0;

void tray_push(int ev) {
    if (g_tray_queue_n < (int)(sizeof(g_tray_queue) / sizeof(g_tray_queue[0]))) {
        g_tray_queue[g_tray_queue_n++] = ev;
    }
}

void tray_fill_nid(NOTIFYICONDATAW *nid, HWND hwnd) {
    std::memset(nid, 0, sizeof(*nid));
    nid->cbSize = sizeof(*nid);
    nid->hWnd = hwnd;
    nid->uID = kTrayId;
    nid->uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid->uCallbackMessage = kTrayMsg;
    nid->hIcon = g_tray_hicon;
    wcsncpy_s(nid->szTip, g_tray_running ? L"ProxiMight — proxifying"
                                         : L"ProxiMight — idle",
              _TRUNCATE);
}

HICON tray_make_icon(void) {
    const int size = GetSystemMetrics(SM_CXSMICON) >= 24 ? 32 : 16;
    unsigned char rgba[32 * 32 * 4];
    gui_icon_chain_rgba(size, rgba);
    // CreateIconIndirect wants BGRA rows.
    unsigned char bgra[32 * 32 * 4];
    for (int i = 0; i < size * size; i++) {
        bgra[i * 4 + 0] = rgba[i * 4 + 2];
        bgra[i * 4 + 1] = rgba[i * 4 + 1];
        bgra[i * 4 + 2] = rgba[i * 4 + 0];
        bgra[i * 4 + 3] = rgba[i * 4 + 3];
    }
    HBITMAP color = CreateBitmap(size, size, 1, 32, bgra);
    // CreateBitmap with NULL bits leaves the contents UNDEFINED. For an
    // ICONINFO AND-mask that means random transparency; supply zeros (mask 0 ==
    // "use the colour pixel", which is what the 32-bpp alpha channel is for).
    // Rows are DWORD-aligned: 1bpp -> (size + 31) / 32 DWORDs per row.
    unsigned char mask_bits[32 * 4] = {0};
    HBITMAP mask = CreateBitmap(size, size, 1, 1, mask_bits);
    HICON icon = nullptr;
    if (color && mask) {
        ICONINFO ii;
        std::memset(&ii, 0, sizeof(ii));
        ii.fIcon = TRUE;
        ii.hbmColor = color;
        ii.hbmMask = mask;
        icon = CreateIconIndirect(&ii);
    }
    if (color) DeleteObject(color);
    if (mask) DeleteObject(mask);
    return icon;
}

LRESULT CALLBACK tray_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == kTrayMsg && g_tray_active) {
        switch (LOWORD(lp)) {
        case WM_LBUTTONUP:
        case WM_LBUTTONDBLCLK:
            tray_push(GUIX_TRAY_SHOW);
            break;
        case WM_RBUTTONUP:
        case WM_CONTEXTMENU: {
            HMENU menu = CreatePopupMenu();
            if (menu == nullptr) {
                break;
            }
            AppendMenuW(menu, MF_STRING, kCmdShow, L"Show ProxiMight");
            AppendMenuW(menu, MF_STRING, kCmdToggle,
                        g_tray_running ? L"Stop proxifying" : L"Start proxifying");
            AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
            AppendMenuW(menu, MF_STRING, kCmdQuit, L"Quit");
            POINT pt;
            GetCursorPos(&pt);
            // Required, or the menu never dismisses on an outside click.
            SetForegroundWindow(hwnd);
            UINT cmd = (UINT)TrackPopupMenu(
                menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y,
                0, hwnd, nullptr);
            DestroyMenu(menu);
            if (cmd == kCmdShow) tray_push(GUIX_TRAY_SHOW);
            else if (cmd == kCmdToggle) tray_push(GUIX_TRAY_TOGGLE_ENGINE);
            else if (cmd == kCmdQuit) tray_push(GUIX_TRAY_QUIT);
            break;
        }
        default:
            break;
        }
        return 0;
    }
    // Explorer restarted: every tray icon vanished, re-add ours. If the re-add
    // FAILS the icon is gone for good, so clear g_tray_active — otherwise
    // minimize-to-tray would keep hiding the window with nothing left to
    // restore it from.
    if (g_taskbar_created_msg != 0 && msg == g_taskbar_created_msg &&
        g_tray_active) {
        NOTIFYICONDATAW nid;
        tray_fill_nid(&nid, hwnd);
        if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
            g_tray_active = false;
        }
    }
    return CallWindowProcW(g_prev_wndproc, hwnd, msg, wp, lp);
}
} // namespace

bool guix_tray_init(void) {
    if (g_window == nullptr || g_tray_active) {
        return g_tray_active;
    }
    HWND hwnd = glfwGetWin32Window(g_window);
    if (hwnd == nullptr) {
        return false;
    }
    g_tray_hicon = tray_make_icon();
    g_taskbar_created_msg = RegisterWindowMessageW(L"TaskbarCreated");
    // Explorer broadcasts TaskbarCreated from a MEDIUM-integrity process. When
    // ProxiMight runs elevated — the normal case, since the WinDivert backend
    // needs Administrator — UIPI silently drops that broadcast, so the re-add
    // handler below would never fire and the icon would stay gone after an
    // Explorer restart. Let this one message through.
    if (g_taskbar_created_msg != 0) {
        ChangeWindowMessageFilterEx(hwnd, g_taskbar_created_msg, MSGFLT_ALLOW,
                                    nullptr);
    }
    g_prev_wndproc = (WNDPROC)SetWindowLongPtrW(hwnd, GWLP_WNDPROC,
                                                (LONG_PTR)tray_wndproc);
    g_tray_active = true;
    NOTIFYICONDATAW nid;
    tray_fill_nid(&nid, hwnd);
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
        // Roll the subclass back — a half-installed tray helps nobody.
        SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)g_prev_wndproc);
        g_prev_wndproc = nullptr;
        g_tray_active = false;
        if (g_tray_hicon) {
            DestroyIcon(g_tray_hicon);
            g_tray_hicon = nullptr;
        }
        return false;
    }
    return true;
}

bool guix_tray_available(void) { return g_tray_active; }

void guix_tray_set_state(bool engine_running) {
    if (g_tray_running == engine_running) {
        return;
    }
    g_tray_running = engine_running;
    if (!g_tray_active || g_window == nullptr) {
        return;
    }
    HWND hwnd = glfwGetWin32Window(g_window);
    NOTIFYICONDATAW nid;
    tray_fill_nid(&nid, hwnd);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

int guix_tray_poll(void) {
    if (g_tray_queue_n == 0) {
        return GUIX_TRAY_NONE;
    }
    int ev = g_tray_queue[0];
    g_tray_queue_n--;
    std::memmove(g_tray_queue, g_tray_queue + 1,
                 (size_t)g_tray_queue_n * sizeof(g_tray_queue[0]));
    return ev;
}

void guix_tray_shutdown(void) {
    if (!g_tray_active) {
        return;
    }
    HWND hwnd = g_window ? glfwGetWin32Window(g_window) : nullptr;
    if (hwnd != nullptr) {
        NOTIFYICONDATAW nid;
        tray_fill_nid(&nid, hwnd);
        Shell_NotifyIconW(NIM_DELETE, &nid);
        if (g_prev_wndproc != nullptr) {
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)g_prev_wndproc);
        }
    }
    g_prev_wndproc = nullptr;
    g_tray_active = false;
    if (g_tray_hicon) {
        DestroyIcon(g_tray_hicon);
        g_tray_hicon = nullptr;
    }
}

void guix_open_folder(const char *dir) {
    if (dir == nullptr || dir[0] == '\0') {
        return;
    }
    wchar_t wdir[1024];
    if (MultiByteToWideChar(CP_UTF8, 0, dir, -1, wdir, 1024) > 0) {
        ShellExecuteW(nullptr, L"open", wdir, nullptr, nullptr, SW_SHOWNORMAL);
    }
}
#else
bool guix_tray_init(void) { return false; }
bool guix_tray_available(void) { return false; }
void guix_tray_set_state(bool engine_running) { (void)engine_running; }
int guix_tray_poll(void) { return GUIX_TRAY_NONE; }
void guix_tray_shutdown(void) {}

void guix_open_folder(const char *dir) {
    if (dir == nullptr || dir[0] == '\0') {
        return;
    }
    // No shell. system("xdg-open \"%s\"") looks quoted but sh still expands
    // $(...), backticks and $VAR inside double quotes, and an embedded '"'
    // ends the quoting — and this path contains $HOME verbatim. fork+exec
    // passes the directory as a plain argv element, injection-proof.
#if defined(__APPLE__)
    const char *tool = "open";
#else
    const char *tool = "xdg-open";
#endif
    pid_t pid = fork();
    if (pid == 0) {
        execlp(tool, tool, dir, (char *)nullptr);
        _exit(127);
    }
    if (pid > 0) {
        int status = 0;
        (void)waitpid(pid, &status, 0); // openers detach fast; reap the child
    }
}
#endif

void guix_set_window_icon(const guix_icon_image *images, int count) {
    if (g_window == nullptr || images == nullptr || count <= 0) {
        return;
    }
#if defined(__APPLE__)
    // GLFW reports GLFW_FEATURE_UNAVAILABLE here (the icon comes from the app
    // bundle), which would just spam glfw_error_cb. Skip it instead.
    (void)images;
    (void)count;
#else
    enum { MAX_IMAGES = 8 };
    GLFWimage imgs[MAX_IMAGES];
    int n = 0;
    for (int i = 0; i < count && n < MAX_IMAGES; i++) {
        if (images[i].rgba == nullptr || images[i].size <= 0) {
            continue;
        }
        imgs[n].width = images[i].size;
        imgs[n].height = images[i].size;
        // GLFW's GLFWimage::pixels is non-const but the data is only read and
        // copied before glfwSetWindowIcon returns, so dropping const is safe.
        imgs[n].pixels = const_cast<unsigned char *>(images[i].rgba);
        n++;
    }
    if (n > 0) {
        glfwSetWindowIcon(g_window, n, imgs);
    }
#endif
}

void guix_set_titlebar_theme(bool dark, unsigned caption, unsigned text,
                             unsigned border) {
#if defined(_WIN32)
    if (g_window == nullptr) {
        return;
    }
    HWND hwnd = glfwGetWin32Window(g_window);
    if (hwnd == nullptr) {
        return;
    }
    // Windows 10 1809+: flips the caption's own text and min/max/close glyphs
    // to their light-on-dark rendering.
    BOOL immersive_dark = dark ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &immersive_dark,
                          sizeof(immersive_dark));

    // Windows 11 22000+: the exact colors, so the caption blends into the app
    // body rather than merely being "a dark title bar". guix_rgba packs
    // 0xAABBGGRR and COLORREF is 0x00BBGGRR, so masking the alpha off converts
    // it. Results are ignored deliberately: on Windows 10 these three return
    // E_INVALIDARG and the immersive-dark call above is the fallback.
    COLORREF cap = (COLORREF)(caption & 0x00FFFFFFu);
    COLORREF txt = (COLORREF)(text & 0x00FFFFFFu);
    COLORREF bdr = (COLORREF)(border & 0x00FFFFFFu);
    DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &cap, sizeof(cap));
    DwmSetWindowAttribute(hwnd, DWMWA_TEXT_COLOR, &txt, sizeof(txt));
    DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &bdr, sizeof(bdr));
#else
    (void)dark;
    (void)caption;
    (void)text;
    (void)border;
#endif
}

void guix_begin_frame(void) {
    glfwPollEvents();
    ImGui_ImplOpenGL3_NewFrame();
    ImGui_ImplGlfw_NewFrame();
    ImGui::NewFrame();
}

void guix_end_frame(float r, float g, float b) {
    ImGui::Render();
    int w = 0, h = 0;
    glfwGetFramebufferSize(g_window, &w, &h);
    glViewport(0, 0, w, h);
    glClearColor(r, g, b, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    glfwSwapBuffers(g_window);
}

bool guix_open_file_dialog(const char *title, const char *filter_label,
                           const char *patterns, char *out, size_t cap) {
    if (out == nullptr || cap == 0) {
        return false;
    }
    out[0] = '\0';
#if defined(_WIN32)
    // Win32 filters are a double-NUL-terminated list of NUL-separated pairs.
    char filter[256];
    size_t n = 0;
    auto put = [&](const char *s) {
        while (*s && n + 2 < sizeof(filter)) {
            filter[n++] = *s++;
        }
        filter[n++] = '\0';
    };
    put(filter_label ? filter_label : "Supported files");
    put(patterns ? patterns : "*.*");
    put("All files");
    put("*.*");
    filter[n++] = '\0';

    char path[1024];
    path[0] = '\0';
    OPENFILENAMEA ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = nullptr; /* no native-handle dependency needed */
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = path;
    ofn.nMaxFile = (DWORD)sizeof(path);
    ofn.lpstrTitle = title;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameA(&ofn)) {
        std::snprintf(out, cap, "%s", path);
        return true;
    }
    return false;
#else
    (void)title;
    (void)filter_label;
    (void)patterns;
    return false;
#endif
}

float guix_dpi_scale(void) { return g_scale; }
double guix_time(void) { return glfwGetTime(); }

void guix_push_heading_font(void) {
    if (g_font_h1) {
        // imgui 1.92: PushFont is 2-arg; LegacySize == the size passed to
        // AddFontFromFileTTF (pre-1.92 behavior).
        ImGui::PushFont(g_font_h1, g_font_h1->LegacySize);
    }
}
void guix_pop_font(void) {
    if (g_font_h1) {
        ImGui::PopFont();
    }
}

void guix_push_font_px(float px) { push_font_sized(g_font_body, px); }
void guix_push_bold_px(float px) { push_font_sized(g_font_h1, px); }
void guix_push_mono_px(float px) { push_font_sized(g_font_mono, px); }

void guix_calc_text_px(const char *text, float px, bool mono, float *w,
                       float *h) {
    ImFont *f = mono ? g_font_mono : g_font_body;
    if (f == nullptr) {
        f = ImGui::GetFont();
    }
    ImVec2 v = f->CalcTextSizeA(px * g_scale, FLT_MAX, 0.0f, text ? text : "");
    if (w) *w = v.x;
    if (h) *h = v.y;
}

void guix_draw_text_px(float x, float y, unsigned col, const char *text,
                       float px, bool mono) {
    ImFont *f = mono ? g_font_mono : g_font_body;
    if (f == nullptr) {
        f = ImGui::GetFont();
    }
    ImGui::GetWindowDrawList()->AddText(f, px * g_scale, ImVec2(x, y),
                                        (ImU32)col, text);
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
        dl->AddText(f, size, ImVec2(x, y), (ImU32)col, glyph);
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

// ---- drawing -------------------------------------------------------------
void guix_draw_line(float x0, float y0, float x1, float y1, unsigned col,
                    float thickness) {
    ImGui::GetWindowDrawList()->AddLine(ImVec2(x0, y0), ImVec2(x1, y1),
                                        (ImU32)col, thickness);
}
void guix_draw_rect(float x0, float y0, float x1, float y1, unsigned col,
                    float rounding, float thickness) {
    // imgui 1.92: AddRect param order is (rounding, thickness, flags).
    ImGui::GetWindowDrawList()->AddRect(ImVec2(x0, y0), ImVec2(x1, y1),
                                        (ImU32)col, rounding, thickness);
}
void guix_draw_rect_filled(float x0, float y0, float x1, float y1, unsigned col,
                           float rounding) {
    ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(x0, y0), ImVec2(x1, y1),
                                              (ImU32)col, rounding, 0);
}
void guix_draw_rect_gradient_v(float x0, float y0, float x1, float y1,
                               unsigned col_top, unsigned col_bottom) {
    ImGui::GetWindowDrawList()->AddRectFilledMultiColor(
        ImVec2(x0, y0), ImVec2(x1, y1), (ImU32)col_top, (ImU32)col_top,
        (ImU32)col_bottom, (ImU32)col_bottom);
}
void guix_draw_circle(float cx, float cy, float r, unsigned col, float thickness,
                      int segments) {
    ImGui::GetWindowDrawList()->AddCircle(ImVec2(cx, cy), r, (ImU32)col,
                                          segments, thickness);
}
void guix_draw_circle_filled(float cx, float cy, float r, unsigned col,
                             int segments) {
    ImGui::GetWindowDrawList()->AddCircleFilled(ImVec2(cx, cy), r, (ImU32)col,
                                                segments);
}
void guix_draw_triangle_filled(float x0, float y0, float x1, float y1, float x2,
                               float y2, unsigned col) {
    ImGui::GetWindowDrawList()->AddTriangleFilled(
        ImVec2(x0, y0), ImVec2(x1, y1), ImVec2(x2, y2), (ImU32)col);
}
void guix_draw_triangle(float x0, float y0, float x1, float y1, float x2,
                        float y2, unsigned col, float thickness) {
    ImGui::GetWindowDrawList()->AddTriangle(ImVec2(x0, y0), ImVec2(x1, y1),
                                            ImVec2(x2, y2), (ImU32)col, thickness);
}
void guix_draw_ngon_filled(float cx, float cy, float r, unsigned col, int sides) {
    ImGui::GetWindowDrawList()->AddNgonFilled(ImVec2(cx, cy), r, (ImU32)col,
                                              sides);
}
void guix_draw_text(float x, float y, unsigned col, const char *text) {
    ImGui::GetWindowDrawList()->AddText(ImVec2(x, y), (ImU32)col, text);
}
void guix_draw_text_sized(float x, float y, unsigned col, const char *text,
                          float px) {
    ImFont *font = g_font_h1 ? g_font_h1 : ImGui::GetFont();
    ImGui::GetWindowDrawList()->AddText(font, px, ImVec2(x, y), (ImU32)col, text);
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
                                  (ImU32)col_fill);
            }
            dl->AddLine(ImVec2(px, py), ImVec2(cx, cy), (ImU32)col_line, 1.5f);
        }
        px = cx;
        py = cy;
    }
    dl->AddCircleFilled(ImVec2(px, py), 2.0f, (ImU32)col_line, 8);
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
               rx, (ImU32)col_b, th);
    // Front link.
    ring_rrect(dl, ox + 12.4f * u, oy + 9.4f * u, ox + 29.4f * u,
               oy + 22.6f * u, rx, (ImU32)col_a, th);
    // The bar through the overlap that reads as the joint.
    dl->AddLine(ImVec2(ox + 16.0f * u, oy + 12.4f * u),
                ImVec2(ox + 16.0f * u, oy + 19.6f * u), (ImU32)col_a, th);
}

} // extern "C"

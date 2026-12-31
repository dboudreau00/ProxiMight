// gui_backend.cpp: the window, the render loop and the operating system behind
// the guix_ C API (GLFW + OpenGL3 + Win32). Drawing lives in gui_draw.cpp, which
// needs neither a window nor GL.

#include "gui_backend.h"
#include "gui_draw.h"

#include "imgui.h"
#include "backends/imgui_impl_glfw.h"
#include "backends/imgui_impl_opengl3.h"

#include <GLFW/glfw3.h>

#if defined(_WIN32)
#include <windows.h>
#include <commdlg.h>  /* GetOpenFileName: windows.h omits it under LEAN_AND_MEAN */
#include <dwmapi.h>   /* DwmSetWindowAttribute — title-bar tinting */
#include <shellapi.h> /* Shell_NotifyIconW (tray), ShellExecuteW */
#include <shlobj.h>   /* IShellLinkW: dropped shortcuts */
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
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <cfloat>
#include <cmath>
#include <cstdio>
#include <cstddef>
#include <cstdlib>
#include <cstring>

namespace {
GLFWwindow *g_window = nullptr;
bool g_scale_fixed = false; // --scale wins over the monitor

// The smallest window every panel is laid out for, in logical px.
constexpr int kMinW = 720, kMinH = 500;

void glfw_error_cb(int code, const char *desc) {
    std::fprintf(stderr, "[glfw] error %d: %s\n", code, desc);
}

// The work area of the monitor the window is (mostly) on.
bool window_workarea(int *x, int *y, int *w, int *h) {
    int wx = 0, wy = 0, ww = 0, wh = 0;
    glfwGetWindowPos(g_window, &wx, &wy);
    glfwGetWindowSize(g_window, &ww, &wh);
    int count = 0;
    GLFWmonitor **mons = glfwGetMonitors(&count);
    long best = -1;
    for (int i = 0; i < count; i++) {
        int mx = 0, my = 0, mw = 0, mh = 0;
        glfwGetMonitorWorkarea(mons[i], &mx, &my, &mw, &mh);
        int ox = (wx + ww < mx + mw ? wx + ww : mx + mw) - (wx > mx ? wx : mx);
        int oy = (wy + wh < my + mh ? wy + wh : my + mh) - (wy > my ? wy : my);
        long area = ox > 0 && oy > 0 ? (long)ox * oy : 0;
        if (area > best) {
            best = area;
            *x = mx; *y = my; *w = mw; *h = mh;
        }
    }
    return best >= 0;
}

// Keep the window at least kMinW x kMinH logical px, but never force it larger
// than the screen it is on (200 percent scale on a small laptop panel).
void apply_min_size() {
    const float s = guix_dpi_scale();
    int minw = (int)(kMinW * s), minh = (int)(kMinH * s);
    int x = 0, y = 0, w = 0, h = 0;
    if (window_workarea(&x, &y, &w, &h)) {
        if (minw > w) minw = w;
        if (minh > h - 40) minh = h - 40;
    }
    glfwSetWindowSizeLimits(g_window, minw, minh, GLFW_DONT_CARE, GLFW_DONT_CARE);
}

void on_content_scale(GLFWwindow *, float xs, float) {
    if (!g_scale_fixed && xs > 0.0f) {
        gui_draw_set_scale(xs);
        apply_min_size();
    }
}
} // namespace

extern "C" {

#if defined(_WIN32)
namespace {
WNDPROC g_prev_wndproc = nullptr;
LRESULT CALLBACK app_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);
} // namespace
#endif

bool guix_init(const char *title, int width, int height, float scale) {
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
    g_scale_fixed = scale > 0.0f;
    if (g_scale_fixed) {
        sx = scale;
    }

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO &io = ImGui::GetIO();
    io.IniFilename = nullptr; // don't litter an imgui.ini
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    gui_draw_init(sx);
    apply_min_size();
    glfwSetWindowContentScaleCallback(g_window, on_content_scale);

    if (!ImGui_ImplGlfw_InitForOpenGL(g_window, true)) {
        return false;
    }
    if (!ImGui_ImplOpenGL3_Init(glsl_version)) {
        return false;
    }
#if defined(_WIN32)
    // Ours goes on top of GLFW's and imgui's: shutdown notice, tray icon, and
    // the timer that keeps frames coming while Windows runs its own loop.
    g_prev_wndproc = (WNDPROC)SetWindowLongPtrW(
        glfwGetWin32Window(g_window), GWLP_WNDPROC, (LONG_PTR)app_wndproc);
#endif
    return true;
}

void guix_shutdown(void) {
#if defined(_WIN32)
    if (g_window && g_prev_wndproc) {
        SetWindowLongPtrW(glfwGetWin32Window(g_window), GWLP_WNDPROC,
                          (LONG_PTR)g_prev_wndproc);
        g_prev_wndproc = nullptr;
    }
#endif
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
void guix_cancel_close(void) {
    if (g_window) {
        glfwSetWindowShouldClose(g_window, GLFW_FALSE);
    }
}
void guix_set_window_title(const char *title) {
    if (g_window && title) {
        glfwSetWindowTitle(g_window, title);
    }
}

void guix_poll_events(void) { glfwPollEvents(); }
bool guix_wait_events(int timeout_ms) {
    const double t0 = glfwGetTime(), limit = timeout_ms / 1000.0;
    glfwWaitEventsTimeout(limit);
    // Windows timers are coarse: an early return by a hair is a timeout.
    return glfwGetTime() - t0 < limit * 0.8;
}
void guix_set_vsync(bool on) {
    static int now = 1;
    if (now != (int)on) {
        now = on;
        glfwSwapInterval(now);
    }
}

static guix_drop_fn drop_handler = nullptr;
static void *drop_user = nullptr;
static void on_drop(GLFWwindow *, int count, const char **paths) {
    if (drop_handler) drop_handler(drop_user, count, paths);
}

void guix_set_drop_handler(guix_drop_fn handler, void *user) {
    drop_handler = handler;
    drop_user = user;
    glfwSetDropCallback(g_window, handler ? on_drop : nullptr);
}

/* ---- window state ------------------------------------------------------- */

bool guix_window_visible(void) {
    return g_window && glfwGetWindowAttrib(g_window, GLFW_VISIBLE) == GLFW_TRUE;
}
bool guix_window_minimized(void) {
    return g_window && glfwGetWindowAttrib(g_window, GLFW_ICONIFIED) == GLFW_TRUE;
}
void guix_window_set_size(int w, int h) {
    if (g_window && w > 0 && h > 0) {
        glfwSetWindowSize(g_window, w, h);
    }
}
void guix_window_hide(void) {
    if (g_window) {
        glfwHideWindow(g_window);
    }
}
void guix_window_show(void) {
    if (!g_window) return;
    glfwShowWindow(g_window);
    // Restoring a window that is not minimized would shrink a maximized one.
    if (glfwGetWindowAttrib(g_window, GLFW_ICONIFIED)) glfwRestoreWindow(g_window);
    glfwFocusWindow(g_window);
#if defined(_WIN32)
    // Only the program in use may hand over the focus, and during a drop that is
    // Explorer. Coming to the top without the focus is always allowed, through a
    // moment as a topmost window. The taskbar button flashes until somebody looks.
    HWND hwnd = glfwGetWin32Window(g_window);
    if (GetForegroundWindow() != hwnd) {
        const UINT flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
        SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, flags);
        SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, flags);
        FLASHWINFO flash = {sizeof(flash), hwnd, FLASHW_TRAY | FLASHW_TIMERNOFG, 0, 0};
        FlashWindowEx(&flash);
    }
#else
    if (!glfwGetWindowAttrib(g_window, GLFW_FOCUSED)) glfwRequestWindowAttention(g_window);
#endif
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
    // A first run keeps the size GLFW picked for this monitor's scale.
    if (has_pos && w > 0 && h > 0) {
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
    int ax = 0, ay = 0, aw = 0, ah = 0, cw = 0, ch = 0;
    glfwGetWindowSize(g_window, &cw, &ch);
    if (window_workarea(&ax, &ay, &aw, &ah) && (cw > aw || ch > ah - 40)) {
        glfwSetWindowSize(g_window, cw > aw ? aw : cw, ch > ah - 40 ? ah - 40 : ch);
        glfwSetWindowPos(g_window, ax, ay + 40);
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
constexpr UINT kCmdShow = 1, kCmdToggle = 2, kCmdQuit = 3, kCmdAgain = 4;

constexpr UINT_PTR kTickTimer = 41;

UINT g_taskbar_created_msg = 0;
UINT g_show_msg = 0;
WPARAM g_show_tag = 0;
void (*g_end_fn)(void *) = nullptr;
void *g_end_user = nullptr;
void (*g_tick_fn)(void *) = nullptr;
void *g_tick_user = nullptr;
bool g_ticking = false;
HICON g_tray_hicon = nullptr;
HICON g_tray_alert = nullptr; // the same with a red dot
bool g_tray_active = false;
int g_tray_state = GUIX_ENGINE_STOPPED;
wchar_t g_tray_tip[96] = L"ProxiMight";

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
    nid->hIcon = g_tray_state == GUIX_ENGINE_LOST && g_tray_alert ? g_tray_alert : g_tray_hicon;
    wcsncpy_s(nid->szTip, g_tray_tip, _TRUNCATE);
}

// With `alert`, a red dot in the corner: the only thing a hidden window can show.
HICON tray_make_icon(bool alert) {
    const int size = GetSystemMetrics(SM_CXSMICON) >= 24 ? 32 : 16;
    unsigned char rgba[32 * 32 * 4];
    gui_icon_chain_rgba(size, rgba);
    if (alert) {
        const float r = size * 0.27f, cx = size - r - 0.5f, cy = size - r - 0.5f;
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                const float dx = x + 0.5f - cx, dy = y + 0.5f - cy;
                if (dx * dx + dy * dy > r * r) continue;
                unsigned char *px = rgba + (y * size + x) * 4;
                px[0] = 0xE5; px[1] = 0x35; px[2] = 0x4B; px[3] = 0xFF;
            }
        }
    }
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

void tray_free_icons(void) {
    if (g_tray_hicon) DestroyIcon(g_tray_hicon);
    if (g_tray_alert) DestroyIcon(g_tray_alert);
    g_tray_hicon = g_tray_alert = nullptr;
}

LRESULT CALLBACK app_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    // Dragging the title bar, resizing and native dialogs all run a message loop
    // inside Windows. A timer keeps the engine pumped and the window painted.
    if (msg == WM_ENTERSIZEMOVE) {
        SetTimer(hwnd, kTickTimer, 16, nullptr);
    } else if (msg == WM_EXITSIZEMOVE) {
        KillTimer(hwnd, kTickTimer);
    } else if (msg == WM_TIMER && wp == kTickTimer) {
        if (g_tick_fn && !g_ticking) {
            g_ticking = true;
            g_tick_fn(g_tick_user);
            g_ticking = false;
        }
        return 0;
    } else if (msg == WM_ENDSESSION && wp) {
        // Windows is going down and may end the process as soon as this returns.
        if (g_end_fn) g_end_fn(g_end_user);
        return 0;
    } else if (g_show_msg != 0 && msg == g_show_msg) {
        if (wp == g_show_tag) tray_push(GUIX_TRAY_SHOW);
        return 0;
    }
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
            if (g_tray_state == GUIX_ENGINE_LOST) {
                AppendMenuW(menu, MF_STRING, kCmdAgain, L"Start interception again");
            }
            AppendMenuW(menu, MF_STRING, kCmdToggle,
                        g_tray_state == GUIX_ENGINE_STOPPED ? L"Start engine"
                                                            : L"Stop engine");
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
            else if (cmd == kCmdAgain) tray_push(GUIX_TRAY_START_AGAIN);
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
    g_tray_hicon = tray_make_icon(false);
    g_tray_alert = tray_make_icon(true);
    g_taskbar_created_msg = RegisterWindowMessageW(L"TaskbarCreated");
    // Explorer broadcasts TaskbarCreated from a MEDIUM-integrity process. When
    // ProxiMight runs elevated (the normal case, since real traffic needs
    // Administrator) UIPI silently drops that broadcast, so the re-add
    // handler below would never fire and the icon would stay gone after an
    // Explorer restart. Let this one message through.
    if (g_taskbar_created_msg != 0) {
        ChangeWindowMessageFilterEx(hwnd, g_taskbar_created_msg, MSGFLT_ALLOW,
                                    nullptr);
    }
    g_tray_active = true;
    NOTIFYICONDATAW nid;
    tray_fill_nid(&nid, hwnd);
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
        g_tray_active = false;
        tray_free_icons();
        return false;
    }
    return true;
}

bool guix_tray_available(void) { return g_tray_active; }

void guix_tray_set_state(int state, const char *tip) {
    wchar_t wtip[96] = L"ProxiMight";
    MultiByteToWideChar(CP_UTF8, 0, tip ? tip : "ProxiMight", -1, wtip, 96);
    wtip[95] = L'\0';
    if (g_tray_state == state && wcscmp(wtip, g_tray_tip) == 0) {
        return;
    }
    g_tray_state = state;
    wcscpy_s(g_tray_tip, wtip);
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
    }
    g_tray_active = false;
    tray_free_icons();
}

void guix_open_folder(const char *dir) {
    wchar_t wdir[1024];
    if (dir && dir[0] && MultiByteToWideChar(CP_UTF8, 0, dir, -1, wdir, 1024) > 0) {
        ShellExecuteW(nullptr, L"open", wdir, nullptr, nullptr, SW_SHOWNORMAL);
    }
}

void guix_open_url(const char *url) {
    wchar_t wurl[512];
    if (url && MultiByteToWideChar(CP_UTF8, 0, url, -1, wurl, 512) > 0) {
        // Through Explorer, so an elevated ProxiMight does not start an
        // elevated browser.
        wchar_t explorer[MAX_PATH + 16];
        UINT n = GetWindowsDirectoryW(explorer, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            wcscat_s(explorer, L"\\explorer.exe");
            ShellExecuteW(nullptr, L"open", explorer, wurl, nullptr, SW_SHOWNORMAL);
        }
    }
}

bool guix_program_dir(char *out, size_t cap) {
    wchar_t path[1024];
    DWORD n = GetModuleFileNameW(nullptr, path, 1024);
    wchar_t *slash = n > 0 && n < 1024 ? wcsrchr(path, L'\\') : nullptr;
    if (!slash) return false;
    *slash = L'\0';
    return WideCharToMultiByte(CP_UTF8, 0, path, -1, out, (int)cap, nullptr, nullptr) > 0;
}

int guix_restart_elevated(const char *args_utf8) {
    wchar_t exe[1024], args[2048];
    DWORD n = GetModuleFileNameW(nullptr, exe, 1024);
    if (n == 0 || n >= 1024 || args_utf8 == nullptr ||
        MultiByteToWideChar(CP_UTF8, 0, args_utf8, -1, args, 2048) <= 0) {
        return GUIX_ELEVATE_FAILED;
    }
    wchar_t cwd[1024];
    n = GetCurrentDirectoryW(1024, cwd);
    HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    SHELLEXECUTEINFOW si = {};
    si.cbSize = sizeof(si);
    si.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    si.hwnd = g_window ? glfwGetWin32Window(g_window) : nullptr;
    si.lpVerb = L"runas";
    si.lpFile = exe;
    si.lpParameters = args;
    si.lpDirectory = n > 0 && n < 1024 ? cwd : nullptr;
    si.nShow = SW_SHOWNORMAL;
    int result = GUIX_ELEVATE_STARTED;
    if (!ShellExecuteExW(&si)) {
        result = GetLastError() == ERROR_CANCELLED ? GUIX_ELEVATE_DECLINED
                                                   : GUIX_ELEVATE_FAILED;
    }
    if (SUCCEEDED(co)) CoUninitialize();
    return result;
}

bool guix_remove_file(const char *path) {
    wchar_t w[1024];
    return path && MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024) > 0 && DeleteFileW(w);
}

int guix_path_kind(const char *path) {
    wchar_t w[1024];
    if (!path || MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024) <= 0) {
        return GUIX_PATH_MISSING;
    }
    DWORD a = GetFileAttributesW(w);
    if (a == INVALID_FILE_ATTRIBUTES) return GUIX_PATH_MISSING;
    return a & FILE_ATTRIBUTE_DIRECTORY ? GUIX_PATH_FOLDER : GUIX_PATH_FILE;
}

bool guix_resolve_shortcut(const char *lnk, char *out, size_t cap) {
    wchar_t w[1024], target[1024] = {};
    if (!lnk || MultiByteToWideChar(CP_UTF8, 0, lnk, -1, w, 1024) <= 0) {
        return false;
    }
    bool ok = false;
    HRESULT co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    IShellLinkW *link = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IShellLinkW, (void **)&link))) {
        IPersistFile *file = nullptr;
        if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, (void **)&file))) {
            // Read the stored target only. Resolve() could search the disk or
            // the network for a moved file.
            ok = SUCCEEDED(file->Load(w, STGM_READ)) &&
                 link->GetPath(target, 1024, nullptr, 0) == S_OK && target[0] &&
                 WideCharToMultiByte(CP_UTF8, 0, target, -1, out, (int)cap,
                                     nullptr, nullptr) > 0;
            file->Release();
        }
        link->Release();
    }
    if (SUCCEEDED(co)) CoUninitialize();
    return ok;
}

void guix_set_session_end_handler(void (*fn)(void *), void *user) {
    g_end_fn = fn;
    g_end_user = user;
}

void guix_set_tick_handler(void (*fn)(void *), void *user) {
    g_tick_fn = fn;
    g_tick_user = user;
}

void guix_listen_for_show(unsigned tag) {
    g_show_msg = RegisterWindowMessageW(L"ProxiMight.Show");
    g_show_tag = tag;
    if (g_window && g_show_msg) {
        // The second copy is usually not elevated; this one may be.
        ChangeWindowMessageFilterEx(glfwGetWin32Window(g_window), g_show_msg,
                                    MSGFLT_ALLOW, nullptr);
    }
}

void guix_ask_other_to_show(unsigned tag) {
    AllowSetForegroundWindow(ASFW_ANY);
    PostMessageW(HWND_BROADCAST, RegisterWindowMessageW(L"ProxiMight.Show"), tag, 0);
}

namespace {
// Keeps frames coming for as long as a native dialog owns the message loop.
struct DialogTicker {
    HWND hwnd = glfwGetWin32Window(g_window);
    DialogTicker() { SetTimer(hwnd, kTickTimer, 33, nullptr); }
    ~DialogTicker() { KillTimer(hwnd, kTickTimer); }
};
} // namespace
#else
bool guix_tray_init(void) { return false; }
bool guix_tray_available(void) { return false; }
void guix_tray_set_state(int state, const char *tip) {
    (void)state;
    (void)tip;
}
int guix_tray_poll(void) { return GUIX_TRAY_NONE; }
void guix_tray_shutdown(void) {}

// No shell. system("xdg-open \"%s\"") looks quoted but sh still expands $(...),
// backticks and $VAR inside double quotes, and the path contains $HOME.
static void open_with_desktop(const char *what) {
    if (what == nullptr || what[0] == '\0') {
        return;
    }
#if defined(__APPLE__)
    const char *tool = "open";
#else
    const char *tool = "xdg-open";
#endif
    pid_t pid = fork();
    if (pid == 0) {
        execlp(tool, tool, what, (char *)nullptr);
        _exit(127);
    }
    if (pid > 0) {
        int status = 0;
        (void)waitpid(pid, &status, 0); // openers detach fast; reap the child
    }
}
void guix_open_folder(const char *dir) { open_with_desktop(dir); }
void guix_open_url(const char *url) { open_with_desktop(url); }
bool guix_program_dir(char *out, size_t cap) { (void)out; (void)cap; return false; }
int guix_restart_elevated(const char *) { return GUIX_ELEVATE_FAILED; }
bool guix_remove_file(const char *path) { return path != nullptr && std::remove(path) == 0; }
int guix_path_kind(const char *path) {
    struct stat st;
    if (path == nullptr || stat(path, &st) != 0) return GUIX_PATH_MISSING;
    return S_ISDIR(st.st_mode) ? GUIX_PATH_FOLDER : GUIX_PATH_FILE;
}
bool guix_resolve_shortcut(const char *lnk, char *out, size_t cap) {
    (void)lnk; (void)out; (void)cap;
    return false;
}
void guix_set_session_end_handler(void (*fn)(void *), void *user) { (void)fn; (void)user; }
void guix_set_tick_handler(void (*fn)(void *), void *user) { (void)fn; (void)user; }
void guix_listen_for_show(unsigned tag) { (void)tag; }
void guix_ask_other_to_show(unsigned tag) { (void)tag; }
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
    gui_draw_before_frame();
    ImGui_ImplOpenGL3_NewFrame();
    ImGui_ImplGlfw_NewFrame();
    ImGui::NewFrame();
}

static char g_picture[1024];

void guix_save_picture(const char *path) {
    std::snprintf(g_picture, sizeof(g_picture), "%s", path ? path : "");
}

// Read back from OpenGL and not from the screen: it works behind other windows
// and with the monitor asleep.
static void write_picture(int w, int h) {
#if defined(_WIN32)
    wchar_t wide[1024];
    std::FILE *f = MultiByteToWideChar(CP_UTF8, 0, g_picture, -1, wide, 1024) > 0
                       ? _wfopen(wide, L"wb") : nullptr;
#else
    std::FILE *f = std::fopen(g_picture, "wb");
#endif
    const size_t row = ((size_t)w * 3 + 3) & ~(size_t)3; // BMP rows are 4-aligned
    unsigned char *px = f ? (unsigned char *)std::malloc(row * (size_t)h) : nullptr;
    if (px != nullptr) {
        glPixelStorei(GL_PACK_ALIGNMENT, 4);
        glReadPixels(0, 0, w, h, GL_RGB, GL_UNSIGNED_BYTE, px); // bottom-up, like BMP
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                unsigned char *p = px + (size_t)y * row + (size_t)x * 3;
                const unsigned char red = p[0];
                p[0] = p[2];
                p[2] = red;
            }
        }
        unsigned char head[54] = {'B', 'M'};
        auto put = [&head](int at, size_t v) {
            for (int i = 0; i < 4; i++) head[at + i] = (unsigned char)(v >> (8 * i));
        };
        put(2, sizeof(head) + row * (size_t)h);
        put(10, sizeof(head));
        put(14, 40);
        put(18, (size_t)w);
        put(22, (size_t)h);
        head[26] = 1;
        head[28] = 24;
        std::fwrite(head, 1, sizeof(head), f);
        std::fwrite(px, 1, row * (size_t)h, f);
        std::free(px);
    }
    if (f) std::fclose(f);
    g_picture[0] = '\0';
}

void guix_end_frame(float r, float g, float b) {
    ImGui::Render();
    int w = 0, h = 0;
    glfwGetFramebufferSize(g_window, &w, &h);
    glViewport(0, 0, w, h);
    glClearColor(r, g, b, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    if (g_picture[0]) write_picture(w, h);
    glfwSwapBuffers(g_window);
}

bool guix_choose_app(char *out, size_t cap) {
#if defined(_WIN32)
    wchar_t path[4096] = {};
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = glfwGetWin32Window(g_window);
    ofn.lpstrFilter = L"Applications (*.exe)\0*.exe\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = (DWORD)(sizeof(path) / sizeof(path[0]));
    ofn.lpstrTitle = L"Choose an application";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    DialogTicker tick;
    if (GetOpenFileNameW(&ofn)) {
        return WideCharToMultiByte(CP_UTF8, 0, path, -1, out, (int)cap, nullptr,
                                   nullptr) > 0;
    }
#else
    (void)out;
    (void)cap;
#endif
    return false;
}

bool guix_open_file_dialog(const char *title, const char *filter_label,
                           const char *patterns, char *out, size_t cap) {
    if (out == nullptr || cap == 0) {
        return false;
    }
    out[0] = '\0';
#if defined(_WIN32)
    // Win32 filters are a double-NUL-terminated list of NUL-separated pairs.
    wchar_t filter[256];
    size_t n = 0;
    auto put = [&](const char *s) {
        while (*s && n + 6 < 256) {
            filter[n++] = (wchar_t)(unsigned char)*s++; // our own ASCII strings
        }
        filter[n++] = L'\0';
    };
    put(filter_label ? filter_label : "Supported files");
    put(patterns ? patterns : "*.*");
    put("All files");
    put("*.*");
    filter[n++] = L'\0';

    wchar_t path[1024] = {};
    wchar_t wtitle[128] = {};
    MultiByteToWideChar(CP_UTF8, 0, title ? title : "", -1, wtitle, 127);
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = glfwGetWin32Window(g_window);
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = path;
    ofn.nMaxFile = 1024;
    ofn.lpstrTitle = wtitle;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    DialogTicker tick;
    if (GetOpenFileNameW(&ofn)) {
        return WideCharToMultiByte(CP_UTF8, 0, path, -1, out, (int)cap, nullptr,
                                   nullptr) > 0;
    }
    return false;
#else
    (void)title;
    (void)filter_label;
    (void)patterns;
    return false;
#endif
}

double guix_time(void) { return glfwGetTime(); }

} // extern "C"

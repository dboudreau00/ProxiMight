/*
 * gui_backend.h: C interface to the C++ side of the GUI (guix_*).
 *
 * gui_backend.cpp owns the window, the GL context, the imgui backends, the
 * render loop and everything the operating system does for us (tray, dialogs,
 * elevation). gui_draw.cpp has the fonts and the stable C wrappers over imgui
 * geometry and ImDrawList. The headless test replaces the first and links the
 * second unchanged.
 *
 * Colors are packed IM_COL32 (0xAABBGGRR). Use guix_rgba / guix_rgbaf.
 */
#ifndef PMX_GUI_BACKEND_H
#define PMX_GUI_BACKEND_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- lifecycle --------------------------------------------------------- */
/* `scale` 0 follows the monitor. */
bool guix_init(const char *title, int width, int height, float scale);
void guix_shutdown(void);
bool guix_should_close(void);
void guix_request_close(void);
void guix_cancel_close(void);
void guix_set_window_title(const char *title);

/* Pump OS events. Handlers (drop, tick, session end) run inside this call and
 * inside native dialogs, never while an imgui frame is being built. */
void guix_poll_events(void);
/* The same, sleeping until something arrives. False when nothing did. */
bool guix_wait_events(int timeout_ms);
/* Wait for the monitor in guix_end_frame. Some drivers wait by spinning, so this
 * is only worth it while something is moving. */
void guix_set_vsync(bool on);
/* Called about 60 times a second while Windows runs its own message loop
 * (dragging or resizing the window, a file dialog). */
void guix_set_tick_handler(void (*fn)(void *user), void *user);
/* Called once when Windows is shutting down or signing out. The process may be
 * ended as soon as it returns. */
void guix_set_session_end_handler(void (*fn)(void *user), void *user);

/* A second copy started on the same data folder asks the first to come forward.
 * `tag` identifies the folder. */
void guix_listen_for_show(unsigned tag);
void guix_ask_other_to_show(unsigned tag);
/* GLFW owns the UTF-8 paths for the duration of the callback only. */
typedef void (*guix_drop_fn)(void *user, int count, const char *const *paths);
void guix_set_drop_handler(guix_drop_fn handler, void *user);

/* ---- window state (persistence + tray) --------------------------------- */
bool guix_window_visible(void);
bool guix_window_minimized(void);
/* Client size in physical pixels. */
void guix_window_set_size(int w, int h);
void guix_window_hide(void);
/* Show + de-minimize + focus — the "restore from tray" gesture. */
void guix_window_show(void); /* to the front, as far as the system allows it */
/* Live geometry in screen coordinates. Any out-pointer may be NULL. */
void guix_window_get_geometry(int *x, int *y, int *w, int *h, bool *maximized);
/* Apply a saved geometry. The position is used only when `has_pos` AND the
 * point still lands on a connected monitor's work area — a window last seen on
 * an unplugged display must not restore off-screen. */
void guix_window_apply_geometry(int x, int y, int w, int h, bool has_pos,
                                bool maximized);

/* ---- system tray (Windows; no-ops elsewhere) ---------------------------- */
typedef enum guix_tray_event {
    GUIX_TRAY_NONE = 0,
    GUIX_TRAY_SHOW,          /* left click / "Show ProxiMight"          */
    GUIX_TRAY_TOGGLE_ENGINE, /* "Start engine" / "Stop engine"  */
    GUIX_TRAY_QUIT,
    GUIX_TRAY_START_AGAIN    /* offered after interception was lost */
} guix_tray_event;
enum { GUIX_ENGINE_STOPPED = 0, GUIX_ENGINE_RUNNING, GUIX_ENGINE_LOST };

/* Install the tray icon (chain-link mark). Returns false where unsupported. */
bool guix_tray_init(void);
/* Whether a tray icon is present RIGHT NOW. Distinct from guix_tray_init()'s
 * return value, which is only true of start-up: an Explorer restart can take
 * the icon away for good. Check this before hiding the window to the tray, or
 * the window can vanish with nothing left to bring it back. */
bool guix_tray_available(void);
/* Keep the tooltip + context-menu wording in step with the engine. */
void guix_tray_set_state(int state, const char *tip);
/* Drain one queued tray event per call; GUIX_TRAY_NONE when empty. */
int guix_tray_poll(void);
void guix_tray_shutdown(void);

/* Open a folder in the OS file manager, or a web page in the browser. */
void guix_open_folder(const char *dir);
void guix_open_url(const char *url);
/* The folder this program runs from. */
bool guix_program_dir(char *out, size_t cap);

/* Start this program again as administrator with these arguments (UTF-8, quoted).
 * Blocks while the Windows prompt is open, so call it from a worker thread. */
enum { GUIX_ELEVATE_STARTED = 0, GUIX_ELEVATE_DECLINED, GUIX_ELEVATE_FAILED };
int guix_restart_elevated(const char *args);

/* Paths are UTF-8 in this whole interface. */
bool guix_remove_file(const char *path);
enum { GUIX_PATH_MISSING = 0, GUIX_PATH_FILE, GUIX_PATH_FOLDER };
int guix_path_kind(const char *path);
bool guix_resolve_shortcut(const char *lnk, char *out, size_t cap);

/* ---- window icon ------------------------------------------------------- */
/* One square RGBA image: `size` x `size`, 4 bytes per pixel, NOT premultiplied,
 * rows top-to-bottom. See gui_icon_chain_rgba() for the producer. */
typedef struct guix_icon_image {
    int size;
    const unsigned char *rgba;
} guix_icon_image;

/* Give the window its icon (title bar, Alt-Tab, taskbar). Pass several sizes and
 * the platform picks the best fit per surface. The pixels are copied, so the
 * caller may free them as soon as this returns. No-op on platforms where GLFW
 * doesn't support it (macOS takes its icon from the bundle). */
void guix_set_window_icon(const guix_icon_image *images, int count);

/* ---- native title bar -------------------------------------------------- */
/* Ask the OS to recolor its OWN title bar so it matches the app's theme —
 * without this a light caption sits on top of the dark UI. `dark` switches the
 * caption's built-in text/button rendering; the three colors are packed as
 * guix_rgba (0xAABBGGRR) and their alpha is ignored.
 *
 * Best-effort by design: the exact colors need Windows 11 (build 22000+) and
 * `dark` alone needs Windows 10 1809+. Anywhere else this degrades to whatever
 * the OS was already doing rather than failing. */
void guix_set_titlebar_theme(bool dark, unsigned caption, unsigned text,
                             unsigned border);

/* Start a new imgui frame. */
void guix_begin_frame(void);
/* Render the frame, clearing to the given background color, then present. */
void guix_end_frame(float bg_r, float bg_g, float bg_b);

/* Write the next finished frame to `path` (UTF-8) as a BMP file. */
void guix_save_picture(const char *path);

/* Native dialogs. They return false when cancelled or unavailable, and must be
 * called between frames. guix_choose_app returns a UTF-8 path. `patterns` is a
 * semicolon list like "*.ovpn;*.conf". */
bool guix_choose_app(char *out, size_t cap);
bool guix_open_file_dialog(const char *title, const char *filter_label,
                           const char *patterns, char *out, size_t cap);

float guix_dpi_scale(void);  /* scale of the monitor the window is on */
double guix_time(void);      /* seconds since start (for animation)  */

/* Heading font (a larger weight) for titles; pair push/pop. */
void guix_push_heading_font(void);
void guix_pop_font(void);

/* ---- type scale ---------------------------------------------------------
 * imgui 1.92 sizes fonts dynamically, so the whole UI can use one loaded face
 * at many sizes. Sizes are in LOGICAL px and are DPI-scaled internally, so
 * callers pass the design's number (11, 12.5, 13, 16 ...) directly.
 * Every push must be paired with guix_pop_font(). */
void guix_push_font_px(float px);      /* body / UI face   */
void guix_push_bold_px(float px);      /* semibold face    */
void guix_push_mono_px(float px);      /* monospace face   */

typedef enum guix_face { GUIX_BODY = 0, GUIX_MONO, GUIX_BOLD } guix_face;

/* Text metrics for an arbitrary face+size without pushing it. */
void guix_calc_text_px(const char *text, float px, int face, float *w,
                       float *h);

/* Draw text in a specific face+size at a screen position. */
void guix_draw_text_px(float x, float y, unsigned col, const char *text,
                       float px, int face);
/* Same, shortened with an ellipsis to fit `max_w`. True when it was cut. */
bool guix_draw_text_fit(float x, float y, unsigned col, const char *text,
                        float px, int face, float max_w);
/* Same, but letter-spaced — the design's small uppercase labels. */
void guix_draw_text_tracked(float x, float y, unsigned col, const char *text,
                            float px, float tracking);
float guix_calc_text_tracked_w(const char *text, float px, float tracking);

/* ---- geometry getters (stable C wrappers) ----------------------------- */
void guix_content_avail(float *w, float *h);
void guix_cursor_screen(float *x, float *y);
void guix_item_min(float *x, float *y);
void guix_item_max(float *x, float *y);
void guix_window_pos(float *x, float *y);
void guix_window_size(float *w, float *h);
void guix_mouse_pos(float *x, float *y);
void guix_calc_text(const char *text, float *w, float *h);
void guix_calc_text_wrapped(const char *text, float wrap, float *w, float *h);

/* ---- ImDrawList drawing into the current window ----------------------- */
/* Horizontal cubic with level tangents at the two endpoints. */
void guix_draw_route(float x0, float y0, float x1, float y1, float bend,
                     unsigned col, float thickness);
void guix_draw_line(float x0, float y0, float x1, float y1, unsigned col,
                    float thickness);
void guix_draw_rect(float x0, float y0, float x1, float y1, unsigned col,
                    float rounding, float thickness);
void guix_draw_rect_filled(float x0, float y0, float x1, float y1, unsigned col,
                           float rounding);
void guix_draw_rect_gradient_v(float x0, float y0, float x1, float y1,
                               unsigned col_top, unsigned col_bottom);
void guix_draw_circle(float cx, float cy, float r, unsigned col, float thickness,
                      int segments);
void guix_draw_circle_filled(float cx, float cy, float r, unsigned col,
                             int segments);
void guix_draw_triangle_filled(float x0, float y0, float x1, float y1, float x2,
                               float y2, unsigned col);
void guix_draw_triangle(float x0, float y0, float x1, float y1, float x2,
                        float y2, unsigned col, float thickness);
void guix_draw_ngon_filled(float cx, float cy, float r, unsigned col,
                           int sides);
void guix_draw_text(float x, float y, unsigned col, const char *text);
void guix_draw_text_sized(float x, float y, unsigned col, const char *text,
                          float px);
void guix_push_clip(float x0, float y0, float x1, float y1, bool intersect);
void guix_pop_clip(void);

/* The interlocked chain-link brand mark, centered on (cx, cy). */
void guix_draw_chain_mark(float cx, float cy, float scale, unsigned col_a,
                          unsigned col_b, float thickness);

/* Sparkline: polyline of `count` values auto-scaled into (x,y,w,h), with a
 * translucent area fill underneath and a dot on the newest point. `col_fill`'s
 * alpha is used as-is (pass ~0x1A alpha for the MP-style 10% wash). */
void guix_draw_sparkline(float x, float y, float w, float h,
                         const float *values, int count, unsigned col_line,
                         unsigned col_fill);

/* Soft outer glow around a rounded rect: layered translucent strokes fading
 * over `spread` px. Draw BEFORE the solid fill; `col`'s alpha is the peak. */
void guix_draw_glow_rect(float x0, float y0, float x1, float y1, unsigned col,
                         float rounding, float spread);

/* Exponentially smooth a per-widget float toward `target` (frame-rate
 * independent; state lives in the current window's imgui storage under `id`).
 * Powers hover/active transitions: call every frame, use the return value. */
float guix_anim_toward(const char *id, float target, float speed);

/* ---- color helpers ----------------------------------------------------- */
static inline unsigned guix_rgba(int r, int g, int b, int a) {
    return ((unsigned)(a & 0xFF) << 24) | ((unsigned)(b & 0xFF) << 16) |
           ((unsigned)(g & 0xFF) << 8) | (unsigned)(r & 0xFF);
}
static inline unsigned guix_rgbaf(float r, float g, float b, float a) {
    int ri = (int)(r * 255.0f + 0.5f);
    int gi = (int)(g * 255.0f + 0.5f);
    int bi = (int)(b * 255.0f + 0.5f);
    int ai = (int)(a * 255.0f + 0.5f);
    return guix_rgba(ri, gi, bi, ai);
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* PMX_GUI_BACKEND_H */

/*
 * gui_theme.h — light & dark palettes and imgui style application.
 *
 * Colors are RGBA floats in [0,1]. Panels read named roles from the active
 * gui_theme and pack them for ImDrawList with gui_theme_u32().
 */
#ifndef PMX_GUI_THEME_H
#define PMX_GUI_THEME_H

#include <stdbool.h>

typedef struct gui_theme {
    bool dark;

    float bg[4];        /* app background (also the GL clear color)   */
    float bg_top[4];    /* top of the subtle vertical bg gradient     */
    float bg_mid[4];    /* the gradient's middle stop (42% down)      */
    float surface[4];   /* OPAQUE surface: popups, sidebar base       */
    float glass[4];     /* raised panel surface                       */
    float surface2[4];  /* elevated surface, hovered rows (may be
                           translucent — always drawn over bg/glass)  */
    float border[4];
    float text[4];
    float text_dim[4];
    float text_faint[4];
    float text_mute[4]; /* dimmest tier: pids, byte counts, log times  */

    float accent[4];      /* primary chain-steel accent               */
    float accent_dim[4];  /* pressed/secondary accent                 */
    float accent_text[4]; /* text/icon on top of the accent           */

    float ok[4];     /* healthy / direct        */
    float warn[4];   /* caution / failing over  */
    float danger[4]; /* error / block / tripped */

    /* Strength of the colored fill behind a selected choice. Text in the same
     * color sits on it, so it is what keeps that text readable. */
    float tint;
} gui_theme;

void gui_theme_dark(gui_theme *t);
void gui_theme_light(gui_theme *t);

/* Apply colors + rounding/spacing to the current imgui style (DPI-scaled). */
void gui_theme_apply(const gui_theme *t);

/* Pack an RGBA role into an IM_COL32 for guix_draw_* calls. */
unsigned gui_theme_u32(const float c[4]);
unsigned gui_theme_u32a(const float c[4], float alpha);

/* Linear blend a<-b by t in [0,1], into out. */
void gui_theme_mix(const float a[4], const float b[4], float t, float out[4]);

#endif /* PMX_GUI_THEME_H */

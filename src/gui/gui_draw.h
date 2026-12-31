// gui_draw.h: what a guix_ platform layer needs from the shared drawing code.
#ifndef PMX_GUI_DRAW_H
#define PMX_GUI_DRAW_H

// Load the UI faces into the current ImGui context at the given display scale.
void gui_draw_init(float scale);
// Follow a display-scale change (window moved to another monitor).
void gui_draw_set_scale(float scale);

// Call right before ImGui::NewFrame(). Adds the system's Chinese and Japanese, or
// Korean, font once a character needs it: they are large, and most people never do.
void gui_draw_before_frame();
// Characters of those scripts that were drawn as boxes and could not be helped yet.
int gui_draw_missing_glyphs();

#endif // PMX_GUI_DRAW_H

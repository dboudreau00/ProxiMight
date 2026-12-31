/*
 * gui_edit.c: everything that changes, saves or abandons the profile.
 *
 * One rule covers the profile file: it is written when the user saves, and at no
 * other time. Leaving with unsaved changes asks. When Windows shuts down there is
 * no time to ask, so the changes go to a separate file and the next start offers
 * to bring them back.
 */
#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_imgui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- history ------------------------------------------------------------ */

static void refresh_dirty(gui_app *app) {
    app->edit_rev++;
    if (app->history != NULL) {
        app->dirty = pmx_history_is_dirty(app->history,
                                          pmx_engine_profile(app->engine));
    }
}

void gui_edit_init(gui_app *app) {
    app->history = pmx_history_create(pmx_engine_profile(app->engine),
                                      GUI_HISTORY_STATES);
    pmx_history_mark_saved(app->history);
    pmx_profile_init(&app->preview);
    snprintf(app->recovery_path, sizeof(app->recovery_path), "%s.unsaved",
             app->profile_path);
    app->recovery_found = guix_path_kind(app->recovery_path) == GUIX_PATH_FILE;
}

void gui_edit_free(gui_app *app) {
    pmx_history_destroy(app->history);
    pmx_profile_free(&app->preview);
    free(app->shadow);
}

void gui_commit(gui_app *app, const char *label) {
    app->edit_rev++;
    app->dirty = true;
    gui_app_drop_stale_checks(app);
    if (app->history != NULL) {
        pmx_history_record(app->history, pmx_engine_profile(app->engine), label);
        refresh_dirty(app);
    }
}

/* Selections are ids, so they survive any edit. They only need help when the
 * object they name is gone: fall back to something visible. */
static void fix_selection(gui_app *app) {
    pmx_profile *pf = pmx_engine_profile(app->engine);
    if (pmx_profile_find_proxy(pf, app->sel_proxy) == NULL)
        app->sel_proxy = pf->proxy_count ? pf->proxies[0].id : PMX_ID_NONE;
    if (pmx_profile_find_chain(pf, app->sel_chain) == NULL)
        app->sel_chain = pf->chain_count ? pf->chains[0].id : PMX_ID_NONE;
    if (pmx_profile_find_vpn(pf, app->sel_vpn) == NULL)
        app->sel_vpn = pf->vpn_count ? pf->vpns[0].id : PMX_ID_NONE;
    if (pmx_profile_find_rule(pf, app->sel_rule) == NULL)
        app->sel_rule = pf->rule_count ? pf->rules[0].id : PMX_ID_NONE;
    gui_app_drop_stale_checks(app);
}

/* A tunnel whose client is running must stay in the profile: it is the only place
 * to disconnect it. Undo and reload can take it away, so they ask here first. */
typedef struct live_tunnels {
    pmx_id id[16];
    size_t count;
} live_tunnels;

static live_tunnels find_live_tunnels(gui_app *app) {
    live_tunnels lt;
    memset(&lt, 0, sizeof(lt));
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_vpn_runner *runner = pmx_engine_vpn_runner(app->engine);
    for (size_t i = 0; i < pf->vpn_count && lt.count < PMX_ARRAY_LEN(lt.id); i++) {
        const pmx_id id = pf->vpns[i].id;
        const pmx_vpn_state st = pmx_vpn_runner_state(runner, id);
        const bool asked = app->vpn_next != GUI_JOB_NONE && app->vpn_next_id == id;
        const bool working = (app->vpn_job.kind == GUI_JOB_VPN_UP ||
                              app->vpn_job.kind == GUI_JOB_VPN_DOWN) &&
                             app->vpn_job.vpn.id == id;
        if (st == PMX_VPN_RUNNING || st == PMX_VPN_STARTING || asked || working)
            lt.id[lt.count++] = id;
    }
    return lt;
}

static bool tunnels_kept(gui_app *app, const live_tunnels *lt) {
    pmx_profile *pf = pmx_engine_profile(app->engine);
    for (size_t i = 0; i < lt->count; i++)
        if (pmx_profile_find_vpn(pf, lt->id[i]) == NULL) return false;
    return true;
}

static void travel(gui_app *app, bool redo) {
    if (app->history == NULL) return;
    char msg[PMX_MAX_MSG];
    const live_tunnels live = find_live_tunnels(app);
    const char *label = redo ? pmx_history_redo_label(app->history)
                             : pmx_history_undo_label(app->history);
    snprintf(msg, sizeof(msg), "%s: %s", redo ? "Redone" : "Undone",
             label[0] ? label : "last change");
    pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_status st = redo ? pmx_history_redo(app->history, pf)
                         : pmx_history_undo(app->history, pf);
    if (st == PMX_OK && !tunnels_kept(app, &live)) {
        if (redo) pmx_history_undo(app->history, pf);
        else pmx_history_redo(app->history, pf);
        fix_selection(app);
        refresh_dirty(app);
        gui_app_error(app, "Disconnect the VPN tunnel first. This step would remove it.");
        return;
    }
    if (st == PMX_OK) {
        fix_selection(app);
        /* The checker keeps a copy. Lockdown follows the profile by itself. */
        pmx_checker_set_opts(pmx_engine_checker(app->engine), &pf->settings.check);
        refresh_dirty(app);
        gui_app_status(app, msg);
    } else if (st != PMX_ERR_STATE) {
        gui_app_error(app, "Could not do that: out of memory.");
    }
}

/* ---- deferred actions --------------------------------------------------- */

void gui_act_queue(gui_app *app, gui_act kind, pmx_id id) {
    if (app->action.kind == GUI_ACT_NONE) {
        app->action.kind = kind;
        app->action.id = id;
    }
}

void gui_act_move(gui_app *app, size_t from, size_t to) {
    if (app->action.kind == GUI_ACT_NONE) {
        app->action.kind = GUI_ACT_MOVE_RULE;
        app->action.from = from;
        app->action.to = to;
    }
}

static void offer_undo(gui_app *app, const char *msg) {
    gui_app_status(app, msg);
    app->status_undo = app->history != NULL;
}

/* One step like any other: undo brings the unsaved changes back. */
static void reload(gui_app *app) {
    const live_tunnels live = find_live_tunnels(app);
    const pmx_status st = pmx_engine_load_profile(app->engine, app->profile_path);
    if (st != PMX_OK) {
        app->profile_locked = st != PMX_ERR_NOT_FOUND;
        gui_app_error(app, st == PMX_ERR_NOT_FOUND ? "There is no saved profile yet."
                                            : "The profile file could not be read.");
        return;
    }
    app->profile_locked = false;
    gui_commit(app, "Go back to saved");
    if (!tunnels_kept(app, &live) &&
        pmx_history_undo(app->history, pmx_engine_profile(app->engine)) == PMX_OK) {
        fix_selection(app);
        refresh_dirty(app);
        gui_app_error(app, "Disconnect the VPN tunnel first. It is not in the saved profile.");
        return;
    }
    pmx_history_mark_saved(app->history);
    fix_selection(app);
    refresh_dirty(app);
    offer_undo(app, "Back to the saved profile.");
}

static void set_aside(gui_app *app) {
    char kept[PMX_MAX_PATH] = "", msg[PMX_MAX_PATH + 48];
    const pmx_status st = pmx_engine_set_profile_aside(app->engine, app->profile_path,
                                                       kept, sizeof(kept));
    if (st == PMX_ERR_STATE) {
        /* Another program had it open. It can be read after all. */
        if (app->es.running) gui_app_error(app, "The file can be read again. Stop the engine to load it.");
        else reload(app);
        return;
    }
    if (st != PMX_OK) {
        gui_app_error(app, "The old file could not be renamed. Saving stays off.");
        return;
    }
    app->profile_locked = false;
    app->real_reviewed = false; /* another profile, so another first start */
    app->ui_dirty = true;
    app->dirty = true; /* nothing of it is on disk yet */
    if (kept[0]) snprintf(msg, sizeof(msg), "The old file is now %s", kept);
    else pmx_strlcpy(msg, "The old file was already gone. Saving works again.", sizeof(msg));
    gui_app_status(app, msg);
}

static void restore(gui_app *app) {
    pmx_profile tmp;
    pmx_profile_init(&tmp);
    pmx_status st = pmx_profile_load(&tmp, app->recovery_path);
    if (st == PMX_OK) st = pmx_profile_copy(pmx_engine_profile(app->engine), &tmp);
    pmx_profile_free(&tmp);
    if (st == PMX_OK) {
        gui_commit(app, "Restore changes");
        fix_selection(app);
        pmx_checker_set_opts(pmx_engine_checker(app->engine),
                             &pmx_engine_profile(app->engine)->settings.check);
        gui_app_status(app, "Changes restored. Save the profile to keep them.");
    } else {
        gui_app_error(app, "Those changes could not be read.");
    }
}

void gui_act_run(gui_app *app) {
    const gui_action a = app->action;
    if (a.kind == GUI_ACT_NONE || a.kind >= GUI_ACT_BROWSE_APP || gui_busy(app))
        return;
    memset(&app->action, 0, sizeof(app->action));
    pmx_profile *pf = pmx_engine_profile(app->engine);
    bool ok = true;

    switch (a.kind) {
    case GUI_ACT_ADD_PROXY: {
        pmx_proxy *p = pmx_profile_add_proxy(pf);
        if ((ok = p != NULL)) {
            app->sel_proxy = p->id;
            gui_commit(app, "Add proxy");
        }
        break;
    }
    case GUI_ACT_ADD_RULE: {
        pmx_rule *r = pmx_profile_add_rule(pf);
        if ((ok = r != NULL)) {
            r->enabled = false; /* an empty rule would match everything */
            app->sel_rule = app->scroll_rule = r->id;
            gui_commit(app, "Add rule");
        }
        break;
    }
    case GUI_ACT_ADD_CHAIN: {
        pmx_chain *c = pmx_profile_add_chain(pf);
        if ((ok = c != NULL)) {
            app->sel_chain = c->id;
            gui_commit(app, "Add chain");
        }
        break;
    }
    case GUI_ACT_DUP_PROXY: {
        pmx_proxy *p = pmx_profile_duplicate_proxy(pf, a.id);
        if ((ok = p != NULL)) {
            app->sel_proxy = p->id;
            gui_commit(app, "Duplicate proxy");
        }
        break;
    }
    case GUI_ACT_DUP_RULE: {
        pmx_rule *r = pmx_profile_duplicate_rule(pf, a.id);
        if ((ok = r != NULL)) {
            app->sel_rule = app->scroll_rule = r->id;
            gui_commit(app, "Duplicate rule");
        }
        break;
    }
    case GUI_ACT_DUP_CHAIN: {
        pmx_chain *c = pmx_profile_duplicate_chain(pf, a.id);
        if ((ok = c != NULL)) {
            app->sel_chain = c->id;
            gui_commit(app, "Duplicate chain");
        }
        break;
    }
    case GUI_ACT_DEL_PROXY:
        if (pmx_profile_remove_proxy(pf, a.id) == PMX_OK) {
            gui_commit(app, "Delete proxy");
            fix_selection(app);
            offer_undo(app, "Proxy deleted.");
        }
        break;
    case GUI_ACT_DEL_RULE:
        if (pmx_profile_remove_rule(pf, a.id) == PMX_OK) {
            gui_commit(app, "Delete rule");
            fix_selection(app);
            offer_undo(app, "Rule deleted.");
        }
        break;
    case GUI_ACT_DEL_CHAIN:
        if (pmx_profile_remove_chain(pf, a.id) == PMX_OK) {
            gui_commit(app, "Delete chain");
            fix_selection(app);
            offer_undo(app, "Chain deleted.");
        }
        break;
    case GUI_ACT_DEL_VPN:
        if (pmx_profile_remove_vpn(pf, a.id) == PMX_OK) {
            gui_commit(app, "Remove tunnel");
            fix_selection(app);
            offer_undo(app, "Tunnel removed.");
        }
        break;
    case GUI_ACT_MOVE_RULE:
        if (a.from != a.to &&
            pmx_profile_move_rule(pf, a.from, a.to) == PMX_OK)
            gui_commit(app, "Move rule");
        break;
    case GUI_ACT_CREATE_DRAFT:
        ok = gui_draft_create(app);
        break;
    case GUI_ACT_UNDO: travel(app, false); break;
    case GUI_ACT_REDO: travel(app, true); break;
    case GUI_ACT_SAVE: gui_app_save(app); break;
    case GUI_ACT_RELOAD: reload(app); break;
    case GUI_ACT_SET_ASIDE: set_aside(app); break;
    case GUI_ACT_RESTORE: restore(app); break;
    default: break;
    }
    if (!ok) gui_app_error(app, "Could not add that: out of memory.");
}

/* ---- fields ------------------------------------------------------------- */

/* While a field is active it edits a slot of its own; the live value is only read.
 * The field is identified by its imgui id, and it applies the slot itself when it
 * is drawn without the focus, so nothing here holds a pointer into the profile.
 * When the focus moves to a field further up, that one is drawn (and takes a slot)
 * before the one that was left gets to apply its own. */
static gui_text_slot *slot_of(gui_app *app, unsigned id) {
    for (size_t i = 0; i < PMX_ARRAY_LEN(app->text_slots); i++)
        if (app->text_slots[i].id == id) return &app->text_slots[i];
    return NULL;
}

static void slot_clear(gui_text_slot *sl) { memset(sl, 0, sizeof(*sl)); } /* passwords */

bool gui_typing(const gui_app *app) {
    for (size_t i = 0; i < PMX_ARRAY_LEN(app->text_slots); i++)
        if (app->text_slots[i].id != 0) return true;
    return false;
}

/* A field that is not on screen any more will never apply its text. */
static void drop_orphans(gui_app *app, int now) {
    for (size_t i = 0; i < PMX_ARRAY_LEN(app->text_slots); i++)
        if (app->text_slots[i].id != 0 && now - app->text_slots[i].frame > 2)
            slot_clear(&app->text_slots[i]);
}

static bool text_field(gui_app *app, const char *id, const char *hint,
                       char *live, size_t cap, ImGuiInputTextFlags flags) {
    static char tmp[GUI_TEXT_MAX];
    if (cap > sizeof(tmp)) return false; /* never shorten what the profile holds */
    const ImGuiID iid = igGetID_Str(id);
    const int now = igGetFrameCount();
    drop_orphans(app, now);
    gui_text_slot *sl = slot_of(app, iid);
    pmx_strlcpy(tmp, sl != NULL ? sl->text : live, cap);
    igInputTextWithHint(id, hint != NULL ? hint : "", tmp, cap, flags, NULL, NULL);
    if (igIsItemActive()) {
        if (sl == NULL) sl = slot_of(app, 0);
        if (sl != NULL) {
            sl->id = iid;
            sl->frame = now;
            pmx_strlcpy(sl->text, tmp, sizeof(sl->text));
        }
        return false;
    }
    if (sl == NULL) return false;
    sl->frame = now;
    if (gui_busy(app)) return false; /* the profile is being read: apply later */
    const bool changed = strcmp(tmp, live) != 0;
    if (changed) pmx_strlcpy(live, tmp, cap);
    slot_clear(sl);
    memset(tmp, 0, sizeof(tmp));
    return changed;
}

bool gui_text(gui_app *app, const char *id, const char *hint, char *live,
              size_t cap) {
    igSetNextItemWidth(-1.0f);
    return text_field(app, id, hint, live, cap, 0);
}

bool gui_password(gui_app *app, const char *id, char *live, size_t cap) {
    const float s = guix_dpi_scale();
    const ImGuiID iid = igGetID_Str(id);
    const bool shown = app->reveal_id == iid;
    float w;
    guix_content_avail(&w, NULL);
    igSetNextItemWidth(w - 38 * s);
    const bool changed = text_field(app, id, NULL, live, cap,
                                    shown ? 0 : ImGuiInputTextFlags_Password);
    igSameLine(0, 6 * s);
    igPushID_Str(id);
    if (gui_icon_button("##reveal", shown ? GUI_ICON_EYE_OFF : GUI_ICON_EYE,
                        shown ? "Hide password" : "Show password", GUI_BTN_GHOST))
        app->reveal_id = shown ? 0 : iid;
    igPopID();
    return changed;
}

bool gui_number(gui_app *app, const char *id, int *live, int minv, int maxv) {
    char text[24];
    snprintf(text, sizeof(text), "%d", *live);
    igSetNextItemWidth(-1.0f);
    if (!text_field(app, id, NULL, text, sizeof(text),
                    ImGuiInputTextFlags_CharsDecimal))
        return false;
    int v = 0;
    if (sscanf(text, "%d", &v) != 1) return false; /* emptied: keep the old one */
    v = v < minv ? minv : v > maxv ? maxv : v;
    if (v == *live) return false;
    *live = v;
    return true;
}

/* ---- saving and leaving -------------------------------------------------- */

bool gui_app_save(gui_app *app) {
    pmx_status st = pmx_engine_save_profile(app->engine, app->profile_path);
    if (st == PMX_OK) {
        pmx_history_mark_saved(app->history);
        app->dirty = false;
        guix_remove_file(app->recovery_path);
        gui_app_status(app, "Profile saved.");
        return true;
    }
    gui_app_error(app, app->profile_locked
        ? "Not saved. The profile file on disk could not be read, and saving would replace it."
        : "Not saved. The profile file could not be written.");
    return false;
}

static void leave(gui_app *app) {
    if (app->exit_kind == GUI_EXIT_RESTART) {
        /* Saving, if asked for, waits until the new copy has started. */
        app->ui_dirty = true;
        gui_job_begin(app, GUI_JOB_ELEVATE, NULL, NULL);
        return;
    }
    if (app->exit_save && !gui_app_save(app)) {
        app->exit_kind = GUI_EXIT_NONE;
        app->exit_save = false;
        return;
    }
    app->exit_now = true;
}

void gui_app_request_exit(gui_app *app, gui_exit_kind kind) {
    if (app->exit_now) return;
    /* A question nobody can see is no question: minimized, or in the tray. */
    if (app->dirty || gui_typing(app)) app->want_window = true;
    if (app->exit_kind != GUI_EXIT_NONE) return;
    app->exit_kind = kind;
    app->exit_save = false;
    /* Leaving goes before anything that was about to ask something else. A review
     * ends by itself in the next pump. */
    app->open_traffic = false;
    app->confirm_open = false;
    /* A field still being typed into has to land in the profile before anybody
     * can say whether there are unsaved changes. */
    igClearActiveID();
    app->exit_ask = true;
}

void gui_exit_dialog(gui_app *app) {
    if (app->exit_kind == GUI_EXIT_NONE || gui_busy(app)) return;
    const bool restart = app->exit_kind == GUI_EXIT_RESTART;
    if (app->exit_ask) {
        app->exit_ask = false;
        if (!app->dirty) {
            leave(app);
            return;
        }
        igOpenPopup_Str("##leave", 0);
    } else if (!app->exit_now && !igIsPopupOpen_Str("##leave", 0)) {
        /* Something else took its place. Without the question there would be no way
         * to answer it, and none to leave. */
        igOpenPopup_Str("##leave", 0);
    }
    const float s = guix_dpi_scale();
    gui_dialog_next(470);
    if (!igBeginPopupModal("##leave", NULL, ImGuiWindowFlags_NoTitleBar |
                                            ImGuiWindowFlags_AlwaysAutoResize))
        return;
    gui_dialog_title(GUI_ICON_ALERT, "Save changes to the profile?");
    gui_paragraph(app->profile_locked
        ? "The profile file on disk could not be read, so these changes cannot be saved."
        : "Changes made since the last save are lost if you do not save them.");
    gui_vspace(8 * s);
    if (!app->profile_locked) {
        const bool save = gui_primary_button(restart ? "Save and restart"
                                                     : "Save and quit", GUI_ICON_CHECK);
        igSetItemDefaultFocus();
        if (save || gui_dialog_accept()) {
            app->exit_save = true;
            igCloseCurrentPopup();
            leave(app);
        }
        igSameLine(0, 8 * s);
    }
    if (gui_danger_button(restart ? "Restart without saving" : "Quit without saving",
                          GUI_ICON_TRASH)) {
        igCloseCurrentPopup();
        leave(app);
    }
    igSameLine(0, 8 * s);
    if (gui_ghost_button("Cancel", GUI_ICON_CROSS) || gui_dialog_cancel()) {
        app->exit_kind = GUI_EXIT_NONE;
        igCloseCurrentPopup();
    }
    igEndPopup();
}

void gui_app_session_end(gui_app *app) {
    /* Whoever owns the engine is only reading the profile; give it a moment, so that
     * a field can apply what is still being typed. */
    for (int i = 0; i < 200 && gui_busy(app); i++) {
        gui_job_poll(app);
        pmx_sleep_ms(10);
    }
    /* Fields apply their text while they are drawn, so draw once more. Unless this
     * arrived in the middle of a frame, which Windows can do while it opens a
     * folder or a page for us. */
    if (gui_typing(app) && !igGetCurrentContext()->WithinFrameScope) {
        float bg[3];
        igClearActiveID();
        gui_app_bg(app, &bg[0], &bg[1], &bg[2]);
        guix_begin_frame();
        gui_app_frame(app);
        guix_end_frame(bg[0], bg[1], bg[2]);
    }
    if (app->dirty) {
        pmx_status st = pmx_profile_save(pmx_engine_profile(app->engine),
                                         app->recovery_path);
        if (st == PMX_OK)
            PMX_LOGI("Windows is shutting down: unsaved changes kept in %s",
                     app->recovery_path);
        else
            PMX_LOGE("Windows is shutting down: unsaved changes could not be kept (%s)",
                     pmx_status_str(st));
    }
}

void gui_recovery_dialog(gui_app *app) {
    if (!app->recovery_found || app->exit_kind != GUI_EXIT_NONE) return;
    const float s = guix_dpi_scale();
    if (!igIsPopupOpen_Str("##recovery", 0)) {
        if (igIsPopupOpen_Str("", ImGuiPopupFlags_AnyPopup)) return;
        igOpenPopup_Str("##recovery", 0);
    }
    gui_dialog_next(470);
    if (!igBeginPopupModal("##recovery", NULL, ImGuiWindowFlags_NoTitleBar |
                                               ImGuiWindowFlags_AlwaysAutoResize))
        return;
    gui_dialog_title(GUI_ICON_REFRESH, "Restore unsaved changes?");
    gui_paragraph("Windows shut down before the last changes to the profile were saved.");
    gui_vspace(8 * s);
    const bool yes = gui_primary_button("Restore", GUI_ICON_CHECK);
    igSetItemDefaultFocus();
    if (yes || gui_dialog_accept()) {
        gui_act_queue(app, GUI_ACT_RESTORE, PMX_ID_NONE);
        app->recovery_found = false;
        igCloseCurrentPopup();
    }
    igSameLine(0, 8 * s);
    if (gui_danger_button("Discard", GUI_ICON_TRASH)) {
        guix_remove_file(app->recovery_path);
        app->recovery_found = false;
        igCloseCurrentPopup();
    }
    igEndPopup();
}

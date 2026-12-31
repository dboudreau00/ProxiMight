#include "gui_app.h"
#include "gui_widgets.h"
#include "gui_backend.h"
#include "gui_icons.h"
#include "gui_imgui.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* More files than this in one drop is a mistake, not a rule. */
#define DRAFT_MAX_FILES 1000

static const float *action_color(const gui_theme *t, pmx_action a) {
    return a == PMX_ACTION_PROXY ? t->accent : a == PMX_ACTION_BLOCK ? t->danger : t->ok;
}

static const char *rule_name(const pmx_rule *r) {
    return r->name[0] ? r->name : "(unnamed)";
}

/* ---- where a rule sends traffic ------------------------------------------ */

static bool usable_proxy(const pmx_proxy *p) {
    return p != NULL && p->enabled && pmx_proxy_validate(p, NULL, 0) == PMX_OK;
}

const char *gui_target_problem(const pmx_profile *pf, pmx_target_kind kind, pmx_id id) {
    if (id == PMX_ID_NONE || kind == PMX_TARGET_NONE) return "Choose a proxy or chain.";
    if (kind == PMX_TARGET_PROXY) {
        const pmx_proxy *p = pmx_profile_find_proxy_c(pf, id);
        if (p == NULL) return "That proxy is gone. Choose another one.";
        if (!p->enabled) return "That proxy is turned off.";
        return usable_proxy(p) ? NULL : "That proxy is not set up completely.";
    }
    const pmx_chain *c = pmx_profile_find_chain_c(pf, id);
    if (c == NULL) return "That chain is gone. Choose another one.";
    if (!c->enabled) return "That chain is turned off.";
    if (c->hop_count == 0) return "That chain has no hops yet.";
    size_t good = 0;
    for (size_t i = 0; i < c->hop_count; i++)
        good += usable_proxy(pmx_profile_find_proxy_c(pf, c->hops[i]));
    /* A sequence needs every hop, a set of alternatives only one. */
    if (c->mode == PMX_CHAIN_REDUNDANCY ? good == 0 : good < c->hop_count)
        return "A hop of that chain is missing, turned off or not set up.";
    return NULL;
}

/* Proxies and chains in one list. A missing target keeps its own text; it is
 * never shown as the first entry instead. */
static bool route_combo(gui_app *app, pmx_rule *r) {
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    char now[PMX_MAX_LABEL + 32] = "Choose a proxy or chain";
    if (r->target_id != PMX_ID_NONE && r->target_kind != PMX_TARGET_NONE)
        pmx_profile_target_label(pf, r->target_kind, r->target_id, now, sizeof(now));
    bool changed = false;
    if (!gui_combo_begin("##route", now, 0)) return false;
    for (int kind = 0; kind < 2; kind++) {
        const pmx_target_kind tk = kind ? PMX_TARGET_CHAIN : PMX_TARGET_PROXY;
        const size_t n = kind ? pf->chain_count : pf->proxy_count;
        if (n > 0) igTextDisabled(kind ? "Chains" : "Proxies");
        for (size_t i = 0; i < n; i++) {
            const pmx_id id = kind ? pf->chains[i].id : pf->proxies[i].id;
            const char *label = kind ? pf->chains[i].label : pf->proxies[i].label;
            const bool sel = r->target_kind == tk && r->target_id == id;
            const bool ok = gui_target_problem(pf, tk, id) == NULL;
            igPushID_Int((int)id);
            igBeginDisabled(!ok);
            if (igSelectable_Bool(label[0] ? label : "(unnamed)", sel, 0, v2(0, 0)) && !sel) {
                r->target_kind = tk;
                r->target_id = id;
                changed = true;
            }
            igEndDisabled();
            igPopID();
        }
    }
    if (pf->proxy_count + pf->chain_count == 0) igTextDisabled("No proxies yet");
    gui_combo_end();
    return changed;
}

static bool action_choice(gui_app *app, pmx_rule *r) {
    static const char *const names[] = {"Proxy", "Direct", "Block"};
    static const pmx_action acts[] = {PMX_ACTION_PROXY, PMX_ACTION_DIRECT, PMX_ACTION_BLOCK};
    const gui_theme *t = &app->theme;
    const float *colors[] = {t->accent, t->ok, t->danger};
    int cur = r->action == PMX_ACTION_PROXY ? 0 : r->action == PMX_ACTION_DIRECT ? 1 : 2;
    if (!gui_segmented("##action", names, 3, &cur, colors, 0)) return false;
    r->action = acts[cur];
    if (r->action != PMX_ACTION_PROXY) {
        r->target_kind = PMX_TARGET_NONE;
        r->target_id = PMX_ID_NONE;
    }
    return true;
}

static bool any_target(const pmx_profile *pf) {
    for (size_t i = 0; i < pf->proxy_count; i++)
        if (gui_target_problem(pf, PMX_TARGET_PROXY, pf->proxies[i].id) == NULL) return true;
    for (size_t i = 0; i < pf->chain_count; i++)
        if (gui_target_problem(pf, PMX_TARGET_CHAIN, pf->chains[i].id) == NULL) return true;
    return false;
}

/* First target that works, so a new proxy rule does not start out broken. */
static void default_target(const pmx_profile *pf, pmx_rule *r) {
    if (r->action != PMX_ACTION_PROXY || r->target_id != PMX_ID_NONE) return;
    r->target_kind = PMX_TARGET_PROXY;
    for (size_t i = 0; i < pf->proxy_count; i++)
        if (gui_target_problem(pf, PMX_TARGET_PROXY, pf->proxies[i].id) == NULL) {
            r->target_id = pf->proxies[i].id;
            return;
        }
    for (size_t i = 0; i < pf->chain_count; i++)
        if (gui_target_problem(pf, PMX_TARGET_CHAIN, pf->chains[i].id) == NULL) {
            r->target_kind = PMX_TARGET_CHAIN;
            r->target_id = pf->chains[i].id;
            return;
        }
}

/* Host patterns are compared with names or with addresses, never both. Say which,
 * at the right end of the field's label. */
static void destination_label(const gui_theme *t, const char *label, const char *pattern) {
    const float s = guix_dpi_scale();
    bool names = false, addresses = false;
    char seg[PMX_MAX_PATTERN];
    for (const char *p = pattern; *p;) {
        const size_t n = strcspn(p, ";");
        const size_t lead = strspn(p, " ");
        if (lead < n && n - lead < sizeof(seg)) {
            memcpy(seg, p + lead, n - lead);
            seg[n - lead] = '\0';
            if (strcmp(seg, "*") != 0 && strcmp(seg, "*.*") != 0) {
                if (pmx_host_pattern_needs_names(seg)) names = true;
                else addresses = true;
            }
        }
        p += n + (p[n] == ';');
    }
    float x, y, w, tw, lw;
    guix_cursor_screen(&x, &y);
    guix_content_avail(&w, NULL);
    gui_field_label(label);
    if (!names && !addresses) return;
    const char *kind = names && addresses ? "matches names and addresses"
                     : names ? "matches names" : "matches addresses";
    guix_calc_text_px(kind, 14, GUIX_BODY, &tw, NULL);
    guix_calc_text(label, &lw, NULL);
    if (lw + tw + 12 * s < w)
        guix_draw_text_px(x + w - tw, y + 2 * s, gui_theme_u32(t->text_faint), kind, 14, GUIX_BODY);
}

/* ---- dropped programs ---------------------------------------------------- */

static const char *base_name(const char *path) {
    const char *b = path;
    for (const char *p = path; *p; ++p)
        if (*p == '\\' || *p == '/') b = p + 1;
    return b;
}

static bool ends_with(const char *s, const char *tail) {
    const size_t n = strlen(s), m = strlen(tail);
    if (n < m) return false;
    for (size_t i = 0; i < m; i++)
        if (tolower((unsigned char)s[n - m + i]) != tail[i]) return false;
    return true;
}

static bool same_path(const char *a, const char *b) {
    for (; *a && *b; a++, b++)
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
    return *a == *b;
}

static bool draft_add_path(gui_app *app, const char *path) {
    for (int i = 0; i < app->draft_path_count; i++)
        if (same_path(app->draft_paths[i], path)) return true;
    if (app->draft_path_count == app->draft_path_cap) {
        const int cap = app->draft_path_cap ? app->draft_path_cap * 2 : 8;
        void *p = realloc(app->draft_paths, (size_t)cap * sizeof(app->draft_paths[0]));
        if (p == NULL) return false;
        app->draft_paths = p;
        app->draft_path_cap = cap;
    }
    pmx_strlcpy(app->draft_paths[app->draft_path_count++], path,
                sizeof(app->draft_paths[0]));
    return true;
}

/* The pattern for the chosen scope. Leaves the draft alone when it cannot be
 * expressed as one rule. */
static bool draft_patterns(gui_app *app, bool exact) {
    const char **list = (const char **)malloc((size_t)app->draft_path_count * sizeof(*list));
    if (list == NULL) return false;
    for (int i = 0; i < app->draft_path_count; i++) list[i] = app->draft_paths[i];
    pmx_rule r;
    const bool ok = exact ? pmx_rule_from_app_paths(&r, app->draft_path_count, list)
                          : pmx_rule_from_apps(&r, app->draft_path_count, list);
    free((void *)list);
    if (ok) {
        memcpy(app->draft.app_pattern, r.app_pattern, sizeof(r.app_pattern));
        app->draft_exact = exact;
    }
    return ok;
}

/* Runs from the drop callback, outside any frame, and only touches the draft: the
 * profile stays as it is until the dialog is confirmed. */
void gui_drop_apps(void *user, int count, const char *const *paths) {
    gui_app *app = (gui_app *)user;
    char msg[PMX_MAX_PATH + 96];
    if (count <= 0 || paths == NULL) return;
    app->want_window = true; /* whatever comes of it, it is said in this window */
    if (app->confirm_open || app->exit_kind != GUI_EXIT_NONE || app->recovery_found ||
        (!app->draft_pending && igIsPopupOpen_Str("", ImGuiPopupFlags_AnyPopup))) {
        gui_app_error(app, "Close the open dialog first, then drop the files again.");
        return;
    }
    if (count > DRAFT_MAX_FILES) {
        gui_app_error(app, "That is too many files for one rule. Drop only the programs you need.");
        return;
    }
    const bool adding = app->draft_pending && app->draft_path_count > 0;
    const int before = adding ? app->draft_path_count : 0;
    if (!adding) app->draft_path_count = 0;
    const char *why = NULL;
    const char *who = "";
    for (int i = 0; i < count && why == NULL; i++) {
        char target[PMX_MAX_PATH];
        const char *path = paths[i] ? paths[i] : "";
        who = base_name(path);
        if (strlen(path) >= sizeof(target)) {
            why = "has a path that is too long";
        } else if (guix_path_kind(path) == GUIX_PATH_FOLDER) {
            why = "is a folder. Drop the program's .exe file";
        } else if (ends_with(path, ".lnk")) {
            if (!guix_resolve_shortcut(path, target, sizeof(target)) ||
                !ends_with(target, ".exe"))
                why = "is a shortcut that does not lead to a program";
            else
                path = target;
        } else if (!ends_with(path, ".exe")) {
            why = "is not a program (.exe)";
        }
        if (why == NULL && !draft_add_path(app, path)) why = "did not fit in memory";
    }
    if (why != NULL) {
        app->draft_path_count = before;
        char name[121];
        gui_copy(name, who, sizeof(name));
        snprintf(msg, sizeof(msg), "\"%s\" %s.", name, why);
        gui_app_error(app, msg);
        return;
    }
    if (!adding) {
        const bool keep = app->draft_pending; /* a draft made from a connection */
        if (!keep) {
            pmx_rule_init(&app->draft);
            app->draft.action = PMX_ACTION_PROXY;
            app->draft_first = false;
        }
        app->draft_exact = false;
    }
    if (!draft_patterns(app, app->draft_exact) && !draft_patterns(app, !app->draft_exact)) {
        app->draft_path_count = before;
        gui_app_error(app, "These programs do not fit in one rule. Drop fewer at a time.");
        return;
    }
    if (!adding || app->draft_path_count > 1) {
        if (app->draft_path_count == 1)
            gui_copy(app->draft.name, base_name(app->draft_paths[0]), sizeof(app->draft.name));
        else if (before <= 1)
            pmx_strlcpy(app->draft.name, "App group", sizeof(app->draft.name));
    }
    default_target(pmx_engine_profile(app->engine), &app->draft);
    pmx_strlcpy(app->draft_title, "New app rule", sizeof(app->draft_title));
    app->status_msg_until = 0; /* whatever was wrong with an earlier drop */
    app->draft_pending = true;
}

void gui_draft_from_event(gui_app *app, const pmx_conn_event *e) {
    if (app->draft_pending) return;
    pmx_rule *d = &app->draft;
    pmx_rule_init(d);
    app->draft_path_count = 0;
    app->draft_exact = false;
    gui_copy(d->name, e->app_name, sizeof(d->name));
    /* A name with a pattern character would match more than this program. */
    if (e->app_name[0] && strpbrk(e->app_name, ";*?") == NULL) {
        pmx_strlcpy(d->app_pattern, e->app_name, sizeof(d->app_pattern));
        if (e->app_path[0]) draft_add_path(app, e->app_path);
    }
    if (strpbrk(e->host, ";*?") == NULL)
        pmx_strlcpy(d->host_pattern, e->host, sizeof(d->host_pattern));
    snprintf(d->port_spec, sizeof(d->port_spec), "%u", (unsigned)e->port);
    d->action = PMX_ACTION_PROXY;
    default_target(pmx_engine_profile(app->engine), d);
    /* The connection is already decided by some rule, so a new one only does
     * anything ahead of it. */
    app->draft_first = true;
    pmx_strlcpy(app->draft_title, "New rule from connection", sizeof(app->draft_title));
    app->draft_pending = true;
}

bool gui_draft_create(gui_app *app) {
    pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_rule *added = pmx_profile_add_rule(pf);
    if (added == NULL) return false;
    app->draft.id = added->id;
    app->draft.enabled = true;
    if (app->draft.action != PMX_ACTION_PROXY) {
        app->draft.target_kind = PMX_TARGET_NONE;
        app->draft.target_id = PMX_ID_NONE;
    }
    *added = app->draft;
    if (app->draft_first) pmx_profile_move_rule(pf, pf->rule_count - 1, 0);
    app->sel_rule = app->scroll_rule = app->draft.id;
    app->rule_filter[0] = '\0';
    app->nav = GUI_NAV_RULES;
    app->draft_pending = false;
    app->draft_path_count = 0;
    gui_commit(app, "Create rule");
    gui_app_status(app, "Rule created.");
    app->status_undo = true;
    return true;
}

/* Which rule catches this program today, and whether the new one would get
 * anything at all where it is about to be placed. */
static void draft_preview(gui_app *app) {
    const gui_theme *t = &app->theme;
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    const pmx_rule *d = &app->draft;
    char line[PMX_MAX_NAME * 2 + 160];

    if (app->draft_path_count > 0 || d->app_pattern[0]) {
        int first = -2;
        bool same = true;
        const int n = app->draft_path_count > 0 ? app->draft_path_count : 1;
        for (int i = 0; i < n; i++) {
            pmx_conn_query q;
            memset(&q, 0, sizeof(q));
            const char *path = app->draft_path_count > 0 ? app->draft_paths[i] : NULL;
            q.app_name = path ? base_name(path) : d->app_pattern;
            q.app_path = path;
            q.host = d->host_pattern[0] ? d->host_pattern : NULL;
            q.port = (pmx_port)atoi(d->port_spec);
            const int m = pmx_profile_first_match(pf, &q);
            if (first == -2) first = m;
            else if (m != first) same = false;
        }
        if (!same) {
            pmx_strlcpy(line, "Today different rules decide about these apps.", sizeof(line));
        } else if (first < 0) {
            snprintf(line, sizeof(line), "Today no rule decides about %s. Default applies: %s.",
                     n > 1 ? "them" : "it", pmx_action_str(pf->default_rule.action));
        } else {
            snprintf(line, sizeof(line), "Today rule %d decides: \"%s\", %s.", first + 1,
                     rule_name(&pf->rules[first]), pmx_action_str(pf->rules[first].action));
        }
        gui_paragraph(line);
    }

    if (pmx_profile_copy(&app->preview, pf) != PMX_OK) return;
    pmx_rule *r = pmx_profile_add_rule(&app->preview);
    if (r == NULL) return;
    const pmx_id id = r->id;
    *r = *d;
    r->id = id;
    r->enabled = true;
    size_t at = app->preview.rule_count - 1;
    if (app->draft_first && pmx_profile_move_rule(&app->preview, at, 0) == PMX_OK) at = 0;
    const int by = pmx_profile_shadowed_by(&app->preview, at);
    if (by >= 0) {
        snprintf(line, sizeof(line), "Down there it would never be used: rule %d, \"%s\", "
                 "catches the same connections first.", by + 1,
                 rule_name(&app->preview.rules[by]));
        gui_note(GUI_ICON_ALERT, line, t->warn);
    }
}

static void draft_input(const char *id, const char *hint, char *buf, size_t cap) {
    igSetNextItemWidth(-1);
    igInputTextWithHint(id, hint, buf, cap, 0, NULL, NULL);
}

void gui_rule_draft(gui_app *app) {
    if (!app->draft_pending) return;
    /* Another dialog that is already up goes first. */
    if (!igIsPopupOpen_Str("##appdraft", 0)) {
        if (igIsPopupOpen_Str("", ImGuiPopupFlags_AnyPopup)) return;
        igOpenPopup_Str("##appdraft", 0);
    }
    static const float two[] = {1.7f, 1};
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    pmx_rule *d = &app->draft;
    gui_dialog_next(520);
    if (!igBeginPopupModal("##appdraft", NULL, ImGuiWindowFlags_NoTitleBar |
                                               ImGuiWindowFlags_AlwaysAutoResize))
        return;
    gui_dialog_title(GUI_ICON_ROUTE, app->draft_title);

    if (app->draft_path_count > 0) {
        char names[180] = "";
        size_t used = 0;
        int shown = 0;
        for (int i = 0; i < app->draft_path_count; i++) {
            const char *b = base_name(app->draft_paths[i]);
            const size_t need = strlen(b) + 2;
            if (used + need + 16 > sizeof(names)) break;
            used += (size_t)snprintf(names + used, sizeof(names) - used, "%s%s",
                                     i ? ", " : "", b);
            shown++;
        }
        if (shown < app->draft_path_count)
            snprintf(names + used, sizeof(names) - used, "%s%d%s", shown ? " and " : "",
                     app->draft_path_count - shown, shown ? " more" : " apps");
        gui_note(GUI_ICON_LIST, names, t->accent);
        static const char *const one[] = {"In any folder", "Only this file"};
        static const char *const many[] = {"In any folder", "Only these files"};
        gui_field_label("Applies to the app");
        int exact = app->draft_exact;
        if (gui_segmented("##scope", app->draft_path_count > 1 ? many : one, 2, &exact, NULL, 0) &&
            !draft_patterns(app, exact != 0))
            gui_app_error(app, "The full paths do not fit in one rule. Drop fewer apps at a time.");
        if (app->draft_exact) {
            const int more = app->draft_path_count - 1;
            gui_cell(app->draft_paths[0], t->text_dim, GUIX_MONO);
            if (more > 0) igTextDisabled("and %d more", more);
        }
    } else {
        gui_field_label("App");
        draft_input("##app", "any", d->app_pattern, sizeof(d->app_pattern));
    }
    gui_field_label("Rule name");
    draft_input("##name", "Rule name", d->name, sizeof(d->name));
    if (gui_grid_begin("##dest", 2, two)) {
        gui_grid_next();
        destination_label(t, "Destination", d->host_pattern);
        draft_input("##host", "any", d->host_pattern, sizeof(d->host_pattern));
        gui_grid_next();
        gui_field_label("Ports");
        draft_input("##ports", "any", d->port_spec, sizeof(d->port_spec));
        gui_grid_end();
    }
    gui_field_label("Action");
    if (action_choice(app, d)) default_target(pf, d);
    const char *problem = NULL;
    if (d->action == PMX_ACTION_PROXY) {
        problem = gui_target_problem(pf, d->target_kind, d->target_id);
        if (problem == NULL || any_target(pf)) {
            gui_field_label("Through");
            route_combo(app, d);
        } else {
            /* Nothing to choose from: offer the way to fix that instead. */
            problem = "";
            if (gui_note_button(GUI_ICON_ALERT, "No proxy is ready yet. Set one up and turn it on.",
                                "Open proxy servers", t->warn)) {
                app->nav = GUI_NAV_PROXIES;
                app->draft_pending = false;
                app->draft_path_count = 0;
                igCloseCurrentPopup();
            }
        }
    }
    if (problem == NULL && pmx_port_spec_validate(d->port_spec) != PMX_OK)
        problem = "Write ports like 80,443,8000-8080.";
    if (problem == NULL && d->name[0] == '\0') problem = "Give the rule a name.";
    static const char *const places[] = {"Before all other rules", "After all other rules"};
    gui_field_label("Place it");
    int place = app->draft_first ? 0 : 1;
    if (gui_segmented("##place", places, 2, &place, NULL, 0)) app->draft_first = place == 0;
    gui_vspace(1 * s);
    draft_preview(app);
    if (problem != NULL && problem[0]) gui_note(GUI_ICON_ALERT, problem, t->warn);
    gui_vspace(4 * s);

    igBeginDisabled(problem != NULL);
    const bool create = gui_primary_button("Create rule", GUI_ICON_CHECK);
    igEndDisabled();
    if ((create || (gui_dialog_accept() && problem == NULL))) {
        gui_act_queue(app, GUI_ACT_CREATE_DRAFT, PMX_ID_NONE);
        igCloseCurrentPopup();
    }
    igSameLine(0, 8 * s);
    if (gui_secondary_button("Cancel", GUI_ICON_CROSS) || gui_dialog_cancel()) {
        app->draft_pending = false;
        app->draft_path_count = 0;
        igCloseCurrentPopup();
    }
    igEndPopup();
}

/* ---- editor -------------------------------------------------------------- */

static void rule_editor(gui_app *app, pmx_rule *r, size_t index) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    static const float two[] = {1.25f, 1};
    char title[PMX_MAX_NAME + 32];

    igPushID_Int((int)r->id);
    snprintf(title, sizeof(title), "Rule %zu", index + 1);
    gui_card_title(title, 0);
    const int by = index < app->shadow_count ? app->shadow[index] : -1;
    if (by >= 0 && (size_t)by < pf->rule_count) {
        char msg[PMX_MAX_NAME + 128];
        snprintf(msg, sizeof(msg), "Never used. Rule %d, \"%s\", catches the same "
                 "connections first.", by + 1, rule_name(&pf->rules[by]));
        if (gui_note_button(GUI_ICON_ALERT, msg, "Move above it", t->warn))
            gui_act_move(app, index, (size_t)by);
    }
    if (gui_grid_begin("##dest", 2, two)) {
        gui_grid_next();
        gui_field_label("Apps");
        if (gui_text(app, "##app", "any   (chrome.exe;code.exe)", r->app_pattern,
                     sizeof(r->app_pattern)))
            gui_commit(app, "Change apps of rule");
        gui_grid_next();
        gui_field_label("Name");
        if (gui_text(app, "##name", "Rule name", r->name, sizeof(r->name)))
            gui_commit(app, "Rename rule");
        gui_grid_next();
        destination_label(t, "Destinations", r->host_pattern);
        if (gui_text(app, "##host", "any   (*.example.com;10.*)", r->host_pattern,
                     sizeof(r->host_pattern)))
            gui_commit(app, "Change destinations of rule");
        gui_grid_next();
        gui_field_label("Ports");
        if (gui_text(app, "##ports", "any   (80,443)", r->port_spec, sizeof(r->port_spec)))
            gui_commit(app, "Change ports of rule");
        gui_grid_next();
        gui_field_label("Action");
        if (action_choice(app, r)) {
            default_target(pf, r);
            gui_commit(app, "Change rule action");
        }
        gui_grid_next();
        if (r->action == PMX_ACTION_PROXY) {
            gui_field_label("Through");
            if (route_combo(app, r)) gui_commit(app, "Change rule route");
        }
        gui_grid_end();
    }
    if (pmx_port_spec_validate(r->port_spec) != PMX_OK)
        gui_note(GUI_ICON_ALERT, "Write ports like 80,443,8000-8080.", t->warn);
    if (!app->es.backend_host_names && pmx_host_pattern_needs_names(r->host_pattern))
        gui_note(GUI_ICON_ALERT, "Host names are not visible to rules here, so this pattern "
                 "never matches. Use an address such as 10.*.", t->warn);
    if (r->action == PMX_ACTION_PROXY) {
        const char *problem = gui_target_problem(pf, r->target_kind, r->target_id);
        if (problem != NULL) gui_note(GUI_ICON_ALERT, problem, t->warn);
    }
    gui_vspace(4 * s);
    igBeginDisabled(index == 0);
    if (gui_icon_button("##up", GUI_ICON_UP, "Move up", GUI_BTN_GHOST))
        gui_act_move(app, index, index - 1);
    igEndDisabled();
    igSameLine(0, 2 * s);
    igBeginDisabled(index + 1 >= pf->rule_count);
    if (gui_icon_button("##down", GUI_ICON_DOWN, "Move down", GUI_BTN_GHOST))
        gui_act_move(app, index, index + 1);
    igEndDisabled();
    igSameLine(0, 8 * s);
    if (gui_secondary_button("Duplicate", GUI_ICON_PLUS))
        gui_act_queue(app, GUI_ACT_DUP_RULE, r->id);
    gui_flow(gui_button_width("Delete", true, 0));
    if (gui_danger_button("Delete", GUI_ICON_TRASH))
        gui_app_request_delete(app, GUI_ACT_DEL_RULE, r->id, r->name);
    igPopID();
}

/* ---- "which rule decides this?" ------------------------------------------ */

static void rule_tester(gui_app *app) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    static const float two[] = {2.2f, 1};
    gui_card_title("Try a connection", 0);
    gui_field_label("App");
    draft_input("##app", "chrome.exe", app->test_app, sizeof(app->test_app));
    if (gui_grid_begin("##dest", 2, two)) {
        gui_grid_next();
        gui_field_label("Destination");
        draft_input("##host", "example.com", app->test_host, sizeof(app->test_host));
        gui_grid_next();
        gui_field_label("Port");
        igSetNextItemWidth(-1);
        igInputInt("##port", &app->test_port, 0, 0, 0);
        if (app->test_port < 1) app->test_port = 1;
        if (app->test_port > 65535) app->test_port = 65535;
        gui_grid_end();
    }
    gui_vspace(2 * s);
    if (app->test_app[0] == '\0' && app->test_host[0] == '\0') {
        gui_paragraph("Enter an app or a destination to see which rule decides.");
        return;
    }
    pmx_conn_query q;
    memset(&q, 0, sizeof(q));
    q.app_name = app->test_app[0] ? app->test_app : NULL;
    q.host = app->test_host[0] ? app->test_host : NULL;
    q.port = (pmx_port)app->test_port;
    const pmx_decision d = pmx_resolve_with_profile(pf, &q);
    const int m = pmx_profile_first_match(pf, &q);
    const float *c = d.verdict == PMX_VERDICT_PROXY ? t->accent
                   : d.verdict == PMX_VERDICT_BLOCK ? t->danger : t->ok;
    gui_verdict_chip(pmx_verdict_str(d.verdict), c);
    char line[PMX_MAX_NAME + PMX_MAX_LABEL + 48];
    if (m >= 0) snprintf(line, sizeof(line), "Rule %d, %s", m + 1, d.rule_name);
    else pmx_strlcpy(line, "No rule matches, Default applies", sizeof(line));
    igSameLine(0, 10 * s);
    float w;
    guix_content_avail(&w, NULL);
    igPushTextWrapPos(igGetCursorPosX() + w);
    igTextUnformatted(line, NULL);
    igPopTextWrapPos();
    if (d.verdict == PMX_VERDICT_PROXY) {
        snprintf(line, sizeof(line), "Through %s", d.via_label);
        gui_paragraph(line);
        if (d.via_count == 0)
            gui_note(GUI_ICON_ALERT, d.block_if_unroutable
                     ? "That route is not usable, so the connection is refused."
                     : "That route is not usable. Lockdown allows direct connections, so this "
                       "one goes out without a proxy.",
                     d.block_if_unroutable ? t->warn : t->danger);
    }
    if (m >= 0) {
        gui_vspace(1 * s);
        if (gui_ghost_button("Show rule", GUI_ICON_FILTER))
            app->sel_rule = app->scroll_rule = pf->rules[m].id;
    }
}

/* ---- table --------------------------------------------------------------- */

/* Proving that one rule hides another compares every pair, so do it once per
 * edit and not once per frame. */
static void refresh_shadows(gui_app *app) {
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    if (app->shadow_rev == app->edit_rev && app->shadow_count == pf->rule_count) return;
    if (pf->rule_count > app->shadow_cap) {
        int *p = (int *)realloc(app->shadow, pf->rule_count * sizeof(int));
        if (p == NULL) return;
        app->shadow = p;
        app->shadow_cap = pf->rule_count;
    }
    for (size_t i = 0; i < pf->rule_count; i++)
        app->shadow[i] = pf->rules[i].enabled ? pmx_profile_shadowed_by(pf, i) : -1;
    app->shadow_count = pf->rule_count;
    app->shadow_rev = app->edit_rev;
}

static bool contains_ci(const char *hay, const char *needle) {
    const size_t n = strlen(needle);
    for (; *hay; hay++) {
        size_t i = 0;
        while (i < n && hay[i] &&
               tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == n) return true;
    }
    return n == 0;
}

static void rule_row(gui_app *app, pmx_rule *r, size_t i, bool wide, bool can_drag) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    const pmx_profile *pf = pmx_engine_profile(app->engine);
    const float *ink = r->enabled ? t->text : t->text_faint;
    const float *dim = r->enabled ? t->text_dim : t->text_faint;
    igTableNextRow(0, 0);
    igPushID_Int((int)r->id);

    igTableNextColumn();
    char num[8];
    float x, y;
    guix_cursor_screen(&x, &y);
    snprintf(num, sizeof(num), "%zu", i + 1);
    igInvisibleButton("##grip", v2(38 * s, 24 * s), 0); /* the editor has keys for this */
    if (can_drag) {
        if (igIsItemHovered(0)) igSetMouseCursor(ImGuiMouseCursor_ResizeNS);
        gui_icon(GUI_ICON_GRIP, x - 2 * s, y + 5 * s, 14 * s, gui_theme_u32(t->text_faint));
        if (igBeginDragDropSource(0)) {
            const int from = (int)i;
            igSetDragDropPayload("PMX_RULE", &from, sizeof(from), 0);
            igTextUnformatted(rule_name(r), NULL);
            igEndDragDropSource();
        }
        if (igBeginDragDropTarget()) {
            const ImGuiPayload *pl = igAcceptDragDropPayload("PMX_RULE", 0);
            if (pl != NULL && pl->Data != NULL)
                gui_act_move(app, (size_t)*(const int *)pl->Data, i);
            igEndDragDropTarget();
        }
    }
    guix_draw_text_px(x + 17 * s, y + 4 * s, gui_theme_u32(t->text_faint), num, 15, GUIX_BODY);

    igTableNextColumn();
    if (gui_toggle("##on", &r->enabled))
        gui_commit(app, r->enabled ? "Turn on rule" : "Turn off rule");

    igTableNextColumn();
    guix_cursor_screen(&x, &y);
    if (igSelectable_Bool("##pick", app->sel_rule == r->id,
                          ImGuiSelectableFlags_SpanAllColumns |
                          ImGuiSelectableFlags_AllowOverlap, v2(0, 24 * s)))
        app->sel_rule = r->id;
    if (app->scroll_rule == r->id) {
        igSetScrollHereY(0.5f);
        app->scroll_rule = PMX_ID_NONE;
    }
    igSetCursorScreenPos(v2(x, y));
    const int by = i < app->shadow_count ? app->shadow[i] : -1;
    if (by >= 0 && (size_t)by < pf->rule_count) {
        gui_icon(GUI_ICON_ALERT, x, y + 3 * s, 18 * s, gui_theme_u32(t->warn));
        if (igIsMouseHoveringRect(v2(x, y), v2(x + 20 * s, y + 24 * s), true))
            igSetTooltip("Never used. Rule %d, \"%s\", catches the same connections first.",
                         by + 1, rule_name(&pf->rules[by]));
        igIndent(24 * s);
        gui_cell(rule_name(r), ink, GUIX_BODY);
        igUnindent(24 * s);
    } else {
        gui_cell(rule_name(r), ink, GUIX_BODY);
    }
    igTableNextColumn();
    gui_cell(r->app_pattern[0] ? r->app_pattern : "any", dim, GUIX_BODY);
    igTableNextColumn();
    char dest[PMX_MAX_PATTERN + PMX_MAX_PORTSPEC + 16];
    if (r->port_spec[0])
        snprintf(dest, sizeof(dest), "%s   port %s", r->host_pattern[0] ? r->host_pattern : "any",
                 r->port_spec);
    else
        pmx_strlcpy(dest, r->host_pattern[0] ? r->host_pattern : "any", sizeof(dest));
    gui_cell(dest, dim, GUIX_BODY);
    igTableNextColumn();
    gui_verdict_chip(pmx_action_str(r->action),
                     r->enabled ? action_color(t, r->action) : t->text_faint);
    char route[PMX_MAX_LABEL + 32] = "";
    if (r->action == PMX_ACTION_PROXY)
        pmx_profile_target_label(pf, r->target_kind, r->target_id, route, sizeof(route));
    if (wide) {
        igTableNextColumn();
        const bool broken = r->action == PMX_ACTION_PROXY && r->enabled &&
                            gui_target_problem(pf, r->target_kind, r->target_id) != NULL;
        gui_cell(route, broken ? t->warn : dim, GUIX_BODY);
        if (broken) igSetItemTooltip("%s", gui_target_problem(pf, r->target_kind, r->target_id));
    } else if (route[0]) {
        igSetItemTooltip("Through %s", route);
    }
    igPopID();
}

static void rule_table(gui_app *app, float max_h) {
    const gui_theme *t = &app->theme;
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    float w;
    guix_content_avail(&w, NULL);
    const bool wide = w > 720 * s;
    float h = (float)(pf->rule_count + 2) * 37 * s + 4 * s;
    if (h > max_h) h = max_h;
    if (!gui_table_begin("##rules", wide ? 7 : 6, ImGuiTableFlags_BordersInnerH |
                         ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingStretchProp, h))
        return;
    igTableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 40 * s, 0);
    igTableSetupColumn("On", ImGuiTableColumnFlags_WidthFixed, 44 * s, 0);
    igTableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch, 0.27f, 0);
    igTableSetupColumn("Apps", ImGuiTableColumnFlags_WidthStretch, 0.27f, 0);
    igTableSetupColumn("Destinations", ImGuiTableColumnFlags_WidthStretch, 0.26f, 0);
    igTableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 74 * s, 0);
    if (wide) igTableSetupColumn("Through", ImGuiTableColumnFlags_WidthStretch, 0.20f, 0);
    igTableSetupScrollFreeze(0, 1);
    gui_table_headers();
    const bool filtered = app->rule_filter[0] != '\0';
    size_t shown = 0;
    for (size_t i = 0; i < pf->rule_count; i++) {
        pmx_rule *r = &pf->rules[i];
        if (filtered && !contains_ci(r->name, app->rule_filter) &&
            !contains_ci(r->app_pattern, app->rule_filter) &&
            !contains_ci(r->host_pattern, app->rule_filter))
            continue;
        shown++;
        rule_row(app, r, i, wide, !filtered);
    }
    igTableNextRow(0, 0);
    igTableNextColumn();
    igTableNextColumn();
    igTableNextColumn();
    gui_cell(filtered && shown == 0 ? "No rule matches the filter" : "Default", t->text_dim,
             GUIX_BODY);
    igTableNextColumn();
    gui_cell("everything else", t->text_faint, GUIX_BODY);
    igTableNextColumn();
    igTableNextColumn();
    gui_verdict_chip(pmx_action_str(pf->default_rule.action),
                     action_color(t, pf->default_rule.action));
    igEndTable();
}

void panel_rules(gui_app *app) {
    const float s = guix_dpi_scale();
    pmx_profile *pf = pmx_engine_profile(app->engine);
    float w, h;
    guix_content_avail(&w, &h);
    refresh_shadows(app);

    gui_card_begin("##table", 0, 0);
    const bool filter = pf->rule_count > 8 || app->rule_filter[0];
    const float add_w = gui_button_width("Add rule", true, 0);
    const float filter_w = (w < 700 * s ? 150 : 220) * s;
    gui_card_title(w < 700 * s && filter ? "Rules" : "The first match wins",
                   add_w + (filter ? filter_w + 10 * s : 0));
    if (filter) {
        gui_search_input("##filter", "Filter", app->rule_filter, sizeof(app->rule_filter),
                         filter_w);
        igSameLine(0, 10 * s);
    }
    if (gui_primary_button("Add rule", GUI_ICON_PLUS)) {
        app->rule_filter[0] = '\0';
        gui_act_queue(app, GUI_ACT_ADD_RULE, PMX_ID_NONE);
    }
    gui_vspace(1 * s);
    /* Leave room for the editor below, so that picking a rule shows all of it. */
    const float most = h - 96 * s - (app->rule_editor_h > 0 ? app->rule_editor_h : 290 * s);
    rule_table(app, most > 200 * s ? most : 200 * s);
    gui_card_end();
    gui_vspace(2 * s);

    const bool stacked = w < 700 * s;
    const float gap = 14 * s;
    pmx_rule *sel = NULL;
    size_t index = 0;
    for (; index < pf->rule_count; index++)
        if (pf->rules[index].id == app->sel_rule) {
            sel = &pf->rules[index];
            break;
        }
    igBeginGroup();
    gui_card_begin("##edit", stacked ? w : (w - gap) * 0.58f, sel ? 0 : 196 * s);
    if (sel != NULL) rule_editor(app, sel, index);
    else if (gui_empty(GUI_ICON_FILTER, pf->rule_count
                       ? "Choose a rule to edit it."
                       : "Without rules every app follows Default. Drop an app here to make one.",
                       pf->rule_count ? NULL : "Add rule"))
        gui_act_queue(app, GUI_ACT_ADD_RULE, PMX_ID_NONE);
    gui_card_end();
    float y0, y1;
    guix_item_min(NULL, &y0);
    guix_item_max(NULL, &y1);
    if (sel != NULL) app->rule_editor_h = y1 - y0;
    igEndGroup();
    if (stacked) gui_vspace(2 * s);
    else igSameLine(0, gap);
    igBeginGroup();
    gui_card_begin("##try", stacked ? w : (w - gap) * 0.42f, 0);
    rule_tester(app);
    gui_card_end();
    igEndGroup();
}

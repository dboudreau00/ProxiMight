/*
 * pmx_history.h: undo and redo for profile edits.
 *
 * Holds bounded snapshots of a pmx_profile. The caller records one after each
 * committed edit; undo and redo copy a snapshot back into the live profile.
 * Snapshots hold credentials, so they are wiped when dropped. Single-threaded,
 * like the live profile itself.
 */
#ifndef PROXIMIGHT_PMX_HISTORY_H
#define PROXIMIGHT_PMX_HISTORY_H

#include "proximight/pmx_profile.h"

PMX_BEGIN_DECLS

typedef struct pmx_history pmx_history;

/* `initial` becomes the first restorable state and counts as saved. max_states
 * counts that one too; 0 picks a default. The oldest state goes first. */
pmx_history *pmx_history_create(const pmx_profile *initial, size_t max_states);
void pmx_history_destroy(pmx_history *h);

/* Forget everything and start again from `now` (after loading a profile). */
void pmx_history_reset(pmx_history *h, const pmx_profile *now);

/* Record the state after an edit. Does nothing when `now` equals the current
 * state. Drops any redo states. `label` names the edit ("Delete rule"). */
pmx_status pmx_history_record(pmx_history *h, const pmx_profile *now,
                              const char *label);

bool pmx_history_can_undo(const pmx_history *h);
bool pmx_history_can_redo(const pmx_history *h);
const char *pmx_history_undo_label(const pmx_history *h); /* "" when none */
const char *pmx_history_redo_label(const pmx_history *h);

/* Replace `live` with the previous / next state. PMX_ERR_STATE when none.
 *
 * Object ids come back exactly as they were, so a selection held by id stays
 * valid (or resolves to nothing). live->path is left alone, and live->next_id
 * never moves back: an id that was handed out once is not reused, or the health
 * verdict and the selection of a removed proxy would land on a new one.
 *
 * An edit in `live` that was not recorded yet is recorded first. Undo then takes
 * back that edit, and redo has nothing left to redo (PMX_ERR_STATE). */
pmx_status pmx_history_undo(pmx_history *h, pmx_profile *live);
pmx_status pmx_history_redo(pmx_history *h, pmx_profile *live);

/* mark_saved remembers the current state (record a pending edit first) as the one
 * on disk. is_dirty is true when `live` differs from it, so undoing back to the
 * saved state is clean again. Cheap enough to ask every frame. */
void pmx_history_mark_saved(pmx_history *h);
bool pmx_history_is_dirty(const pmx_history *h, const pmx_profile *live);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_HISTORY_H */

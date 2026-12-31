/*
 * pmx_history.c: undo and redo as whole-profile snapshots.
 *
 * Profiles are small and edits are rare, so a snapshot per edit is cheaper than
 * describing every kind of change, and it cannot get one wrong.
 */
#include "proximight/pmx_history.h"

#include <stdlib.h>
#include <string.h>

#define HISTORY_DEFAULT_STATES 64u
#define HISTORY_MAX_STATES 1024u

typedef struct history_state {
    pmx_profile pf;
    char label[PMX_MAX_LABEL]; /* the edit that led to this state */
} history_state;

struct pmx_history {
    history_state *states; /* oldest first; [0, count) are valid */
    size_t max, count, cur;
    pmx_profile saved;
    bool saved_valid; /* false = the copy failed, so everything is dirty */
};

/* pmx_profile_free wipes the credentials before it releases them. */
static void drop_state(history_state *s) {
    pmx_profile_free(&s->pf);
    memset(s, 0, sizeof(*s));
}

static void drop_all(pmx_history *h) {
    for (size_t i = 0; i < h->count; i++) {
        drop_state(&h->states[i]);
    }
    h->count = 0;
    h->cur = 0;
}

static void set_saved(pmx_history *h, const pmx_profile *pf) {
    h->saved_valid = pmx_profile_copy(&h->saved, pf) == PMX_OK;
}

pmx_history *pmx_history_create(const pmx_profile *initial, size_t max_states) {
    if (initial == NULL) {
        return NULL;
    }
    if (max_states == 0) {
        max_states = HISTORY_DEFAULT_STATES;
    }
    if (max_states < 2) {
        max_states = 2; /* one step back is the least that makes sense */
    }
    if (max_states > HISTORY_MAX_STATES) {
        max_states = HISTORY_MAX_STATES;
    }
    pmx_history *h = (pmx_history *)calloc(1, sizeof(*h));
    if (h == NULL) {
        return NULL;
    }
    h->max = max_states;
    h->states = (history_state *)calloc(max_states, sizeof(*h->states));
    if (h->states == NULL ||
        pmx_profile_copy(&h->states[0].pf, initial) != PMX_OK) {
        pmx_history_destroy(h);
        return NULL;
    }
    h->count = 1;
    set_saved(h, initial);
    return h;
}

void pmx_history_destroy(pmx_history *h) {
    if (h == NULL) {
        return;
    }
    if (h->states != NULL) {
        for (size_t i = 0; i < h->max; i++) {
            drop_state(&h->states[i]);
        }
        free(h->states);
    }
    pmx_profile_free(&h->saved);
    free(h);
}

void pmx_history_reset(pmx_history *h, const pmx_profile *now) {
    if (h == NULL || now == NULL) {
        return;
    }
    /* Out of memory leaves no state at all: undo then has nothing to offer, and
     * the next record starts over. Better than undoing into another profile. */
    drop_all(h);
    if (pmx_profile_copy(&h->states[0].pf, now) == PMX_OK) {
        h->count = 1;
    } else {
        drop_state(&h->states[0]);
    }
    set_saved(h, now);
}

pmx_status pmx_history_record(pmx_history *h, const pmx_profile *now,
                              const char *label) {
    if (h == NULL || now == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (h->count > 0 && pmx_profile_equal(&h->states[h->cur].pf, now)) {
        return PMX_OK;
    }
    history_state fresh;
    memset(&fresh, 0, sizeof(fresh));
    pmx_status st = pmx_profile_copy(&fresh.pf, now);
    if (st != PMX_OK) {
        drop_state(&fresh);
        return st; /* history unchanged, redo included */
    }
    pmx_strlcpy(fresh.label, label, sizeof(fresh.label));

    if (h->count > 0) {
        for (size_t i = h->cur + 1; i < h->count; i++) {
            drop_state(&h->states[i]);
        }
        h->count = h->cur + 1;
    }
    if (h->count == h->max) {
        drop_state(&h->states[0]);
        memmove(&h->states[0], &h->states[1],
                (h->count - 1) * sizeof(h->states[0]));
        h->count--;
    }
    h->states[h->count] = fresh; /* moves the arrays, nothing left to free */
    h->cur = h->count++;
    return PMX_OK;
}

bool pmx_history_can_undo(const pmx_history *h) {
    return h != NULL && h->cur > 0;
}

bool pmx_history_can_redo(const pmx_history *h) {
    return h != NULL && h->cur + 1 < h->count;
}

const char *pmx_history_undo_label(const pmx_history *h) {
    return pmx_history_can_undo(h) ? h->states[h->cur].label : "";
}

const char *pmx_history_redo_label(const pmx_history *h) {
    return pmx_history_can_redo(h) ? h->states[h->cur + 1].label : "";
}

static pmx_status restore(pmx_history *h, pmx_profile *live, size_t to) {
    char path[PMX_MAX_PATH];
    pmx_strlcpy(path, live->path, sizeof(path));
    pmx_id next_id = live->next_id;
    pmx_status st = pmx_profile_copy(live, &h->states[to].pf);
    if (st != PMX_OK) {
        return st; /* the copy is all or nothing: live is unchanged */
    }
    pmx_strlcpy(live->path, path, sizeof(live->path));
    if (live->next_id < next_id) {
        live->next_id = next_id;
    }
    h->cur = to;
    return PMX_OK;
}

pmx_status pmx_history_undo(pmx_history *h, pmx_profile *live) {
    if (h == NULL || live == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_status st = pmx_history_record(h, live, "Edit");
    if (st != PMX_OK) {
        return st;
    }
    return h->cur > 0 ? restore(h, live, h->cur - 1) : PMX_ERR_STATE;
}

pmx_status pmx_history_redo(pmx_history *h, pmx_profile *live) {
    if (h == NULL || live == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_status st = pmx_history_record(h, live, "Edit");
    if (st != PMX_OK) {
        return st;
    }
    return h->cur + 1 < h->count ? restore(h, live, h->cur + 1) : PMX_ERR_STATE;
}

void pmx_history_mark_saved(pmx_history *h) {
    if (h != NULL && h->count > 0) {
        set_saved(h, &h->states[h->cur].pf);
    }
}

bool pmx_history_is_dirty(const pmx_history *h, const pmx_profile *live) {
    return h != NULL && live != NULL &&
           !(h->saved_valid && pmx_profile_equal(&h->saved, live));
}

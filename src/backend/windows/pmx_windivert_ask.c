#include "pmx_windivert_ask.h"

#include "proximight/pmx_net.h"
#include "proximight/pmx_thread.h"

#include <stdlib.h>
#include <string.h>

typedef struct report {
    pmx_conn_key key;
    pmx_report is;
    uint64_t before; /* the id of the previous one with the same hash */
    uint64_t started;
    bool open; /* no connection has been given to it yet */
    bool looked_up;
} report;

typedef struct waiting {
    pmx_question q;
    uint64_t due_ms;
} waiting;

struct pmx_ask {
    pmx_mutex *mutex;
    pmx_cond *asked, *reported;
    waiting *w; /* in the order they were asked */
    size_t w_len, w_cap;
    report *r; /* id & r_mask is where it is, until a newer one needs the place */
    uint64_t *latest; /* hash of the key -> id of the newest */
    uint64_t r_mask, last, looked_at;
    int64_t max_age;
    bool stop;
};

pmx_ask *pmx_ask_create(size_t max_questions, size_t max_reports, int64_t max_age_ticks) {
    pmx_ask *a = (pmx_ask *)calloc(1, sizeof(*a));
    if (a == NULL) {
        return NULL;
    }
    a->mutex = pmx_mutex_create();
    a->asked = pmx_cond_create();
    a->reported = pmx_cond_create();
    a->w = (waiting *)calloc(max_questions, sizeof(*a->w));
    a->r = (report *)calloc(max_reports, sizeof(*a->r));
    a->latest = (uint64_t *)calloc(max_reports, sizeof(*a->latest));
    a->w_cap = max_questions;
    a->r_mask = max_reports - 1;
    a->max_age = max_age_ticks;
    if (a->mutex == NULL || a->asked == NULL || a->reported == NULL || a->w == NULL ||
        a->r == NULL || a->latest == NULL || (max_reports & (max_reports - 1)) != 0) {
        pmx_ask_destroy(a);
        return NULL;
    }
    return a;
}

void pmx_ask_destroy(pmx_ask *a) {
    if (a == NULL) {
        return;
    }
    pmx_mutex_destroy(a->mutex);
    pmx_cond_destroy(a->asked);
    pmx_cond_destroy(a->reported);
    free(a->w);
    free(a->r);
    free(a->latest);
    free(a);
}

static uint64_t *latest_of(pmx_ask *a, const pmx_conn_key *k) {
    uint64_t w[5] = {0, 0, 0, 0, 0}, h = 0;
    memcpy(w, k, sizeof(*k));
    for (int i = 0; i < 5; i++) {
        h = (h ^ w[i]) * 0x9E3779B97F4A7C15ull;
        h ^= h >> 29;
    }
    return &a->latest[h & a->r_mask];
}

static report *find(pmx_ask *a, uint64_t id) {
    report *r = &a->r[id & a->r_mask];
    return id != 0 && r->is.id == id ? r : NULL;
}

void pmx_ask_report(pmx_ask *a, const pmx_conn_key *key, uint32_t pid, int64_t at) {
    pmx_mutex_lock(a->mutex);
    const uint64_t id = ++a->last;
    report *r = &a->r[id & a->r_mask];
    uint64_t *latest = latest_of(a, key);
    r->key = *key;
    r->is.id = id;
    r->is.pid = pid;
    r->is.at = at;
    r->before = *latest;
    r->started = 0;
    r->open = true;
    r->looked_up = pid <= PMX_SYSTEM_PID; /* that one is what it is */
    *latest = id;
    pmx_mutex_unlock(a->mutex);
    pmx_cond_signal(a->reported);
}

/* Who opened the connection this packet starts?
 *
 * Only reports from before the packet count. A program connects first and its SYN
 * leaves a moment later, whereas Windows also reports a connect, by its own process,
 * AFTER another driver has put a packet back. For the same reason a real process
 * beats the system: when that driver sits above this program, both reports are older
 * than the packet that arrives here. All of them are used up together, so that the
 * next connection between the same endpoints does not inherit one. */
static void take_report(pmx_ask *a, pmx_question *q) {
    const report *best = NULL;
    for (report *r = find(a, *latest_of(a, &q->key)); r != NULL; r = find(a, r->before)) {
        if (!r->open || r->is.at > q->seen_at ||
            memcmp(&r->key, &q->key, sizeof(r->key)) != 0) {
            continue;
        }
        r->open = false;
        if (r->is.at < q->not_before || q->seen_at - r->is.at > a->max_age) {
            continue;
        }
        const bool real = r->is.pid > PMX_SYSTEM_PID;
        const bool best_real = best != NULL && best->is.pid > PMX_SYSTEM_PID;
        if (best == NULL || real > best_real ||
            (real == best_real && r->is.at > best->is.at)) {
            best = r;
        }
    }
    if (best != NULL) {
        q->from = best->is;
    }
}

bool pmx_ask_push(pmx_ask *a, const pmx_question *q, uint64_t now_ms, int wait_ms) {
    pmx_mutex_lock(a->mutex);
    bool ok = a->w_len < a->w_cap && !a->stop;
    if (ok) {
        waiting *w = &a->w[a->w_len++];
        w->q = *q;
        memset(&w->q.from, 0, sizeof(w->q.from));
        if (q->reported) {
            take_report(a, &w->q);
        }
        w->due_ms = now_ms + (uint64_t)(wait_ms > 0 ? wait_ms : 0);
    }
    pmx_mutex_unlock(a->mutex);
    if (ok) {
        pmx_cond_signal(a->asked);
    }
    return ok;
}

bool pmx_ask_lookup(pmx_ask *a, pmx_report *out) {
    const report *next = NULL;
    pmx_mutex_lock(a->mutex);
    while (!a->stop && next == NULL) {
        if (a->looked_at == a->last) {
            pmx_cond_wait(a->reported, a->mutex);
            continue;
        }
        /* Those that had to make room for newer ones are left out. */
        const uint64_t kept = a->last > a->r_mask ? a->last - a->r_mask : 1;
        a->looked_at = a->looked_at + 1 > kept ? a->looked_at + 1 : kept;
        next = find(a, a->looked_at);
        if (next->looked_up) {
            next = NULL;
        }
    }
    if (next != NULL) {
        *out = next->is;
    }
    pmx_mutex_unlock(a->mutex);
    return next != NULL;
}

void pmx_ask_found(pmx_ask *a, uint64_t id, pmx_owner who, int64_t then) {
    pmx_mutex_lock(a->mutex);
    report *r = find(a, id);
    if (r != NULL) {
        r->started = who.started;
        r->looked_up = true;
    }
    for (uint64_t i = a->looked_at + 1; r != NULL && who.started != 0 && i <= a->last; i++) {
        report *more = find(a, i);
        if (more != NULL && !more->looked_up && more->is.pid == who.pid &&
            more->is.at >= r->is.at && more->is.at <= then) {
            more->started = who.started;
            more->looked_up = true;
        }
    }
    const bool someone_waits = a->w_len != 0;
    pmx_mutex_unlock(a->mutex);
    if (someone_waits) {
        pmx_cond_signal(a->asked);
    }
}

size_t pmx_ask_waiting(pmx_ask *a) {
    pmx_mutex_lock(a->mutex);
    const size_t n = a->w_len;
    pmx_mutex_unlock(a->mutex);
    return n;
}

/* Can this one be answered? A report that had to make room is as good as a program that
 * is gone: the process is known, and not what it was. */
static bool is_ready(pmx_ask *a, const waiting *w, uint64_t now, pmx_owner *who) {
    const report *r = find(a, w->q.from.id);
    who->pid = w->q.from.pid;
    who->started = r != NULL && r->looked_up ? r->started : 0;
    return r == NULL || r->looked_up || now >= w->due_ms;
}

bool pmx_ask_next(pmx_ask *a, pmx_question *q, pmx_owner *who, bool *known,
                  int idle_ms) {
    uint64_t give_up = pmx_now_ms() + (uint64_t)(idle_ms > 0 ? idle_ms : 0);
    pmx_mutex_lock(a->mutex);
    for (;;) {
        if (a->stop) {
            pmx_mutex_unlock(a->mutex);
            return false;
        }
        uint64_t now = pmx_now_ms();
        uint64_t wake = give_up;
        for (size_t i = 0; i < a->w_len; i++) {
            if (is_ready(a, &a->w[i], now, who)) {
                *q = a->w[i].q;
                *known = q->from.id != 0;
                memmove(&a->w[i], &a->w[i + 1],
                        (a->w_len - i - 1) * sizeof(a->w[0]));
                a->w_len--;
                pmx_mutex_unlock(a->mutex);
                return true;
            }
            if (a->w[i].due_ms < wake) {
                wake = a->w[i].due_ms;
            }
        }
        if (a->w_len == 0 && now >= give_up) {
            pmx_mutex_unlock(a->mutex);
            return false;
        }
        pmx_cond_wait_timed(a->asked, a->mutex, wake > now ? (int)(wake - now) : 1);
    }
}

void pmx_ask_stop(pmx_ask *a) {
    pmx_mutex_lock(a->mutex);
    a->stop = true;
    pmx_mutex_unlock(a->mutex);
    pmx_cond_broadcast(a->asked);
    pmx_cond_broadcast(a->reported);
}

bool pmx_ask_stopped(pmx_ask *a) {
    pmx_mutex_lock(a->mutex);
    bool s = a->stop;
    pmx_mutex_unlock(a->mutex);
    return s;
}

/* ---- held packets ------------------------------------------------------- */

typedef struct held {
    uint32_t slot, generation;
    uint64_t since_ms;
    size_t size;
    uint8_t *bytes; /* the caller's data about it, then the packet */
} held;

struct pmx_hold {
    held *h; /* in the order they arrived */
    size_t len, cap;
    size_t bytes, max_bytes;
    size_t per_connection;
    size_t meta_size, meta_room; /* room keeps the packet after it aligned */
};

pmx_hold *pmx_hold_create(size_t max_packets, size_t max_bytes,
                          size_t max_per_connection, size_t meta_size) {
    pmx_hold *h = (pmx_hold *)calloc(1, sizeof(*h));
    if (h == NULL) {
        return NULL;
    }
    h->h = (held *)calloc(max_packets, sizeof(*h->h));
    if (h->h == NULL) {
        free(h);
        return NULL;
    }
    h->cap = max_packets;
    h->max_bytes = max_bytes;
    h->per_connection = max_per_connection;
    h->meta_size = meta_size;
    h->meta_room = (meta_size + 15u) & ~(size_t)15u;
    return h;
}

void pmx_hold_destroy(pmx_hold *h) {
    if (h == NULL) {
        return;
    }
    for (size_t i = 0; i < h->len; i++) {
        free(h->h[i].bytes);
    }
    free(h->h);
    free(h);
}

bool pmx_hold_push(pmx_hold *h, uint32_t slot, uint32_t generation,
                   const void *packet, size_t size, const void *meta,
                   uint64_t now_ms) {
    if (h->len >= h->cap || h->bytes + size > h->max_bytes) {
        return false;
    }
    size_t same = 0;
    for (size_t i = 0; i < h->len; i++) {
        same += h->h[i].slot == slot && h->h[i].generation == generation;
    }
    if (same >= h->per_connection) {
        return false;
    }
    uint8_t *b = (uint8_t *)malloc(h->meta_room + size);
    if (b == NULL) {
        return false;
    }
    if (meta != NULL) {
        memcpy(b, meta, h->meta_size);
    }
    memcpy(b + h->meta_room, packet, size);
    held *n = &h->h[h->len++];
    n->slot = slot;
    n->generation = generation;
    n->since_ms = now_ms;
    n->size = size;
    n->bytes = b;
    h->bytes += size;
    return true;
}

size_t pmx_hold_take(pmx_hold *h, uint32_t slot, uint32_t generation,
                     pmx_hold_fn fn, void *user) {
    size_t kept = 0, taken = 0;
    for (size_t i = 0; i < h->len; i++) {
        held e = h->h[i];
        if (e.slot != slot || e.generation != generation) {
            h->h[kept++] = e;
            continue;
        }
        if (fn != NULL) {
            fn(user, e.bytes + h->meta_room, e.size, e.bytes);
        }
        h->bytes -= e.size;
        free(e.bytes);
        taken++;
    }
    h->len = kept;
    return taken;
}

size_t pmx_hold_expire(pmx_hold *h, uint64_t now_ms, uint64_t max_age_ms) {
    size_t kept = 0, dropped = 0;
    for (size_t i = 0; i < h->len; i++) {
        held e = h->h[i];
        if (now_ms <= e.since_ms || now_ms - e.since_ms <= max_age_ms) {
            h->h[kept++] = e;
            continue;
        }
        h->bytes -= e.size;
        free(e.bytes);
        dropped++;
    }
    h->len = kept;
    return dropped;
}

size_t pmx_hold_count(const pmx_hold *h) { return h->len; }

bool pmx_hold_half_full(const pmx_hold *h) {
    return h->len >= h->cap / 2 || h->bytes >= h->max_bytes / 2;
}

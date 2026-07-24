#include "proximight/pmx_nat.h"
#include "proximight/pmx_thread.h"

#include <stdlib.h>
#include <string.h>

typedef struct nat_slot {
    bool used;
    pmx_nat_entry e;
} nat_slot;

struct pmx_nat {
    nat_slot *slots;
    size_t capacity;
    size_t count;
    int ttl_ms;
    pmx_mutex *mutex; /* the socket and network pumps are different threads */
};

pmx_nat *pmx_nat_create(size_t capacity, int ttl_ms) {
    if (capacity == 0) {
        capacity = 512;
    }
    pmx_nat *n = (pmx_nat *)calloc(1, sizeof(*n));
    if (n == NULL) {
        return NULL;
    }
    n->slots = (nat_slot *)calloc(capacity, sizeof(nat_slot));
    if (n->slots == NULL) {
        free(n);
        return NULL;
    }
    n->mutex = pmx_mutex_create();
    if (n->mutex == NULL) {
        free(n->slots);
        free(n);
        return NULL;
    }
    n->capacity = capacity;
    n->ttl_ms = (ttl_ms > 0) ? ttl_ms : 120000;
    return n;
}

void pmx_nat_destroy(pmx_nat *n) {
    if (n == NULL) {
        return;
    }
    pmx_mutex_destroy(n->mutex);
    free(n->slots);
    free(n);
}

static bool expired(const pmx_nat *n, const nat_slot *s, uint64_t now_ms) {
    return (now_ms > s->e.created_ms) &&
           ((now_ms - s->e.created_ms) > (uint64_t)n->ttl_ms);
}

/* Caller holds the lock. */
static nat_slot *find_slot(pmx_nat *n, pmx_port src_port) {
    for (size_t i = 0; i < n->capacity; i++) {
        if (n->slots[i].used && n->slots[i].e.src_port == src_port) {
            return &n->slots[i];
        }
    }
    return NULL;
}

pmx_status pmx_nat_add(pmx_nat *n, uint32_t src_addr, pmx_port src_port,
                       uint32_t orig_dst_addr, pmx_port orig_dst_port,
                       uint64_t now_ms) {
    if (n == NULL || src_port == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    pmx_mutex_lock(n->mutex);

    /* Source ports are recycled by the OS, so an existing entry for this port
     * is stale by definition — replace it rather than leaving two. */
    nat_slot *slot = find_slot(n, src_port);
    if (slot == NULL) {
        for (size_t i = 0; i < n->capacity; i++) {
            if (!n->slots[i].used) {
                slot = &n->slots[i];
                slot->used = true;
                n->count++;
                break;
            }
        }
    }
    if (slot == NULL) {
        /* Full: evict the oldest rather than refusing to redirect.
         *
         * LEAK RISK (redirect path, currently unverified on the wire): for
         * long-lived flows the oldest entry by created_ms is an ACTIVE
         * connection. Evicting it means wd_net_pump's pmx_nat_find() misses, so
         * that flow's packets stop being rewritten and egress DIRECT to the real
         * destination — a silent proxy bypass. This triggers only above `capacity`
         * concurrent flows (1024 in the WinDivert backend), but it contradicts the
         * project's "fail closed rather than under-proxy" rule. Recommended fix:
         * reclaim an EXPIRED slot here, and if the table is full of live entries
         * FAIL (PMX_ERR_STATE) so the socket layer blocks the NEW connection
         * instead of un-proxying an old one; pair it with removing a flow's NAT
         * entry when its relay connection ends, so dead entries don't wedge the
         * table. See docs/PRIVACY-SECURITY.md. */
        nat_slot *oldest = NULL;
        for (size_t i = 0; i < n->capacity; i++) {
            if (oldest == NULL ||
                n->slots[i].e.created_ms < oldest->e.created_ms) {
                oldest = &n->slots[i];
            }
        }
        if (oldest == NULL) {
            pmx_mutex_unlock(n->mutex);
            return PMX_ERR_STATE;
        }
        slot = oldest;
    }

    slot->e.src_addr = src_addr;
    slot->e.src_port = src_port;
    slot->e.orig_dst_addr = orig_dst_addr;
    slot->e.orig_dst_port = orig_dst_port;
    slot->e.created_ms = now_ms;
    pmx_mutex_unlock(n->mutex);
    return PMX_OK;
}

bool pmx_nat_find(pmx_nat *n, pmx_port src_port, uint64_t now_ms,
                  pmx_nat_entry *out) {
    if (n == NULL || src_port == 0) {
        return false;
    }
    bool ok = false;
    pmx_mutex_lock(n->mutex);
    nat_slot *slot = find_slot(n, src_port);
    if (slot != NULL && !expired(n, slot, now_ms)) {
        if (out != NULL) {
            *out = slot->e;
        }
        ok = true;
    }
    pmx_mutex_unlock(n->mutex);
    return ok;
}

void pmx_nat_remove(pmx_nat *n, pmx_port src_port) {
    if (n == NULL) {
        return;
    }
    pmx_mutex_lock(n->mutex);
    nat_slot *slot = find_slot(n, src_port);
    if (slot != NULL) {
        slot->used = false;
        memset(&slot->e, 0, sizeof(slot->e));
        if (n->count > 0) {
            n->count--;
        }
    }
    pmx_mutex_unlock(n->mutex);
}

size_t pmx_nat_expire(pmx_nat *n, uint64_t now_ms) {
    if (n == NULL) {
        return 0;
    }
    size_t dropped = 0;
    pmx_mutex_lock(n->mutex);
    for (size_t i = 0; i < n->capacity; i++) {
        if (n->slots[i].used && expired(n, &n->slots[i], now_ms)) {
            n->slots[i].used = false;
            memset(&n->slots[i].e, 0, sizeof(n->slots[i].e));
            if (n->count > 0) {
                n->count--;
            }
            dropped++;
        }
    }
    pmx_mutex_unlock(n->mutex);
    return dropped;
}

size_t pmx_nat_count(pmx_nat *n) {
    if (n == NULL) {
        return 0;
    }
    pmx_mutex_lock(n->mutex);
    size_t c = n->count;
    pmx_mutex_unlock(n->mutex);
    return c;
}

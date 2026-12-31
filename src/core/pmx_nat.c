#include "proximight/pmx_nat.h"

#include <stdlib.h>
#include <string.h>

#define PORTS 65536u
#define ALIAS_FIRST 1024u
#define ALIAS_RESERVED 0xFFFFFFFFu

/* How long an entry stays once nothing keeps it alive. */
#define PENDING_MS 10000u  /* the verdict never came                          */
#define DIRECT_MS 60000u   /* long past the last repeated SYN                 */
#define UDP_IDLE_MS 120000u
#define REFUSED_MS 10000u  /* long enough to answer the retries the same way  */
#define UNANSWERED_MS 60000u /* the relay never took it and the SYNs stopped  */
#define FINISHED_MS 120000u  /* as long as the application's TIME_WAIT        */
#define STRAGGLER_MS 2000u /* how much later than the next one's a packet can come */

/* How long a fruitless search for room in a full table is remembered. */
#define RESCAN_MS 100u

/* What is known about a local port. */
enum {
    PORT_FREE = 0, /* nothing: packets pass without a lookup                     */
    PORT_ASKED,    /* a connection from it waits for its verdict: a packet that
                      matches no entry is dropped, and TCP repeats it            */
    PORT_GUARDED,  /* it carried a relayed or refused connection: such a packet
                      is refused                                                 */
    PORT_LEAVING   /* the same, but the system has used it again since, for one
                      that may go direct: free after a while, see pmx_nat_sweep  */
};

struct pmx_nat {
    pmx_nat_entry *e; /* slot 0 is never used, so index 0 means "none" */
    uint32_t cap;
    uint32_t free_head;
    uint32_t *bucket;
    uint32_t mask;
    uint64_t seed;

    uint32_t *alias[2]; /* alias port -> slot */
    uint32_t alias_cursor[2];
    uint8_t *guard[2];     /* local port -> PORT_* */
    uint32_t *leaving_ms[2]; /* since when it is PORT_LEAVING */
    uint16_t *relayed[2];  /* local port -> live relayed connections */
    int64_t *since[2];     /* local UDP port -> when its user changed */
    int64_t doubt;         /* the same for all of them                */

    size_t count, udp_count;
    size_t by_state[PMX_NAT_DEAD + 1];
    uint32_t sweep_pos, evict_pos;
    uint64_t full_until_ms;
};

static unsigned fam(uint8_t family) { return family == 6 ? 1u : 0u; }
static bool after(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }
static bool older(uint64_t now, uint64_t then, uint64_t ms) {
    return now > then && now - then > ms;
}

static uint32_t hash_key(const pmx_nat *n, const pmx_conn_key *k) {
    uint64_t w[5] = {0, 0, 0, 0, 0};
    memcpy(w, k, sizeof(*k));
    uint64_t h = n->seed;
    for (int i = 0; i < 5; i++) {
        h = (h ^ w[i]) * 0x9E3779B97F4A7C15ull;
        h ^= h >> 29;
    }
    return (uint32_t)(h ^ (h >> 32)) & n->mask;
}

pmx_nat *pmx_nat_create(size_t capacity) {
    if (capacity == 0) {
        capacity = 1024;
    }
    if (capacity > 1000000u) {
        capacity = 1000000u;
    }
    pmx_nat *n = (pmx_nat *)calloc(1, sizeof(*n));
    if (n == NULL) {
        return NULL;
    }
    uint32_t buckets = 64;
    while (buckets < capacity * 2) {
        buckets *= 2;
    }
    n->cap = (uint32_t)capacity;
    n->mask = buckets - 1;
    n->seed = (uint64_t)(uintptr_t)n * 0xD6E8FEB86659FD93ull;
    n->e = (pmx_nat_entry *)calloc(capacity + 1, sizeof(*n->e));
    n->bucket = (uint32_t *)calloc(buckets, sizeof(*n->bucket));
    bool ok = n->e != NULL && n->bucket != NULL;
    for (int f = 0; f < 2; f++) {
        n->alias[f] = (uint32_t *)calloc(PORTS, sizeof(uint32_t));
        n->guard[f] = (uint8_t *)calloc(PORTS, 1);
        n->relayed[f] = (uint16_t *)calloc(PORTS, sizeof(uint16_t));
        n->since[f] = (int64_t *)calloc(PORTS, sizeof(int64_t));
        n->leaving_ms[f] = (uint32_t *)calloc(PORTS, sizeof(uint32_t));
        n->alias_cursor[f] = ALIAS_FIRST;
        ok = ok && n->alias[f] != NULL && n->guard[f] != NULL &&
             n->relayed[f] != NULL && n->since[f] != NULL && n->leaving_ms[f] != NULL;
    }
    if (!ok) {
        pmx_nat_destroy(n);
        return NULL;
    }
    for (uint32_t i = 1; i <= n->cap; i++) {
        n->e[i].next = i < n->cap ? i + 1 : 0;
    }
    n->free_head = 1;
    n->sweep_pos = n->evict_pos = 1;
    return n;
}

void pmx_nat_destroy(pmx_nat *n) {
    if (n == NULL) {
        return;
    }
    free(n->e);
    free(n->bucket);
    for (int f = 0; f < 2; f++) {
        free(n->alias[f]);
        free(n->guard[f]);
        free(n->leaving_ms[f]);
        free(n->relayed[f]);
        free(n->since[f]);
    }
    free(n);
}

static void set_state(pmx_nat *n, pmx_nat_entry *e, pmx_nat_state s) {
    if (e->state != PMX_NAT_FREE) {
        n->by_state[e->state]--;
    }
    if (s != PMX_NAT_FREE) {
        n->by_state[s]++;
    }
    /* `relayed` counts the connections that could still send something. */
    if (e->state == PMX_NAT_RELAYED) {
        n->relayed[fam(e->key.family)][e->key.lport]--;
    }
    if (s == PMX_NAT_RELAYED) {
        n->relayed[fam(e->key.family)][e->key.lport]++;
    }
    e->state = s;
}

static void drop_alias(pmx_nat *n, pmx_nat_entry *e) {
    if (e->alias != 0) {
        n->alias[fam(e->key.family)][e->alias] = 0;
        e->alias = 0;
    }
}

static void unlink_key(pmx_nat *n, pmx_nat_entry *e) {
    uint32_t idx = (uint32_t)(e - n->e);
    uint32_t *link = &n->bucket[hash_key(n, &e->key)];
    while (*link != 0 && *link != idx) {
        link = &n->e[*link].next;
    }
    if (*link == idx) {
        *link = e->next;
    }
}

static void release(pmx_nat *n, pmx_nat_entry *e) {
    uint32_t idx = (uint32_t)(e - n->e);
    if (!e->replaced) {
        unlink_key(n, e);
    }
    drop_alias(n, e);
    if (e->key.proto == PMX_PROTO_UDP) {
        n->udp_count--;
    }
    set_state(n, e, PMX_NAT_FREE);
    n->count--;
    e->next = n->free_head;
    n->free_head = idx;
    n->full_until_ms = 0;
}

pmx_nat_entry *pmx_nat_find(pmx_nat *n, const pmx_conn_key *k) {
    for (uint32_t i = n->bucket[hash_key(n, k)]; i != 0; i = n->e[i].next) {
        if (memcmp(&n->e[i].key, k, sizeof(*k)) == 0) {
            return &n->e[i];
        }
    }
    return NULL;
}

/* True when the entry has run its course at `now`. With `pressed`, also when it
 * is only being kept for convenience and can go early. */
static bool finished(const pmx_nat *n, const pmx_nat_entry *e, uint64_t now,
                     bool pressed) {
    bool udp = e->key.proto == PMX_PROTO_UDP;
    switch (e->state) {
    case PMX_NAT_PENDING:
        return older(now, e->opened_ms, PENDING_MS);
    case PMX_NAT_DIRECT:
        if (udp) {
            return pressed || older(now, e->last_ms, UDP_IDLE_MS);
        }
        /* On a guarded port this entry is the only thing that says the
         * connection may pass, so it stays as long as the guard does. */
        return n->guard[fam(e->key.family)][e->key.lport] == PORT_FREE &&
               (pressed || older(now, e->last_ms, DIRECT_MS));
    case PMX_NAT_REFUSED:
        /* UDP counts from the verdict: an application that keeps sending must
         * see a changed rule. */
        return pressed ||
               older(now, udp ? e->opened_ms : e->last_ms, REFUSED_MS);
    case PMX_NAT_RELAYED:
        if (e->fin_app && e->fin_relay) {
            return pressed || older(now, e->last_ms, FINISHED_MS);
        }
        return !e->answered && older(now, e->last_ms, UNANSWERED_MS);
    case PMX_NAT_DEAD:
        return pressed || older(now, e->last_ms, FINISHED_MS);
    case PMX_NAT_FREE:
        break;
    }
    return false;
}

/* A new connection gets the key. If the question about the old one is still open, the
 * answer has to find it: what is held for it was sent by the program it is about. */
static void replace(pmx_nat *n, pmx_nat_entry *e, uint64_t now) {
    if (e->state != PMX_NAT_PENDING || finished(n, e, now, false)) {
        release(n, e);
        return;
    }
    unlink_key(n, e);
    e->next = 0;
    e->replaced = true;
}

/* Make room: one pass over the table from where the last one stopped. */
static bool evict(pmx_nat *n, uint64_t now, bool udp_only) {
    for (uint32_t seen = 0; seen < n->cap; seen++) {
        pmx_nat_entry *e = &n->e[n->evict_pos];
        n->evict_pos = n->evict_pos % n->cap + 1;
        if (e->state == PMX_NAT_FREE ||
            (udp_only && e->key.proto != PMX_PROTO_UDP)) {
            continue;
        }
        if (finished(n, e, now, true)) {
            release(n, e);
            return true;
        }
    }
    return false;
}

static pmx_nat_entry *acquire(pmx_nat *n, const pmx_conn_key *k, uint64_t now) {
    bool udp = k->proto == PMX_PROTO_UDP;
    if (udp && n->udp_count >= (n->cap + 1) / 2 && !evict(n, now, true)) {
        return NULL;
    }
    if (n->free_head == 0) {
        if (now < n->full_until_ms) {
            return NULL;
        }
        if (!evict(n, now, false)) {
            n->full_until_ms = now + RESCAN_MS;
            return NULL;
        }
    }
    uint32_t idx = n->free_head;
    pmx_nat_entry *e = &n->e[idx];
    uint32_t generation = e->generation + 1;
    n->free_head = e->next;
    memset(e, 0, sizeof(*e));
    e->generation = generation;
    e->key = *k;
    e->opened_ms = e->last_ms = now;
    uint32_t *head = &n->bucket[hash_key(n, k)];
    e->next = *head;
    *head = idx;
    n->count++;
    if (udp) {
        n->udp_count++;
    }
    set_state(n, e, PMX_NAT_PENDING);
    return e;
}

/* Aliases go round the whole range, so one is reused as late as possible: the
 * relay's side of an old connection may still be in TIME_WAIT under it. */
static bool take_alias(pmx_nat *n, pmx_nat_entry *e) {
    unsigned f = fam(e->key.family);
    for (uint32_t i = 0; i < PORTS - ALIAS_FIRST; i++) {
        uint32_t p = n->alias_cursor[f];
        n->alias_cursor[f] = p + 1 < PORTS ? p + 1 : ALIAS_FIRST;
        if (n->alias[f][p] == 0) {
            n->alias[f][p] = (uint32_t)(e - n->e);
            e->alias = (uint16_t)p;
            return true;
        }
    }
    return false;
}

void pmx_nat_reserve_alias(pmx_nat *n, uint8_t family, uint16_t port) {
    if (n->alias[fam(family)][port] == 0) {
        n->alias[fam(family)][port] = ALIAS_RESERVED;
    }
}

pmx_nat_act pmx_nat_tcp_out(pmx_nat *n, const pmx_conn_key *k,
                            const pmx_tcp_info *t, uint64_t now_ms,
                            pmx_nat_entry **out) {
    *out = NULL;
    unsigned f = fam(k->family);
    unsigned open_bits = t->flags & (PMX_TCP_SYN | PMX_TCP_ACK);
    bool syn = open_bits == PMX_TCP_SYN;
    if (!syn && n->guard[f][k->lport] == PORT_FREE) {
        return PMX_NAT_PASS;
    }

    pmx_nat_entry *e = pmx_nat_find(n, k);
    if (e != NULL && t->at < e->born) {
        return PMX_NAT_DROP; /* it is of the connection before, and was overtaken */
    }
    if (syn) {
        if (e != NULL && e->isn == t->seq) { /* the same SYN again */
            e->last_ms = now_ms;
            *out = e;
            switch (e->state) {
            case PMX_NAT_PENDING: return PMX_NAT_WAIT;
            case PMX_NAT_DIRECT:  return PMX_NAT_PASS;
            case PMX_NAT_RELAYED: return PMX_NAT_TO_RELAY;
            default:              return PMX_NAT_REFUSE;
            }
        }
        if (e != NULL) {
            replace(n, e, now_ms); /* same endpoints, new connection: the old is gone */
        }
        e = acquire(n, k, now_ms);
        if (e != NULL && !take_alias(n, e)) {
            release(n, e);
            e = NULL;
        }
        if (e == NULL) {
            n->guard[f][k->lport] = PORT_GUARDED;
            return PMX_NAT_REFUSE;
        }
        if (n->guard[f][k->lport] == PORT_FREE) {
            n->guard[f][k->lport] = PORT_ASKED;
        } else if (n->guard[f][k->lport] == PORT_LEAVING) {
            n->guard[f][k->lport] = PORT_GUARDED; /* it depends on this one now */
        }
        e->born = t->at;
        e->isn = t->seq;
        e->app_next = t->seq + 1 + t->payload;
        *out = e;
        return PMX_NAT_ASK;
    }

    if (e == NULL) {
        if (open_bits == (PMX_TCP_SYN | PMX_TCP_ACK)) {
            /* A server on this machine answering someone. The port it listens on
             * was guarded by an earlier connection; let this one through. */
            e = acquire(n, k, now_ms);
            if (e != NULL) {
                e->born = t->at;
                set_state(n, e, PMX_NAT_DIRECT);
            }
            *out = e;
            return PMX_NAT_PASS;
        }
        return (t->flags & PMX_TCP_RST) || n->guard[f][k->lport] == PORT_ASKED
                   ? PMX_NAT_DROP
                   : PMX_NAT_REFUSE;
    }

    e->last_ms = now_ms;
    *out = e;
    switch (e->state) {
    case PMX_NAT_DIRECT:
        return PMX_NAT_PASS;
    case PMX_NAT_RELAYED: {
        uint32_t next = t->seq + t->payload + ((t->flags & PMX_TCP_FIN) ? 1u : 0u);
        if (after(next, e->app_next)) {
            e->app_next = next;
        }
        if (t->flags & PMX_TCP_ACK) {
            e->app_ack = t->ack;
        }
        if (t->flags & PMX_TCP_FIN) {
            e->fin_app = true;
        }
        if (t->flags & PMX_TCP_RST) {
            set_state(n, e, PMX_NAT_DEAD); /* passed on so the relay stops too */
        }
        return PMX_NAT_TO_RELAY;
    }
    case PMX_NAT_PENDING:
        return PMX_NAT_DROP;
    default:
        return (t->flags & PMX_TCP_RST) ? PMX_NAT_DROP : PMX_NAT_REFUSE;
    }
}

pmx_nat_act pmx_nat_tcp_from_relay(pmx_nat *n, uint8_t family, uint16_t alias,
                                   const pmx_tcp_info *t, uint64_t now_ms,
                                   pmx_nat_entry **out) {
    *out = NULL;
    uint32_t idx = n->alias[fam(family)][alias];
    if (idx == 0 || idx == ALIAS_RESERVED) {
        return PMX_NAT_DROP;
    }
    pmx_nat_entry *e = &n->e[idx];
    if (e->state != PMX_NAT_RELAYED) {
        return PMX_NAT_DROP;
    }
    if ((t->flags & PMX_TCP_RST) && !e->answered) {
        /* The relay's queue was full for a moment. The application repeats its
         * SYN by itself; a reset would make it give up instead. */
        return PMX_NAT_DROP;
    }
    e->last_ms = now_ms;
    *out = e;
    uint32_t next = t->seq + t->payload +
                    ((t->flags & (PMX_TCP_SYN | PMX_TCP_FIN)) ? 1u : 0u);
    if (!e->answered) {
        e->answered = true;
        e->relay_next = next;
    } else if (after(next, e->relay_next)) {
        e->relay_next = next;
    }
    if (t->flags & PMX_TCP_FIN) {
        e->fin_relay = true;
    }
    if (t->flags & PMX_TCP_RST) {
        set_state(n, e, PMX_NAT_DEAD);
    }
    return PMX_NAT_TO_APP;
}

static void later(int64_t *t, int64_t at) {
    if (at > *t) {
        *t = at;
    }
}

void pmx_nat_udp_user(pmx_nat *n, uint8_t family, uint16_t lport, int64_t at) {
    later(&n->since[fam(family)][lport], at);
}

int64_t pmx_nat_udp_since(const pmx_nat *n, uint8_t family, uint16_t lport) {
    return n->since[fam(family)][lport];
}

void pmx_nat_udp_doubt(pmx_nat *n, int64_t at) { later(&n->doubt, at); }

pmx_nat_act pmx_nat_udp_out(pmx_nat *n, const pmx_conn_key *k, uint64_t now_ms,
                            int64_t at, pmx_nat_entry **out) {
    if (at < n->since[fam(k->family)][k->lport]) {
        *out = NULL;
        return PMX_NAT_DROP; /* overtaken: somebody else may have the port by now */
    }
    pmx_nat_entry *e = pmx_nat_find(n, k);
    if (e != NULL && (finished(n, e, now_ms, false) || e->born < n->doubt ||
                      e->born < n->since[fam(k->family)][k->lport])) {
        replace(n, e, now_ms);
        e = NULL;
    }
    if (e == NULL) {
        e = acquire(n, k, now_ms);
        if (e != NULL) {
            e->born = at;
        }
        *out = e;
        return e != NULL ? PMX_NAT_ASK : PMX_NAT_DROP;
    }
    e->last_ms = now_ms;
    *out = e;
    switch (e->state) {
    case PMX_NAT_PENDING: return PMX_NAT_WAIT;
    case PMX_NAT_DIRECT:  return PMX_NAT_PASS;
    default:              return PMX_NAT_REFUSE;
    }
}

uint32_t pmx_nat_slot(const pmx_nat *n, const pmx_nat_entry *e) {
    return (uint32_t)(e - n->e);
}

pmx_nat_entry *pmx_nat_at(pmx_nat *n, uint32_t slot, uint32_t generation) {
    if (slot == 0 || slot > n->cap || n->e[slot].state == PMX_NAT_FREE ||
        n->e[slot].generation != generation) {
        return NULL;
    }
    return &n->e[slot];
}

bool pmx_nat_settle(pmx_nat *n, pmx_nat_entry *e, pmx_nat_state verdict,
                    uint64_t now_ms) {
    if (e->state != PMX_NAT_PENDING) {
        return false;
    }
    unsigned f = fam(e->key.family);
    bool tcp = e->key.proto == PMX_PROTO_TCP;
    if (verdict == PMX_NAT_RELAYED && (!tcp || e->alias == 0)) {
        verdict = PMX_NAT_REFUSED; /* nothing to relay it under */
    }
    if (verdict != PMX_NAT_RELAYED) {
        drop_alias(n, e);
    }
    set_state(n, e, verdict);
    e->last_ms = now_ms;
    if (tcp && !e->replaced) {
        if (verdict != PMX_NAT_DIRECT) {
            n->guard[f][e->key.lport] = PORT_GUARDED;
        } else if (n->guard[f][e->key.lport] == PORT_ASKED) {
            n->guard[f][e->key.lport] = PORT_FREE;
        } else if (n->relayed[f][e->key.lport] == 0) {
            n->guard[f][e->key.lport] = PORT_LEAVING;
            n->leaving_ms[f][e->key.lport] = (uint32_t)now_ms;
        }
    }
    return true;
}

void pmx_nat_forget(pmx_nat *n, pmx_nat_entry *e) {
    if (e->state == PMX_NAT_PENDING || (e->replaced && e->state != PMX_NAT_FREE)) {
        release(n, e);
    }
}

void pmx_nat_kill(pmx_nat *n, pmx_nat_entry *e, uint64_t now_ms) {
    if (e->state == PMX_NAT_RELAYED || e->state == PMX_NAT_PENDING) {
        n->guard[fam(e->key.family)][e->key.lport] = PORT_GUARDED;
        set_state(n, e, PMX_NAT_DEAD);
        e->last_ms = now_ms;
    }
}

void pmx_nat_sweep(pmx_nat *n, uint64_t now_ms, size_t budget,
                   pmx_nat_visit_fn on_free, void *user) {
    if (budget > n->cap) {
        budget = n->cap;
    }
    for (size_t i = 0; i < budget; i++) {
        pmx_nat_entry *e = &n->e[n->sweep_pos];
        n->sweep_pos = n->sweep_pos % n->cap + 1;
        if (e->state != PMX_NAT_FREE && finished(n, e, now_ms, false)) {
            if (on_free != NULL) {
                on_free(user, e);
            }
            release(n, e);
            continue;
        }
        /* A direct connection on a port that carried another one before. Its packets need
         * no more lookups once nothing of the other one can come any more. */
        const unsigned f = fam(e->key.family);
        const uint16_t port = e->key.lport;
        if (e->state == PMX_NAT_DIRECT && e->key.proto == PMX_PROTO_TCP &&
            n->guard[f][port] == PORT_LEAVING &&
            (uint32_t)now_ms - n->leaving_ms[f][port] > STRAGGLER_MS) {
            n->guard[f][port] = PORT_FREE;
        }
    }
}

void pmx_nat_each(pmx_nat *n, pmx_nat_state state, pmx_nat_visit_fn fn,
                  void *user) {
    for (uint32_t i = 1; i <= n->cap; i++) {
        if (n->e[i].state == state) {
            fn(user, &n->e[i]);
        }
    }
}

bool pmx_nat_guarded(const pmx_nat *n, uint8_t family, uint16_t lport) {
    return n->guard[fam(family)][lport] != PORT_FREE;
}

size_t pmx_nat_count(const pmx_nat *n) { return n->count; }

size_t pmx_nat_count_state(const pmx_nat *n, pmx_nat_state state) {
    return (unsigned)state <= PMX_NAT_DEAD ? n->by_state[state] : 0;
}

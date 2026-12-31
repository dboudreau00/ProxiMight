/*
 * pmx_relay.c: see pmx_relay.h for the contract.
 *
 * Threads:
 *   - one acceptor. It matches each connection with its registration. A
 *     connection nobody registered is reset right there.
 *   - dialers, started as needed, that open the proxy path. This part waits a lot
 *     (names, slow or dead proxies), so it gets a thread per path being opened. One
 *     proxy never gets more dialers than are left for all others, so a dead one
 *     cannot use them up.
 *   - pumps, each moving the bytes of up to PUMP_CONNS established connections
 *     without ever blocking on one of them. An idle tunnel costs no thread and
 *     no buffer.
 *
 * A relay_conn belongs to exactly one of these at a time, so only the lists and
 * counters need the lock.
 */
#include "proximight/pmx_relay.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_protect.h"
#include "proximight/pmx_thread.h"

#include <stdlib.h>
#include <string.h>

/* Bounds. Memory is only used for what exists; at a bound new connections are
 * refused, never sent anywhere else and never at the cost of an existing one.
 * Some tests build this file with smaller ones. */
#ifndef RELAY_DIALER_IDLE_MS
#define RELAY_DIALER_IDLE_MS 15000
#endif
#ifndef RELAY_MAX_PENDING
#define RELAY_MAX_PENDING 8192
#define RELAY_MAX_DIALERS 256
#define RELAY_MAX_PUMPS 32
#define PUMP_CONNS 64
#define RELAY_PENDING_TTL_MS 30000
#define RELAY_PATH_MS 60000
#define RELAY_QUEUE_MS 15000 /* how long to wait for a dialer */
/* A connection that is finished in one direction and silent in the other. */
#define RELAY_HALF_OPEN_MS 120000
#endif
#define RELAY_MAX_CONNS (RELAY_MAX_PUMPS * PUMP_CONNS)
#define PUMP_BUSY 16 /* prefer another pump thread from here on */

#define RELAY_SWEEP_MS 5000 /* expired registrations hold credentials */
#define RELAY_CONNECT_MS 10000
#define RELAY_HOP_MS 30000

#define RELAY_QUEUE_LOOK_MS 100 /* how often to look for the ones that waited too long */
/* A reset makes Windows throw away what the application has received but not read
 * yet, and there is no way to ask how much that is. So when the proxy side breaks,
 * the reset waits: while the application still takes data, and then for as long as
 * a slow one needs for what it may have left. Counted from the last delivery, so a
 * connection that was idle is reset at once. */
#ifndef RELAY_LAST_WORDS_MS
#define RELAY_LAST_WORDS_MS 1000
#endif
#ifndef RELAY_SLOW_READER
#define RELAY_SLOW_READER 128             /* bytes per millisecond */
#endif
#define RELAY_MAX_UNREAD (1024 * 1024)    /* about what Windows buffers */
#define RELAY_CUT_LOOK_MS 100

#define PUMP_BUF (32 * 1024)
#define PUMP_ROUNDS 8 /* reads per direction before the next connection's turn */
#define RELAY_BUCKETS 1024

struct relay_conn;

/* Everything that starts at the same first hop: how many dialers are busy with it,
 * and who waits for one. */
typedef struct relay_gate {
    struct relay_gate *prev, *next;
    size_t refs; /* paths, and dialers at work */
    size_t dialing;
    struct relay_conn *head, *tail; /* waiting, oldest first */
    pmx_port port;
    char host[PMX_MAX_HOST];
} relay_gate;

/* A proxy chain with its credentials, shared by everything that goes through it:
 * a browser opens hundreds of connections along the same path. */
typedef struct relay_path {
    struct relay_path *prev, *next;
    relay_gate *gate;
    size_t refs;
    size_t len;
    pmx_proxy hops[1]; /* really len */
} relay_path;

/* "This source port was really headed there." */
typedef struct relay_entry {
    struct relay_entry *hash_next;
    struct relay_entry *older, *newer;
    relay_path *path;
    uint64_t added_ms;
    pmx_port src_port;
    pmx_port dst_port;
    char dst_host[PMX_MAX_HOST];
} relay_entry;

typedef struct relay_dir {
    uint8_t *buf; /* what the receiver has not taken yet; NULL when nothing */
    size_t off, len;
    bool eof;  /* the sender is finished          */
    bool done; /* ... and the receiver was told so */
} relay_dir;

typedef struct relay_conn {
    struct relay_conn *next; /* at a gate or in a pump's inbox */
    pmx_relay *relay;
    pmx_stream *client;
    pmx_stream *up;
    relay_path *path; /* only until the tunnel is up */
    relay_dir out, in; /* client -> up, up -> client */
    uint64_t accepted_ms;
    uint64_t moved_ms;
    uint64_t fed, fed_ms; /* bytes given to the client, and when it last took any */
    uint64_t unsent;
    bool cut;  /* the proxy side broke; only last words to the client now */
    bool more; /* has work that no socket event will announce */
    pmx_port src_port; /* the flow's key for the callbacks */
    pmx_port dst_port;
    char dst_host[PMX_MAX_HOST];
} relay_conn;

typedef struct relay_dialer {
    pmx_relay *relay;
    pmx_thread *thread; /* kept until somebody joins it */
    bool running;
} relay_dialer;

typedef struct relay_pump {
    pmx_relay *relay;
    pmx_thread *thread;
    pmx_waker *waker;
    uint8_t *buf;
    relay_conn *inbox;
    size_t load; /* inbox and connections being pumped */
} relay_pump;

struct pmx_relay {
    pmx_socket listener;
    pmx_port port;
    pmx_waker *stop; /* ends every wait except the pumps' */
    pmx_thread *acceptor;

    /* Set once before traffic starts; read by the threads without the lock. */
    pmx_relay_close_cb close_cb;
    void *close_user;
    pmx_relay_result_cb result_cb;
    void *result_user;

    pmx_mutex *mutex; /* everything below */
    pmx_cond *dial_cond;
    bool running;

    relay_path *paths;
    relay_entry *buckets[RELAY_BUCKETS];
    relay_entry *oldest, *newest;
    size_t pending_count;

    relay_gate *gates, *gates_last; /* the first one is served next */
    size_t waiting; /* connections at all gates */
    size_t dialing; /* dialers at work */
    size_t dial_idle;
    size_t dial_alive;
    relay_dialer dialers[RELAY_MAX_DIALERS];

    relay_pump *pumps[RELAY_MAX_PUMPS];
    size_t pump_count;

    size_t conn_count;
    uint64_t stat_ok;
    uint64_t stat_failed;
};

/* ---- gates and paths (lock held) ----------------------------------------- */

static void gate_append(pmx_relay *r, relay_gate *g) {
    g->prev = r->gates_last;
    g->next = NULL;
    if (r->gates_last != NULL) {
        r->gates_last->next = g;
    } else {
        r->gates = g;
    }
    r->gates_last = g;
}

static void gate_unlink(pmx_relay *r, relay_gate *g) {
    if (g->prev != NULL) {
        g->prev->next = g->next;
    } else {
        r->gates = g->next;
    }
    if (g->next != NULL) {
        g->next->prev = g->prev;
    } else {
        r->gates_last = g->prev;
    }
}

static relay_gate *gate_acquire(pmx_relay *r, const pmx_proxy *hop) {
    relay_gate *g = r->gates;
    while (g != NULL && !(g->port == hop->port && strcmp(g->host, hop->host) == 0)) {
        g = g->next;
    }
    if (g == NULL) {
        g = (relay_gate *)calloc(1, sizeof(*g));
        if (g == NULL) {
            return NULL;
        }
        g->port = hop->port;
        pmx_strlcpy(g->host, hop->host, sizeof(g->host));
        gate_append(r, g);
    }
    g->refs++;
    return g;
}

static void gate_release(pmx_relay *r, relay_gate *g) {
    if (--g->refs == 0) {
        gate_unlink(r, g);
        free(g);
    }
}

static bool same_proxy(const pmx_proxy *a, const pmx_proxy *b) {
    return a->id == b->id && a->type == b->type && a->port == b->port &&
           a->use_auth == b->use_auth && strcmp(a->host, b->host) == 0 &&
           strcmp(a->label, b->label) == 0 && strcmp(a->username, b->username) == 0 &&
           strcmp(a->password, b->password) == 0;
}

static relay_path *path_acquire(pmx_relay *r, const pmx_proxy *chain, size_t len) {
    for (relay_path *p = r->paths; p != NULL; p = p->next) {
        size_t i = 0;
        while (p->len == len && i < len && same_proxy(&p->hops[i], &chain[i])) {
            i++;
        }
        if (i == len) {
            p->refs++;
            return p;
        }
    }
    relay_path *p = (relay_path *)calloc(1, sizeof(*p) + (len - 1) * sizeof(p->hops[0]));
    relay_gate *g = p != NULL ? gate_acquire(r, &chain[0]) : NULL;
    if (g == NULL) {
        free(p);
        return NULL;
    }
    p->gate = g;
    p->refs = 1;
    p->len = len;
    memcpy(p->hops, chain, len * sizeof(p->hops[0]));
    p->next = r->paths;
    if (p->next != NULL) {
        p->next->prev = p;
    }
    r->paths = p;
    return p;
}

static void path_release(pmx_relay *r, relay_path *p) {
    if (p == NULL || --p->refs > 0) {
        return;
    }
    if (p->prev != NULL) {
        p->prev->next = p->next;
    } else {
        r->paths = p->next;
    }
    if (p->next != NULL) {
        p->next->prev = p->prev;
    }
    gate_release(r, p->gate);
    pmx_protect_wipe(p, sizeof(*p) + (p->len - 1) * sizeof(p->hops[0]));
    free(p);
}

/* ---- registrations (lock held) ------------------------------------------- */

static relay_entry **entry_slot(pmx_relay *r, pmx_port port) {
    relay_entry **at = &r->buckets[port % RELAY_BUCKETS];
    while (*at != NULL && (*at)->src_port != port) {
        at = &(*at)->hash_next;
    }
    return at;
}

static void entry_append(pmx_relay *r, relay_entry *e) {
    e->older = r->newest;
    e->newer = NULL;
    if (r->newest != NULL) {
        r->newest->newer = e;
    } else {
        r->oldest = e;
    }
    r->newest = e;
}

static void entry_unlink(pmx_relay *r, relay_entry *e) {
    if (e->older != NULL) {
        e->older->newer = e->newer;
    } else {
        r->oldest = e->newer;
    }
    if (e->newer != NULL) {
        e->newer->older = e->older;
    } else {
        r->newest = e->older;
    }
}

/* Take the entry out; the caller owns it and its path reference. */
static relay_entry *entry_take(pmx_relay *r, pmx_port port) {
    relay_entry **at = entry_slot(r, port);
    relay_entry *e = *at;
    if (e != NULL) {
        *at = e->hash_next;
        entry_unlink(r, e);
        r->pending_count--;
    }
    return e;
}

static void entries_expire(pmx_relay *r) {
    uint64_t now = pmx_now_ms();
    while (r->oldest != NULL && now - r->oldest->added_ms >= RELAY_PENDING_TTL_MS) {
        relay_entry *e = entry_take(r, r->oldest->src_port);
        path_release(r, e->path);
        free(e);
    }
}

pmx_status pmx_relay_register(pmx_relay *r, pmx_port src_port,
                              const char *dst_host, pmx_port dst_port,
                              const pmx_proxy *chain, size_t chain_len) {
    if (r == NULL || dst_host == NULL || chain == NULL || src_port == 0 ||
        chain_len == 0 || chain_len > PMX_MAX_CHAIN_HOPS) {
        return PMX_ERR_INVALID_ARG;
    }
    if (strlen(dst_host) >= PMX_MAX_HOST) {
        return PMX_ERR_INVALID_ARG; /* cut short it would be another host */
    }
    pmx_status st = PMX_OK;
    pmx_mutex_lock(r->mutex);
    entries_expire(r);
    relay_entry *e = entry_take(r, src_port); /* a stale one for the same port */
    if (e == NULL && r->pending_count >= RELAY_MAX_PENDING) {
        st = PMX_ERR_STATE;
    } else if (e == NULL) {
        e = (relay_entry *)calloc(1, sizeof(*e));
        st = e != NULL ? PMX_OK : PMX_ERR_NO_MEMORY;
    }
    if (st == PMX_OK) {
        relay_path *path = path_acquire(r, chain, chain_len);
        path_release(r, e->path);
        e->path = path;
        if (path == NULL) {
            free(e);
            st = PMX_ERR_NO_MEMORY;
        }
    }
    if (st == PMX_OK) {
        e->src_port = src_port;
        e->dst_port = dst_port;
        pmx_strlcpy(e->dst_host, dst_host, sizeof(e->dst_host));
        e->added_ms = pmx_now_ms();
        e->hash_next = NULL;
        *entry_slot(r, src_port) = e;
        entry_append(r, e);
        r->pending_count++;
    }
    pmx_mutex_unlock(r->mutex);
    return st;
}

/* ---- the life of a connection -------------------------------------------- */

/* The path is settled: say so, once, and forget the credentials. */
static void conn_settled(relay_conn *c, pmx_status st, size_t hop) {
    pmx_relay *r = c->relay;
    const pmx_proxy *h = &c->path->hops[hop];
    if (st == PMX_OK) {
        PMX_LOGD("[relay] %s:%u established through %zu hop(s), first '%s'", c->dst_host,
                 (unsigned)c->dst_port, c->path->len, c->path->hops[0].label);
    } else if (st == PMX_ERR_STATE) {
        PMX_LOGD("[relay] gave up on %s:%u before it was connected", c->dst_host,
                 (unsigned)c->dst_port);
    } else {
        PMX_LOGW("[relay] %s:%u failed at hop %zu/%zu ('%s'): %s", c->dst_host,
                 (unsigned)c->dst_port, hop + 1, c->path->len, h->label, pmx_status_str(st));
    }
    if (r->result_cb != NULL) {
        r->result_cb(r->result_user, c->src_port, st, h->label);
    }
    pmx_mutex_lock(r->mutex);
    if (st == PMX_OK) {
        r->stat_ok++;
    } else {
        r->stat_failed++;
    }
    path_release(r, c->path);
    c->path = NULL;
    pmx_mutex_unlock(r->mutex);
}

/* The one way a connection ends. Unless both sides finished properly they are
 * reset, so the application sees an error and not a complete, short answer. */
static void conn_end(relay_conn *c, bool clean) {
    pmx_relay *r = c->relay;
    pmx_stream_close(c->up, !clean);
    pmx_stream_close(c->client, !clean);
    if (r->close_cb != NULL) {
        r->close_cb(r->close_user, c->src_port);
    }
    free(c->out.buf);
    free(c->in.buf);
    free(c);
    pmx_mutex_lock(r->mutex);
    r->conn_count--;
    pmx_mutex_unlock(r->mutex);
}

static void conn_fail(relay_conn *c, pmx_status st, size_t hop) {
    conn_settled(c, st, hop);
    conn_end(c, false);
}

/* ---- pumps --------------------------------------------------------------- */

typedef enum step { STEP_OK, STEP_SRC_BROKE, STEP_DST_BROKE } step;

/* Move what can be moved from src to dst without waiting. */
static step dir_step(relay_conn *c, relay_dir *d, pmx_stream *src, pmx_stream *dst, uint8_t *buf,
                     uint64_t now) {
    if (d->done) {
        return STEP_OK;
    }
    uint64_t given = 0;
    step broke = STEP_OK;
    pmx_io io = pmx_stream_flush(dst);
    for (int round = 0; io == PMX_IO_OK; round++) {
        size_t n = 0;
        if (d->len > 0) {
            io = pmx_stream_send(dst, d->buf + d->off, d->len, &n);
            d->off += n;
            d->len -= n;
            given += n;
            c->moved_ms = n > 0 ? now : c->moved_ms;
            if (d->len == 0) {
                free(d->buf);
                d->buf = NULL;
            }
            continue;
        }
        if (d->eof) {
            io = pmx_stream_finish_send(dst);
            d->done = io == PMX_IO_OK;
            break;
        }
        if (round >= PUMP_ROUNDS) {
            c->more = true;
            break;
        }
        pmx_io got = pmx_stream_recv(src, buf, PUMP_BUF, &n);
        if (got == PMX_IO_AGAIN) {
            c->more = c->more || pmx_stream_pending(src);
            break;
        }
        if (got == PMX_IO_FAIL) {
            broke = STEP_SRC_BROKE;
            break;
        }
        if (got == PMX_IO_EOF) {
            d->eof = true;
            c->moved_ms = now;
            continue;
        }
        c->moved_ms = now;
        size_t sent = 0;
        while (io == PMX_IO_OK && sent < n) {
            size_t k = 0;
            io = pmx_stream_send(dst, buf + sent, n - sent, &k);
            sent += k;
        }
        given += sent;
        if (io != PMX_IO_FAIL && sent < n) {
            d->buf = (uint8_t *)malloc(n - sent);
            if (d->buf == NULL) {
                broke = STEP_DST_BROKE;
                break;
            }
            memcpy(d->buf, buf + sent, n - sent);
            d->off = 0;
            d->len = n - sent;
        }
    }
    if (d == &c->in && given > 0) {
        c->fed += given;
        c->fed_ms = now;
    }
    return io == PMX_IO_FAIL ? STEP_DST_BROKE : broke;
}

/* One turn for a connection. False when it is over. */
static bool conn_step(relay_conn *c, uint8_t *buf, uint64_t now) {
    c->more = false;
    /* The answer first: what the far side already sent should not be lost because
     * the client's next bytes hit a closed door. */
    step in = dir_step(c, &c->in, c->up, c->client, buf, now);
    step out = in == STEP_OK ? dir_step(c, &c->out, c->client, c->up, buf, now) : STEP_OK;
    if (in == STEP_DST_BROKE || out == STEP_SRC_BROKE) {
        return false; /* the client is gone */
    }
    if (in == STEP_SRC_BROKE || out == STEP_DST_BROKE) {
        c->cut = true;
        c->more = false;
    }
    return true;
}

/* The same once the proxy side is broken: only what is left for the client. Sets
 * *left to the time until the next look. */
static bool cut_step(relay_conn *c, uint64_t now, int *left) {
    while (c->in.len > 0) {
        size_t n = 0;
        pmx_io io = pmx_stream_send(c->client, c->in.buf + c->in.off, c->in.len, &n);
        c->in.off += n;
        c->in.len -= n;
        c->fed += n;
        c->fed_ms = n > 0 ? now : c->fed_ms;
        if (io == PMX_IO_FAIL) {
            return false;
        }
        if (io != PMX_IO_OK) {
            break;
        }
    }
    uint64_t unsent = pmx_socket_unsent(pmx_stream_socket(c->client), c->fed);
    if (unsent != c->unsent) {
        c->unsent = unsent;
        c->fed_ms = now;
    }
    uint64_t unread = c->fed < RELAY_MAX_UNREAD ? c->fed : RELAY_MAX_UNREAD;
    uint64_t patience = c->in.len > 0 || unsent > 0
                            ? RELAY_HALF_OPEN_MS
                            : RELAY_LAST_WORDS_MS + unread / RELAY_SLOW_READER;
    *left = RELAY_CUT_LOOK_MS;
    return now - c->fed_ms < patience;
}

/* Events to wait for: read a side only while the other one keeps up. */
static unsigned conn_wants(const pmx_stream *s, const relay_dir *from, const relay_dir *to,
                           const pmx_stream *other) {
    bool backlog = from->len > 0 || (pmx_stream_wants(other, false, false) & PMX_WANT_WRITE) != 0;
    bool recv = !from->eof && !backlog;
    bool send = to->len > 0 || (to->eof && !to->done);
    return pmx_stream_wants(s, recv, send);
}

static void pump_main(void *arg) {
    relay_pump *p = (relay_pump *)arg;
    pmx_relay *r = p->relay;
    relay_conn *conns[PUMP_CONNS];
    pmx_pollfd fds[2 * PUMP_CONNS];
    size_t n = 0;

    for (;;) {
        pmx_waker_clear(p->waker);
        pmx_mutex_lock(r->mutex);
        bool running = r->running;
        while (p->inbox != NULL && n < PUMP_CONNS) {
            conns[n] = p->inbox;
            p->inbox = p->inbox->next;
            fds[2 * n].ready = fds[2 * n + 1].ready = 0;
            conns[n]->more = true; /* bytes may be waiting inside the stream */
            n++;
        }
        pmx_mutex_unlock(r->mutex);

        uint64_t now = pmx_now_ms();
        int timeout = -1;
        size_t kept = 0;
        for (size_t i = 0; i < n; i++) {
            relay_conn *c = conns[i];
            bool alive = running, clean = false;
            int left = -1; /* until something has to happen without an event */
            if (alive && !c->cut && (c->more || fds[2 * i].ready || fds[2 * i + 1].ready)) {
                alive = conn_step(c, p->buf, now);
            }
            if (alive && c->cut) {
                alive = cut_step(c, now, &left);
            } else if (alive && c->in.done && c->out.done) {
                alive = false;
                clean = true;
            } else if (alive && (c->in.eof || c->out.eof)) {
                alive = now - c->moved_ms < RELAY_HALF_OPEN_MS;
                left = (int)(c->moved_ms + RELAY_HALF_OPEN_MS - now);
            }
            if (!alive) {
                conn_end(c, clean);
                continue;
            }
            left = c->more ? 0 : left;
            timeout = left >= 0 && (timeout < 0 || left < timeout) ? left : timeout;
            conns[kept] = c;
            fds[2 * kept].s = pmx_stream_socket(c->client);
            fds[2 * kept + 1].s = pmx_stream_socket(c->up);
            if (c->cut) {
                fds[2 * kept].want = c->in.len > 0 ? PMX_WANT_WRITE : 0u;
                fds[2 * kept + 1].want = 0;
            } else {
                fds[2 * kept].want = conn_wants(c->client, &c->out, &c->in, c->up);
                fds[2 * kept + 1].want = conn_wants(c->up, &c->in, &c->out, c->client);
            }
            kept++;
        }
        if (kept < n) {
            pmx_mutex_lock(r->mutex);
            p->load -= n - kept;
            pmx_mutex_unlock(r->mutex);
            n = kept;
        }
        if (!running) {
            break; /* everything handed over before the stop has been ended */
        }
        if (pmx_poll(fds, 2 * n, timeout, p->waker) < 0) {
            /* One of the sockets is unusable: trying them all finds it. */
            for (size_t i = 0; i < n; i++) {
                conns[i]->more = true;
            }
            pmx_sleep_ms(10);
        }
    }
}

static void pump_free(relay_pump *p) {
    pmx_thread_join(p->thread);
    pmx_waker_destroy(p->waker);
    free(p->buf);
    free(p);
}

/* Lock held. NULL when every pump is full or none can be started. */
static relay_pump *pump_choose(pmx_relay *r) {
    relay_pump *best = NULL;
    for (size_t i = 0; i < r->pump_count; i++) {
        relay_pump *p = r->pumps[i];
        if (p->load < PUMP_CONNS && (best == NULL || p->load < best->load)) {
            best = p;
        }
    }
    if ((best != NULL && best->load < PUMP_BUSY) || r->pump_count == RELAY_MAX_PUMPS) {
        return best;
    }
    relay_pump *p = (relay_pump *)calloc(1, sizeof(*p));
    if (p == NULL) {
        return best;
    }
    p->relay = r;
    p->waker = pmx_waker_create();
    p->buf = (uint8_t *)malloc(PUMP_BUF);
    if (p->waker == NULL || p->buf == NULL ||
        pmx_thread_start(pump_main, p, &p->thread) != PMX_OK) {
        pump_free(p);
        return best;
    }
    r->pumps[r->pump_count++] = p;
    return p;
}

static void conn_pump(relay_conn *c) {
    pmx_relay *r = c->relay;
    relay_pump *p = NULL;
    c->moved_ms = pmx_now_ms();
    pmx_mutex_lock(r->mutex);
    if (r->running) {
        p = pump_choose(r);
    }
    if (p != NULL) {
        c->next = p->inbox;
        p->inbox = c;
        p->load++;
        /* Inside the lock: the pump, and its waker, exist until stop() has the
         * lock and says otherwise. */
        pmx_waker_wake(p->waker);
    }
    pmx_mutex_unlock(r->mutex);
    if (p == NULL) {
        conn_end(c, false);
    }
}

/* ---- dialers ------------------------------------------------------------- */

static void conn_dial(relay_conn *c) {
    pmx_dial_opts o;
    /* Waiting for a dialer counts: the application has been waiting too. */
    uint64_t waited = pmx_now_ms() - c->accepted_ms;
    o.connect_ms = RELAY_CONNECT_MS;
    o.hop_ms = RELAY_HOP_MS;
    o.total_ms = waited < RELAY_PATH_MS ? (int)(RELAY_PATH_MS - waited) : 0;
    o.cancel = c->relay->stop;
    size_t hop = 0;
    pmx_status st = pmx_proxy_dial(c->path->hops, c->path->len, c->dst_host, c->dst_port, &o,
                                   &c->up, &hop);
    if (st != PMX_OK) {
        conn_fail(c, st, hop);
        return;
    }
    conn_settled(c, PMX_OK, c->path->len - 1);
    conn_pump(c);
}

/* Lock held. The gate to serve next, if there is a dialer for it: at most as many
 * for one gate as are still free. With one busy proxy that is half of them, with
 * several dead ones they share, and there is always something left for the next. */
static relay_gate *gate_ready(const pmx_relay *r) {
    size_t spare = RELAY_MAX_DIALERS - r->dialing;
    for (relay_gate *g = r->gates; g != NULL; g = g->next) {
        if (g->head != NULL && g->dialing < spare) {
            return g;
        }
    }
    return NULL;
}

/* Lock held. Take the oldest connection from a gate. */
static relay_conn *gate_pop(pmx_relay *r, relay_gate *g) {
    relay_conn *c = g->head;
    g->head = c->next;
    g->tail = g->head != NULL ? g->tail : NULL;
    c->next = NULL;
    r->waiting--;
    return c;
}

static void dialer_main(void *arg);

/* Lock held. */
static bool dialer_start(pmx_relay *r) {
    for (size_t i = 0; i < RELAY_MAX_DIALERS; i++) {
        relay_dialer *d = &r->dialers[i];
        if (d->running) {
            continue;
        }
        /* Its last act was to clear `running` under this lock. */
        pmx_thread_join(d->thread);
        d->thread = NULL;
        d->relay = r;
        d->running = pmx_thread_start(dialer_main, d, &d->thread) == PMX_OK;
        r->dial_alive += d->running;
        return d->running;
    }
    return false;
}

/* Lock held. Get somebody to work if there is any. Whoever takes it calls this
 * again, so one call is enough for any number of connections. */
static void dial_staff(pmx_relay *r) {
    if (!r->running || gate_ready(r) == NULL) {
        return;
    }
    if (r->dial_idle > 0) {
        pmx_cond_signal(r->dial_cond);
    } else {
        dialer_start(r);
    }
}

static void dialer_main(void *arg) {
    relay_dialer *d = (relay_dialer *)arg;
    pmx_relay *r = d->relay;
    pmx_mutex_lock(r->mutex);
    for (;;) {
        /* A fixed end, not a fresh timeout per wait: on Windows one waiter timing
         * out wakes others for nothing, and they would keep each other alive. */
        pmx_deadline idle = pmx_deadline_in(RELAY_DIALER_IDLE_MS, NULL);
        relay_gate *g = NULL;
        while (r->running && (g = gate_ready(r)) == NULL && pmx_deadline_left(&idle) > 0) {
            r->dial_idle++;
            pmx_cond_wait_timed(r->dial_cond, r->mutex, pmx_deadline_left(&idle));
            r->dial_idle--;
        }
        if (!r->running || g == NULL) {
            break;
        }
        relay_conn *c = gate_pop(r, g);
        g->refs++;
        g->dialing++;
        r->dialing++;
        gate_unlink(r, g); /* to the back: the others are next */
        gate_append(r, g);
        dial_staff(r);
        pmx_mutex_unlock(r->mutex);
        conn_dial(c);
        pmx_mutex_lock(r->mutex);
        r->dialing--;
        g->dialing--;
        gate_release(r, g);
    }
    r->dial_alive--;
    d->running = false; /* somebody joins the thread later */
    pmx_mutex_unlock(r->mutex);
}

/* Lock held. False when there is nobody to do it. */
static bool dial_enqueue(pmx_relay *r, relay_conn *c) {
    if (r->dial_alive == 0 && !dialer_start(r)) {
        return false;
    }
    relay_gate *g = c->path->gate;
    c->next = NULL;
    if (g->tail != NULL) {
        g->tail->next = c;
    } else {
        g->head = c;
    }
    g->tail = c;
    r->waiting++;
    dial_staff(r);
    return true;
}

/* Give up on those who waited too long, or on all. It says nothing about their
 * proxy: nobody has asked it yet. */
static void dial_expire(pmx_relay *r, bool all) {
    relay_conn *late = NULL;
    uint64_t now = pmx_now_ms();
    pmx_mutex_lock(r->mutex);
    for (relay_gate *g = r->waiting > 0 ? r->gates : NULL; g != NULL; g = g->next) {
        while (g->head != NULL && (all || now - g->head->accepted_ms >= RELAY_QUEUE_MS)) {
            relay_conn *c = gate_pop(r, g);
            c->next = late;
            late = c;
        }
    }
    pmx_mutex_unlock(r->mutex);
    if (late != NULL && !all) {
        PMX_LOGW("[relay] too many connections are waiting for a proxy to answer");
    }
    while (late != NULL) {
        relay_conn *c = late;
        late = c->next;
        conn_fail(c, PMX_ERR_STATE, 0);
    }
}

/* ---- acceptor ------------------------------------------------------------ */

static void accept_one(pmx_relay *r, pmx_socket sock, pmx_port peer, uint64_t *warned_ms) {
    pmx_mutex_lock(r->mutex);
    entries_expire(r);
    relay_entry *e = entry_take(r, peer);
    if (e == NULL) {
        r->stat_failed++;
    }
    pmx_mutex_unlock(r->mutex);
    if (e == NULL) {
        /* Answering it any other way would make this an open proxy. */
        pmx_socket_reset(sock);
        uint64_t now = pmx_now_ms();
        if (*warned_ms == 0 || now - *warned_ms > 10000) {
            *warned_ms = now;
            PMX_LOGW("[relay] refused a connection from port %u that no rule sent here",
                     (unsigned)peer);
        }
        return;
    }

    relay_conn *c = (relay_conn *)calloc(1, sizeof(*c));
    pmx_socket_tune(sock);
    pmx_stream *client = pmx_stream_from_socket(sock);
    if (c == NULL || client == NULL) {
        pmx_stream_close(client, true);
        free(c);
        if (r->result_cb != NULL) {
            r->result_cb(r->result_user, peer, PMX_ERR_NO_MEMORY, e->path->hops[0].label);
        }
        if (r->close_cb != NULL) {
            r->close_cb(r->close_user, peer);
        }
        pmx_mutex_lock(r->mutex);
        r->stat_failed++;
        path_release(r, e->path);
        pmx_mutex_unlock(r->mutex);
        free(e);
        return;
    }
    c->relay = r;
    c->client = client;
    c->path = e->path;
    c->src_port = peer;
    c->dst_port = e->dst_port;
    pmx_strlcpy(c->dst_host, e->dst_host, sizeof(c->dst_host));
    c->accepted_ms = pmx_now_ms();
    free(e);

    pmx_mutex_lock(r->mutex);
    bool taken = r->conn_count < RELAY_MAX_CONNS;
    r->conn_count++; /* conn_end() takes it back in every case */
    taken = taken && dial_enqueue(r, c);
    pmx_mutex_unlock(r->mutex);
    if (!taken) {
        PMX_LOGW("[relay] too many connections, refusing %s:%u", c->dst_host,
                 (unsigned)c->dst_port);
        conn_fail(c, PMX_ERR_STATE, 0);
    }
}

static void acceptor_main(void *arg) {
    pmx_relay *r = (pmx_relay *)arg;
    uint64_t warned_ms = 0, looked_ms = 0;
    while (!pmx_waker_is_set(r->stop)) {
        pmx_mutex_lock(r->mutex);
        bool waiting = r->waiting > 0;
        pmx_mutex_unlock(r->mutex);
        if (waiting && pmx_now_ms() - looked_ms >= RELAY_QUEUE_LOOK_MS) {
            looked_ms = pmx_now_ms();
            dial_expire(r, false);
        }
        pmx_pollfd p;
        p.s = r->listener;
        p.want = PMX_WANT_READ;
        int n = pmx_poll(&p, 1, waiting ? RELAY_QUEUE_LOOK_MS : RELAY_SWEEP_MS, r->stop);
        if (n == 0) {
            pmx_mutex_lock(r->mutex);
            entries_expire(r);
            pmx_mutex_unlock(r->mutex);
            continue;
        }
        pmx_socket sock = PMX_INVALID_SOCKET;
        pmx_port peer = 0;
        if (n < 0 || pmx_tcp_accept(r->listener, &sock, &peer) != PMX_OK) {
            pmx_sleep_ms(10); /* out of handles, or the client is gone already */
            continue;
        }
        accept_one(r, sock, peer, &warned_ms);
    }
}

/* ---- start and stop ------------------------------------------------------ */

pmx_status pmx_relay_start(pmx_relay **out, pmx_port port) {
    return pmx_relay_start_on(out, "127.0.0.1", port);
}

static void relay_free(pmx_relay *r) {
    pmx_socket_close(r->listener);
    pmx_waker_destroy(r->stop);
    pmx_cond_destroy(r->dial_cond);
    pmx_mutex_destroy(r->mutex);
    pmx_net_shutdown();
    free(r);
}

pmx_status pmx_relay_start_on(pmx_relay **out, const char *bind_addr,
                              pmx_port port) {
    if (out == NULL || bind_addr == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    *out = NULL;
    pmx_relay *r = (pmx_relay *)calloc(1, sizeof(*r));
    if (r == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    pmx_net_init();
    r->listener = PMX_INVALID_SOCKET;
    r->mutex = pmx_mutex_create();
    r->dial_cond = pmx_cond_create();
    r->stop = pmx_waker_create();
    pmx_status st = r->mutex != NULL && r->dial_cond != NULL && r->stop != NULL
                        ? pmx_tcp_listen(bind_addr, port, &r->listener, &r->port)
                        : PMX_ERR_NO_MEMORY;
    if (st == PMX_OK) {
        pmx_socket_set_nonblocking(r->listener, true);
        r->running = true;
        st = pmx_thread_start(acceptor_main, r, &r->acceptor);
    }
    if (st != PMX_OK) {
        relay_free(r);
        return st;
    }
    PMX_LOGI("[relay] listening on %s port %u", bind_addr, (unsigned)r->port);
    *out = r;
    return PMX_OK;
}

void pmx_relay_stop(pmx_relay *r) {
    if (r == NULL) {
        return;
    }
    pmx_mutex_lock(r->mutex);
    r->running = false;
    pmx_cond_broadcast(r->dial_cond);
    for (size_t i = 0; i < r->pump_count; i++) {
        pmx_waker_wake(r->pumps[i]->waker);
    }
    pmx_mutex_unlock(r->mutex);
    pmx_waker_wake(r->stop);

    /* In this order each group can no longer be handed work by the previous one. */
    pmx_thread_join(r->acceptor);
    for (size_t i = 0; i < RELAY_MAX_DIALERS; i++) {
        pmx_thread_join(r->dialers[i].thread);
    }
    dial_expire(r, true);
    for (size_t i = 0; i < r->pump_count; i++) {
        pump_free(r->pumps[i]);
    }
    while (r->oldest != NULL) {
        relay_entry *e = entry_take(r, r->oldest->src_port);
        path_release(r, e->path);
        free(e);
    }
    PMX_LOGI("[relay] stopped (%llu proxied, %llu failed)",
             (unsigned long long)r->stat_ok, (unsigned long long)r->stat_failed);
    relay_free(r);
}

/* ---- the rest ------------------------------------------------------------ */

pmx_port pmx_relay_port(const pmx_relay *r) { return r ? r->port : 0; }

void pmx_relay_set_close_cb(pmx_relay *r, pmx_relay_close_cb cb, void *user) {
    if (r != NULL) {
        r->close_cb = cb;
        r->close_user = user;
    }
}

void pmx_relay_set_result_cb(pmx_relay *r, pmx_relay_result_cb cb, void *user) {
    if (r != NULL) {
        r->result_cb = cb;
        r->result_user = user;
    }
}

size_t pmx_relay_active(pmx_relay *r) {
    if (r == NULL) {
        return 0;
    }
    pmx_mutex_lock(r->mutex);
    size_t n = r->conn_count;
    pmx_mutex_unlock(r->mutex);
    return n;
}

void pmx_relay_stats(pmx_relay *r, uint64_t *out_ok, uint64_t *out_failed) {
    if (r == NULL) {
        return;
    }
    pmx_mutex_lock(r->mutex);
    if (out_ok != NULL) {
        *out_ok = r->stat_ok;
    }
    if (out_failed != NULL) {
        *out_failed = r->stat_failed;
    }
    pmx_mutex_unlock(r->mutex);
}

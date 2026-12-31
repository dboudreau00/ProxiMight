#include "proximight/pmx_hostwatch.h"
#include "proximight/pmx_dnsclient.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_thread.h"
#include "proximight/pmx_log.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#endif

#define DEFAULT_REFRESH_MS 30000
#define DEFAULT_RETRY_MS 1000
#define DEFAULT_KEEP_MS (10 * 60 * 1000)
#define RETRY_MAX_MS 30000
/* One lookup may take this long before it counts as failed. */
#define LOOKUP_TIMEOUT_MS 10000

typedef struct watched {
    char name[PMX_MAX_HOST];
    pmx_ip_text ip[PMX_HOST_ADDRS];
    uint64_t seen_ms[PMX_HOST_ADDRS];
    size_t count;
    bool tried;
    int retry_ms;      /* 0 = the last lookup worked */
    uint64_t due_ms;
} watched;

struct pmx_hostwatch {
    pmx_hostwatch_config cfg;
    pmx_mutex *mutex;
    pmx_cond *cond;
    pmx_thread *worker;
    bool stopping;
    bool own_queries;
    watched *list;
    size_t count;
    unsigned generation;
};

/* ---- the system resolver ------------------------------------------------ */

static bool add_ip(pmx_ip_text *out, size_t max, size_t *count, const char *ip) {
    for (size_t i = 0; i < *count; i++) {
        if (strcmp(out[i], ip) == 0) {
            return true;
        }
    }
    if (*count >= max) {
        return false;
    }
    pmx_strlcpy(out[(*count)++], ip, sizeof(pmx_ip_text));
    return true;
}

static void add_sockaddr(pmx_ip_text *out, size_t max, size_t *count,
                         const struct sockaddr *sa) {
    char text[PMX_MAX_IP];
    const void *src;
    if (sa == NULL) {
        return;
    }
    if (sa->sa_family == AF_INET) {
        src = &((const struct sockaddr_in *)sa)->sin_addr;
    } else if (sa->sa_family == AF_INET6) {
        src = &((const struct sockaddr_in6 *)sa)->sin6_addr;
    } else {
        return;
    }
    if (inet_ntop(sa->sa_family, src, text, sizeof(text)) != NULL) {
        add_ip(out, max, count, text);
    }
}

#if defined(_WIN32)

static pmx_status resolve_service(const wchar_t *host,
                                  bool (*cancelled)(void *), void *cancel_ctx,
                                  pmx_ip_text *out, size_t max, size_t *count) {
    ADDRINFOEXW hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ov.hEvent == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    PADDRINFOEXW res = NULL;
    HANDLE cancel = NULL;
    int rc = GetAddrInfoExW(host, NULL, NS_ALL, NULL, &hints, &res, NULL, &ov,
                            NULL, &cancel);
    if (rc == WSA_IO_PENDING) {
        uint64_t start = pmx_now_ms();
        while (WaitForSingleObject(ov.hEvent, 50) == WAIT_TIMEOUT) {
            if (cancelled(cancel_ctx) ||
                pmx_now_ms() - start > LOOKUP_TIMEOUT_MS) {
                GetAddrInfoExCancel(&cancel);
                WaitForSingleObject(ov.hEvent, INFINITE);
                break;
            }
        }
        rc = GetAddrInfoExOverlappedResult(&ov);
    }
    CloseHandle(ov.hEvent);
    if (rc == 0) {
        for (PADDRINFOEXW ai = res; ai != NULL; ai = ai->ai_next) {
            add_sockaddr(out, max, count, ai->ai_addr);
        }
    }
    if (res != NULL) {
        FreeAddrInfoExW(res);
    }
    return *count > 0 ? PMX_OK : PMX_ERR_DNS;
}

static pmx_status resolve_system(void *user, const char *host,
                              bool (*cancelled)(void *), void *cancel_ctx,
                              pmx_ip_text *out, size_t max, size_t *count) {
    pmx_hostwatch *w = (pmx_hostwatch *)user;
    wchar_t name[PMX_MAX_HOST];
    pmx_mutex_lock(w->mutex);
    const bool own = w->own_queries;
    pmx_mutex_unlock(w->mutex);
    *count = 0;
    if (own && pmx_dns_resolve_direct(host, cancelled, cancel_ctx, out, max,
                                      count) == PMX_OK) {
        return PMX_OK;
    }
    /* Also after our own question failed: the Windows service still answers from
     * the hosts file. */
    if (MultiByteToWideChar(CP_UTF8, 0, host, -1, name, PMX_MAX_HOST) == 0) {
        return PMX_ERR_INVALID_ARG;
    }
    return resolve_service(name, cancelled, cancel_ctx, out, max, count);
}

#else

static pmx_status resolve_system(void *user, const char *host,
                                 bool (*cancelled)(void *), void *cancel_ctx,
                                 pmx_ip_text *out, size_t max, size_t *count) {
    (void)user;
    (void)cancelled;
    (void)cancel_ctx;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    *count = 0;
    if (getaddrinfo(host, NULL, &hints, &res) != 0) {
        return PMX_ERR_DNS;
    }
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        add_sockaddr(out, max, count, ai->ai_addr);
    }
    freeaddrinfo(res);
    return *count > 0 ? PMX_OK : PMX_ERR_DNS;
}

#endif

/* ---- the watch ---------------------------------------------------------- */

static bool watch_cancelled(void *ctx) {
    pmx_hostwatch *w = (pmx_hostwatch *)ctx;
    pmx_mutex_lock(w->mutex);
    bool stop = w->stopping;
    pmx_mutex_unlock(w->mutex);
    return stop;
}

static watched *find_watched(watched *list, size_t count, const char *name) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(list[i].name, name) == 0) {
            return &list[i];
        }
    }
    return NULL;
}

/* Merge one answer. Addresses in it move to the front in answer order; the ones
 * it does not mention stay until keep_ms has passed. Returns true when the set
 * of addresses changed (order alone does not count: re-installing filters for a
 * shuffled answer would be pointless). */
static bool merge_answer(watched *e, const pmx_ip_text *ips, size_t n,
                         uint64_t now, int keep_ms) {
    watched old = *e;
    e->count = 0;
    for (size_t i = 0; i < n && e->count < PMX_HOST_ADDRS; i++) {
        memcpy(e->ip[e->count], ips[i], sizeof(pmx_ip_text));
        e->seen_ms[e->count++] = now;
    }
    const size_t fresh = e->count;
    size_t kept = 0;
    for (size_t i = 0; i < old.count; i++) {
        bool in_answer = false;
        for (size_t j = 0; j < fresh && !in_answer; j++) {
            in_answer = strcmp(e->ip[j], old.ip[i]) == 0;
        }
        if (in_answer) {
            kept++;
        } else if (now - old.seen_ms[i] < (uint64_t)keep_ms &&
                   e->count < PMX_HOST_ADDRS) {
            memcpy(e->ip[e->count], old.ip[i], sizeof(pmx_ip_text));
            e->seen_ms[e->count++] = old.seen_ms[i];
            kept++;
        }
    }
    return !(kept == old.count && e->count == old.count);
}

static void watch_worker(void *arg) {
    pmx_hostwatch *w = (pmx_hostwatch *)arg;
    pmx_net_init();
    pmx_mutex_lock(w->mutex);
    while (!w->stopping) {
        const uint64_t now = pmx_now_ms();
        watched *next = NULL;
        for (size_t i = 0; i < w->count; i++) {
            if (next == NULL || w->list[i].due_ms < next->due_ms) {
                next = &w->list[i];
            }
        }
        if (next == NULL) {
            pmx_cond_wait(w->cond, w->mutex);
            continue;
        }
        if (next->due_ms > now) {
            uint64_t wait = next->due_ms - now;
            pmx_cond_wait_timed(w->cond, w->mutex,
                                wait > 60000 ? 60000 : (int)wait);
            continue;
        }

        char name[PMX_MAX_HOST];
        pmx_strlcpy(name, next->name, sizeof(name));
        pmx_mutex_unlock(w->mutex);

        pmx_ip_text ips[PMX_HOST_ADDRS];
        size_t n = 0;
        pmx_status st = w->cfg.resolve(w->cfg.user, name, watch_cancelled, w, ips,
                                       PMX_HOST_ADDRS, &n);

        pmx_mutex_lock(w->mutex);
        /* The list may have been replaced meanwhile. */
        watched *e = find_watched(w->list, w->count, name);
        if (e == NULL || w->stopping) {
            continue;
        }
        const uint64_t done = pmx_now_ms();
        const bool first = !e->tried;
        e->tried = true;
        if (st == PMX_OK && n > 0) {
            if (merge_answer(e, ips, n, done, w->cfg.keep_ms)) {
                w->generation++;
            }
            e->retry_ms = 0;
            e->due_ms = done + (uint64_t)w->cfg.refresh_ms;
        } else {
            if (first) {
                w->generation++; /* "tried" changed */
            }
            if (e->retry_ms == 0) {
                PMX_LOGW("[lockdown] could not look up '%s'%s", name,
                         e->count > 0 ? "; keeping the addresses already known."
                                      : "; it stays unreachable for now.");
            }
            e->retry_ms = e->retry_ms == 0 ? w->cfg.retry_ms : e->retry_ms * 2;
            if (e->retry_ms > RETRY_MAX_MS) {
                e->retry_ms = RETRY_MAX_MS;
            }
            e->due_ms = done + (uint64_t)e->retry_ms;
        }
    }
    pmx_mutex_unlock(w->mutex);
    pmx_net_shutdown();
}

pmx_hostwatch *pmx_hostwatch_create(const pmx_hostwatch_config *cfg) {
    pmx_hostwatch *w = (pmx_hostwatch *)calloc(1, sizeof(*w));
    if (w == NULL) {
        return NULL;
    }
    if (cfg != NULL) {
        w->cfg = *cfg;
    }
    if (w->cfg.resolve == NULL) {
        w->cfg.resolve = resolve_system;
        w->cfg.user = w;
    }
    if (w->cfg.refresh_ms <= 0) {
        w->cfg.refresh_ms = DEFAULT_REFRESH_MS;
    }
    if (w->cfg.retry_ms <= 0) {
        w->cfg.retry_ms = DEFAULT_RETRY_MS;
    }
    if (w->cfg.keep_ms <= 0) {
        w->cfg.keep_ms = DEFAULT_KEEP_MS;
    }
    w->mutex = pmx_mutex_create();
    w->cond = pmx_cond_create();
    if (w->mutex == NULL || w->cond == NULL) {
        pmx_hostwatch_destroy(w);
        return NULL;
    }
    return w;
}

void pmx_hostwatch_destroy(pmx_hostwatch *w) {
    if (w == NULL) {
        return;
    }
    if (w->worker != NULL) {
        pmx_mutex_lock(w->mutex);
        w->stopping = true;
        pmx_cond_broadcast(w->cond);
        pmx_mutex_unlock(w->mutex);
        pmx_thread_join(w->worker);
    }
    pmx_mutex_destroy(w->mutex);
    pmx_cond_destroy(w->cond);
    free(w->list);
    free(w);
}

pmx_status pmx_hostwatch_set(pmx_hostwatch *w, const char *const *names,
                             size_t count) {
    if (w == NULL || (names == NULL && count > 0)) {
        return PMX_ERR_INVALID_ARG;
    }
    watched *list = NULL;
    size_t n = 0;
    if (count > 0) {
        list = (watched *)calloc(count, sizeof(*list));
        if (list == NULL) {
            return PMX_ERR_NO_MEMORY;
        }
        for (size_t i = 0; i < count; i++) {
            char name[PMX_MAX_HOST];
            pmx_strlcpy(name, names[i], sizeof(name));
            if (name[0] != '\0' && find_watched(list, n, name) == NULL) {
                memcpy(list[n++].name, name, sizeof(name));
            }
        }
    }
    pmx_mutex_lock(w->mutex);
    for (size_t i = 0; i < n; i++) {
        const watched *known = find_watched(w->list, w->count, list[i].name);
        if (known != NULL) {
            list[i] = *known;
        }
    }
    free(w->list);
    w->list = list;
    w->count = n;
    pmx_cond_broadcast(w->cond);
    pmx_mutex_unlock(w->mutex);

    /* No thread until there is a name to look up: most proxies are addresses. */
    if (n > 0 && w->worker == NULL) {
        return pmx_thread_start(watch_worker, w, &w->worker);
    }
    return PMX_OK;
}

void pmx_hostwatch_refresh(pmx_hostwatch *w) {
    if (w == NULL) {
        return;
    }
    pmx_mutex_lock(w->mutex);
    for (size_t i = 0; i < w->count; i++) {
        w->list[i].due_ms = 0;
        w->list[i].retry_ms = 0;
    }
    pmx_cond_broadcast(w->cond);
    pmx_mutex_unlock(w->mutex);
}

unsigned pmx_hostwatch_generation(pmx_hostwatch *w) {
    if (w == NULL) {
        return 0;
    }
    pmx_mutex_lock(w->mutex);
    unsigned g = w->generation;
    pmx_mutex_unlock(w->mutex);
    return g;
}

size_t pmx_hostwatch_get(pmx_hostwatch *w, const char *name, pmx_ip_text *out,
                         size_t max, bool *tried) {
    size_t n = 0;
    if (tried != NULL) {
        *tried = false;
    }
    if (w == NULL || name == NULL || out == NULL) {
        return 0;
    }
    pmx_mutex_lock(w->mutex);
    const watched *e = find_watched(w->list, w->count, name);
    if (e != NULL) {
        for (; n < e->count && n < max; n++) {
            memcpy(out[n], e->ip[n], sizeof(pmx_ip_text));
        }
        if (tried != NULL) {
            *tried = e->tried;
        }
    }
    pmx_mutex_unlock(w->mutex);
    return n;
}

void pmx_hostwatch_use_own_queries(pmx_hostwatch *w, bool own_queries) {
    if (w != NULL) {
        pmx_mutex_lock(w->mutex);
        w->own_queries = own_queries;
        pmx_mutex_unlock(w->mutex);
    }
}

/* ---- pinned names ------------------------------------------------------- */

static pmx_hostpin *g_pins;
static size_t g_pin_count;

#if defined(_WIN32)
static SRWLOCK g_pin_lock = SRWLOCK_INIT;
static void pin_lock(void) { AcquireSRWLockExclusive(&g_pin_lock); }
static void pin_unlock(void) { ReleaseSRWLockExclusive(&g_pin_lock); }
#else
static pthread_mutex_t g_pin_lock = PTHREAD_MUTEX_INITIALIZER;
static void pin_lock(void) { pthread_mutex_lock(&g_pin_lock); }
static void pin_unlock(void) { pthread_mutex_unlock(&g_pin_lock); }
#endif

void pmx_hostpin_replace(pmx_hostpin *pins, size_t count) {
    pin_lock();
    pmx_hostpin *old = g_pins;
    g_pins = pins;
    g_pin_count = pins != NULL ? count : 0;
    pin_unlock();
    free(old);
}

bool pmx_hostpin_get(const char *name, pmx_ip_text *out, size_t max,
                     size_t *count) {
    if (name == NULL || out == NULL || count == NULL) {
        return false;
    }
    *count = 0;
    bool found = false;
    pin_lock();
    for (size_t i = 0; i < g_pin_count && !found; i++) {
        const pmx_hostpin *p = &g_pins[i];
        if (strcmp(p->name, name) != 0) {
            continue;
        }
        found = true;
        for (; *count < p->count && *count < max; (*count)++) {
            memcpy(out[*count], p->ip[*count], sizeof(pmx_ip_text));
        }
    }
    pin_unlock();
    return found;
}

#include "pmx_windivert_reports.h"

#include "proximight/pmx_net.h"

#include <stdlib.h>
#include <string.h>

/* So many reads must be left, or the driver may have started to queue. One would do if
 * the driver finished each before it took the next, but several processors work at it. */
#define SPARE 8u
#define PER_READ 16u
#define MARK_WAIT_MS 100u
#define MARK_REPORTS 2u /* Windows announces the end of a socket in two places */
#define MARK_LOST_MS 1000u
#define RETRY_MS 10u
#define QUEUE_SAFE 2048u /* half of what fits into the driver's queue */
#define STILL_WAITING ((ULONG_PTR)0x103) /* STATUS_PENDING */

typedef struct reading {
    pmx_wd_address a[PER_READ];
    UINT size;
} reading;

struct pmx_reports {
    const pmx_wd_api *api;
    HANDLE sock, event;
    pmx_report_mark_fn send_mark;
    pmx_report_fn fn;
    void *user;
    uint32_t own_pid;

    size_t reads;
    OVERLAPPED ov[PMX_REPORT_READS]; /* side by side: looked at for every batch */
    bool waiting[PMX_REPORT_READS];
    size_t idle;                     /* not waiting: at first, and after a failure */
    size_t latest[SPARE], latest_at; /* the reads that were started last */
    uint64_t number[PMX_REPORT_READS], numbers; /* in the order they were started */
    uint64_t newest_done;

    bool behind;         /* there may be reports in the driver's queue       */
    bool quiet;          /* and none but our own came since the last of ours */
    bool was_empty;      /* the queue, when the last of ours was sent        */
    bool on_its_way;     /* the last of ours is not here yet                 */
    uint16_t mark;       /* its port                                         */
    int64_t mark_at;     /* a moment before it was sent                      */
    uint64_t mark_ms;
    unsigned mark_seen;  /* how often it was reported                        */
    size_t since_mark;   /* reports since it came                            */
    int64_t taken_at, keep_ticks;
    bool lost;

    uint64_t failing_ms, retry_ms;
    DWORD error;
    reading read[PMX_REPORT_READS];
};

pmx_reports *pmx_reports_create(const pmx_wd_api *api, HANDLE sock, HANDLE event,
                                size_t reads, uint32_t keep_ms, pmx_report_mark_fn mark,
                                pmx_report_fn fn, void *user) {
    pmx_reports *r = (pmx_reports *)calloc(1, sizeof(*r));
    if (r == NULL) {
        return NULL;
    }
    r->api = api;
    r->sock = sock;
    r->event = event;
    r->send_mark = mark;
    r->fn = fn;
    r->user = user;
    r->own_pid = GetCurrentProcessId();
    r->reads = reads == 0 || reads > PMX_REPORT_READS ? PMX_REPORT_READS : reads;
    r->idle = r->reads;
    r->behind = true; /* the handle has been open for a while */
    LARGE_INTEGER t;
    QueryPerformanceFrequency(&t);
    r->keep_ticks = t.QuadPart * keep_ms / 1000;
    QueryPerformanceCounter(&t);
    r->taken_at = t.QuadPart;
    return r;
}

void pmx_reports_destroy(pmx_reports *r) { free(r); }

DWORD pmx_reports_error(const pmx_reports *r) { return r->error; }

bool pmx_reports_lost(pmx_reports *r) {
    const bool lost = r->lost;
    r->lost = false;
    return lost;
}

static void fail(pmx_reports *r, DWORD error) {
    r->behind = true;
    r->quiet = false;
    r->retry_ms = pmx_now_ms() + RETRY_MS;
    if (pmx_wd_is_over(error, &r->failing_ms)) {
        r->error = error;
    }
}

static bool is_done(const pmx_reports *r, size_t i) {
    return r->waiting[i] &&
           ((const volatile OVERLAPPED *)&r->ov[i])->Internal != STILL_WAITING;
}

/* A read that failed comes last: what was reported before is still true. */
static int64_t time_of(const pmx_reports *r, size_t i) {
    return r->ov[i].Internal == 0 ? r->read[i].a[0].timestamp : INT64_MAX;
}

static void start_read(pmx_reports *r, size_t i) {
    reading *d = &r->read[i];
    memset(&r->ov[i], 0, sizeof(r->ov[i]));
    r->ov[i].hEvent = r->event;
    r->ov[i].Internal = STILL_WAITING;
    d->size = sizeof(d->a);
    if (!r->api->recv_ex(r->sock, NULL, 0, NULL, 0, d->a, &d->size, &r->ov[i]) &&
        GetLastError() != ERROR_IO_PENDING) {
        fail(r, GetLastError());
        return;
    }
    r->waiting[i] = true;
    r->number[i] = ++r->numbers;
    r->idle--;
    r->latest[r->latest_at++ % SPARE] = i;
}

/* Is the driver filling a read right now, while a later one is done already? */
static bool is_one_missing(const pmx_reports *r) {
    for (size_t i = 0; i < r->reads; i++) {
        if (r->waiting[i] && r->number[i] < r->newest_done) {
            return true;
        }
    }
    return false;
}

static void hand_over(pmx_reports *r, const pmx_wd_address *a) {
    if (a->event == PMX_WD_EVENT_SOCKET_CLOSE && a->socket.pid == r->own_pid &&
        a->socket.lport == r->mark && a->timestamp >= r->mark_at) {
        if (r->mark_seen++ == 0) {
            r->on_its_way = false;
            r->behind = r->behind && !(r->was_empty && r->quiet);
            r->quiet = true;
            r->since_mark = 0;
        }
        return;
    }
    r->quiet = false;
    if (r->behind && ++r->since_mark >= QUEUE_SAFE) {
        r->since_mark = 0;
        r->lost = true;
    }
    if (a->timestamp < r->mark_at) {
        r->behind = true; /* it was overtaken by our own */
    }
    r->fn(r->user, a);
}

void pmx_reports_take(pmx_reports *r) {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    const bool long_ago = now.QuadPart - r->taken_at > r->keep_ticks / 2;
    r->taken_at = now.QuadPart;
    const bool again = r->idle > 0 && pmx_now_ms() >= r->retry_ms;
    for (size_t i = 0; again && i < r->reads && r->error == 0; i++) {
        if (!r->waiting[i]) {
            start_read(r, i);
        }
    }
    while (r->error == 0) {
        size_t oldest = r->reads;
        for (size_t i = 0; i < r->reads; i++) {
            if (is_done(r, i) &&
                (oldest == r->reads || time_of(r, i) < time_of(r, oldest))) {
                oldest = i;
            }
        }
        if (oldest == r->reads) {
            break;
        }
        for (size_t i = 0; i < SPARE; i++) {
            if (is_done(r, r->latest[i])) {
                r->behind = true;
                r->quiet = false;
            }
        }
        /* The read goes back to the driver before anything else is done. */
        pmx_wd_address a[PER_READ];
        DWORD none;
        UINT n = 0;
        r->waiting[oldest] = false;
        r->idle++;
        if (r->number[oldest] > r->newest_done) {
            r->newest_done = r->number[oldest];
        }
        if (GetOverlappedResult(r->sock, &r->ov[oldest], &none, FALSE)) {
            n = r->read[oldest].size / (UINT)sizeof(a[0]);
            n = n < PER_READ ? n : PER_READ;
            memcpy(a, r->read[oldest].a, n * sizeof(a[0]));
            r->failing_ms = 0;
            start_read(r, oldest);
        } else {
            fail(r, GetLastError());
        }
        for (UINT i = 0; i < n; i++) {
            hand_over(r, &a[i]);
        }
    }
    r->lost = r->lost || (long_ago && r->behind);
}

bool pmx_reports_complete(pmx_reports *r) {
    pmx_reports_take(r);
    if (r->error != 0 || !r->behind) {
        return r->error == 0;
    }
    if (r->on_its_way) { /* the one before has not come through yet */
        if (pmx_now_ms() - r->mark_ms < MARK_LOST_MS) {
            return false;
        }
        r->lost = true;
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    r->was_empty = r->quiet && r->mark_seen == MARK_REPORTS;
    r->mark_seen = 0;
    r->mark_at = now.QuadPart;
    r->mark_ms = pmx_now_ms();
    r->mark = r->send_mark();
    r->on_its_way = r->mark != 0;
    if (!r->on_its_way) {
        return false;
    }
    const uint64_t until = pmx_now_ms() + MARK_WAIT_MS;
    for (;;) {
        pmx_reports_take(r);
        const bool here = !r->on_its_way;
        if (here && !is_one_missing(r)) {
            return true;
        }
        if (r->error != 0 || pmx_now_ms() >= until) {
            return false;
        }
        if (here) {
            SwitchToThread(); /* a matter of microseconds */
        } else {
            WaitForSingleObject(r->event, 1);
        }
    }
}

/*
 * test_reports.c: the report about a socket is known before its packet is judged.
 *
 * The driver here is a model of the real one (2.2.2, windivert_queue_work and
 * windivert_worker): a report completes a waiting read inside the program's call when
 * nothing is queued, and otherwise goes through a queue that another thread works off,
 * late. Threads play the programs: report first, then the packet.
 */
#include "pmx_test.h"
#include "pmx_windivert_reports.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_thread.h"

#include <stdlib.h>
#include <string.h>

#define STATUS_WAITING ((ULONG_PTR)0x103)
#define STATUS_EMPTY_PIPE ((ULONG_PTR)0xC00000D9u) /* becomes ERROR_NO_DATA */
#define QUEUE 4096u

/* ---- the driver --------------------------------------------------------- */

typedef struct waiting_read {
    OVERLAPPED *ov;
    pmx_wd_address *addr;
    UINT *size;
} waiting_read;

static SRWLOCK g_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_call = CONDITION_VARIABLE_INIT;
static waiting_read g_read[256];
static size_t g_reads;
static pmx_wd_address g_work[QUEUE];      /* for the driver's own thread to work off */
static pmx_wd_address g_queue[4 * QUEUE]; /* and what it has done, for the next reads */
static size_t g_works, g_queued;
static bool g_stuck, g_shut, g_end; /* that thread does not get to it; no more reads; ... */
static volatile LONG g_lag_ms;      /* how long it takes */
static volatile LONG g_marks, g_slow_path;

static void finish(waiting_read r, const pmx_wd_address *a, UINT n, ULONG_PTR status) {
    memcpy(r.addr, a, n * sizeof(*a));
    *r.size = n * (UINT)sizeof(*a);
    MemoryBarrier();
    r.ov->Internal = status;
    SetEvent(r.ov->hEvent);
}

/* With the lock: give what is queued to the reads that wait. It is taken out first and
 * filled in without the lock, and all that while the queue looks empty to others. */
static void serve(void) {
    static volatile LONG served;
    while (g_reads > 0 && (g_queued > 0 || (g_shut && g_works == 0))) {
        pmx_wd_address a[64];
        waiting_read r = g_read[0];
        memmove(g_read, g_read + 1, --g_reads * sizeof(g_read[0]));
        UINT n = (UINT)(*r.size / sizeof(g_queue[0]));
        n = n < g_queued ? n : (UINT)g_queued;
        n = n < PMX_ARRAY_LEN(a) ? n : (UINT)PMX_ARRAY_LEN(a);
        memcpy(a, g_queue, n * sizeof(a[0]));
        g_queued -= n;
        memmove(g_queue, g_queue + n, g_queued * sizeof(g_queue[0]));
        ReleaseSRWLockExclusive(&g_lock);
        if (InterlockedIncrement(&served) % 16 == 0) {
            LARGE_INTEGER t0, t, f;
            QueryPerformanceFrequency(&f);
            QueryPerformanceCounter(&t0);
            do {
                QueryPerformanceCounter(&t);
            } while ((t.QuadPart - t0.QuadPart) * 1000000 / f.QuadPart < 150);
        }
        finish(r, a, n, n > 0 ? 0 : STATUS_EMPTY_PIPE);
        AcquireSRWLockExclusive(&g_lock);
    }
}

static BOOL model_recv(HANDLE h, void *packet, UINT size, UINT *received, UINT64 flags,
                       pmx_wd_address *addr, UINT *addr_size, OVERLAPPED *ov) {
    (void)h;
    (void)packet;
    (void)size;
    (void)received;
    (void)flags;
    AcquireSRWLockExclusive(&g_lock);
    ov->Internal = STATUS_WAITING;
    g_read[g_reads].ov = ov;
    g_read[g_reads].addr = addr;
    g_read[g_reads++].size = addr_size;
    serve();
    ReleaseSRWLockExclusive(&g_lock);
    SetLastError(ERROR_IO_PENDING);
    return FALSE;
}

static void driver_thread(void *arg) {
    (void)arg;
    AcquireSRWLockExclusive(&g_lock);
    while (!g_end) {
        if (g_works == 0 || g_stuck) {
            SleepConditionVariableSRW(&g_call, &g_lock, 1, 0);
            continue;
        }
        const LONG lag = g_lag_ms;
        ReleaseSRWLockExclusive(&g_lock);
        if (lag > 0) {
            Sleep((DWORD)lag);
        } else {
            SwitchToThread();
        }
        AcquireSRWLockExclusive(&g_lock);
        size_t n = PMX_ARRAY_LEN(g_queue) - g_queued;
        n = n < g_works ? n : g_works;
        memcpy(g_queue + g_queued, g_work, n * sizeof(g_work[0]));
        g_queued += n;
        g_works -= n;
        memmove(g_work, g_work + n, g_works * sizeof(g_work[0]));
        serve();
    }
    ReleaseSRWLockExclusive(&g_lock);
}

/* What happens inside the program's system call. */
static void report(int event, uint32_t pid, uint16_t lport, uint32_t seq) {
    LARGE_INTEGER now;
    pmx_wd_address a;
    memset(&a, 0, sizeof(a));
    QueryPerformanceCounter(&now);
    a.timestamp = now.QuadPart;
    a.event = (UINT32)event;
    a.socket.pid = pid;
    a.socket.lport = lport;
    a.socket.raddr[0] = seq;
    AcquireSRWLockExclusive(&g_lock);
    if (g_works == 0 && g_queued == 0 && g_reads > 0 && !g_shut) {
        waiting_read r = g_read[0];
        memmove(g_read, g_read + 1, --g_reads * sizeof(g_read[0]));
        ReleaseSRWLockExclusive(&g_lock);
        if (seq % 7 == 0) {
            SwitchToThread(); /* another one may be done sooner */
        }
        finish(r, &a, 1, 0);
        return;
    }
    if (g_works == QUEUE) {
        memmove(g_work, g_work + 1, --g_works * sizeof(g_work[0]));
    }
    g_work[g_works++] = a;
    InterlockedIncrement(&g_slow_path);
    WakeConditionVariable(&g_call);
    ReleaseSRWLockExclusive(&g_lock);
}

static volatile LONG g_mark_reports = 2; /* as the real one does */
static uint16_t mark(void) {
    const uint16_t port = (uint16_t)(50000 + InterlockedIncrement(&g_marks) % 10000);
    for (LONG i = 0; i < g_mark_reports; i++) {
        report(PMX_WD_EVENT_SOCKET_CLOSE, GetCurrentProcessId(), port, 1);
    }
    return port;
}

static const pmx_wd_api MODEL = {.recv_ex = model_recv};

/* ---- programs ----------------------------------------------------------- */

#define PROGRAMS 6
#define FIRST_PID 1000u
typedef struct sent {
    uint32_t who, seq;
} sent;

static sent g_sent[65536]; /* packets on their way */
static size_t g_sent_n, g_sent_at;
static HANDLE g_packet;
static uint32_t g_seen[PROGRAMS]; /* the newest report of each */
static uint32_t g_rounds;

static void program(void *arg) {
    const uint32_t me = *(const uint32_t *)arg;
    for (uint32_t i = 1; i <= g_rounds; i++) {
        report(PMX_WD_EVENT_SOCKET_CONNECT, FIRST_PID + me, 1, i);
        AcquireSRWLockExclusive(&g_lock);
        g_sent[g_sent_n].who = me;
        g_sent[g_sent_n++].seq = i;
        ReleaseSRWLockExclusive(&g_lock);
        SetEvent(g_packet);
        if (i % 64 == 0) {
            Sleep(1); /* so that it is quiet in between as well */
        }
    }
}

static size_t g_reports;
static void on_report(void *user, const pmx_wd_address *a) {
    (void)user;
    g_reports++;
    const uint32_t who = a->socket.pid - FIRST_PID;
    if (who < PROGRAMS && a->socket.raddr[0] > g_seen[who]) {
        g_seen[who] = a->socket.raddr[0];
    }
}

static HANDLE g_event;
static pmx_thread *g_driver;

static pmx_reports *begin(size_t reads, uint32_t keep_ms, int lag_ms) {
    g_reads = g_works = g_queued = g_sent_n = g_sent_at = g_reports = 0;
    g_stuck = g_shut = g_end = false;
    g_lag_ms = lag_ms;
    g_marks = g_slow_path = 0;
    memset(g_seen, 0, sizeof(g_seen));
    g_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_packet = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(pmx_thread_start(driver_thread, NULL, &g_driver) == PMX_OK);
    pmx_reports *r = pmx_reports_create(&MODEL, NULL, g_event, reads, keep_ms, mark,
                                        on_report, NULL);
    CHECK(r != NULL);
    return r;
}

static void end(pmx_reports *r) {
    AcquireSRWLockExclusive(&g_lock);
    g_end = true;
    g_reads = 0;
    ReleaseSRWLockExclusive(&g_lock);
    pmx_thread_join(g_driver);
    pmx_reports_destroy(r);
    CloseHandle(g_event);
    CloseHandle(g_packet);
}

/* Programs on several threads: when a packet is here, is its report? */
static void race(size_t reads, int programs, uint32_t rounds, int lag_ms) {
    pmx_thread *t[PROGRAMS] = {NULL};
    uint32_t id[PROGRAMS];
    size_t missing = 0, unsure = 0, done = 0;
    pmx_reports *r = begin(reads, 16000, lag_ms);
    g_rounds = rounds;
    for (uint32_t i = 0; i < (uint32_t)programs; i++) {
        id[i] = i;
        CHECK(pmx_thread_start(program, &id[i], &t[i]) == PMX_OK);
    }
    const size_t all = (size_t)programs * rounds;
    const uint64_t until = pmx_now_ms() + 60000;
    while (done < all && pmx_now_ms() < until) {
        HANDLE any[2] = {g_packet, g_event};
        WaitForMultipleObjects(2, any, FALSE, 50);
        for (;;) {
            sent batch[128];
            size_t n = 0;
            AcquireSRWLockExclusive(&g_lock);
            while (n < PMX_ARRAY_LEN(batch) && g_sent_at < g_sent_n) {
                batch[n++] = g_sent[g_sent_at++];
            }
            ReleaseSRWLockExclusive(&g_lock);
            pmx_reports_take(r);
            if (n == 0) {
                break;
            }
            const bool sure = pmx_reports_complete(r);
            for (size_t i = 0; i < n; i++) {
                missing += sure && g_seen[batch[i].who] < batch[i].seq;
                unsure += !sure;
            }
            done += n;
        }
    }
    for (int i = 0; i < programs; i++) {
        pmx_thread_join(t[i]);
    }
    CHECK_EQ_INT(done, all);
    CHECK_EQ_INT(missing, 0);
    CHECK(unsure * 20 < all);
    CHECK_EQ_INT(pmx_reports_error(r), 0);
    end(r);
}

static void burst(uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        report(PMX_WD_EVENT_SOCKET_CONNECT, FIRST_PID, 1, i + 1);
    }
}

/* When one of our own is sent, and when not. */
static void only_when_needed(void) {
    pmx_reports *r = begin(64, 16000, 0);
    CHECK(pmx_reports_complete(r));
    CHECK(pmx_reports_complete(r));
    LONG marks = g_marks;
    CHECK(marks >= 2 && marks <= 3); /* at the start nobody knows what is queued */
    for (int i = 0; i < 100; i++) {
        burst(20);
        CHECK(pmx_reports_complete(r));
    }
    CHECK_EQ_INT(g_marks, marks);
    CHECK_EQ_INT(g_slow_path, 0);
    CHECK_EQ_INT(g_reports, 2000);

    burst(100); /* more than there are reads */
    CHECK(g_slow_path > 0);
    CHECK(pmx_reports_complete(r));
    CHECK_EQ_INT(g_reports, 2100);
    CHECK(g_marks > marks);
    for (int i = 0; i < 3; i++) {
        CHECK(pmx_reports_complete(r));
    }
    marks = g_marks;
    burst(20);
    CHECK(pmx_reports_complete(r));
    CHECK_EQ_INT(g_marks, marks); /* back to normal */
    CHECK(!pmx_reports_lost(r));

    /* Too few reads to rely on: then it is one of our own every time. */
    end(r);
    r = begin(4, 16000, 0);
    for (int i = 0; i < 10; i++) {
        CHECK(pmx_reports_complete(r));
    }
    CHECK_EQ_INT(g_marks, 10);
    end(r);

    /* A driver that reports it once gives no proof that its queue is empty. */
    g_mark_reports = 1;
    r = begin(64, 16000, 0);
    for (int i = 0; i < 10; i++) {
        CHECK(pmx_reports_complete(r));
    }
    CHECK_EQ_INT(g_marks, 10);
    CHECK_EQ_INT(g_reports, 0); /* and nobody else hears of our own */
    end(r);
    g_mark_reports = 2;
}

/* Late is waited for, stuck is not, and thrown away is noticed. */
static void late_or_lost(void) {
    pmx_reports *r = begin(64, 16000, 30);
    burst(100);
    CHECK(pmx_reports_complete(r)); /* the driver takes 30 ms */
    CHECK_EQ_INT(g_reports, 100);
    CHECK(!pmx_reports_lost(r));

    g_stuck = true;
    burst(100);
    CHECK(!pmx_reports_complete(r));
    const uint64_t t0 = pmx_now_ms();
    CHECK(!pmx_reports_complete(r)); /* no second wait for the same thing */
    CHECK(pmx_now_ms() - t0 < 50);
    g_stuck = false;
    const uint64_t until = pmx_now_ms() + 2000;
    while (!pmx_reports_complete(r) && pmx_now_ms() < until) {
        Sleep(5);
    }
    CHECK_EQ_INT(g_reports, 200);
    CHECK(!pmx_reports_lost(r));

    /* Ours is thrown away, so others may have been. */
    g_stuck = true;
    burst(100);
    CHECK(!pmx_reports_complete(r));
    AcquireSRWLockExclusive(&g_lock);
    g_works = 0;
    ReleaseSRWLockExclusive(&g_lock);
    g_stuck = false;
    Sleep(1100);
    CHECK(pmx_reports_complete(r));
    CHECK(pmx_reports_lost(r));
    CHECK(!pmx_reports_lost(r)); /* said once */

    /* The queue ran over. */
    burst(5000);
    CHECK(pmx_reports_complete(r));
    CHECK(pmx_reports_lost(r));
    end(r);

    /* Nobody looked for longer than the driver keeps them. */
    r = begin(64, 200, 0);
    CHECK(pmx_reports_complete(r) && pmx_reports_complete(r));
    Sleep(150);
    burst(10);
    CHECK(pmx_reports_complete(r));
    CHECK(!pmx_reports_lost(r)); /* they did not have to be kept */
    Sleep(150);
    burst(100);
    CHECK(pmx_reports_complete(r));
    CHECK(pmx_reports_lost(r));
    end(r);
}

static void gone(void) {
    pmx_reports *r = begin(64, 16000, 0);
    CHECK(pmx_reports_complete(r));
    burst(3);
    AcquireSRWLockExclusive(&g_lock);
    g_shut = true;
    serve();
    ReleaseSRWLockExclusive(&g_lock);
    CHECK(!pmx_reports_complete(r));
    CHECK_EQ_INT(g_reports, 3); /* what came before is still handed over */
    CHECK_EQ_INT(pmx_reports_error(r), ERROR_NO_DATA);
    end(r);
}

int main(void) {
    only_when_needed();
    late_or_lost();
    gone();
    race(64, 1, 4000, 0);
    race(64, PROGRAMS, 4000, 0);
    race(64, PROGRAMS, 1500, 3);
    race(12, PROGRAMS, 3000, 0);
    race(2, PROGRAMS, 1500, 1);
    return pmx_test_report();
}

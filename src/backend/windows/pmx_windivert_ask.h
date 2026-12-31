/*
 * pmx_windivert_ask.h: new connections waiting to learn whose they are.
 *
 * Three threads meet here. The one that reads the packets adds what the driver reports
 * about sockets, and asks about the first packet of every new connection. A report comes
 * before its packet (see pmx_windivert_reports.h), so the two are brought together on
 * the spot, and a connection without a report will not get one later. The second looks
 * the reported programs up at once, because some are gone a moment later. The third gets
 * the questions with their answers.
 */
#ifndef PROXIMIGHT_PMX_WINDIVERT_ASK_H
#define PROXIMIGHT_PMX_WINDIVERT_ASK_H

#include "proximight/pmx_nat.h"

PMX_BEGIN_DECLS

/* Windows' own process. Connections made by the kernel belong to it, and so does,
 * wrongly, everything another driver injects. */
#define PMX_SYSTEM_PID 4u

/* A process. `started` tells a number that is used again; 0 means that the process was
 * gone, or could not be asked, when it was looked up. */
typedef struct pmx_owner {
    uint32_t pid;
    uint64_t started;
} pmx_owner;

/* The driver saw process `pid` open a connection. */
typedef struct pmx_report {
    uint64_t id; /* counted from 1 */
    uint32_t pid;
    int64_t at;
} pmx_report;

typedef struct pmx_question {
    pmx_conn_key key;
    uint32_t slot, generation; /* the table entry that is waiting               */
    uint16_t alias;
    int64_t seen_at;           /* driver time stamp of the first packet         */
    int64_t not_before;        /* a report older than this is somebody else's   */
    bool reported;             /* no report from before the packet can be missing */
    bool shared;               /* the caller's own: more than one socket may have
                                  the port, and Windows' tables said who has it */
    bool by_table;
    pmx_report from;           /* filled in by pmx_ask_push, id 0 = no report   */
} pmx_question;

typedef struct pmx_ask pmx_ask;

/* `max_reports` is a power of two. `max_age_ticks` bounds how much older than its packet
 * a report may be, in units of the driver's time stamp. */
pmx_ask *pmx_ask_create(size_t max_questions, size_t max_reports, int64_t max_age_ticks);
void pmx_ask_destroy(pmx_ask *a);

/* The socket layer saw `pid` open `key`. */
void pmx_ask_report(pmx_ask *a, const pmx_conn_key *key, uint32_t pid, int64_t at);

/* Queue a question. It is answered when the program behind its report has been looked
 * up, at the latest `wait_ms` from now, and at once when it has no report. False when
 * the queue is full: refuse the connection then. */
bool pmx_ask_push(pmx_ask *a, const pmx_question *q, uint64_t now_ms, int wait_ms);

/* For the one who looks programs up: the next report. Waits, and returns false when
 * pmx_ask_stop was called. */
bool pmx_ask_lookup(pmx_ask *a, pmx_report *out);
/* What came of it. The process was there at `then`, so this is also the answer for
 * everything it did between that report and then. */
void pmx_ask_found(pmx_ask *a, uint64_t id, pmx_owner who, int64_t then);
/* How many questions are waiting. */
size_t pmx_ask_waiting(pmx_ask *a);

/* Wait for the next question that can be answered. *known says whether the driver
 * reported who it is. Returns false when pmx_ask_stop was called, or after `idle_ms`
 * with nothing to do. */
bool pmx_ask_next(pmx_ask *a, pmx_question *q, pmx_owner *who, bool *known,
                  int idle_ms);

/* Make pmx_ask_next and pmx_ask_lookup return false now and from now on. */
void pmx_ask_stop(pmx_ask *a);
bool pmx_ask_stopped(pmx_ask *a);

/* ---- held packets ------------------------------------------------------- */

/* The packets themselves. Owned by the thread that reads the network handle, so
 * without locks. Bounded in packets and bytes: what does not fit is dropped. */
typedef struct pmx_hold pmx_hold;
typedef void (*pmx_hold_fn)(void *user, void *packet, size_t size, void *meta);

pmx_hold *pmx_hold_create(size_t max_packets, size_t max_bytes,
                          size_t max_per_connection, size_t meta_size);
void pmx_hold_destroy(pmx_hold *h);

bool pmx_hold_push(pmx_hold *h, uint32_t slot, uint32_t generation,
                   const void *packet, size_t size, const void *meta,
                   uint64_t now_ms);

/* Hand every packet held for a connection to `fn` in the order it arrived, or
 * just forget them when `fn` is NULL. Returns how many there were. */
size_t pmx_hold_take(pmx_hold *h, uint32_t slot, uint32_t generation,
                     pmx_hold_fn fn, void *user);

/* Forget everything older than `max_age_ms`. */
size_t pmx_hold_expire(pmx_hold *h, uint64_t now_ms, uint64_t max_age_ms);
size_t pmx_hold_count(const pmx_hold *h);
/* Half of the room is taken, by number or by size. */
bool pmx_hold_half_full(const pmx_hold *h);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_WINDIVERT_ASK_H */

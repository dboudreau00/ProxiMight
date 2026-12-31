/*
 * pmx_windivert_reports.h: who uses which socket, known before its packet is judged.
 *
 * The driver reports the use of a socket on one handle and delivers the packet on
 * another, and nothing fixes the order in which this program gets to see the two. But
 * it hands a report over inside the system call that causes it, so before the packet
 * exists, provided that a read is waiting and no older report is queued (2.2.2,
 * windivert_queue_work). So the thread that reads the packets keeps many reads waiting
 * for reports and looks at them first.
 *
 * When these reads run out, reports go through a queue that a thread of the driver
 * works off when it gets to it. Then one of our own is sent through that queue: once it
 * is here, so is everything older. This goes on until one was sent with nothing else
 * reported since the one before, which shows that the queue is empty and out of use.
 *
 * While the driver fills a read from its queue, that queue looks empty, and the next
 * report, ours for example, is handed over at once and first. But the reads are used in
 * the order they were started: if a later one is done, an earlier one that is not has
 * something in it, and that is waited for.
 *
 * One thing cannot be seen: a single report that the driver's thread has taken out of one
 * list and not yet put into the other. A port that changes hands is reported three times,
 * twice when a socket closes and once when the next one is used, and any of them will do.
 *
 * All of it is for one thread, the one that reads the packets.
 */
#ifndef PROXIMIGHT_PMX_WINDIVERT_REPORTS_H
#define PROXIMIGHT_PMX_WINDIVERT_REPORTS_H

#include "pmx_windivert_api.h"

PMX_BEGIN_DECLS

/* More than a busy PC needs between two looks at them. */
#define PMX_REPORT_READS 64u

typedef struct pmx_reports pmx_reports;
typedef void (*pmx_report_fn)(void *user, const pmx_wd_address *a);
/* Close a UDP socket of this process, which the driver reports like any other. Returns
 * the port it had, or 0 when that did not work. */
typedef uint16_t (*pmx_report_mark_fn)(void);

/* `sock` is a handle of the socket layer whose filter lets every closed UDP socket
 * through; it keeps what is queued for `keep_ms`. `event`, which resets itself, is set
 * when there is something to take. Nothing is read before the first pmx_reports_take(). */
pmx_reports *pmx_reports_create(const pmx_wd_api *api, HANDLE sock, HANDLE event,
                                size_t reads, uint32_t keep_ms, pmx_report_mark_fn mark,
                                pmx_report_fn fn, void *user);
/* Only when the reading thread has ended: Windows takes its reads back then. */
void pmx_reports_destroy(pmx_reports *r);

/* Hand every report that is here to `fn`, the oldest first. Never waits. */
void pmx_reports_take(pmx_reports *r);

/* The same, and true when none from before this call can be missing. Waits for a moment
 * if it has to. False means that nobody knows: the driver is stuck or gone. */
bool pmx_reports_complete(pmx_reports *r);

/* True once after the driver may have thrown reports away, which it does without a word
 * when its queue is full or too old. What was concluded from them so far is void. */
bool pmx_reports_lost(pmx_reports *r);

/* Why there will be no more reports, or 0. */
DWORD pmx_reports_error(const pmx_reports *r);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_WINDIVERT_REPORTS_H */

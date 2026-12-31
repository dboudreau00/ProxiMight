/*
 * test_ask.c: bringing a held packet together with the program that sent it.
 */
#include "pmx_test.h"
#include "pmx_windivert_ask.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_thread.h"

#include <string.h>

static pmx_conn_key key(uint16_t lport) {
    pmx_conn_key k;
    memset(&k, 0, sizeof(k));
    k.family = 4;
    k.proto = PMX_PROTO_TCP;
    k.lport = lport;
    k.rport = 443;
    return k;
}

static pmx_question question(uint16_t lport, int64_t at) {
    pmx_question q;
    memset(&q, 0, sizeof(q));
    q.key = key(lport);
    q.slot = lport;
    q.seen_at = at;
    q.reported = true;
    return q;
}

static void reported(pmx_ask *a, uint16_t lport, uint32_t pid, int64_t at) {
    pmx_conn_key k = key(lport);
    pmx_ask_report(a, &k, pid, at);
}

/* Look up everything that was reported: process n started at n + 1000. */
static void look_up(pmx_ask *a, int how_many) {
    pmx_report r;
    for (int i = 0; i < how_many; i++) {
        CHECK(pmx_ask_lookup(a, &r));
        pmx_ask_found(a, r.id, (pmx_owner){r.pid, r.pid + 1000}, r.at);
    }
}

/* Ask, and who is it? 0 when the driver did not say. */
static uint32_t answer(pmx_ask *a, const pmx_question *q) {
    pmx_question got;
    pmx_owner who = {0, 0};
    bool known = false;
    CHECK(pmx_ask_push(a, q, pmx_now_ms(), 0));
    CHECK(pmx_ask_next(a, &got, &who, &known, 1000));
    CHECK_EQ_INT(got.slot, q->slot);
    CHECK(known == (who.pid != 0));
    return who.pid;
}

static void slow_lookup(void *arg) {
    pmx_sleep_ms(60);
    look_up((pmx_ask *)arg, 1);
}

static void test_match(void) {
    pmx_ask *a = pmx_ask_create(4, 8, 100);
    pmx_question q = question(1, 1000), got;
    pmx_owner who = {0, 0};
    bool known = false;

    /* It is used once: the next connection between the same endpoints may belong to
     * another program. And without a report there is nothing to wait for. */
    reported(a, 1, 100, 990);
    look_up(a, 1);
    CHECK_EQ_INT(answer(a, &q), 100);
    CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 5000));
    uint64_t t0 = pmx_now_ms();
    CHECK(pmx_ask_next(a, &got, &who, &known, 5000) && !known);
    CHECK(pmx_now_ms() - t0 < 500);

    /* The newest of several, whatever order they came in, and never one from long
     * before the packet. */
    reported(a, 1, 102, 1000);
    reported(a, 1, 101, 950);
    q.seen_at = 1001;
    CHECK_EQ_INT(answer(a, &q), 102);
    CHECK_EQ_INT(answer(a, &q), 0); /* the older one went with it */
    reported(a, 2, 103, 1000);
    q = question(2, 5000);
    CHECK_EQ_INT(answer(a, &q), 0);
    look_up(a, 3);

    /* From before somebody else had the port, and one that may not be the latest. */
    reported(a, 4, 104, 1000);
    q = question(4, 1010);
    q.not_before = 1005;
    CHECK_EQ_INT(answer(a, &q), 0);
    reported(a, 4, 104, 1020);
    q.seen_at = 1030;
    q.reported = false;
    CHECK_EQ_INT(answer(a, &q), 0);
    look_up(a, 2);

    /* A program that takes long to look up does not hold up another one, and its own
     * connection waits: for the answer, and not for ever. */
    reported(a, 7, 700, 1000);
    reported(a, 3, 300, 1000);
    q = question(7, 1000);
    CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 5000));
    q = question(3, 1000);
    CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 5000));
    pmx_report slow, fast;
    CHECK(pmx_ask_lookup(a, &slow) && slow.pid == 700 && slow.at == 1000);
    CHECK(pmx_ask_lookup(a, &fast) && fast.pid == 300);
    pmx_ask_found(a, fast.id, (pmx_owner){300, 5}, 1000);
    CHECK(pmx_ask_next(a, &got, &who, &known, 1000) && known);
    CHECK(who.pid == 300 && who.started == 5);
    pmx_ask_destroy(a);

    a = pmx_ask_create(4, 8, 100);
    q = question(7, 1000);
    reported(a, 7, 700, 1000);
    CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 5000));
    pmx_thread *t = NULL;
    CHECK(pmx_thread_start(slow_lookup, a, &t) == PMX_OK);
    t0 = pmx_now_ms();
    CHECK(pmx_ask_next(a, &got, &who, &known, 5000) && known);
    CHECK(who.pid == 700 && who.started == 1700);
    CHECK(pmx_now_ms() - t0 < 1500); /* woken by the answer, not by the deadline */
    pmx_thread_join(t);
    reported(a, 7, 701, 1010);
    q.seen_at = 1011;
    CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 30));
    CHECK(pmx_ask_next(a, &got, &who, &known, 5000) && known);
    CHECK(who.pid == 701 && who.started == 0); /* never looked up: not identified */

    /* A full queue says so, and stop ends every wait. */
    q = question(9, 1000);
    reported(a, 9, 900, 1000);
    for (int i = 0; i < 4; i++) {
        CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 60000));
    }
    CHECK(!pmx_ask_push(a, &q, pmx_now_ms(), 60000));
    pmx_ask_stop(a);
    CHECK(!pmx_ask_next(a, &got, &who, &known, 60000));
    CHECK(!pmx_ask_lookup(a, &slow));
    CHECK(pmx_ask_stopped(a));
    pmx_ask_destroy(a);

    /* More reports than fit: the oldest make room, also for the one who looks up. */
    a = pmx_ask_create(4, 8, 100000);
    reported(a, 93, 93, 1);
    q = question(93, 100);
    CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 60000)); /* asked before it was lost */
    for (uint16_t i = 1; i <= 100; i++) {
        reported(a, i, i, i);
    }
    CHECK(pmx_ask_next(a, &got, &who, &known, 100) && known);
    CHECK(who.pid == 93 && who.started == 0);
    CHECK(pmx_ask_lookup(a, &slow) && slow.pid == 93);
    CHECK(pmx_ask_lookup(a, &slow) && slow.pid == 94);
    CHECK_EQ_INT(answer(a, &q), 93);
    q = question(92, 100);
    CHECK_EQ_INT(answer(a, &q), 0);
    CHECK(!pmx_ask_next(a, &got, &who, &known, 20)); /* nothing left to answer */
    pmx_ask_destroy(a);
}

/* One look at a process is enough for all it did up to that moment, and not for what
 * came after: its number may have gone to another one by then. */
static void test_one_look(void) {
    pmx_ask *a = pmx_ask_create(4, 16, 1000);
    pmx_report r;
    reported(a, 1, 4, 100); /* nobody has to look that up */
    reported(a, 2, 50, 101);
    reported(a, 3, 60, 102);
    reported(a, 4, 50, 103);
    reported(a, 5, 50, 110);
    reported(a, 6, 50, 90); /* reported late, and from before */
    CHECK(pmx_ask_lookup(a, &r) && r.pid == 50 && r.at == 101);
    pmx_ask_found(a, r.id, (pmx_owner){50, 7}, 105);
    CHECK(pmx_ask_lookup(a, &r) && r.pid == 60);
    pmx_ask_found(a, r.id, (pmx_owner){60, 0}, 106);
    CHECK(pmx_ask_lookup(a, &r) && r.pid == 50 && r.at == 110);
    CHECK(pmx_ask_lookup(a, &r) && r.pid == 50 && r.at == 90);
    pmx_question q = question(4, 120), got;
    pmx_owner who;
    bool known;
    CHECK(pmx_ask_push(a, &q, pmx_now_ms(), 5000));
    CHECK_EQ_INT(pmx_ask_waiting(a), 1);
    CHECK(pmx_ask_next(a, &got, &who, &known, 1000) && known);
    CHECK(who.pid == 50 && who.started == 7);
    CHECK_EQ_INT(pmx_ask_waiting(a), 0);
    pmx_ask_destroy(a);
}

typedef struct seen {
    char text[64];
    int meta;
} seen;

static void see(void *user, void *packet, size_t size, void *meta) {
    seen *s = (seen *)user;
    strncat(s->text, (const char *)packet, size);
    s->meta += *(const int *)meta;
}

/* Seen in the lab: when another driver puts a copy of a program's packet back,
 * Windows reports a second connect for it, made by "System" (pid 4). Believing that
 * one gave curl's connection the rules for System. */
static void test_impostor(void) {
    pmx_ask *a = pmx_ask_create(4, 8, 1000);

    /* The program connects at 100, its SYN leaves at 110, the copy comes at 120. */
    reported(a, 1, 1234, 100);
    reported(a, 1, 4, 120);
    pmx_question q = question(1, 110);
    CHECK_EQ_INT(answer(a, &q), 1234);

    /* The other driver sits above us, so that what we see is the copy. */
    reported(a, 2, 1234, 200);
    reported(a, 2, 4, 220);
    q = question(2, 230);
    CHECK_EQ_INT(answer(a, &q), 1234);

    /* A report from after the packet is about something else. */
    reported(a, 3, 5678, 310);
    q = question(3, 300);
    CHECK_EQ_INT(answer(a, &q), 0);

    /* What the system does open itself is still its own. */
    reported(a, 4, 4, 400);
    q = question(4, 410);
    CHECK_EQ_INT(answer(a, &q), 4);

    /* All reports up to the packet are used up together: the next connection
     * between the same endpoints does not inherit any of them. */
    q = question(1, 500);
    CHECK_EQ_INT(answer(a, &q), 4);
    CHECK_EQ_INT(answer(a, &q), 0);
    pmx_ask_destroy(a);
}

static void test_hold(void) {
    pmx_hold *h = pmx_hold_create(6, 20, 3, sizeof(int));
    int m = 1;
    seen s;
    memset(&s, 0, sizeof(s));
    CHECK(pmx_hold_push(h, 1, 1, "ab", 2, &m, 0));
    CHECK(pmx_hold_push(h, 2, 1, "xy", 2, &m, 0));
    CHECK(!pmx_hold_half_full(h));
    m = 10;
    CHECK(pmx_hold_push(h, 1, 1, "cd", 2, &m, 100));
    CHECK(pmx_hold_half_full(h)); /* by number */
    CHECK(pmx_hold_push(h, 1, 1, "ef", 2, &m, 200));
    CHECK(!pmx_hold_push(h, 1, 1, "gh", 2, &m, 200)); /* enough for one connection */
    CHECK(!pmx_hold_push(h, 3, 1, "0123456789012", 13, &m, 200)); /* too many bytes */
    CHECK(pmx_hold_push(h, 1, 2, "zz", 2, &m, 200)); /* the slot, used again */

    CHECK_EQ_INT(pmx_hold_take(h, 1, 1, see, &s), 3);
    CHECK_STR_EQ(s.text, "abcdef"); /* in the order they came */
    CHECK_EQ_INT(s.meta, 21);
    CHECK_EQ_INT(pmx_hold_take(h, 1, 1, see, &s), 0);
    CHECK_EQ_INT(pmx_hold_count(h), 2);
    CHECK_EQ_INT(pmx_hold_expire(h, 1100, 1000), 1); /* only the one from 0 */
    CHECK_EQ_INT(pmx_hold_take(h, 1, 2, NULL, NULL), 1);
    CHECK_EQ_INT(pmx_hold_count(h), 0);
    CHECK(!pmx_hold_half_full(h));
    CHECK(pmx_hold_push(h, 4, 1, "01234567890123456789", 20, &m, 0)); /* room again */
    CHECK(pmx_hold_half_full(h)); /* by size */
    pmx_hold_destroy(h);
}

int main(void) {
    test_match();
    test_impostor();
    test_one_look();
    test_hold();
    return pmx_test_report();
}

/*
 * test_nat.c: the connection table behind the redirect.
 *
 * Its one promise is that a packet of a relayed or refused connection is never
 * passed to its real destination. Most of what follows tries to break that: by
 * reusing ports, filling the table, letting time pass and losing entries.
 */
#include "pmx_test.h"
#include "proximight/pmx_nat.h"

#include <stdlib.h>
#include <string.h>

#define SYN PMX_TCP_SYN
#define ACK PMX_TCP_ACK
#define FIN PMX_TCP_FIN
#define RST PMX_TCP_RST

static pmx_conn_key key(uint8_t family, uint8_t proto, uint16_t lport, uint8_t dst,
                        uint16_t rport) {
    pmx_conn_key k;
    memset(&k, 0, sizeof(k));
    k.family = family;
    k.proto = proto;
    k.lport = lport;
    k.rport = rport;
    k.laddr[0] = 10;
    k.laddr[3] = 5;
    k.raddr[0] = 203;
    k.raddr[family == 6 ? 15 : 3] = dst;
    return k;
}

static pmx_nat_act out(pmx_nat *n, const pmx_conn_key *k, uint8_t flags, uint32_t seq,
                       uint32_t ack, uint32_t len, uint64_t now, pmx_nat_entry **e) {
    pmx_tcp_info t = {0};
    pmx_nat_entry *dummy;
    t.flags = flags;
    t.seq = seq;
    t.ack = ack;
    t.payload = len;
    return pmx_nat_tcp_out(n, k, &t, now, e != NULL ? e : &dummy);
}

static pmx_nat_act in(pmx_nat *n, uint8_t family, uint16_t alias, uint8_t flags,
                      uint32_t seq, uint32_t len, uint64_t now, pmx_nat_entry **e) {
    pmx_tcp_info t = {0};
    pmx_nat_entry *dummy;
    t.flags = flags;
    t.seq = seq;
    t.ack = 0;
    t.payload = len;
    return pmx_nat_tcp_from_relay(n, family, alias, &t, now, e != NULL ? e : &dummy);
}

/* Open a connection and settle it. Returns its entry. */
static pmx_nat_entry *open_as(pmx_nat *n, const pmx_conn_key *k, uint32_t isn,
                              pmx_nat_state verdict, uint64_t now) {
    pmx_nat_entry *e = NULL;
    CHECK_EQ_INT(out(n, k, SYN, isn, 0, 0, now, &e), PMX_NAT_ASK);
    CHECK(e != NULL && pmx_nat_settle(n, e, verdict, now));
    return e;
}

static void test_verdicts(void) {
    pmx_nat *n = pmx_nat_create(64);
    pmx_nat_entry *e = NULL, *again = NULL;
    pmx_conn_key k = key(4, PMX_PROTO_TCP, 50000, 10, 443);

    /* Nothing is known about this port: ordinary traffic passes unseen. */
    CHECK_EQ_INT(out(n, &k, ACK, 1, 1, 10, 0, NULL), PMX_NAT_PASS);

    /* Held until the verdict; a repeated SYN neither passes nor asks twice. */
    CHECK_EQ_INT(out(n, &k, SYN, 100, 0, 0, 0, &e), PMX_NAT_ASK);
    CHECK_EQ_INT(out(n, &k, SYN, 100, 0, 0, 1000, &again), PMX_NAT_WAIT);
    CHECK(again == e);
    /* No verdict, no passage. Another connection that shares the port is only
     * delayed: TCP sends the dropped segment again. */
    pmx_conn_key shares = key(4, PMX_PROTO_TCP, 50000, 99, 443);
    CHECK_EQ_INT(out(n, &k, ACK, 101, 1, 5, 1000, NULL), PMX_NAT_DROP);
    CHECK_EQ_INT(out(n, &shares, ACK, 5, 1, 5, 1000, NULL), PMX_NAT_DROP);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_DIRECT, 1000));
    CHECK(!pmx_nat_settle(n, e, PMX_NAT_RELAYED, 1000)); /* only once */
    CHECK_EQ_INT(e->alias, 0);
    CHECK_EQ_INT(out(n, &k, SYN, 100, 0, 0, 1001, NULL), PMX_NAT_PASS);
    CHECK_EQ_INT(out(n, &k, ACK, 101, 1, 0, 1002, NULL), PMX_NAT_PASS);
    CHECK(!pmx_nat_guarded(n, 4, 50000));
    CHECK_EQ_INT(out(n, &shares, ACK, 5, 1, 5, 1003, NULL), PMX_NAT_PASS);

    /* Relayed: both directions, and the numbers a reset will need. */
    pmx_conn_key r = key(4, PMX_PROTO_TCP, 50001, 10, 443);
    e = open_as(n, &r, 500, PMX_NAT_RELAYED, 2000);
    uint16_t alias = e->alias;
    CHECK(alias >= 1024);
    CHECK_EQ_INT(out(n, &r, SYN, 500, 0, 0, 2001, NULL), PMX_NAT_TO_RELAY);
    CHECK_EQ_INT(in(n, 4, alias, SYN | ACK, 9000, 0, 2002, &again), PMX_NAT_TO_APP);
    CHECK(again == e && e->answered);
    CHECK_EQ_INT(out(n, &r, ACK, 501, 9001, 200, 2003, NULL), PMX_NAT_TO_RELAY);
    CHECK_EQ_INT(in(n, 4, alias, ACK, 9001, 1000, 2004, NULL), PMX_NAT_TO_APP);
    CHECK_EQ_INT(e->app_next, 701);
    CHECK_EQ_INT(e->app_ack, 9001);
    CHECK_EQ_INT(e->relay_next, 10001);
    /* A retransmission does not move them back. */
    CHECK_EQ_INT(in(n, 4, alias, ACK, 9001, 500, 2005, NULL), PMX_NAT_TO_APP);
    CHECK_EQ_INT(e->relay_next, 10001);
    CHECK_EQ_INT(in(n, 4, (uint16_t)(alias + 1), ACK, 1, 0, 2006, NULL), PMX_NAT_DROP);
    CHECK_EQ_INT(in(n, 6, alias, ACK, 1, 0, 2006, NULL), PMX_NAT_DROP);

    /* Refused: every attempt is answered, a reset is not answered with one. */
    pmx_conn_key b = key(4, PMX_PROTO_TCP, 50002, 30, 80);
    open_as(n, &b, 7, PMX_NAT_REFUSED, 3000);
    CHECK_EQ_INT(out(n, &b, SYN, 7, 0, 0, 3001, NULL), PMX_NAT_REFUSE);
    CHECK_EQ_INT(out(n, &b, ACK, 8, 1, 5, 3002, NULL), PMX_NAT_REFUSE);
    CHECK_EQ_INT(out(n, &b, RST, 8, 0, 0, 3003, NULL), PMX_NAT_DROP);
    pmx_nat_destroy(n);
}

/* What tells two connections apart. */
static void test_identity(void) {
    pmx_nat *n = pmx_nat_create(64);
    pmx_conn_key a = key(4, PMX_PROTO_TCP, 50000, 10, 443);
    pmx_conn_key b = key(4, PMX_PROTO_TCP, 50000, 20, 443); /* shares the port   */
    pmx_conn_key c = key(6, PMX_PROTO_TCP, 50000, 10, 443); /* the other family  */
    pmx_nat_entry *ea = open_as(n, &a, 1, PMX_NAT_RELAYED, 0);
    pmx_nat_entry *eb = open_as(n, &b, 2, PMX_NAT_DIRECT, 0);
    pmx_nat_entry *ec = open_as(n, &c, 3, PMX_NAT_RELAYED, 0);
    pmx_nat_entry *got = NULL;
    CHECK_EQ_INT(out(n, &a, ACK, 2, 1, 9, 1, &got), PMX_NAT_TO_RELAY);
    CHECK(got == ea);
    CHECK_EQ_INT(out(n, &b, ACK, 3, 1, 9, 1, &got), PMX_NAT_PASS);
    CHECK(got == eb);
    CHECK_EQ_INT(in(n, 4, ea->alias, SYN | ACK, 1, 0, 1, &got), PMX_NAT_TO_APP);
    CHECK(got == ea);
    CHECK_EQ_INT(in(n, 6, ec->alias, SYN | ACK, 1, 0, 1, &got), PMX_NAT_TO_APP);
    CHECK(got == ec);
    /* The direct one may be quiet for hours. As long as its port is guarded, its
     * entry is the only thing that lets it pass, so it must not expire. */
    pmx_nat_sweep(n, 24u * 3600 * 1000, 64, NULL, NULL);
    CHECK_EQ_INT(out(n, &b, ACK, 3, 1, 9, 24u * 3600 * 1000, NULL), PMX_NAT_PASS);
    pmx_nat_destroy(n);

    /* Aliases go round the range, are never shared, and skip the relay's port. */
    n = pmx_nat_create(400);
    pmx_nat_reserve_alias(n, 4, 1026);
    static bool seen[65536];
    memset(seen, 0, sizeof(seen));
    for (uint16_t i = 0; i < 200; i++) {
        pmx_conn_key k = key(4, PMX_PROTO_TCP, (uint16_t)(40000 + i), 10, 443);
        pmx_nat_entry *e = open_as(n, &k, i, PMX_NAT_RELAYED, 0);
        CHECK(e->alias != 1026 && !seen[e->alias]);
        seen[e->alias] = true;
    }
    pmx_nat_destroy(n);
}

/* The system gives a local port to a new connection as soon as the old one is gone. */
static void test_reuse(void) {
    pmx_nat *n = pmx_nat_create(64);
    pmx_conn_key a = key(4, PMX_PROTO_TCP, 50000, 10, 443);
    pmx_conn_key b = key(4, PMX_PROTO_TCP, 50000, 20, 443);
    pmx_nat_entry *e = open_as(n, &a, 100, PMX_NAT_RELAYED, 0), *x = NULL;
    uint32_t slot = pmx_nat_slot(n, e), generation = e->generation;

    /* Same endpoints, another SYN: a new connection that needs its own verdict. */
    CHECK_EQ_INT(out(n, &a, SYN, 999, 0, 0, 10, &x), PMX_NAT_ASK);
    CHECK(pmx_nat_at(n, slot, generation) == NULL); /* the old answer is void */
    CHECK(pmx_nat_settle(n, x, PMX_NAT_RELAYED, 10));

    /* The application resets it, and its last packets still go nowhere. */
    CHECK_EQ_INT(out(n, &a, RST, 1000, 0, 0, 20, &x), PMX_NAT_TO_RELAY);
    CHECK_EQ_INT(x->state, PMX_NAT_DEAD);
    CHECK_EQ_INT(in(n, 4, x->alias, ACK, 1, 100, 21, NULL), PMX_NAT_DROP);
    CHECK_EQ_INT(out(n, &a, ACK, 1000, 1, 10, 22, NULL), PMX_NAT_REFUSE);

    /* Long after its entry is gone the port still knows. */
    pmx_nat_sweep(n, 10u * 60 * 1000, 64, NULL, NULL);
    CHECK_EQ_INT(pmx_nat_count(n), 0);
    CHECK_EQ_INT(out(n, &a, ACK, 1000, 1, 10, 10u * 60 * 1000, NULL), PMX_NAT_REFUSE);
    CHECK_EQ_INT(out(n, &a, RST, 1000, 1, 0, 10u * 60 * 1000, NULL), PMX_NAT_DROP);

    /* Until the system hands it to a connection that is allowed out. */
    open_as(n, &b, 5, PMX_NAT_DIRECT, 11u * 60 * 1000);
    CHECK_EQ_INT(out(n, &b, ACK, 6, 1, 10, 11u * 60 * 1000, NULL), PMX_NAT_PASS);
    /* Not at once: something of the connection before may still be on its way. */
    pmx_nat_sweep(n, 11u * 60 * 1000 + 1500, 64, NULL, NULL);
    CHECK(pmx_nat_guarded(n, 4, 50000));
    CHECK_EQ_INT(out(n, &a, ACK, 1000, 1, 10, 11u * 60 * 1000 + 1500, NULL), PMX_NAT_REFUSE);
    pmx_nat_sweep(n, 11u * 60 * 1000 + 2500, 64, NULL, NULL);
    CHECK(!pmx_nat_guarded(n, 4, 50000));
    CHECK_EQ_INT(out(n, &b, ACK, 6, 1, 10, 11u * 60 * 1000 + 2500, NULL), PMX_NAT_PASS);
    /* And not when it carries a refused one again by then. */
    pmx_conn_key c = key(4, PMX_PROTO_TCP, 50000, 78, 80);
    open_as(n, &a, 5000, PMX_NAT_REFUSED, 12u * 60 * 1000);
    open_as(n, &b, 6000, PMX_NAT_DIRECT, 12u * 60 * 1000);
    open_as(n, &c, 7000, PMX_NAT_REFUSED, 12u * 60 * 1000 + 100);
    pmx_nat_sweep(n, 12u * 60 * 1000 + 5000, 64, NULL, NULL);
    CHECK(pmx_nat_guarded(n, 4, 50000));
    pmx_nat_destroy(n);

    /* A server that starts to listen on a guarded port can answer its clients. */
    n = pmx_nat_create(64);
    open_as(n, &a, 1, PMX_NAT_REFUSED, 0);
    pmx_conn_key client = key(4, PMX_PROTO_TCP, 50000, 77, 33333);
    CHECK_EQ_INT(out(n, &client, SYN | ACK, 1, 2, 0, 10, NULL), PMX_NAT_PASS);
    CHECK_EQ_INT(out(n, &client, ACK, 2, 3, 50, 11, NULL), PMX_NAT_PASS);
    pmx_nat_destroy(n);
}

static void count_freed(void *user, pmx_nat_entry *e) {
    (void)e;
    ++*(int *)user;
}

static void test_time(void) {
    pmx_nat *n = pmx_nat_create(64);
    const uint64_t day = 24u * 3600 * 1000;
    int freed = 0;
    pmx_conn_key a = key(4, PMX_PROTO_TCP, 50000, 10, 443);
    pmx_nat_entry *e = open_as(n, &a, 1, PMX_NAT_RELAYED, 0);
    CHECK_EQ_INT(in(n, 4, e->alias, SYN | ACK, 1, 0, 1, NULL), PMX_NAT_TO_APP);
    /* Idle for a day and still relayed: forgetting it would let it out direct. */
    pmx_nat_sweep(n, day, 64, count_freed, &freed);
    CHECK_EQ_INT(freed, 0);
    CHECK_EQ_INT(out(n, &a, ACK, 2, 2, 10, day, NULL), PMX_NAT_TO_RELAY);
    /* Closed by both sides: kept as long as the application may repeat itself. */
    CHECK_EQ_INT(out(n, &a, ACK | FIN, 12, 2, 0, day, NULL), PMX_NAT_TO_RELAY);
    CHECK_EQ_INT(in(n, 4, e->alias, ACK | FIN, 2, 0, day, NULL), PMX_NAT_TO_APP);
    pmx_nat_sweep(n, day + 60000, 64, count_freed, &freed);
    CHECK_EQ_INT(freed, 0);
    pmx_nat_sweep(n, day + 200000, 64, count_freed, &freed);
    CHECK_EQ_INT(freed, 1);

    /* The verdict never comes: the attempt is forgotten and asked about again. */
    pmx_conn_key b = key(4, PMX_PROTO_TCP, 50001, 10, 443);
    CHECK_EQ_INT(out(n, &b, SYN, 1, 0, 0, day, NULL), PMX_NAT_ASK);
    pmx_nat_sweep(n, day + 11000, 64, count_freed, &freed);
    CHECK_EQ_INT(freed, 2);
    CHECK_EQ_INT(out(n, &b, SYN, 1, 0, 0, day + 11001, &e), PMX_NAT_ASK);
    pmx_nat_forget(n, e);
    CHECK_EQ_INT(out(n, &b, SYN, 1, 0, 0, day + 11002, NULL), PMX_NAT_ASK);

    /* The relay's queue was full: its reset must not end the attempt. */
    pmx_conn_key c = key(4, PMX_PROTO_TCP, 50002, 10, 443);
    e = open_as(n, &c, 1, PMX_NAT_RELAYED, day);
    CHECK_EQ_INT(in(n, 4, e->alias, RST | ACK, 0, 0, day, NULL), PMX_NAT_DROP);
    CHECK_EQ_INT(out(n, &c, SYN, 1, 0, 0, day + 1000, NULL), PMX_NAT_TO_RELAY);
    CHECK_EQ_INT(in(n, 4, e->alias, SYN | ACK, 5, 0, day + 1001, NULL), PMX_NAT_TO_APP);
    /* Later on it does, and is passed on so that the application hears of it. */
    CHECK_EQ_INT(in(n, 4, e->alias, RST, 6, 0, day + 1002, NULL), PMX_NAT_TO_APP);
    CHECK_EQ_INT(out(n, &c, ACK, 2, 6, 1, day + 1003, NULL), PMX_NAT_REFUSE);
    pmx_nat_destroy(n);
}

static void test_full(void) {
    pmx_nat *n = pmx_nat_create(8);
    pmx_conn_key k[10];
    pmx_nat_entry *e[10] = {0};
    for (uint16_t i = 0; i < 10; i++) {
        k[i] = key(4, PMX_PROTO_TCP, (uint16_t)(50000 + i), 10, 443);
    }
    for (int i = 0; i < 8; i++) {
        e[i] = open_as(n, &k[i], 1, PMX_NAT_RELAYED, 0);
        in(n, 4, e[i]->alias, SYN | ACK, 1, 0, 0, NULL);
    }
    /* No room: the new one is refused, all of it, and no live one is given up. */
    CHECK_EQ_INT(out(n, &k[8], SYN, 1, 0, 0, 1000, NULL), PMX_NAT_REFUSE);
    CHECK_EQ_INT(out(n, &k[8], ACK, 2, 1, 5, 1001, NULL), PMX_NAT_REFUSE);
    for (int i = 0; i < 8; i++) {
        CHECK_EQ_INT(out(n, &k[i], ACK, 2, 2, 1, 1002, NULL), PMX_NAT_TO_RELAY);
    }
    /* One has ended: its place is free at once, and it still does not leak. */
    pmx_nat_kill(n, e[3], 2000);
    CHECK_EQ_INT(out(n, &k[8], SYN, 1, 0, 0, 2000, NULL), PMX_NAT_ASK);
    CHECK_EQ_INT(out(n, &k[3], ACK, 2, 2, 1, 2001, NULL), PMX_NAT_REFUSE);
    pmx_nat_destroy(n);

    /* UDP makes room for itself and never takes more than half. */
    n = pmx_nat_create(8);
    for (uint16_t i = 0; i < 100; i++) {
        pmx_conn_key u = key(4, PMX_PROTO_UDP, 5000, (uint8_t)i, 6881);
        pmx_nat_entry *x = NULL;
        CHECK_EQ_INT(pmx_nat_udp_out(n, &u, i, 1, &x), PMX_NAT_ASK);
        CHECK(pmx_nat_settle(n, x, PMX_NAT_DIRECT, i));
    }
    CHECK_EQ_INT(pmx_nat_count(n), 4);
    for (int i = 0; i < 4; i++) {
        CHECK_EQ_INT(out(n, &k[i], SYN, 1, 0, 0, 200, NULL), PMX_NAT_ASK);
    }
    pmx_nat_destroy(n);
}

static void test_udp(void) {
    pmx_nat *n = pmx_nat_create(64);
    pmx_nat_entry *e = NULL;
    pmx_conn_key d = key(4, PMX_PROTO_UDP, 5000, 10, 53);
    pmx_conn_key b = key(6, PMX_PROTO_UDP, 5000, 20, 443);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &d, 0, 1, &e), PMX_NAT_ASK);
    CHECK_EQ_INT(e->alias, 0);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &d, 1, 1, &e), PMX_NAT_WAIT);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_DIRECT, 2));
    CHECK_EQ_INT(pmx_nat_udp_out(n, &d, 100000, 1, &e), PMX_NAT_PASS);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &d, 200000, 1, &e), PMX_NAT_PASS); /* kept by use */
    CHECK_EQ_INT(pmx_nat_udp_out(n, &d, 400000, 1, &e), PMX_NAT_ASK);  /* idle too long */

    /* There is no such thing as a relayed datagram. */
    CHECK_EQ_INT(pmx_nat_udp_out(n, &b, 0, 1, &e), PMX_NAT_ASK);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_RELAYED, 0));
    CHECK_EQ_INT(e->state, PMX_NAT_REFUSED);
    /* A program that keeps sending is judged again, so a changed rule reaches it. */
    for (uint64_t t = 1000; t <= 10000; t += 1000) {
        CHECK_EQ_INT(pmx_nat_udp_out(n, &b, t, 1, &e), PMX_NAT_REFUSE);
    }
    CHECK_EQ_INT(pmx_nat_udp_out(n, &b, 10001, 1, &e), PMX_NAT_ASK);
    pmx_nat_destroy(n);
}

/* Random traffic against a simple model of what may pass. */
static void test_random(void) {
    enum { PORTS = 6, DSTS = 3 };
    pmx_nat *n = pmx_nat_create(8); /* small, so it is full most of the time */
    unsigned state = 12345;
    /* The verdict of the connection each pair of endpoints carries right now. */
    pmx_nat_state truth[PORTS][DSTS];
    uint32_t isn[PORTS][DSTS];
    memset(truth, 0, sizeof(truth));
    memset(isn, 0, sizeof(isn));
    uint64_t now = 0;
    int leaks = 0, relayed = 0, passed = 0;
#define RND(m) ((state = state * 1103515245u + 12345u, (state >> 16) & 0x7FFF) % (m))
    for (int step = 0; step < 200000; step++) {
        unsigned p = RND(PORTS), d = RND(DSTS);
        pmx_conn_key k = key(4, PMX_PROTO_TCP, (uint16_t)(50000 + p), (uint8_t)d, 443);
        pmx_nat_entry *e = NULL;
        now += RND(50);
        unsigned what = RND(100);
        if (what < 6) {
            isn[p][d] += 7;
            pmx_nat_act act = out(n, &k, SYN, isn[p][d], 0, 0, now, &e);
            truth[p][d] = PMX_NAT_REFUSED; /* no verdict, no passage */
            if (act == PMX_NAT_ASK && RND(4) != 0) {
                static const pmx_nat_state all[3] = {PMX_NAT_DIRECT, PMX_NAT_RELAYED,
                                                     PMX_NAT_REFUSED};
                pmx_nat_state v = all[RND(3)];
                CHECK(pmx_nat_settle(n, e, v, now));
                truth[p][d] = v;
                if (v == PMX_NAT_RELAYED) { /* up, so it lives until it is reset */
                    in(n, 4, e->alias, SYN | ACK, 1, 0, now, NULL);
                }
                if (v == PMX_NAT_DIRECT) {
                    /* The system only reuses a port when what was on it is over. */
                    for (unsigned o = 0; o < DSTS; o++) {
                        if (o != d && truth[p][o] != PMX_NAT_RELAYED) {
                            truth[p][o] = PMX_NAT_FREE;
                        }
                    }
                }
            }
        } else if (what < 8) {
            now += 200000;
            pmx_nat_sweep(n, now, 8, NULL, NULL);
        } else {
            uint8_t flags = what < 11 ? (uint8_t)(ACK | FIN) : what < 13 ? RST : ACK;
            pmx_nat_act act = out(n, &k, flags, isn[p][d] + 1, 1, RND(1400), now, &e);
            relayed += act == PMX_NAT_TO_RELAY;
            passed += act == PMX_NAT_PASS;
            leaks += act == PMX_NAT_PASS &&
                     (truth[p][d] == PMX_NAT_RELAYED || truth[p][d] == PMX_NAT_REFUSED);
            leaks += act == PMX_NAT_TO_RELAY && truth[p][d] != PMX_NAT_RELAYED;
            if (flags == RST && truth[p][d] == PMX_NAT_RELAYED) {
                truth[p][d] = PMX_NAT_REFUSED; /* the application ended it */
            }
        }
    }
    CHECK_EQ_INT(leaks, 0);
    CHECK(relayed > 1000 && passed > 1000); /* it did exercise both */
    pmx_nat_destroy(n);
}

/* One program after another on the same port, to the same place: nothing in the packets
 * tells them apart, so a change of user voids what was decided before it. */
static void test_udp_user(void) {
    pmx_nat *n = pmx_nat_create(64);
    pmx_nat_entry *e = NULL;
    pmx_conn_key u = key(4, PMX_PROTO_UDP, 40123, 10, 7781);
    pmx_conn_key other = key(4, PMX_PROTO_UDP, 40124, 10, 7781);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 0, 100, &e), PMX_NAT_ASK);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_DIRECT, 0));
    CHECK_EQ_INT(pmx_nat_udp_out(n, &other, 0, 100, &e), PMX_NAT_ASK);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_DIRECT, 0));
    /* News of the time before the first packet, which was from this user. */
    pmx_nat_udp_user(n, 4, 40123, 90);
    pmx_nat_udp_user(n, 4, 40123, 100);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 1, 110, &e), PMX_NAT_PASS);
    pmx_nat_udp_user(n, 4, 40123, 120);
    pmx_nat_udp_user(n, 4, 40123, 95); /* late news changes nothing */
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 2, 130, &e), PMX_NAT_ASK);
    CHECK_EQ_INT(e->state, PMX_NAT_PENDING);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 2, 131, &e), PMX_NAT_WAIT);
    /* Another port, and the other family, are other sockets. */
    pmx_nat_udp_user(n, 6, 40124, 140);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &other, 3, 150, &e), PMX_NAT_PASS);
    /* It may change hands while the verdict is out. That one is then for what was held
     * before, and for nothing that comes later. */
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 3, 132, &e), PMX_NAT_WAIT);
    const uint32_t slot = pmx_nat_slot(n, e), generation = e->generation;
    pmx_nat_udp_user(n, 4, 40123, 160);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 4, 170, &e), PMX_NAT_ASK);
    pmx_nat_entry *old = pmx_nat_at(n, slot, generation);
    CHECK(old != NULL && old != e && old->replaced && !e->replaced);
    CHECK(pmx_nat_find(n, &u) == e);
    CHECK_EQ_INT(pmx_nat_count(n), 3);
    CHECK(pmx_nat_settle(n, old, PMX_NAT_DIRECT, 4));
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 4, 171, &e), PMX_NAT_WAIT);
    pmx_nat_forget(n, old);
    CHECK(pmx_nat_at(n, slot, generation) == NULL);
    CHECK(pmx_nat_find(n, &u) == e);
    pmx_nat_forget(n, e); /* still to be answered: as if it had never been */
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 4, 172, &e), PMX_NAT_ASK);
    /* And when nobody knows what changed, every port is in doubt. */
    pmx_nat_udp_doubt(n, 200);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &other, 5, 210, &e), PMX_NAT_ASK);
    CHECK_EQ_INT(pmx_nat_count(n), 2);
    /* The answer to a replaced one never comes. */
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 5, 211, &e), PMX_NAT_ASK);
    CHECK_EQ_INT(pmx_nat_count(n), 3);
    pmx_nat_sweep(n, 20000, 64, NULL, NULL);
    CHECK_EQ_INT(pmx_nat_count(n), 0);
    CHECK_EQ_INT(pmx_nat_count_state(n, PMX_NAT_PENDING), 0);

    /* A datagram that was overtaken by the next program's is not that program's. */
    pmx_nat_udp_user(n, 4, 40123, 300);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 5, 320, &e), PMX_NAT_ASK);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_DIRECT, 5));
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 5, 299, &e), PMX_NAT_DROP);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 5, 310, &e), PMX_NAT_PASS); /* its own can be */
    pmx_nat_sweep(n, 200000, 64, NULL, NULL);
    CHECK_EQ_INT(pmx_nat_udp_out(n, &u, 200000, 299, &e), PMX_NAT_DROP);
    CHECK_EQ_INT(pmx_nat_count(n), 0);
    /* And with TCP neither a SYN nor anything else of the connection before. */
    const pmx_conn_key o = key(4, PMX_PROTO_TCP, 50001, 10, 80);
    pmx_tcp_info p = {PMX_TCP_SYN, 500, 0, 0, 1000};
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &o, &p, 0, &e), PMX_NAT_ASK);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_RELAYED, 0)); /* so the port is guarded */
    p.seq = 7000;
    p.at = 2000;
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &o, &p, 1, &e), PMX_NAT_ASK);
    CHECK(pmx_nat_settle(n, e, PMX_NAT_DIRECT, 1));
    p.at = 1999;
    p.seq = 500;
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &o, &p, 1, &e), PMX_NAT_DROP);
    p.flags = PMX_TCP_ACK;
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &o, &p, 1, &e), PMX_NAT_DROP);
    p.at = 2001;
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &o, &p, 1, &e), PMX_NAT_PASS);

    /* The same for TCP: the verdict of the attempt before says nothing about the port. */
    const pmx_conn_key t = key(4, PMX_PROTO_TCP, 50000, 10, 80);
    const pmx_tcp_info first = {PMX_TCP_SYN, 100, 0, 0}, again = {PMX_TCP_SYN, 900, 0, 0};
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &t, &first, 0, &e), PMX_NAT_ASK);
    old = e;
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &t, &again, 1, &e), PMX_NAT_ASK);
    CHECK(old->replaced && old != e);
    CHECK(pmx_nat_settle(n, old, PMX_NAT_DIRECT, 1));
    CHECK(pmx_nat_guarded(n, 4, 50000));
    pmx_nat_forget(n, old);
    CHECK_EQ_INT(pmx_nat_tcp_out(n, &t, &again, 2, &e), PMX_NAT_WAIT);
    pmx_nat_destroy(n);
}

int main(void) {
    test_verdicts();
    test_identity();
    test_reuse();
    test_time();
    test_full();
    test_udp();
    test_udp_user();
    test_random();
    return pmx_test_report();
}

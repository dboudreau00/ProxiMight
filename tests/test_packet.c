/*
 * test_packet.c: reading and rewriting packets for the redirect.
 *
 * Checksums are checked with a second, deliberately plain implementation: a wrong
 * one does not fail anywhere else, Windows just throws the packet away.
 */
#include "pmx_test.h"
#include "pmx_windivert_packet.h"

#include <stdlib.h>
#include <string.h>

static void put16(uint8_t *b, unsigned v) {
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}

/* The textbook version: 16 bits at a time, big endian. */
static uint16_t plain_sum(const uint8_t *d, size_t n, uint32_t acc) {
    for (size_t i = 0; i < n; i++) {
        acc += (uint32_t)d[i] << ((i & 1) ? 0 : 8);
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    return (uint16_t)acc;
}

static bool sums_ok(const uint8_t *p, size_t n) {
    bool v4 = (p[0] >> 4) == 4;
    size_t l4 = v4 ? (size_t)(p[0] & 15) * 4 : 40;
    uint8_t proto = v4 ? p[9] : p[6];
    if (v4 && plain_sum(p, l4, 0) != 0xFFFF) {
        return false;
    }
    if (proto == 1) {
        return plain_sum(p + l4, n - l4, 0) == 0xFFFF;
    }
    uint32_t acc = plain_sum(v4 ? p + 12 : p + 8, v4 ? 8 : 32, 0);
    acc += proto + (uint32_t)(n - l4);
    return plain_sum(p + l4, n - l4, (acc & 0xFFFF) + (acc >> 16)) == 0xFFFF;
}

/* A packet the way the driver delivers it: checksums empty. */
static size_t make(uint8_t *b, int family, uint8_t proto, uint8_t flags, size_t data) {
    size_t l4 = family == 4 ? 20 : 40, h = proto == PMX_PROTO_TCP ? 32 : 8;
    size_t n = l4 + h + data;
    memset(b, 0, n);
    if (family == 4) {
        b[0] = 0x45;
        put16(b + 2, (unsigned)n);
        b[8] = 128;
        b[9] = proto;
        memcpy(b + 12, "\x0a\x00\x00\x05\xcb\x00\x71\x0a", 8);
    } else {
        b[0] = 0x60;
        put16(b + 4, (unsigned)(n - 40));
        b[6] = proto;
        b[7] = 64;
        memcpy(b + 8, "\xfd\x77\0\0\0\0\0\0\0\0\0\0\0\0\0\x50", 16);
        memcpy(b + 24, "\x20\x01\x0d\xb8\x01\x13\0\0\0\0\0\0\0\0\0\x10", 16);
    }
    uint8_t *t = b + l4;
    put16(t, 52344);
    put16(t + 2, 443);
    if (proto == PMX_PROTO_TCP) {
        memcpy(t + 4, "\x11\x22\x33\x44\x55\x66\x77\x88", 8);
        t[12] = 0x80;
        t[13] = flags;
        put16(t + 14, 64240);
        memcpy(t + 20, "\x01\x03\x03\x08\x02\x04\x05\xb4\x01\x01\x04\x02", 12);
    } else {
        put16(t + 4, (unsigned)(8 + data));
    }
    for (size_t i = 0; i < data; i++) {
        b[l4 + h + i] = (uint8_t)(i * 37 + 1);
    }
    return n;
}

static void test_parse(void) {
    uint8_t b[256];
    pmx_packet p;
    pmx_conn_key k;
    size_t n = make(b, 4, PMX_PROTO_TCP, PMX_TCP_SYN, 5);
    CHECK(pmx_packet_parse(b, sizeof(b), &p)); /* more follows: a batch */
    CHECK_EQ_INT(p.size, n);
    CHECK_EQ_INT(p.sport, 52344);
    CHECK_EQ_INT(p.dport, 443);
    CHECK(p.tcp.seq == 0x11223344u && p.tcp.ack == 0x55667788u);
    CHECK_EQ_INT(p.tcp.flags, PMX_TCP_SYN);
    CHECK_EQ_INT(p.data_len, 5);
    CHECK_EQ_INT(pmx_packet_mss(&p), 1460);
    pmx_packet_key(&p, &k);
    CHECK(k.family == 4 && k.lport == 52344 && k.rport == 443);
    CHECK(memcmp(k.laddr, "\x0a\0\0\x05\0\0\0\0", 8) == 0);
    CHECK(memcmp(k.raddr, "\xcb\x00\x71\x0a\0\0\0\0", 8) == 0);
    for (size_t cut = 0; cut < n; cut++) {
        CHECK(!pmx_packet_parse(b, cut, &p));
    }

    /* A header that claims more than there is, or less than a header needs. */
    make(b, 4, PMX_PROTO_TCP, PMX_TCP_SYN, 5);
    b[32] = 0xF0;
    CHECK(pmx_packet_parse(b, sizeof(b), &p) && p.proto == 0);
    b[32] = 0x40;
    CHECK(pmx_packet_parse(b, sizeof(b), &p) && p.proto == 0);
    make(b, 4, PMX_PROTO_TCP, 0, 0);
    b[0] = 0x44;
    CHECK(!pmx_packet_parse(b, sizeof(b), &p));
    b[0] = 0x55;
    CHECK(!pmx_packet_parse(b, sizeof(b), &p));

    /* A later fragment has no ports; its first bytes only look like some. */
    make(b, 4, PMX_PROTO_UDP, 0, 40);
    put16(b + 6, 100);
    CHECK(pmx_packet_parse(b, sizeof(b), &p) && p.proto == 0 && p.size == 68);

    /* IPv6 with a destination options header in front. */
    n = make(b, 6, PMX_PROTO_UDP, 0, 12);
    memmove(b + 48, b + 40, n - 40);
    memcpy(b + 40, "\x11\x00\x01\x04\0\0\0\0", 8);
    b[6] = 60;
    put16(b + 4, (unsigned)(n - 40 + 8));
    CHECK(pmx_packet_parse(b, sizeof(b), &p));
    CHECK(p.proto == PMX_PROTO_UDP && p.l4 == 48 && p.dport == 443 && p.data_len == 12);
    b[41] = 200; /* the options run past the end */
    CHECK(pmx_packet_parse(b, sizeof(b), &p) && p.proto == 0);
}

static void test_readdress(void) {
    static uint8_t b[70000], copy[70000];
    const uint8_t lo4[16] = {127, 0, 0, 1}, lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                                       0, 0, 0, 0, 0, 0, 0, 1};
    static const size_t sizes[] = {0, 1, 2, 7, 1459, 1460, 32000, 65000};
    for (int family = 4; family <= 6; family += 2) {
        for (int proto = 6; proto <= 17; proto += 11) {
            for (size_t i = 0; i < PMX_ARRAY_LEN(sizes); i++) {
                size_t n = make(b, family, (uint8_t)proto, PMX_TCP_ACK, sizes[i]);
                const uint8_t *lo = family == 4 ? lo4 : lo6;
                pmx_packet p;
                bool ip_ok, l4_ok;
                CHECK(pmx_packet_parse(b, n, &p));
                /* As delivered: nothing filled in, everything computed. */
                pmx_packet_readdress(&p, lo, 1024, lo, 50000, false);
                CHECK(sums_ok(b, n));
                pmx_packet_verify(&p, &ip_ok, &l4_ok);
                CHECK(ip_ok && l4_ok);
                /* From there back, only adjusting: the same bytes must result as from
                 * computing it all, and the payload is untouched. */
                pmx_conn_key k;
                make(copy, family, (uint8_t)proto, PMX_TCP_ACK, sizes[i]);
                pmx_packet c;
                CHECK(pmx_packet_parse(copy, n, &c));
                pmx_packet_key(&c, &k);
                pmx_packet_checksum(&c);
                if (family == 4) {
                    b[10] = b[11] = 0; /* the driver leaves this one empty */
                }
                pmx_packet_readdress(&p, k.laddr, k.lport, k.raddr, k.rport, true);
                CHECK(sums_ok(b, n) && sums_ok(copy, n));
                CHECK(memcmp(b, copy, n) == 0);
            }
        }
    }
    /* UDP without a checksum gets one instead of a wrong one. */
    size_t n = make(b, 4, PMX_PROTO_UDP, 0, 9);
    pmx_packet p;
    CHECK(pmx_packet_parse(b, n, &p));
    pmx_packet_readdress(&p, lo4, 1, lo4, 2, true);
    CHECK(sums_ok(b, n));
}

static void test_mss(void) {
    uint8_t b[128];
    pmx_packet p;
    size_t n = make(b, 4, PMX_PROTO_TCP, PMX_TCP_SYN, 0);
    CHECK(pmx_packet_parse(b, n, &p));
    CHECK(pmx_packet_raise_mss(&p, 32000)); /* a window of 64240 has room for two */
    CHECK_EQ_INT(pmx_packet_mss(&p), 32000);
    CHECK(!pmx_packet_raise_mss(&p, 32000));
    /* Two segments fit into every window, and it is never made smaller. */
    static const struct {
        unsigned window, mss;
    } CASE[] = {{65535, 32000}, {64000, 32000}, {63998, 31999}, {32768, 16384},
                {8192, 4096},   {4096, 2048},   {2920, 1460},   {2000, 1460}, {0, 1460}};
    for (size_t i = 0; i < PMX_ARRAY_LEN(CASE); i++) {
        n = make(b, i % 2 ? 6 : 4, PMX_PROTO_TCP, PMX_TCP_SYN, 0);
        put16(b + (i % 2 ? 40 : 20) + 14, CASE[i].window);
        CHECK(pmx_packet_parse(b, n, &p));
        CHECK(pmx_packet_raise_mss(&p, 32000) == (CASE[i].mss != 1460));
        CHECK_EQ_INT(pmx_packet_mss(&p), CASE[i].mss);
    }
    /* Only a SYN has one, and broken options are left alone. */
    n = make(b, 4, PMX_PROTO_TCP, PMX_TCP_ACK, 0);
    CHECK(pmx_packet_parse(b, n, &p) && pmx_packet_mss(&p) == 0);
    CHECK(!pmx_packet_raise_mss(&p, 32000));
    n = make(b, 4, PMX_PROTO_TCP, PMX_TCP_SYN, 0);
    b[42] = 0;   /* an option of length zero must not loop */
    CHECK(pmx_packet_parse(b, n, &p) && pmx_packet_mss(&p) == 0);
    b[42] = 200; /* or run past the header */
    CHECK(pmx_packet_mss(&p) == 0);
}

static void test_urgent(void) {
    uint8_t b[128], was[128];
    pmx_packet p;
    for (int family = 4; family <= 6; family += 2) {
        size_t n = make(b, family, PMX_PROTO_TCP, PMX_TCP_ACK | 0x28, 5);
        const size_t l4 = family == 4 ? 20 : 40;
        put16(b + l4 + 18, 3);
        memcpy(was, b, n);
        CHECK(pmx_packet_parse(b, n, &p));
        CHECK(pmx_packet_not_urgent(&p));
        CHECK_EQ_INT(b[l4 + 13], PMX_TCP_ACK | 0x08);
        CHECK(b[l4 + 18] == 0 && b[l4 + 19] == 0);
        was[l4 + 13] = b[l4 + 13];
        was[l4 + 18] = was[l4 + 19] = 0;
        CHECK(memcmp(b, was, n) == 0); /* nothing else changed */
        CHECK(!pmx_packet_not_urgent(&p));
        pmx_packet_checksum(&p);
        CHECK(sums_ok(b, n));
        n = make(b, family, PMX_PROTO_UDP, 0, 40); /* the same byte means nothing here */
        b[l4 + 13] = 0x20;
        CHECK(pmx_packet_parse(b, n, &p) && !pmx_packet_not_urgent(&p));
    }
}

static void test_answers(void) {
    uint8_t b[2048], r[PMX_PACKET_REPLY_MAX];
    for (int family = 4; family <= 6; family += 2) {
        pmx_packet p, a;
        pmx_conn_key k;
        size_t n = make(b, family, PMX_PROTO_TCP, PMX_TCP_SYN, 0);
        CHECK(pmx_packet_parse(b, n, &p));
        pmx_packet_key(&p, &k);
        size_t rn = pmx_packet_build_tcp(r, &k, PMX_TCP_RST | PMX_TCP_ACK, 7, 8, 0);
        CHECK(sums_ok(r, rn));
        CHECK(pmx_packet_parse(r, rn, &a) && a.size == rn);
        CHECK(a.sport == 443 && a.dport == 52344 && a.tcp.seq == 7 && a.tcp.ack == 8);
        CHECK_EQ_INT(a.tcp.flags, PMX_TCP_RST | PMX_TCP_ACK);
        /* It comes from where the packet went, and goes to where it came from. */
        size_t at = family == 4 ? 12 : 8, len = family == 4 ? 4 : 16;
        CHECK(memcmp(r + at, b + at + len, len) == 0);
        CHECK(memcmp(r + at + len, b + at, len) == 0);

        n = make(b, family, PMX_PROTO_UDP, 0, 1400);
        CHECK(pmx_packet_parse(b, n, &p));
        rn = pmx_packet_build_unreachable(r, &p);
        CHECK(rn <= sizeof(r) && sums_ok(r, rn));
        if (family == 4) {
            CHECK_EQ_INT(rn, 20 + 8 + 28);
            CHECK(r[9] == 1 && r[20] == 3 && r[21] == 3 && memcmp(r + 28, b, 28) == 0);
        } else {
            CHECK_EQ_INT(rn, 1280);
            CHECK(r[6] == 58 && r[40] == 1 && r[41] == 4 && memcmp(r + 48, b, 1232) == 0);
        }
    }
}

/* Any bytes at all: never read or point outside them. */
static void test_garbage(void) {
    srand(1);
    int bad = 0;
    for (int i = 0; i < 200000; i++) {
        size_t n = (size_t)(rand() % 120);
        uint8_t *b = (uint8_t *)malloc(n + 1);
        if (b == NULL) {
            return;
        }
        for (size_t j = 0; j < n; j++) {
            b[j] = (uint8_t)rand();
        }
        if (n > 9 && rand() % 4 != 0) { /* near misses are the interesting ones */
            bool v6 = rand() % 2 != 0;
            b[0] = v6 ? 0x60 : (uint8_t)(0x45 + rand() % 3);
            put16(b + (v6 ? 4 : 2), (unsigned)(rand() % 130));
            b[v6 ? 6 : 9] = (uint8_t)(rand() % 3 == 0 ? 6 : rand() % 2 ? 17 : 60);
        }
        pmx_packet p;
        if (pmx_packet_parse(b, n, &p)) {
            bad += p.size == 0 || p.size > n;
            bad += p.proto != 0 && (p.l4 < 20 || p.data > p.size ||
                                    p.data + p.data_len != p.size);
            pmx_packet_mss(&p);
            pmx_packet_raise_mss(&p, 32000);
        }
        free(b);
    }
    CHECK_EQ_INT(bad, 0);
}

int main(void) {
    test_parse();
    test_readdress();
    test_mss();
    test_urgent();
    test_answers();
    test_garbage();
    return pmx_test_report();
}

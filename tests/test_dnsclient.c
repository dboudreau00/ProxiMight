/* test_dnsclient.c: queries we send and answers we believe. */
#include "proximight/pmx_dnsclient.h"
#include "pmx_test.h"

#include <stdlib.h>
#include <string.h>

static uint8_t msg[512];

/* Question for `name`, then `n` bytes of answer records. */
static size_t answer(uint16_t id, const char *name, uint16_t qtype, int records,
                     const void *rr, size_t n) {
    size_t len = pmx_dns_build_query(id, name, qtype, msg, sizeof(msg));
    msg[2] = 0x81;
    msg[3] = 0x80;
    msg[7] = (uint8_t)records;
    memcpy(msg + len, rr, n);
    return len + n;
}

static pmx_status parse(size_t len, uint16_t id, const char *name, uint16_t qtype,
                        pmx_ip_text *out, size_t *count) {
    /* An exact-size copy, so that reading past the end is caught by the heap
     * checker as well. */
    uint8_t *copy = (uint8_t *)malloc(len ? len : 1);
    memcpy(copy, msg, len);
    *count = 0;
    pmx_status st = pmx_dns_parse_answer(copy, len, id, name, qtype, out, 4, count);
    free(copy);
    return st;
}

static const uint8_t kA[] = {0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 77, 0, 3};
/* proxy.test is an alias of a.test (given in full), which has two addresses. */
static const uint8_t kAlias[] = {
    0xC0, 12,  0,   5,   0,   1,   0,   0, 0, 30, 0, 8, 1, 'a', 4, 't', 'e', 's', 't', 0,
    1,    'a', 4,   't', 'e', 's', 't', 0, 0, 1,  0, 1, 0, 0,   0, 30,  0,   4,   1,   2, 3, 4,
    0xC0, 40,  0,   1,   0,   1,   0,   0, 0, 30, 0, 4, 1, 2,   3, 5};

static void test_query(void) {
    uint8_t q[64];
    const size_t n = pmx_dns_build_query(0x1234, "a.test", PMX_DNS_AAAA, q, sizeof(q));
    static const uint8_t want[] = {0x12, 0x34, 1,   0,   0,   1, 0, 0,  0, 0, 0, 0,
                                   1,    'a',  4,   't', 'e', 's', 't', 0, 0, 28, 0, 1};
    CHECK_EQ_INT(n, sizeof(want));
    CHECK(memcmp(q, want, sizeof(want)) == 0);
    CHECK_EQ_INT(pmx_dns_build_query(1, "a.test.", PMX_DNS_A, q, sizeof(q)), n);
    CHECK_EQ_INT(pmx_dns_build_query(1, "", PMX_DNS_A, q, sizeof(q)), 0);
    CHECK_EQ_INT(pmx_dns_build_query(1, ".", PMX_DNS_A, q, sizeof(q)), 0);
    CHECK_EQ_INT(pmx_dns_build_query(1, "a..test", PMX_DNS_A, q, sizeof(q)), 0);
    CHECK_EQ_INT(pmx_dns_build_query(1, "a.test", PMX_DNS_A, q, 20), 0);
    char longname[300];
    memset(longname, 'x', sizeof(longname));
    longname[64] = '\0';
    CHECK_EQ_INT(pmx_dns_build_query(1, longname, PMX_DNS_A, q, sizeof(q)), 0);
    longname[64] = 'x';
    longname[299] = '\0';
    uint8_t big[512];
    CHECK_EQ_INT(pmx_dns_build_query(1, longname, PMX_DNS_A, big, sizeof(big)), 0);
}

static void test_answers(void) {
    pmx_ip_text out[4];
    size_t n;
    size_t len = answer(7, "proxy.test", PMX_DNS_A, 1, kA, sizeof(kA));
    CHECK_EQ_INT(parse(len, 7, "proxy.test", PMX_DNS_A, out, &n), PMX_OK);
    CHECK_EQ_INT(n, 1);
    CHECK_STR_EQ(out[0], "10.77.0.3");
    /* Letter case does not matter, anything else in the question does. */
    CHECK_EQ_INT(parse(len, 7, "PROXY.test", PMX_DNS_A, out, &n), PMX_OK);
    CHECK_EQ_INT(parse(len, 8, "proxy.test", PMX_DNS_A, out, &n), PMX_ERR_PARSE);
    CHECK_EQ_INT(parse(len, 7, "proxy.best", PMX_DNS_A, out, &n), PMX_ERR_PARSE);
    CHECK_EQ_INT(parse(len, 7, "proxy.test", PMX_DNS_AAAA, out, &n), PMX_ERR_PARSE);
    CHECK_EQ_INT(n, 0);

    len = answer(7, "proxy.test", PMX_DNS_A, 3, kAlias, sizeof(kAlias));
    CHECK_EQ_INT(parse(len, 7, "proxy.test", PMX_DNS_A, out, &n), PMX_OK);
    CHECK_EQ_INT(n, 2);
    CHECK_STR_EQ(out[1], "1.2.3.5");

    /* A question is not an answer; "no such name" is no address. */
    len = answer(7, "proxy.test", PMX_DNS_A, 1, kA, sizeof(kA));
    msg[2] = 0x01;
    CHECK_EQ_INT(parse(len, 7, "proxy.test", PMX_DNS_A, out, &n), PMX_ERR_PARSE);
    msg[2] = 0x81;
    msg[3] = 0x83;
    CHECK_EQ_INT(parse(len, 7, "proxy.test", PMX_DNS_A, out, &n), PMX_ERR_DNS);
    CHECK_EQ_INT(n, 0);
}

static void test_damaged(void) {
    pmx_ip_text out[4];
    size_t n;
    /* Cut anywhere: never accepted, never read past the end. */
    const size_t full = answer(7, "proxy.test", PMX_DNS_A, 3, kAlias, sizeof(kAlias));
    for (size_t cut = 0; cut < full; cut++) {
        CHECK(parse(cut, 7, "proxy.test", PMX_DNS_A, out, &n) != PMX_OK);
    }
    /* Every byte wrong in turn: any verdict, but no crash and no more addresses
     * than there is room for. */
    for (size_t i = 0; i < full; i++) {
        for (int v = 0; v < 256; v += 51) {
            answer(7, "proxy.test", PMX_DNS_A, 3, kAlias, sizeof(kAlias));
            msg[i] = (uint8_t)v;
            parse(full, 7, "proxy.test", PMX_DNS_A, out, &n);
            CHECK(n <= 4);
        }
    }
    /* An address record of the wrong size. */
    uint8_t odd[sizeof(kA)];
    memcpy(odd, kA, sizeof(kA));
    odd[11] = 3;
    const size_t len = answer(7, "proxy.test", PMX_DNS_A, 1, odd, sizeof(odd) - 1);
    CHECK_EQ_INT(parse(len, 7, "proxy.test", PMX_DNS_A, out, &n), PMX_ERR_PARSE);
}

int main(void) {
    test_query();
    test_answers();
    test_damaged();
    return pmx_test_report();
}

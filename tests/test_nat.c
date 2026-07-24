/*
 * test_nat.c — the redirection connection table.
 *
 * This is the memory that lets rewritten traffic find its way home. Getting it
 * wrong means replies are attributed to the wrong connection, so it is worth
 * pinning down precisely: replacement on port reuse, expiry, and eviction.
 */
#include "pmx_test.h"
#include "proximight/pmx_nat.h"

#include <string.h>

#define IP(a, b, c, d) \
    (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (d))

int main(void) {
    pmx_nat *n = pmx_nat_create(4, 1000);
    CHECK(n != NULL);
    if (n == NULL) {
        return pmx_test_report();
    }

    const uint32_t local = IP(192, 168, 1, 50);
    CHECK(pmx_nat_add(n, local, 52344, IP(93, 184, 216, 34), 443, 1000) == PMX_OK);
    CHECK(pmx_nat_add(n, local, 52345, IP(1, 1, 1, 1), 80, 1000) == PMX_OK);
    CHECK_EQ_INT(pmx_nat_count(n), 2);

    pmx_nat_entry e;
    CHECK(pmx_nat_find(n, 52344, 1100, &e));
    CHECK_EQ_INT(e.orig_dst_addr, IP(93, 184, 216, 34));
    CHECK_EQ_INT(e.orig_dst_port, 443);
    CHECK_EQ_INT(e.src_addr, local);

    CHECK(pmx_nat_find(n, 52345, 1100, &e));
    CHECK_EQ_INT(e.orig_dst_port, 80);

    /* Unknown port: the rewriter must not invent a destination. */
    CHECK(!pmx_nat_find(n, 9999, 1100, &e));

    /* The OS reuses source ports; a re-add must replace, never duplicate. */
    CHECK(pmx_nat_add(n, local, 52344, IP(10, 0, 0, 7), 8080, 1200) == PMX_OK);
    CHECK_EQ_INT(pmx_nat_count(n), 2);
    CHECK(pmx_nat_find(n, 52344, 1250, &e));
    CHECK_EQ_INT(e.orig_dst_addr, IP(10, 0, 0, 7));
    CHECK_EQ_INT(e.orig_dst_port, 8080);

    /* Explicit removal. */
    pmx_nat_remove(n, 52345);
    CHECK_EQ_INT(pmx_nat_count(n), 1);
    CHECK(!pmx_nat_find(n, 52345, 1250, &e));

    /* Expiry: a dropped SYN must not leak a slot forever. */
    CHECK(pmx_nat_find(n, 52344, 2100, &e));   /* 900ms old, still valid */
    CHECK(!pmx_nat_find(n, 52344, 5000, &e));  /* past the 1000ms TTL     */
    CHECK_EQ_INT(pmx_nat_expire(n, 5000), 1);
    CHECK_EQ_INT(pmx_nat_count(n), 0);

    pmx_nat_destroy(n);

    /* Capacity pressure: evict the oldest rather than refuse to redirect. */
    pmx_nat *small = pmx_nat_create(2, 60000);
    CHECK(small != NULL);
    if (small != NULL) {
        CHECK(pmx_nat_add(small, local, 100, IP(8, 8, 8, 8), 53, 1000) == PMX_OK);
        CHECK(pmx_nat_add(small, local, 101, IP(8, 8, 4, 4), 53, 2000) == PMX_OK);
        CHECK(pmx_nat_add(small, local, 102, IP(9, 9, 9, 9), 53, 3000) == PMX_OK);
        CHECK(pmx_nat_count(small) <= 2);
        /* The newest must have survived. */
        CHECK(pmx_nat_find(small, 102, 3100, &e));
        CHECK_EQ_INT(e.orig_dst_addr, IP(9, 9, 9, 9));
        /* The oldest must be the one that went. */
        CHECK(!pmx_nat_find(small, 100, 3100, &e));
        pmx_nat_destroy(small);
    }

    return pmx_test_report();
}

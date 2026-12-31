/* test_dnsmap.c: DNS answers become names for addresses, and nothing else does.
 *
 * Every message is parsed from a buffer that ends at an unreadable page, so one
 * byte read past the end crashes the test instead of passing by luck. */
#include "pmx_test.h"
#include "proximight/pmx_dnsmap.h"
#include "proximight/pmx_thread.h"
#include "proximight/pmx_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <sys/mman.h>
#endif

#define GUARD_BYTES 65536u
#define HOUR ((uint64_t)60 * 60 * 1000)

static unsigned char *g_edge; /* first unreadable byte */

static bool guard_init(void) {
#if defined(_WIN32)
    unsigned char *p = (unsigned char *)VirtualAlloc(NULL, GUARD_BYTES * 2, MEM_RESERVE,
                                                     PAGE_NOACCESS);
    if (p == NULL ||
        VirtualAlloc(p, GUARD_BYTES, MEM_COMMIT, PAGE_READWRITE) == NULL) {
        return false;
    }
#else
    unsigned char *p = (unsigned char *)mmap(NULL, GUARD_BYTES * 2, PROT_NONE,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || mprotect(p, GUARD_BYTES, PROT_READ | PROT_WRITE) != 0) {
        return false;
    }
#endif
    g_edge = p + GUARD_BYTES;
    return true;
}

static size_t feed(pmx_dnsmap *m, const void *msg, size_t len, uint64_t now) {
    unsigned char *at = g_edge - len;
    memcpy(at, msg, len);
    return pmx_dnsmap_feed(m, at, len, now);
}

/* ---- message builder ----------------------------------------------------- */

typedef struct msg {
    unsigned char b[4096];
    size_t n;
} msg;

static void put8(msg *m, unsigned v) { m->b[m->n++] = (unsigned char)v; }
static void put16(msg *m, unsigned v) { put8(m, v >> 8); put8(m, v & 0xFF); }
static void put32(msg *m, uint32_t v) { put16(m, v >> 16); put16(m, v & 0xFFFF); }

static void put_name(msg *m, const char *name) {
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t c = dot ? (size_t)(dot - name) : strlen(name);
        put8(m, (unsigned)c);
        memcpy(m->b + m->n, name, c);
        m->n += c;
        name += c + (dot ? 1 : 0);
    }
    put8(m, 0);
}

static void begin(msg *m, const char *question, unsigned qtype, unsigned answers) {
    m->n = 0;
    put16(m, 0x1234);
    put16(m, 0x8180);
    put16(m, 1);
    put16(m, answers);
    put16(m, 0);
    put16(m, 0);
    put_name(m, question);
    put16(m, qtype);
    put16(m, 1);
}

/* owner NULL = a compression pointer to the question */
static void rr_head(msg *m, const char *owner, unsigned type, uint32_t ttl,
                    unsigned rdlen) {
    if (owner) {
        put_name(m, owner);
    } else {
        put16(m, 0xC00C);
    }
    put16(m, type);
    put16(m, 1);
    put32(m, ttl);
    put16(m, rdlen);
}

static void rr_a(msg *m, const char *owner, uint32_t ip, uint32_t ttl) {
    rr_head(m, owner, 1, ttl, 4);
    put32(m, ip);
}

static void rr_aaaa(msg *m, const char *owner, const unsigned char ip[16]) {
    rr_head(m, owner, 28, 60, 16);
    memcpy(m->b + m->n, ip, 16);
    m->n += 16;
}

static void rr_cname(msg *m, const char *owner, const char *target) {
    rr_head(m, owner, 5, 60, (unsigned)strlen(target) + 2);
    put_name(m, target);
}

static bool is(pmx_dnsmap *m, const char *ip, const char *want, uint64_t now) {
    char got[PMX_MAX_HOST];
    bool ok = pmx_dnsmap_lookup(m, ip, now, got, sizeof(got));
    return want ? (ok && strcmp(got, want) == 0) : (!ok && got[0] == '\0');
}

/* ---- cases ---------------------------------------------------------------- */

static void test_plain_answers(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(0);
    CHECK(d != NULL);
    msg m;
    begin(&m, "WWW.Example.COM", 1, 2);
    rr_a(&m, NULL, 0xCB00710A, 60);
    rr_a(&m, "www.example.com", 0xCB007114, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 1000), 2);
    CHECK_EQ_INT(pmx_dnsmap_count(d), 2);
    CHECK(is(d, "203.0.113.10", "www.example.com", 1000));
    CHECK(is(d, "203.0.113.20", "www.example.com", 1000));
    CHECK(is(d, "::ffff:203.0.113.20", "www.example.com", 1000));
    CHECK(is(d, "::FFFF:cb00:7114", "www.example.com", 1000));
    CHECK(is(d, "203.0.113.30", NULL, 1000));
    CHECK(is(d, "example.com", NULL, 1000));
    CHECK(is(d, "", NULL, 1000));

    const unsigned char v6[16] = {0x20, 0x01, 0x0d, 0xb8, 1, 0x13, 0, 0,
                                  0, 0, 0, 0, 0, 0, 0, 0x10};
    begin(&m, "six.example.com", 28, 1);
    rr_aaaa(&m, NULL, v6);
    CHECK_EQ_INT(feed(d, m.b, m.n, 1000), 1);
    CHECK(is(d, "2001:db8:113::10", "six.example.com", 1000));
    CHECK(is(d, "2001:0DB8:0113:0:0:0:0:0010", "six.example.com", 1000));
    CHECK(is(d, "[2001:db8:113::10]", "six.example.com", 1000));
    CHECK(is(d, "2001:db8:113::10%12", "six.example.com", 1000));

    /* The newest question wins a shared address. */
    begin(&m, "other.example.net", 1, 1);
    rr_a(&m, NULL, 0xCB007114, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 2000), 1);
    CHECK(is(d, "203.0.113.20", "other.example.net", 2000));
    CHECK_EQ_INT(pmx_dnsmap_count(d), 3);

    /* Never a cut-off name. */
    char tiny[8];
    CHECK(!pmx_dnsmap_lookup(d, "203.0.113.20", 2000, tiny, sizeof(tiny)));
    CHECK_STR_EQ(tiny, "");

    pmx_dnsmap_clear(d);
    CHECK_EQ_INT(pmx_dnsmap_count(d), 0);
    CHECK(is(d, "203.0.113.20", NULL, 2000));
    pmx_dnsmap_destroy(d);
}

static void test_cname_chains(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(0);
    msg m;
    begin(&m, "www.shop.example", 1, 4);
    rr_cname(&m, NULL, "shop.cdn.example");
    rr_cname(&m, "shop.cdn.example", "edge7.cdn.example");
    rr_a(&m, "edge7.cdn.example", 0x0A000001, 30);
    rr_a(&m, "unrelated.example", 0x0A000002, 30);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 1);
    CHECK(is(d, "10.0.0.1", "www.shop.example", 0));
    CHECK(is(d, "10.0.0.2", NULL, 0)); /* answers a question nobody asked */

    /* Record order is not guaranteed. */
    begin(&m, "a.example", 1, 3);
    rr_a(&m, "c.example", 0x0A000003, 30);
    rr_cname(&m, "b.example", "c.example");
    rr_cname(&m, "a.example", "b.example");
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 1);
    CHECK(is(d, "10.0.0.3", "a.example", 0));

    /* A loop ends, and the address still belongs to the question. */
    begin(&m, "x.example", 1, 3);
    rr_cname(&m, "x.example", "y.example");
    rr_cname(&m, "y.example", "x.example");
    rr_a(&m, "y.example", 0x0A000004, 30);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 1);
    CHECK(is(d, "10.0.0.4", "x.example", 0));
    pmx_dnsmap_destroy(d);
}

static void test_ignored_messages(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(0);
    msg good, m;
    begin(&good, "ok.example", 1, 1);
    rr_a(&good, NULL, 0x0A000001, 60);

    static const struct { size_t at; unsigned char v; } edits[] = {
        {2, 0x01},  /* a query                 */
        {2, 0x91},  /* opcode is not "query"   */
        {2, 0x83},  /* TC: truncated           */
        {3, 0x83},  /* NXDOMAIN                */
        {5, 0},     /* no question             */
        {5, 2},     /* two questions           */
        {6, 0xFF},  /* absurd answer count     */
        {7, 2},     /* more answers than data  */
        {25, 5},    /* question type is CNAME  */
        {27, 3},    /* question class is CHAOS */
    };
    CHECK_EQ_INT(good.b[25], 1); /* the offsets above fit this message */
    CHECK_EQ_INT(good.b[27], 1);
    for (size_t i = 0; i < PMX_ARRAY_LEN(edits); i++) {
        m = good;
        m.b[edits[i].at] = edits[i].v;
        CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    }
    /* Cut anywhere, it is malformed. */
    for (size_t n = 0; n < good.n; n++) {
        CHECK_EQ_INT(feed(d, good.b, n, 0), 0);
    }

    /* An address of the wrong family, or wrong size. */
    begin(&m, "ok.example", 28, 1);
    rr_a(&m, NULL, 0x0A000001, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    begin(&m, "ok.example", 1, 1);
    rr_head(&m, NULL, 1, 60, 5);
    put32(&m, 0x0A000001);
    put8(&m, 0);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);

    /* One bad record spoils the message: nothing is stored from the first. */
    begin(&m, "ok.example", 1, 2);
    rr_a(&m, NULL, 0x0A000001, 60);
    rr_head(&m, NULL, 5, 60, 2);
    put16(&m, 0xC0FF);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);

    /* Blocklist answers and rebinding tricks name nobody. */
    begin(&m, "ok.example", 1, 4);
    rr_a(&m, NULL, 0x00000000, 60);
    rr_a(&m, NULL, 0x7F000001, 60);
    rr_a(&m, NULL, 0xE0000001, 60);
    rr_a(&m, NULL, 0xFFFFFFFF, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    const unsigned char lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    begin(&m, "ok.example", 28, 1);
    rr_aaaa(&m, NULL, lo6);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);

    CHECK_EQ_INT(pmx_dnsmap_count(d), 0);
    CHECK_EQ_INT(feed(d, good.b, good.n, 0), 1); /* the control still works */

    CHECK_EQ_INT(pmx_dnsmap_feed(NULL, good.b, good.n, 0), 0);
    CHECK_EQ_INT(pmx_dnsmap_feed(d, NULL, 40, 0), 0);
    pmx_dnsmap_destroy(d);
}

static void test_hostile_names(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(0);
    msg m;
    /* Pointer to itself, forward, into the header, and a two-step loop. */
    static const unsigned targets[] = {0xC00C, 0xC020, 0xC000, 0xC00E};
    for (size_t i = 0; i < PMX_ARRAY_LEN(targets); i++) {
        begin(&m, "", 1, 1);
        m.n = 12;
        put16(&m, targets[i]);
        put16(&m, 0xC00C);
        put32(&m, 0x00010001);
        rr_a(&m, NULL, 0x0A000001, 60);
        CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    }
    /* Labels that would read as another name in dotted text. */
    static const char *const labels[] = {"a*b", "a;b", "a b", "a\nb", "a\x80" "b"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(labels); i++) {
        begin(&m, labels[i], 1, 1);
        rr_a(&m, NULL, 0x0A000001, 60);
        CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    }
    /* Names that programs read as addresses. DNS allows them, and one that looks up
     * "10.0.0.5" could otherwise put that text on a connection to somewhere else. */
    static const char *const numeric[] = {"10.0.0.5", "203.0.113.10", "10.1", "5", "evil.127"};
    for (size_t i = 0; i < PMX_ARRAY_LEN(numeric); i++) {
        begin(&m, numeric[i], 1, 1);
        rr_a(&m, NULL, 0x0A000001, 60);
        CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    }
    begin(&m, "good_example", 1, 1); /* one label with a dot inside */
    m.b[12 + 5] = '.';
    rr_a(&m, NULL, 0x0A000001, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    /* A name over 255 octets. */
    char name[400];
    size_t n = 0;
    for (int i = 0; i < 5; i++) {
        memset(name + n, 'a', 60);
        n += 60;
        name[n++] = '.';
    }
    name[n - 1] = '\0';
    begin(&m, name, 1, 1);
    rr_a(&m, NULL, 0x0A000001, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 0);
    CHECK_EQ_INT(pmx_dnsmap_count(d), 0);
    /* The longest legal one still works: 253 characters of text. */
    n = 0;
    for (int i = 0; i < 4; i++) {
        size_t c = i < 3 ? 63 : 61;
        memset(name + n, 'a' + i, c);
        n += c;
        name[n++] = '.';
    }
    name[n - 1] = '\0';
    CHECK_EQ_INT(strlen(name), 253);
    begin(&m, name, 1, 1);
    rr_a(&m, NULL, 0x0A000001, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 1);
    CHECK(is(d, "10.0.0.1", name, 0));
    pmx_dnsmap_destroy(d);
}

static void test_lifetime(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(0);
    msg m;
    begin(&m, "short.example", 1, 1);
    rr_a(&m, NULL, 0x0A000001, 5);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 1);
    /* Long past the TTL the program may still connect there... */
    CHECK(is(d, "10.0.0.1", "short.example", HOUR - 1));
    /* ...and a program that keeps connecting keeps the name. */
    CHECK(is(d, "10.0.0.1", "short.example", 2 * HOUR - 2));
    CHECK(is(d, "10.0.0.1", NULL, 3 * HOUR));
    CHECK_EQ_INT(pmx_dnsmap_count(d), 0);

    begin(&m, "long.example", 1, 1);
    rr_a(&m, NULL, 0x0A000002, 0xFFFFFFFFu);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 1);
    CHECK(is(d, "10.0.0.2", "long.example", 23 * HOUR));
    begin(&m, "long.example", 1, 1);
    rr_a(&m, NULL, 0x0A000003, 0xFFFFFFFFu);
    CHECK_EQ_INT(feed(d, m.b, m.n, 0), 1);
    CHECK(is(d, "10.0.0.3", NULL, 24 * HOUR));
    pmx_dnsmap_destroy(d);
}

static void learn(pmx_dnsmap *d, const char *name, uint32_t ip, uint32_t ttl, uint64_t now) {
    msg m;
    begin(&m, name, 1, 1);
    rr_a(&m, NULL, ip, ttl);
    CHECK_EQ_INT(feed(d, m.b, m.n, now), 1);
}

/* "a b c": the names of 10.0.0.1, the last one first. */
static const char *names_at(pmx_dnsmap *d, uint64_t now) {
    static char text[PMX_MAX_NAMES * (PMX_MAX_HOST + 1)];
    pmx_name_list all;
    size_t n = pmx_dnsmap_names(d, "10.0.0.1", now, &all);
    CHECK_EQ_INT(n, all.count);
    text[0] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (i > 0) strcat(text, " ");
        strcat(text, all.name[i]);
    }
    return text;
}

static void test_several_names(void) {
    const uint64_t s = 1000, min = 60 * s;
    pmx_dnsmap *d = pmx_dnsmap_create(0);
    learn(d, "ads.example", 0x0A000001, 30, 0);
    learn(d, "shop.example", 0x0A000001, 30, 1 * s);
    CHECK_STR_EQ(names_at(d, 2 * s), "shop.example ads.example");
    learn(d, "ads.example", 0x0A000001, 30, 3 * s); /* again: first, not twice */
    CHECK_STR_EQ(names_at(d, 4 * s), "ads.example shop.example");
    learn(d, "shop.example", 0x0A000001, 30, 5 * s);
    /* A short TTL counts as a minute. After that the older name is out... */
    CHECK_STR_EQ(names_at(d, 62 * s), "shop.example ads.example");
    CHECK_STR_EQ(names_at(d, 64 * s), "shop.example");
    /* ...while the last one stays. */
    CHECK_STR_EQ(names_at(d, 59 * min), "shop.example");
    /* A long TTL counts as ten minutes: nobody is judged for an hour by it. */
    learn(d, "ads.example", 0x0A000001, 86400, 60 * min);
    learn(d, "shop.example", 0x0A000001, 300, 60 * min + s);
    CHECK_STR_EQ(names_at(d, 70 * min - s), "shop.example ads.example");
    CHECK_STR_EQ(names_at(d, 70 * min), "shop.example");
    CHECK_STR_EQ(names_at(d, 131 * min), "");

    /* One page with many names of its own does not push the others out. */
    learn(d, "ads.example", 0x0A000001, 300, 200 * min);
    for (int i = 0; i < 40; i++) {
        char name[32];
        snprintf(name, sizeof(name), "x%d.evil.test", i);
        learn(d, name, 0x0A000001, 300, 200 * min + (uint64_t)i + 1);
    }
    const char *all = names_at(d, 201 * min);
    CHECK(strncmp(all, "x39.evil.test x38.evil.test", 27) == 0);
    CHECK(strstr(all, "ads.example") != NULL);
    pmx_name_list list;
    CHECK_EQ_INT(pmx_dnsmap_names(d, "10.0.0.1", 201 * min, &list), PMX_MAX_NAMES);
    CHECK_EQ_INT(pmx_dnsmap_names(d, "10.0.0.2", 201 * min, &list), 0);
    CHECK_EQ_INT(pmx_dnsmap_names(NULL, "10.0.0.1", 0, &list), 0);
    CHECK_EQ_INT(pmx_dnsmap_names(d, "10.0.0.1", 0, NULL), 0);
    pmx_dnsmap_destroy(d);
}

static void test_eviction(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(4);
    msg m;
    for (uint32_t i = 1; i <= 4; i++) {
        begin(&m, "n.example", 1, 1);
        rr_a(&m, NULL, 0x0A000000 + i, 60);
        CHECK_EQ_INT(feed(d, m.b, m.n, i), 1);
    }
    CHECK(is(d, "10.0.0.1", "n.example", 10)); /* now the most recently used */
    begin(&m, "new.example", 1, 1);
    rr_a(&m, NULL, 0x0A000005, 60);
    CHECK_EQ_INT(feed(d, m.b, m.n, 11), 1);
    CHECK_EQ_INT(pmx_dnsmap_count(d), 4);
    CHECK(is(d, "10.0.0.2", NULL, 12));
    CHECK(is(d, "10.0.0.1", "n.example", 12));
    CHECK(is(d, "10.0.0.5", "new.example", 12));

    /* Churn far beyond the capacity: the links must stay consistent. */
    pmx_dnsmap *big = pmx_dnsmap_create(100);
    for (uint32_t i = 0; i < 20000; i++) {
        begin(&m, "n.example", 1, 1);
        rr_a(&m, NULL, 0x0B000000 + (i * 7919u) % 1000u, 60);
        feed(big, m.b, m.n, i);
    }
    CHECK_EQ_INT(pmx_dnsmap_count(big), 100);
    pmx_dnsmap_destroy(big);
    pmx_dnsmap_destroy(d);
}

static uint32_t g_rng = 0x9E3779B9u;
static uint32_t rnd(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static void test_fuzz(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(64);
    msg seed[2], m;
    begin(&seed[0], "www.shop.example", 1, 4);
    rr_cname(&seed[0], NULL, "shop.cdn.example");
    rr_cname(&seed[0], "shop.cdn.example", "edge7.cdn.example");
    rr_a(&seed[0], "edge7.cdn.example", 0x0A000001, 30);
    rr_a(&seed[0], NULL, 0x0A000002, 30);
    const unsigned char v6[16] = {0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};
    begin(&seed[1], "six.example.com", 255, 3);
    rr_aaaa(&seed[1], NULL, v6);
    rr_a(&seed[1], NULL, 0x0A000003, 30);
    rr_head(&seed[1], NULL, 46, 30, 3);
    put16(&seed[1], 0xC00C);
    put8(&seed[1], 0);

    size_t accepted = 0;
    for (unsigned i = 0; i < 60000; i++) {
        m = seed[i & 1];
        unsigned edits = 1 + rnd() % 6;
        for (unsigned e = 0; e < edits; e++) {
            size_t at = rnd() % m.n;
            switch (rnd() % 4) {
            case 0: m.b[at] = (unsigned char)rnd(); break;
            case 1: m.b[at] ^= (unsigned char)(1u << (rnd() % 8)); break;
            case 2: m.b[at] = (unsigned char)(0xC0 | (rnd() & 1)); break;
            default: m.n = at + 1; break;
            }
        }
        size_t got = feed(d, m.b, m.n, i);
        CHECK(got <= 4);
        accepted += got;
    }
    /* Pure noise, with a header that gets past the first checks. */
    for (unsigned i = 0; i < 20000; i++) {
        m.n = 12 + rnd() % 200;
        for (size_t j = 0; j < m.n; j++) {
            m.b[j] = (unsigned char)((rnd() & 3) ? rnd() & 0x0F : rnd());
        }
        m.b[2] = 0x81;
        m.b[3] = 0x80;
        m.b[4] = 0;
        m.b[5] = 1;
        m.b[6] = 0;
        accepted += feed(d, m.b, m.n, i);
    }
    CHECK(accepted > 0); /* some edits are harmless, so the parser was reached */
    CHECK(pmx_dnsmap_count(d) <= 64);
    pmx_dnsmap_destroy(d);
}

static void worker(void *arg) {
    pmx_dnsmap *d = (pmx_dnsmap *)arg;
    msg m;
    char name[PMX_MAX_HOST];
    for (uint32_t i = 0; i < 4000; i++) {
        begin(&m, "t.example", 1, 1);
        rr_a(&m, NULL, 0x0A000000 + i % 300, 60);
        pmx_dnsmap_feed(d, m.b, m.n, i);
        pmx_dnsmap_lookup(d, "10.0.0.7", i, name, sizeof(name));
    }
}

static void test_threads(void) {
    pmx_dnsmap *d = pmx_dnsmap_create(128);
    pmx_thread *t[3] = {0};
    for (int i = 0; i < 3; i++) {
        CHECK_EQ_INT(pmx_thread_start(worker, d, &t[i]), PMX_OK);
    }
    for (int i = 0; i < 3; i++) {
        pmx_thread_join(t[i]);
    }
    CHECK_EQ_INT(pmx_dnsmap_count(d), 128);
    pmx_dnsmap_destroy(d);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    CHECK(guard_init());
    if (g_edge == NULL) {
        return pmx_test_report();
    }
    test_plain_answers();
    test_cname_chains();
    test_ignored_messages();
    test_hostile_names();
    test_lifetime();
    test_several_names();
    test_eviction();
    test_fuzz();
    test_threads();

    pmx_dnsmap_destroy(NULL);
    pmx_dnsmap_clear(NULL);
    CHECK_EQ_INT(pmx_dnsmap_count(NULL), 0);
    return pmx_test_report();
}

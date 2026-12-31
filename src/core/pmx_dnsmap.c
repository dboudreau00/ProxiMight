/*
 * pmx_dnsmap.c: DNS answers in, "which names was this address asked for" out.
 *
 * Everything in a message is attacker-controlled. The parser therefore works in
 * two steps: walk the whole answer section with every read checked against the
 * message length, and only then store. One bad record means nothing is kept.
 */
#include "proximight/pmx_dnsmap.h"
#include "proximight/pmx_thread.h"
#include "pmx_ip.h"

#include <stdlib.h>
#include <string.h>

#define DNS_HEADER 12u
#define DNS_MAX_NAME 255u    /* RFC 1035: a whole name, length octets included */
#define DNS_MAX_JUMPS 32u    /* compression pointers followed for one name     */
#define DNS_MAX_ANSWERS 128u /* real answers have a few dozen at most          */
#define DNS_MAX_CHAIN 16u    /* CNAME steps; resolvers give up around here too */

#define DNS_TYPE_A 1u
#define DNS_TYPE_CNAME 5u
#define DNS_TYPE_AAAA 28u
#define DNS_TYPE_ANY 255u
#define DNS_CLASS_IN 1u

#define MAP_DEFAULT_CAPACITY 4096u
#define MAP_MAX_CAPACITY 65536u

/* How long an address keeps its name. The TTL says when to ask DNS again, not
 * when a program stops using the address: browsers pin a result for the life of
 * a tab, connection pools and sync clients reconnect to the same address for
 * hours, and CDNs hand out TTLs of 20 to 60 seconds. Forgetting the name at the
 * TTL would make a rule on it stop matching halfway through a session, which for
 * a Proxy or Block rule is a leak. So an entry lives at least an hour, and every
 * lookup that uses it starts that hour again. The upper bound only stops a huge
 * TTL from pinning an address that nobody connects to. */
#define MAP_MIN_KEEP_MS (60u * 60u * 1000u)
#define MAP_MAX_KEEP_MS (24u * 60u * 60u * 1000u)

/* The same for the names an address had before its last one. */
#define NAME_MIN_LIVE_MS (60u * 1000u)
#define NAME_MAX_LIVE_MS (10u * 60u * 1000u)

#define NONE UINT32_MAX

/* A name in lower-case wire form (length-prefixed labels). Comparing this form
 * is exact, whereas dotted text cannot tell the label "a.b" from "a" "b". */
typedef struct dns_name {
    size_t len;
    unsigned char wire[DNS_MAX_NAME];
} dns_name;

typedef struct dns_answer {
    unsigned type; /* DNS_TYPE_CNAME, DNS_TYPE_A or DNS_TYPE_AAAA */
    uint32_t ttl;
    dns_name owner;
    dns_name target;        /* CNAME */
    unsigned char addr[16]; /* A (as ::ffff:a.b.c.d) and AAAA */
} dns_answer;

typedef struct map_name {
    uint64_t live_until_ms;
    char text[1]; /* allocated to fit */
} map_name;

typedef struct map_entry {
    unsigned char addr[16];
    map_name *names[PMX_MAX_NAMES]; /* the one looked up last first */
    size_t name_count;
    uint64_t expires_ms; /* of the whole entry, and so of names[0] */
    uint32_t chain;            /* next entry in the same hash bucket */
    uint32_t newer, older;     /* recently-used list */
} map_entry;

struct pmx_dnsmap {
    pmx_mutex *mutex;
    map_entry *entries;
    uint32_t *buckets;
    uint32_t bucket_mask;
    uint32_t capacity, count;
    uint32_t newest, oldest;
    uint32_t free_head; /* unused entries, linked through `chain` */
    dns_answer answers[DNS_MAX_ANSWERS]; /* parser scratch, under the mutex */
};

/* ---- address keys ------------------------------------------------------- */

static const unsigned char k_v4_prefix[12] = {0, 0, 0, 0, 0, 0,
                                              0, 0, 0, 0, 0xFF, 0xFF};

static void key_from_v4(unsigned char key[16], const unsigned char v4[4]) {
    memcpy(key, k_v4_prefix, sizeof(k_v4_prefix));
    memcpy(key + 12, v4, 4);
}

/* Loopback, "no address" and multicast belong to every name at once. Blocklist
 * resolvers answer 0.0.0.0 or 127.0.0.1 for everything they block, and a hostile
 * domain can point there on purpose; remembering that would put a stranger's
 * name on local connections. */
static bool key_is_shared(const unsigned char key[16]) {
    if (memcmp(key, k_v4_prefix, sizeof(k_v4_prefix)) == 0) {
        return key[12] == 0 || key[12] == 127 || key[12] >= 224;
    }
    static const unsigned char zero[15] = {0};
    return (memcmp(key, zero, 15) == 0 && key[15] <= 1) || key[0] == 0xFF;
}

/* ---- message parsing ----------------------------------------------------- */

static unsigned rd16(const unsigned char *p) {
    return ((unsigned)p[0] << 8) | p[1];
}

static uint32_t rd32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

/* Read the name at `pos`; *next is the first byte after it. A compression
 * pointer must lead to somewhere before the run it was found in, so the position
 * only ever moves back and a loop is impossible. */
static bool read_name(const unsigned char *msg, size_t len, size_t pos,
                      dns_name *out, size_t *next) {
    size_t p = pos;
    size_t limit = pos;
    unsigned jumps = 0;
    out->len = 0;
    for (;;) {
        if (p >= len) {
            return false;
        }
        unsigned c = msg[p];
        if ((c & 0xC0u) == 0xC0u) {
            if (len - p < 2) {
                return false;
            }
            size_t target = ((size_t)(c & 0x3Fu) << 8) | msg[p + 1];
            if (target < DNS_HEADER || target >= limit ||
                jumps >= DNS_MAX_JUMPS) {
                return false;
            }
            if (jumps++ == 0) {
                *next = p + 2;
            }
            limit = target;
            p = target;
            continue;
        }
        if ((c & 0xC0u) != 0 || len - p - 1 < c) {
            return false; /* reserved label type, or runs off the end */
        }
        if (out->len + 1 + c > DNS_MAX_NAME) {
            return false;
        }
        out->wire[out->len++] = (unsigned char)c;
        p++;
        if (c == 0) {
            if (jumps == 0) {
                *next = p;
            }
            return true;
        }
        for (unsigned i = 0; i < c; i++, p++) {
            unsigned char ch = msg[p];
            if (ch >= 'A' && ch <= 'Z') {
                ch = (unsigned char)(ch + ('a' - 'A'));
            }
            out->wire[out->len++] = ch;
        }
    }
}

static bool name_eq(const dns_name *a, const dns_name *b) {
    return a->len == b->len && memcmp(a->wire, b->wire, a->len) == 0;
}

/* Dotted text for rules and the UI. Only host-name characters pass: a label with
 * a dot, a wildcard or a control character in it could imitate another name. */
static bool name_to_text(const dns_name *n, char *out, size_t out_size) {
    size_t w = 0;
    size_t p = 0;
    bool number = true; /* the last label is all digits */
    while (p < n->len && n->wire[p] != 0) {
        size_t c = n->wire[p++];
        number = true;
        if (w + c + 2 > out_size) {
            return false;
        }
        if (w > 0) {
            out[w++] = '.';
        }
        for (size_t i = 0; i < c; i++) {
            unsigned char ch = n->wire[p++];
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                  ch == '-' || ch == '_')) {
                return false;
            }
            number = number && ch >= '0' && ch <= '9';
            out[w++] = (char)ch;
        }
    }
    out[w] = '\0';
    /* "10.0.0.5" can be asked of DNS too, and the text would then pass for the
     * address. No real name ends in a number, and programs do not take one for a
     * name (WHATWG URL, "ends in a number"). */
    return w > 0 && !number;
}

/* Parse a response. On success `name` is the question and out[] holds the
 * CNAME and address records of the answer section. */
static bool parse_response(const unsigned char *msg, size_t len, char *name,
                           size_t name_size, dns_name *question,
                           dns_answer *out, size_t *out_count) {
    *out_count = 0;
    if (len < DNS_HEADER) {
        return false;
    }
    unsigned flags = rd16(msg + 2);
    /* A response (QR), to a standard query (opcode 0), complete (no TC), and
     * successful (rcode 0). */
    if ((flags & 0x8000u) == 0 || (flags & 0x7800u) != 0 ||
        (flags & 0x0200u) != 0 || (flags & 0x000Fu) != 0) {
        return false;
    }
    unsigned questions = rd16(msg + 4);
    unsigned answers = rd16(msg + 6);
    if (questions != 1 || answers == 0 || answers > DNS_MAX_ANSWERS) {
        return false;
    }

    size_t pos = DNS_HEADER;
    if (!read_name(msg, len, pos, question, &pos) || len - pos < 4) {
        return false;
    }
    unsigned qtype = rd16(msg + pos);
    unsigned qclass = rd16(msg + pos + 2);
    pos += 4;
    if (qclass != DNS_CLASS_IN ||
        (qtype != DNS_TYPE_A && qtype != DNS_TYPE_AAAA && qtype != DNS_TYPE_ANY) ||
        !name_to_text(question, name, name_size)) {
        return false;
    }

    size_t n = 0;
    for (unsigned i = 0; i < answers; i++) {
        dns_answer *a = &out[n];
        if (!read_name(msg, len, pos, &a->owner, &pos) || len - pos < 10) {
            return false;
        }
        unsigned type = rd16(msg + pos);
        unsigned cls = rd16(msg + pos + 2);
        a->ttl = rd32(msg + pos + 4);
        size_t rdlen = rd16(msg + pos + 8);
        pos += 10;
        if (len - pos < rdlen) {
            return false;
        }
        const unsigned char *rdata = msg + pos;
        size_t rdpos = pos;
        pos += rdlen;
        if (cls != DNS_CLASS_IN) {
            continue;
        }
        a->type = type;
        if (type == DNS_TYPE_CNAME) {
            size_t end = 0;
            /* Read against the end of the record, not of the message. */
            if (!read_name(msg, pos, rdpos, &a->target, &end) || end != pos) {
                return false;
            }
        } else if (type == DNS_TYPE_A) {
            if (rdlen != 4) {
                return false;
            }
            key_from_v4(a->addr, rdata);
        } else if (type == DNS_TYPE_AAAA) {
            if (rdlen != 16) {
                return false;
            }
            memcpy(a->addr, rdata, 16);
        } else {
            continue; /* RRSIG and friends */
        }
        /* An address of the other family does not answer this question. */
        if (type != DNS_TYPE_CNAME && qtype != DNS_TYPE_ANY && type != qtype) {
            continue;
        }
        n++;
    }
    *out_count = n;
    return true;
}

/* ---- the map -------------------------------------------------------------- */

static uint32_t bucket_of(const pmx_dnsmap *m, const unsigned char key[16]) {
    uint32_t h = 2166136261u; /* FNV-1a */
    for (int i = 0; i < 16; i++) {
        h = (h ^ key[i]) * 16777619u;
    }
    return (h ^ (h >> 15)) & m->bucket_mask;
}

static uint32_t find_entry(const pmx_dnsmap *m, const unsigned char key[16]) {
    uint32_t i = m->buckets[bucket_of(m, key)];
    while (i != NONE && memcmp(m->entries[i].addr, key, 16) != 0) {
        i = m->entries[i].chain;
    }
    return i;
}

static void lru_unlink(pmx_dnsmap *m, uint32_t i) {
    map_entry *e = &m->entries[i];
    if (e->newer != NONE) {
        m->entries[e->newer].older = e->older;
    } else {
        m->newest = e->older;
    }
    if (e->older != NONE) {
        m->entries[e->older].newer = e->newer;
    } else {
        m->oldest = e->newer;
    }
}

static void lru_push_newest(pmx_dnsmap *m, uint32_t i) {
    map_entry *e = &m->entries[i];
    e->newer = NONE;
    e->older = m->newest;
    if (m->newest != NONE) {
        m->entries[m->newest].newer = i;
    } else {
        m->oldest = i;
    }
    m->newest = i;
}

static void free_names(map_entry *e) {
    while (e->name_count > 0) {
        free(e->names[--e->name_count]);
    }
}

static void remove_entry(pmx_dnsmap *m, uint32_t i) {
    uint32_t *link = &m->buckets[bucket_of(m, m->entries[i].addr)];
    while (*link != i) {
        link = &m->entries[*link].chain;
    }
    *link = m->entries[i].chain;
    lru_unlink(m, i);
    free_names(&m->entries[i]);
    m->entries[i].chain = m->free_head;
    m->free_head = i;
    m->count--;
}

static void reset_locked(pmx_dnsmap *m) {
    for (uint32_t i = 0; i <= m->bucket_mask; i++) {
        m->buckets[i] = NONE;
    }
    for (uint32_t i = 0; i < m->capacity; i++) {
        free_names(&m->entries[i]);
        m->entries[i].chain = (i + 1 < m->capacity) ? i + 1 : NONE;
    }
    m->free_head = 0;
    m->newest = m->oldest = NONE;
    m->count = 0;
}

/* The last two labels, near enough to "the same owner" for choosing a victim. */
static bool same_domain(const char *a, const char *b) {
    const char *part[2] = {a, b};
    for (int i = 0; i < 2; i++) {
        const char *dot = strrchr(part[i], '.');
        while (dot != NULL && dot > part[i] && dot[-1] != '.') {
            dot--;
        }
        part[i] = dot != NULL ? dot : part[i];
    }
    return strcmp(part[0], part[1]) == 0;
}

static void take_out(map_entry *e, size_t at) {
    e->name_count--;
    memmove(&e->names[at], &e->names[at + 1],
            (e->name_count - at) * sizeof(e->names[0]));
}

/* Make `name` the first one of the entry. */
static bool put_name(map_entry *e, const char *name, uint64_t now_ms,
                     uint64_t live_until_ms) {
    map_name *n = NULL;
    for (size_t i = 0; i < e->name_count;) {
        map_name *old = e->names[i];
        if (strcmp(old->text, name) == 0) {
            n = old;
            take_out(e, i);
        } else if (now_ms >= old->live_until_ms) {
            take_out(e, i);
            free(old);
        } else {
            i++;
        }
    }
    if (n == NULL) {
        size_t len = strlen(name);
        n = (map_name *)malloc(sizeof(*n) + len);
        if (n == NULL) {
            return false;
        }
        memcpy(n->text, name, len + 1);
    }
    if (e->name_count == PMX_MAX_NAMES) {
        size_t victim = PMX_MAX_NAMES - 1;
        for (size_t i = PMX_MAX_NAMES; i-- > 0;) {
            if (same_domain(e->names[i]->text, name)) {
                victim = i;
                break;
            }
        }
        map_name *old = e->names[victim];
        take_out(e, victim);
        free(old);
    }
    memmove(&e->names[1], &e->names[0], e->name_count * sizeof(e->names[0]));
    e->names[0] = n;
    e->name_count++;
    n->live_until_ms = live_until_ms;
    return true;
}

static uint64_t clamp_ms(uint64_t v, uint64_t lo, uint64_t hi) {
    return v < lo ? lo : v > hi ? hi : v;
}

static bool store(pmx_dnsmap *m, const unsigned char key[16], const char *name,
                  uint64_t now_ms, uint32_t ttl) {
    uint32_t i = find_entry(m, key);
    if (i != NONE) {
        lru_unlink(m, i);
    } else {
        if (m->free_head == NONE) {
            remove_entry(m, m->oldest);
        }
        i = m->free_head;
        m->free_head = m->entries[i].chain;
        uint32_t *bucket = &m->buckets[bucket_of(m, key)];
        memcpy(m->entries[i].addr, key, 16);
        m->entries[i].chain = *bucket;
        *bucket = i;
        m->count++;
    }
    lru_push_newest(m, i);
    map_entry *e = &m->entries[i];
    const uint64_t ms = (uint64_t)ttl * 1000u;
    if (!put_name(e, name, now_ms,
                  now_ms + clamp_ms(ms, NAME_MIN_LIVE_MS, NAME_MAX_LIVE_MS))) {
        if (e->name_count == 0) {
            remove_entry(m, i);
        }
        return false;
    }
    e->expires_ms = now_ms + clamp_ms(ms, MAP_MIN_KEEP_MS, MAP_MAX_KEEP_MS);
    return true;
}

pmx_dnsmap *pmx_dnsmap_create(size_t capacity) {
    if (capacity == 0) {
        capacity = MAP_DEFAULT_CAPACITY;
    }
    if (capacity > MAP_MAX_CAPACITY) {
        capacity = MAP_MAX_CAPACITY;
    }
    uint32_t buckets = 16;
    while (buckets < capacity) {
        buckets *= 2;
    }
    pmx_dnsmap *m = (pmx_dnsmap *)calloc(1, sizeof(*m));
    if (m == NULL) {
        return NULL;
    }
    m->mutex = pmx_mutex_create();
    m->entries = (map_entry *)calloc(capacity, sizeof(map_entry));
    m->buckets = (uint32_t *)malloc(buckets * sizeof(uint32_t));
    if (m->mutex == NULL || m->entries == NULL || m->buckets == NULL) {
        pmx_dnsmap_destroy(m);
        return NULL;
    }
    m->capacity = (uint32_t)capacity;
    m->bucket_mask = buckets - 1;
    reset_locked(m);
    return m;
}

void pmx_dnsmap_destroy(pmx_dnsmap *m) {
    if (m == NULL) {
        return;
    }
    if (m->mutex != NULL) {
        pmx_mutex_destroy(m->mutex);
    }
    for (uint32_t i = 0; m->entries != NULL && i < m->capacity; i++) {
        free_names(&m->entries[i]);
    }
    free(m->entries);
    free(m->buckets);
    free(m);
}

size_t pmx_dnsmap_feed(pmx_dnsmap *m, const void *msg, size_t len,
                       uint64_t now_ms) {
    if (m == NULL || msg == NULL) {
        return 0;
    }
    size_t stored = 0;
    pmx_mutex_lock(m->mutex);

    char asked[PMX_MAX_HOST];
    dns_name chain[DNS_MAX_CHAIN + 1];
    size_t chain_len = 1;
    size_t n = 0;
    if (!parse_response((const unsigned char *)msg, len, asked, sizeof(asked),
                        &chain[0], m->answers, &n)) {
        pmx_mutex_unlock(m->mutex);
        return 0;
    }

    /* Follow the aliases from the question. The records may be in any order, and
     * one that is not reachable from the question answers something else. */
    uint32_t ttl_cap = UINT32_MAX;
    for (bool grew = true; grew && chain_len <= DNS_MAX_CHAIN;) {
        grew = false;
        for (size_t i = 0; i < n; i++) {
            const dns_answer *a = &m->answers[i];
            if (a->type == DNS_TYPE_CNAME &&
                name_eq(&a->owner, &chain[chain_len - 1])) {
                chain[chain_len++] = a->target;
                if (a->ttl < ttl_cap) {
                    ttl_cap = a->ttl;
                }
                grew = true;
                break;
            }
        }
    }

    for (size_t i = 0; i < n; i++) {
        const dns_answer *a = &m->answers[i];
        if (a->type == DNS_TYPE_CNAME || key_is_shared(a->addr)) {
            continue;
        }
        bool ours = false;
        for (size_t c = 0; c < chain_len && !ours; c++) {
            ours = name_eq(&a->owner, &chain[c]);
        }
        if (!ours) {
            continue;
        }
        stored += store(m, a->addr, asked, now_ms, a->ttl < ttl_cap ? a->ttl : ttl_cap);
    }
    pmx_mutex_unlock(m->mutex);
    return stored;
}

size_t pmx_dnsmap_names(pmx_dnsmap *m, const char *ip, uint64_t now_ms,
                        pmx_name_list *out) {
    unsigned char key[16];
    if (out == NULL) {
        return 0;
    }
    out->count = 0;
    if (m == NULL || !pmx_ip_mapped(ip, key)) {
        return 0;
    }
    pmx_mutex_lock(m->mutex);
    uint32_t i = find_entry(m, key);
    if (i != NONE && now_ms >= m->entries[i].expires_ms) {
        remove_entry(m, i);
        i = NONE;
    }
    if (i != NONE) {
        map_entry *e = &m->entries[i];
        for (size_t n = 0; n < e->name_count; n++) {
            if (n == 0 || now_ms < e->names[n]->live_until_ms) {
                pmx_strlcpy(out->name[out->count++], e->names[n]->text, PMX_MAX_HOST);
            }
        }
        if (e->expires_ms - now_ms < MAP_MIN_KEEP_MS) {
            e->expires_ms = now_ms + MAP_MIN_KEEP_MS;
        }
        lru_unlink(m, i);
        lru_push_newest(m, i);
    }
    pmx_mutex_unlock(m->mutex);
    return out->count;
}

bool pmx_dnsmap_lookup(pmx_dnsmap *m, const char *ip, uint64_t now_ms,
                       char *out, size_t out_size) {
    if (out == NULL || out_size == 0) {
        return false;
    }
    out[0] = '\0';
    pmx_name_list all;
    /* A cut-off name would match the wrong rule, so it is all or none. */
    if (pmx_dnsmap_names(m, ip, now_ms, &all) == 0 || strlen(all.name[0]) >= out_size) {
        return false;
    }
    pmx_strlcpy(out, all.name[0], out_size);
    return true;
}

void pmx_dnsmap_clear(pmx_dnsmap *m) {
    if (m == NULL) {
        return;
    }
    pmx_mutex_lock(m->mutex);
    reset_locked(m);
    pmx_mutex_unlock(m->mutex);
}

size_t pmx_dnsmap_count(pmx_dnsmap *m) {
    if (m == NULL) {
        return 0;
    }
    pmx_mutex_lock(m->mutex);
    size_t n = m->count;
    pmx_mutex_unlock(m->mutex);
    return n;
}

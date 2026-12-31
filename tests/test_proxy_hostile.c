/*
 * test_proxy_hostile.c: proxies that answer slowly, wrongly, or without end.
 *
 * First over real sockets, where time matters. Then the same handshakes and the
 * parsers below them on thousands of damaged replies: fixed seed, no waiting, and
 * every input ends at an unreadable page so reading too far is a crash.
 */
#include "pmx_test.h"
#include "test_farm.h"
#include "pmx_stream_impl.h"
#include "proximight/pmx_http_connect.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_socks.h"

#if !defined(_WIN32)
#include <sys/mman.h>
#endif

/* ---- over sockets --------------------------------------------------------- */

typedef struct script {
    const char *what;
    pmx_proxy_type type;
    const char *bytes;
    size_t len;
    int gap_ms;      /* > 0: a byte at a time with this pause; < 0: no pause */
    bool hold;       /* keep the connection open afterwards */
    pmx_status want;
} script;

#define B(s) s, sizeof(s) - 1
#define S5 PMX_PROXY_SOCKS5
#define HT PMX_PROXY_HTTP

static const script SCRIPTS[] = {
    {"socks5, byte by byte", S5, B("\5\0\5\0\0\1\1\2\3\4\0\1"), -1, true, PMX_OK},
    {"socks5, IPv6 bound address", S5, B("\5\0\5\0\0\4aaaabbbbccccdddd\0\1"), 0, true, PMX_OK},
    {"socks5, named bound address", S5, B("\5\0\5\0\0\3\4abcd\0\1"), 0, true, PMX_OK},
    {"socks5, wrong version", S5, B("\4\0"), 0, true, PMX_ERR_PROXY_HANDSHAKE},
    {"socks5, no method", S5, B("\5\xff"), 0, true, PMX_ERR_PROXY_AUTH},
    {"socks5, method not offered", S5, B("\5\2"), 0, true, PMX_ERR_PROXY_AUTH},
    {"socks5, short reply", S5, B("\5\0\5\0\0"), 0, false, PMX_ERR_PROXY_HANDSHAKE},
    {"socks5, stalls", S5, B("\5\0\5\0\0"), 0, true, PMX_ERR_TIMEOUT},
    {"socks5, reply version", S5, B("\5\0\4\0\0\1\1\2\3\4\0\1"), 0, true,
     PMX_ERR_PROXY_HANDSHAKE},
    {"socks5, not allowed", S5, B("\5\0\5\2\0\1\0\0\0\0\0\0"), 0, true,
     PMX_ERR_PROXY_FORBIDS},
    {"socks5, failed", S5, B("\5\0\5\1\0\1\0\0\0\0\0\0"), 0, true,
     PMX_ERR_PROXY_REFUSED},
    {"socks5, address type", S5, B("\5\0\5\0\0\7\1\2\3\4\0\1"), 0, true,
     PMX_ERR_PROXY_HANDSHAKE},
    {"socks5, dribbles", S5, B("\5\0\5\0\0\3\xff"
                               "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz"),
     30, true, PMX_ERR_TIMEOUT},
    {"socks4, version", PMX_PROXY_SOCKS4A, B("\5\x5a\0\0\0\0\0\0"), 0, true,
     PMX_ERR_PROXY_HANDSHAKE},
    {"socks4, refused", PMX_PROXY_SOCKS4A, B("\0\x5b\0\0\0\0\0\0"), -1, true,
     PMX_ERR_PROXY_REFUSED},
    {"socks4, short", PMX_PROXY_SOCKS4A, B("\0\x5a\0"), 0, false, PMX_ERR_PROXY_HANDSHAKE},
    {"http, byte by byte", HT, B("HTTP/1.1 200 OK\r\nA: b\r\n\r\n"), -1, true, PMX_OK},
    {"http, bare newlines", HT, B("HTTP/1.0 200 OK\n\n"), 0, true, PMX_OK},
    {"http, interim reply", HT, B("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"), 0, true,
     PMX_OK},
    {"http, another protocol", HT, B("SSH-2.0-x\r\n"), 0, true, PMX_ERR_PROXY_HANDSHAKE},
    {"http, bad status", HT, B("HTTP/1.1 2000 OK\r\n\r\n"), 0, true, PMX_ERR_PROXY_HANDSHAKE},
    {"http, header dribbles", HT, B("HTTP/1.1 200 OK\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 30,
     true, PMX_ERR_TIMEOUT},
    {"http, wants a login", HT, B("HTTP/1.1 407 Auth\r\n"), 0, true, PMX_ERR_PROXY_AUTH},
    {"http, not allowed", HT, B("HTTP/1.1 403 No\r\n\r\n"), 0, true, PMX_ERR_PROXY_FORBIDS},
    {"http, a web server", HT, B("HTTP/1.1 405 No\r\n\r\n"), 0, true, PMX_ERR_PROXY_REFUSED},
    {"http, a page", HT, B("HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nPage"), 0, true,
     PMX_ERR_PROXY_REFUSED},
    {"http, cannot reach it", HT, B("HTTP/1.1 502 Bad\r\n\r\n"), 0, true, PMX_ERR_TARGET},
    {"http, silent", HT, B(""), 0, true, PMX_ERR_TIMEOUT},
    {"http, closes", HT, B(""), 0, false, PMX_ERR_PROXY_HANDSHAKE},
};

typedef struct stage {
    pmx_mutex *m;
    const script *now;
} stage;

static const script *on_stage(stage *g, const script *next) {
    pmx_mutex_lock(g->m);
    if (next != NULL) {
        g->now = next;
    }
    const script *s = g->now;
    pmx_mutex_unlock(g->m);
    return s;
}

static void serve_script(pmx_socket c, void *user) {
    const script *s = on_stage((stage *)user, NULL);
    size_t step = s->gap_ms != 0 ? 1 : s->len;
    for (size_t i = 0; i < s->len; i += step) {
        if (!tf_send_all(c, s->bytes + i, step)) {
            return;
        }
        if (s->gap_ms > 0) {
            pmx_sleep_ms(s->gap_ms);
        }
    }
    if (!s->hold) {
        tf_finish_send(c);
    }
    tf_drain(c, NULL);
}

static void run_scripts(void) {
    stage g = {pmx_mutex_create(), NULL};
    static tf_farm f;
    CHECK(tf_start(&f, serve_script, &g));
    for (size_t i = 0; i < PMX_ARRAY_LEN(SCRIPTS); i++) {
        const script *now = on_stage(&g, &SCRIPTS[i]);
        pmx_proxy p = tf_proxy(now->type, f.port, "p");
        pmx_socket c = tf_connect_local(f.port);
        pmx_stream *s = pmx_stream_from_socket(c);
        pmx_deadline dl = pmx_deadline_in(300, NULL);
        uint64_t t0 = pmx_now_ms();
        pmx_status st = pmx_proxy_handshake(&s, &p, "dest.test", 443, &dl);
        uint64_t took = pmx_now_ms() - t0;
        if (st != now->want || took > 800) {
            fprintf(stderr, "  %s: %s after %u ms\n", now->what, pmx_status_str(st),
                    (unsigned)took);
        }
        CHECK(st == now->want);
        CHECK(took < 800); /* the deadline is for the exchange, not for each read */
        CHECK(st == PMX_ERR_TIMEOUT || took < 290);
        pmx_stream_close(s, true);
    }
    tf_stop(&f);
    pmx_mutex_destroy(g.m);
}

/* ---- fuzzing -------------------------------------------------------------- */

static uint32_t rng = 0x9E3779B9u;
static uint32_t rnd(uint32_t n) {
    rng ^= rng << 13;
    rng ^= rng >> 17;
    rng ^= rng << 5;
    return rng % n;
}

#define PAGE 65536
static uint8_t *guard; /* PAGE readable bytes, then none */

static void guard_init(void) {
#if defined(_WIN32)
    DWORD old;
    guard = (uint8_t *)VirtualAlloc(NULL, 2 * PAGE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    VirtualProtect(guard + PAGE, PAGE, PAGE_NOACCESS, &old);
#else
    guard = (uint8_t *)mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1,
                            0);
    mprotect(guard + PAGE, PAGE, PROT_NONE);
#endif
}

/* A peer in memory: hands out its bytes in random pieces, then ends. */
typedef struct tape {
    const uint8_t *at;
    size_t left;
    size_t sent;
} tape;

static pmx_io tape_recv(void *impl, void *buf, size_t cap, size_t *got) {
    tape *t = (tape *)impl;
    if (t->left == 0) {
        return PMX_IO_EOF;
    }
    size_t n = 1 + rnd(40);
    n = n > cap ? cap : n;
    n = n > t->left ? t->left : n;
    memcpy(buf, t->at, n);
    t->at += n;
    t->left -= n;
    *got = n;
    return PMX_IO_OK;
}
static pmx_io tape_send(void *impl, const void *buf, size_t len, size_t *sent) {
    (void)buf;
    ((tape *)impl)->sent += len;
    *sent = len;
    return PMX_IO_OK;
}
static pmx_io tape_ok(void *impl) {
    (void)impl;
    return PMX_IO_OK;
}
static unsigned tape_wants(const void *impl, bool recv, bool send) {
    (void)impl;
    (void)recv;
    (void)send;
    return 0;
}
static pmx_socket tape_socket(const void *impl) {
    (void)impl;
    return PMX_INVALID_SOCKET;
}
static void tape_close(void *impl, bool reset) {
    (void)impl;
    (void)reset;
}
static const pmx_stream_ops TAPE = {tape_recv,  tape_send,   tape_ok, tape_ok,
                                    tape_wants, tape_socket, tape_close};

static const struct {
    pmx_proxy_type type;
    const char *bytes;
    size_t len;
} GOOD[] = {
    {S5, B("\5\0\5\0\0\1\1\2\3\4\0\1")},
    {S5, B("\5\2\1\0\5\0\0\3\4abcd\0\1")},
    {PMX_PROXY_SOCKS4A, B("\0\x5a\0\0\0\0\0\0")},
    {HT, B("HTTP/1.1 200 Connection established\r\nVia: 1.1 x\r\n\r\n")},
    {HT, B("HTTP/1.1 103 Early\r\nA: b\r\n\r\nHTTP/1.0 299 Fine\n\n")},
};

static size_t replay_left; /* what the last replay() never read */

/* Run a handshake over `n` bytes; *rest is how many it left for the tunnel. */
static pmx_status replay(pmx_proxy_type type, const uint8_t *in, size_t n, const uint8_t *tail,
                         size_t *rest) {
    static const pmx_waker *const never = NULL;
    pmx_deadline dl = pmx_deadline_in(60000, never);
    tape t = {in, n, 0};
    pmx_proxy p = tf_proxy(type, 1, "p");
    p.use_auth = true;
    pmx_strlcpy(p.username, "u", sizeof(p.username));
    pmx_strlcpy(p.password, "p", sizeof(p.password));
    pmx_stream *s = pmx_stream_create(&TAPE, &t);
    pmx_status st = pmx_proxy_handshake(&s, &p, "dest.test", 443, &dl);
    *rest = 0;
    if (st == PMX_OK) {
        uint8_t b[512];
        size_t got = 0;
        while (pmx_stream_recv(s, b, sizeof(b), &got) == PMX_IO_OK) {
            CHECK(tail == NULL || memcmp(b, tail + *rest, got) == 0);
            *rest += got;
        }
    }
    pmx_stream_close(s, true);
    replay_left = t.left;
    return st;
}

/* Replies that never end. Not over a socket: a virus scanner that holds back HTTP
 * until the header is complete would turn these into silence. */
static void endless(void) {
    static const struct {
        const char *start, *again;
    } on[] = {{"", "HTTP/1.1 100 Continue\r\n\r\n"},
              {"HTTP/1.1 200 OK\r\n", "X-Pad: 0123456789\r\n"},
              {"HTTP/1.1 200 ", "aaaaaaaa"}};
    for (size_t i = 0; i < PMX_ARRAY_LEN(on); i++) {
        size_t n = strlen(on[i].start), step = strlen(on[i].again), rest = 0;
        memcpy(guard, on[i].start, n);
        for (; n + step <= PAGE; n += step) {
            memcpy(guard + n, on[i].again, step);
        }
        CHECK(replay(HT, guard, n, NULL, &rest) == PMX_ERR_PROXY_HANDSHAKE);
        CHECK(replay_left > PAGE / 2); /* gave up early */
    }
}

static void fuzz(void) {
    int granted = 0;
    for (int round = 0; round < 12000; round++) {
        size_t g = rnd((uint32_t)PMX_ARRAY_LEN(GOOD)), rest = 0;
        uint8_t in[600];
        size_t n = GOOD[g].len, extra = rnd(200);
        memcpy(in, GOOD[g].bytes, n);
        for (size_t i = 0; i < extra; i++) {
            in[n + i] = (uint8_t)rnd(256);
        }
        /* Intact: whatever follows the reply reaches the tunnel, all of it. */
        uint8_t *at = guard + PAGE - (n + extra);
        memcpy(at, in, n + extra);
        CHECK(replay(GOOD[g].type, at, n + extra, at + n, &rest) == PMX_OK);
        CHECK_EQ_INT(rest, extra);

        /* Damaged: any answer will do, as long as there is one. */
        size_t total = n + extra;
        for (uint32_t hits = 1 + rnd(4); hits > 0; hits--) {
            in[rnd((uint32_t)(rnd(2) ? n : total))] = (uint8_t)(rnd(3) ? rnd(256) : rnd(2) * 255);
        }
        total = rnd(3) == 0 ? rnd((uint32_t)total + 1) : total;
        at = guard + PAGE - total;
        memcpy(at, in, total);
        pmx_status st = replay(GOOD[g].type, at, total, NULL, &rest);
        CHECK(st >= PMX_OK && st < PMX_STATUS__COUNT && rest <= total);
        granted += st == PMX_OK;

        /* The parsers on their own, straight at the edge of the page. */
        int code = -1;
        uint8_t byte = 0;
        size_t end = pmx_http_head_end((const char *)at, total);
        CHECK(end <= total && (end == 0 || at[end - 1] == '\n'));
        st = pmx_http_parse_connect_reply((const char *)at, total, &code);
        CHECK(st != PMX_OK || (code >= 200 && code < 300));
        pmx_socks5_parse_method(at, total, &byte);
        CHECK(pmx_socks5_parse_connect_reply(at, total, &byte) != PMX_OK ||
              (at[0] == 5 && at[1] == 0));
        CHECK(pmx_socks4_parse_reply(at, total) != PMX_OK || at[1] == 0x5A);
    }
    CHECK(granted > 0); /* the damage was not so heavy that nothing got through */

    /* Whatever a destination is called, it cannot add a line to the request. */
    static const char set[] = "ab.-:[]%1 \r\n\t/@#";
    for (int round = 0; round < 20000; round++) {
        char host[24], req[PMX_HTTP_CONNECT_MAX];
        uint8_t buf[300];
        size_t n = rnd(sizeof(host)), len = 0;
        for (size_t i = 0; i < n; i++) {
            host[i] = set[rnd(sizeof(set) - 1)];
        }
        host[n] = '\0';
        if (pmx_http_build_connect(req, sizeof(req), &len, host, 80, NULL, NULL) == PMX_OK) {
            size_t lines = 0;
            for (size_t i = 0; i < len; i++) {
                lines += req[i] == '\n';
            }
            CHECK_EQ_INT(lines, 4);
            CHECK(strchr(host, ' ') == NULL);
        }
        if (pmx_socks5_build_connect(buf, sizeof(buf), &len, host, 80) == PMX_OK) {
            CHECK(len == 10 || len == 22 || len == 7 + n);
        }
    }
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    run_scripts();
    uint64_t t0 = pmx_now_ms();
    guard_init();
    endless();
    fuzz();
    printf("fuzz: %u ms\n", (unsigned)(pmx_now_ms() - t0));
    pmx_net_shutdown();
    return pmx_test_report();
}

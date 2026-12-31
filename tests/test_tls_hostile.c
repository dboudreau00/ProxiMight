/*
 * test_tls_hostile.c: an HTTPS proxy with a good certificate that misbehaves
 * after the handshake, or just breaks.
 *
 * It must not be able to hold up a deadline, another tunnel or stop(), nor make a
 * cut off answer look like a complete one.
 */
#include "pmx_test.h"
#include "test_tls_server.h"
#include "pmx_stream_impl.h"
#include "pmx_tls_test.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_tls.h"

/* ---- the proxy ------------------------------------------------------------ */

typedef enum act {
    EMPTY_REPLY,  /* records without payload instead of the CONNECT reply */
    TINY_REPLY,   /* a header that never ends, one byte per record */
    EMPTY_TUNNEL, /* the same after the tunnel is up */
    CUT_RECORD,   /* ends in the middle of a record */
    NO_GOODBYE,   /* ends between records, without close_notify */
    LONG_ANSWER,  /* the same after LONG bytes */
    GOODBYE,      /* ends properly */
    RENEGOTIATE,  /* asks for a new handshake (TLS 1.2) */
    TAKE_UPLOAD,  /* reads to the end */
    BIG_RECORD    /* one full record */
} act;

typedef struct proxy {
    ts_tls tls; /* first: ts_handshake() wants it */
    act what;
    char took[256]; /* TAKE_UPLOAD: what arrived */
    size_t took_len;
    int proper_end;
    int more_handshake; /* RENEGOTIATE: the client went along */
} proxy;

#define BIG 16000
#define LONG (200 * BIG)

static void flood(ts_session *s, char *rec, size_t payload, int records) {
    size_t cap = (size_t)records * (payload + 64), len = 0;
    char *all = (char *)malloc(cap);
    memset(rec + s->sizes.cbHeader, 'a', payload);
    /* Sealed in advance, so that the client never runs out of them. */
    for (int i = 0; i < records; i++) {
        size_t n = ts_seal(s, rec, payload > 0 ? "a" : NULL, payload);
        memcpy(all + len, rec, n);
        len += n;
    }
    tf_send_all(s->net, all, len);
    free(all);
}

static void take_upload(ts_session *s, proxy *p) {
    int need = s->in_len == 0;
    for (;;) {
        if (need && ts_more(s) <= 0) {
            return;
        }
        SecBuffer b[4] = {{(DWORD)s->in_len, SECBUFFER_DATA, s->in}};
        SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
        SECURITY_STATUS ss = DecryptMessage(&s->ctx, &d, 0, NULL);
        need = ss == SEC_E_INCOMPLETE_MESSAGE;
        if (need) {
            continue;
        }
        p->proper_end = ss == SEC_I_CONTEXT_EXPIRED;
        if (ss != SEC_E_OK) {
            return;
        }
        size_t extra = 0;
        for (int i = 1; i < 4; i++) {
            if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer > 0) {
                memcpy(p->took + p->took_len, b[i].pvBuffer, b[i].cbBuffer);
                p->took_len += b[i].cbBuffer;
            } else if (b[i].BufferType == SECBUFFER_EXTRA) {
                extra = b[i].cbBuffer;
            }
        }
        memmove(s->in, s->in + s->in_len - extra, extra);
        s->in_len = extra;
        need = extra == 0;
    }
}

static void serve(pmx_socket c, void *user) {
    static const char reply[] = "HTTP/1.1 200 OK\r\n\r\n", first[] = "first half|";
    proxy *p = (proxy *)user;
    ts_session *s = (ts_session *)calloc(1, sizeof(*s));
    char *rec = (char *)malloc(20000);
    s->srv = &p->tls;
    s->net = c;
    if (ts_handshake(s) && p->what == TAKE_UPLOAD) {
        take_upload(s, p);
    } else if (s->sizes.cbHeader > 0 && p->what == BIG_RECORD) {
        memset(rec + s->sizes.cbHeader, 'b', BIG);
        tf_send_all(c, rec, ts_seal(s, rec, rec + s->sizes.cbHeader, BIG));
    } else if (s->sizes.cbHeader > 0 && (s->in_len > 0 || ts_more(s) > 0)) {
        s->in_len = 0;
        if (p->what == EMPTY_REPLY) {
            flood(s, rec, 0, 60000);
        } else if (p->what == TINY_REPLY) {
            tf_send_all(c, rec, ts_seal(s, rec, reply, 17));
            flood(s, rec, 1, 60000);
        } else {
            tf_send_all(c, rec, ts_seal(s, rec, reply, sizeof(reply) - 1));
            tf_send_all(c, rec, ts_seal(s, rec, first, sizeof(first) - 1));
        }
        if (p->what == EMPTY_TUNNEL) {
            flood(s, rec, 0, 60000);
        } else if (p->what == CUT_RECORD) {
            tf_send_all(c, rec, ts_seal(s, rec, first, sizeof(first) - 1) / 2);
        } else if (p->what == LONG_ANSWER) {
            for (int i = 0; i < LONG / BIG; i++) {
                /* Encrypted in place, so it has to be filled again every time. */
                memset(rec + s->sizes.cbHeader, 'l', BIG);
                tf_send_all(c, rec, ts_seal(s, rec, rec + s->sizes.cbHeader, BIG));
            }
        } else if (p->what == GOODBYE) {
            ts_say_goodbye(s);
        } else if (p->what == RENEGOTIATE) {
            ts_accept_step(s, 0, 0); /* no input and no control token: "hello?" */
            p->more_handshake = ts_more(s) > 0 && (unsigned char)s->in[0] == 22;
        }
        if (p->what >= CUT_RECORD) {
            tf_finish_send(c);
        }
    }
    tf_drain(c, NULL);
    DeleteSecurityContext(&s->ctx);
    free(rec);
    free(s);
}

static BYTE g_cert[1024];
static DWORD g_cert_len;

static void proxy_start(proxy *p, act what, DWORD protocol) {
    memset(p, 0, sizeof(*p));
    CHECK(ts_tls_start(&p->tls, g_cert, g_cert_len, protocol, 1));
    tf_stop(&p->tls.farm); /* a server of our own instead of the terminator */
    p->what = what;
    CHECK(tf_start(&p->tls.farm, serve, p));
}

static pmx_proxy entry(const proxy *p, const char *label) {
    pmx_proxy e = tf_proxy(PMX_PROXY_HTTPS, p->tls.farm.port, label);
    pmx_strlcpy(e.host, "127.0.0.1", sizeof(e.host));
    return e;
}

/* ---- a stream in between, to control what TLS gets to see ------------------ */

typedef struct tap {
    pmx_socket s;
    bool block;   /* sending is impossible right now */
    size_t bite;  /* most bytes per receive, 0 = any */
    char *hoard;  /* bytes that left the socket already, if not NULL */
    size_t hoard_len, hoard_off;
    int receives; /* calls that returned something */
} tap;

static pmx_io tap_recv(void *impl, void *buf, size_t cap, size_t *got) {
    tap *t = (tap *)impl;
    cap = t->bite > 0 && cap > t->bite ? t->bite : cap;
    if (t->hoard_off < t->hoard_len) {
        memcpy(buf, t->hoard + t->hoard_off, cap);
        t->hoard_off += cap;
        *got = cap;
        return PMX_IO_OK;
    }
    pmx_io io = pmx_socket_try_recv(t->s, buf, cap, got);
    t->receives += io == PMX_IO_OK;
    return io;
}
static pmx_io tap_send(void *impl, const void *buf, size_t len, size_t *sent) {
    tap *t = (tap *)impl;
    return t->block ? PMX_IO_AGAIN : pmx_socket_try_send(t->s, buf, len, sent);
}
static pmx_io tap_flush(void *impl) {
    (void)impl;
    return PMX_IO_OK;
}
static pmx_io tap_finish(void *impl) {
    pmx_socket_finish_send(((tap *)impl)->s);
    return PMX_IO_OK;
}
static unsigned tap_wants(const void *impl, bool recv, bool send) {
    (void)impl;
    return (recv ? PMX_WANT_READ : 0u) | (send ? PMX_WANT_WRITE : 0u);
}
static pmx_socket tap_socket(const void *impl) { return ((const tap *)impl)->s; }
static void tap_close(void *impl, bool reset) {
    (void)reset;
    pmx_socket_close(((tap *)impl)->s);
}
static bool tap_pending(const void *impl) {
    const tap *t = (const tap *)impl;
    return t->hoard_off < t->hoard_len;
}
static const pmx_stream_ops TAP = {.recv = tap_recv,
                                   .send = tap_send,
                                   .flush = tap_flush,
                                   .finish_send = tap_finish,
                                   .wants = tap_wants,
                                   .socket = tap_socket,
                                   .close = tap_close,
                                   .pending = tap_pending};

static pmx_stream *tapped(tap *t, const proxy *p, const pmx_deadline *dl) {
    memset(t, 0, sizeof(*t));
    CHECK(pmx_tcp_dial("127.0.0.1", p->tls.farm.port, dl, &t->s) == PMX_OK);
    pmx_stream *s = pmx_stream_create(&TAP, t);
    CHECK(pmx_tls_connect(&s, "127.0.0.1", dl) == PMX_OK);
    return s;
}

/* ---- the tests ------------------------------------------------------------- */

static void serve_echo(pmx_socket c, void *user) {
    char b[4096];
    int n;
    (void)user;
    if (tf_socks5_accept(c)) {
        while ((n = tf_recv(c, b, sizeof(b))) > 0 && tf_send_all(c, b, (size_t)n)) {
        }
    }
}

static int echoes(pmx_socket s) {
    char b[4];
    return tf_send_all(s, "ping", 4) && tf_recv_all(s, b, 4) && memcmp(b, "ping", 4) == 0;
}

static void flooded_handshake(act what, DWORD protocol) {
    static proxy p;
    proxy_start(&p, what, protocol);
    pmx_proxy e = entry(&p, "flood");
    pmx_dial_opts o = {1000, 3000, 3000, NULL};
    pmx_stream *out = NULL;
    uint64_t t0 = pmx_now_ms();
    /* Given up because of what it sends, long before the time is over. */
    CHECK(pmx_proxy_dial(&e, 1, "dest.test", 80, &o, &out, NULL) == PMX_ERR_PROXY_HANDSHAKE);
    CHECK(pmx_now_ms() - t0 < 1500);
    pmx_stream_close(out, true);

    /* Sooner if the time is short, or nobody wants the answer any more. */
    pmx_waker *w = pmx_waker_create();
    pmx_waker_wake(w);
    o.cancel = w;
    CHECK(pmx_proxy_dial(&e, 1, "dest.test", 80, &o, &out, NULL) == PMX_ERR_STATE);
    pmx_waker_destroy(w);
    ts_tls_stop(&p.tls);
}

/* The client reads late: everything that arrived has to be there still, and then
 * an error, unless the proxy ended properly. */
static void ending(pmx_relay *r, act what, DWORD protocol, int want) {
    static proxy p;
    proxy_start(&p, what, protocol);
    pmx_proxy e = entry(&p, "ending");
    pmx_socket s = tf_open(r, "dest.test", 80, &e, 1, NULL);
    char b[12] = {0};
    pmx_sleep_ms(100);
    CHECK(tf_recv_all(s, b, 11));
    CHECK_STR_EQ(b, "first half|");
    tf_timeouts(s, 5000);
    uint64_t t0 = pmx_now_ms();
    CHECK_EQ_INT(tf_recv(s, b, 1), want);
    CHECK(pmx_now_ms() - t0 < 3000); /* told, not left waiting */
    pmx_socket_close(s);
    ts_tls_stop(&p.tls);
    CHECK(!p.more_handshake);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    CHECK(ts_keys_open());
    static ts_ca root;
    static const BYTE lo4[4] = {127, 0, 0, 1};
    CHECK(ts_ca_make(&root, L"CN=pmx test root"));
    g_cert_len = ts_sign(&root, L"CN=proxy", ts_leaf_key, L"localhost", lo4, 0, -1, 2, g_cert,
                         sizeof(g_cert));
    pmx_tls_test_trust(root.der, root.der_len);
    static tf_farm echo;
    CHECK(tf_start(&echo, serve_echo, NULL));
    pmx_proxy plain = tf_proxy(PMX_PROXY_SOCKS5, echo.port, "echo");
    static proxy p;
    tap t;

    static const DWORD versions[] = {SP_PROT_TLS1_2_SERVER, SP_PROT_TLS1_3_SERVER};
    for (int v = 0; v < 2; v++) {
        flooded_handshake(EMPTY_REPLY, versions[v]);
        flooded_handshake(TINY_REPLY, versions[v]);

        pmx_relay *r = NULL;
        CHECK(pmx_relay_start(&r, 0) == PMX_OK);
        ending(r, GOODBYE, versions[v], 0);
        ending(r, NO_GOODBYE, versions[v], -1);
        ending(r, CUT_RECORD, versions[v], -1);
        if (v == 0) {
            ending(r, RENEGOTIATE, versions[v], -1);
        } else { /* An application that pauses with more on the way to it than fits
                  * in its buffer still gets every byte. */
            proxy_start(&p, LONG_ANSWER, versions[v]);
            pmx_proxy e = entry(&p, "long");
            pmx_port src = 0;
            pmx_socket s = tf_reserve(AF_INET, &src);
            int room = 8192; /* its buffer, so that the rest has to wait with us */
            static char answer[11 + LONG];
            const size_t rest = 60000, most = sizeof(answer) - rest;
            setsockopt((TF_SOCK)s, SOL_SOCKET, SO_RCVBUF, (const char *)&room, sizeof(room));
            CHECK(pmx_relay_register(r, src, "dest.test", 80, &e, 1) == PMX_OK);
            CHECK(tf_connect(s, AF_INET, pmx_relay_port(r)));
            CHECK(tf_recv_all(s, answer, most));
            pmx_sleep_ms(1200);
            CHECK(tf_recv_all(s, answer + most, rest));
            CHECK_EQ_INT(answer[sizeof(answer) - 1], 'l');
            CHECK_EQ_INT(tf_recv(s, answer, 1), -1);
            pmx_socket_close(s);
            ts_tls_stop(&p.tls);
        }

        /* A flood inside an open tunnel ends that tunnel and no other. */
        proxy_start(&p, EMPTY_TUNNEL, versions[v]);
        pmx_proxy e = entry(&p, "flood");
        pmx_socket good = tf_open(r, "dest.test", 80, &plain, 1, NULL);
        CHECK(echoes(good));
        pmx_socket bad = tf_open(r, "dest.test", 80, &e, 1, NULL);
        char b[12];
        CHECK(tf_recv_all(bad, b, 11));
        uint64_t t0 = pmx_now_ms();
        for (int i = 0; i < 20; i++) {
            CHECK(echoes(good));
        }
        CHECK(pmx_now_ms() - t0 < 500);
        tf_timeouts(bad, 5000);
        CHECK_EQ_INT(tf_recv(bad, b, 1), -1);
        CHECK(pmx_now_ms() - t0 < 3000);
        CHECK(tf_wait_active(r, 1, 1000));
        t0 = pmx_now_ms();
        pmx_relay_stop(r);
        CHECK(pmx_now_ms() - t0 < 500);
        pmx_socket_close(good);
        pmx_socket_close(bad);
        ts_tls_stop(&p.tls);

        /* One record in single bytes: a call does its share and comes back. */
        proxy_start(&p, BIG_RECORD, versions[v]);
        pmx_deadline dl = pmx_deadline_in(5000, NULL);
        pmx_stream *s = tapped(&t, &p, &dl);
        size_t total = 0, got = 0;
        int most = 0;
        pmx_sleep_ms(100);
        t.bite = 1;
        while (total < BIG && pmx_deadline_left(&dl) > 0) {
            static char buf[BIG];
            t.receives = 0;
            pmx_io io = pmx_stream_recv(s, buf, sizeof(buf), &got);
            most = t.receives > most ? t.receives : most;
            total += got;
            if (io != PMX_IO_OK && io != PMX_IO_AGAIN) {
                break;
            }
        }
        CHECK_EQ_INT(total, BIG);
        CHECK(most <= 100);
        pmx_stream_close(s, true);

        /* The same when the bytes have left the socket, which is silent now. */
        static char store[BIG + 4096], big[BIG];
        dl = pmx_deadline_in(5000, NULL);
        s = tapped(&t, &p, &dl);
        size_t have = 0;
        for (int quiet = 0; quiet < 10 && pmx_deadline_left(&dl) > 0;) {
            if (pmx_socket_try_recv(t.s, store + have, sizeof(store) - have, &got) == PMX_IO_OK) {
                have += got;
                quiet = 0;
            } else {
                quiet += have > 0;
                pmx_sleep_ms(10);
            }
        }
        CHECK(have > 0);
        t.hoard = store;
        t.hoard_len = have;
        t.bite = 1;
        dl = pmx_deadline_in(2000, NULL);
        CHECK(pmx_stream_read_exact(s, big, sizeof(big), &dl) == PMX_OK);
        pmx_stream_close(s, true);
        ts_tls_stop(&p.tls);
    }

    { /* The server's session ticket arrives while the end of an upload is still
       * waiting to be sent. (TLS 1.3 only: there is no such message before.) */
        proxy_start(&p, TAKE_UPLOAD, SP_PROT_TLS1_3_SERVER);
        pmx_deadline dl = pmx_deadline_in(5000, NULL);
        pmx_stream *s = tapped(&t, &p, &dl);
        char buf[16];
        size_t n = 0;
        pmx_sleep_ms(200);
        t.block = true;
        t.receives = 0;
        CHECK(pmx_stream_send(s, "LAST UPLOAD", 11, &n) == PMX_IO_OK);
        CHECK_EQ_INT(n, 11);
        CHECK(pmx_stream_finish_send(s) == PMX_IO_AGAIN);
        CHECK(pmx_stream_recv(s, buf, sizeof(buf), &n) == PMX_IO_AGAIN);
        CHECK(t.receives > 0); /* it was there */
        t.block = false;
        CHECK(pmx_stream_finish_send(s) == PMX_IO_OK);
        CHECK(pmx_stream_read_some(s, buf, sizeof(buf), &n, &dl) != PMX_OK);
        pmx_stream_close(s, false);
        ts_tls_stop(&p.tls);
        CHECK_EQ_INT(p.took_len, 11);
        CHECK(memcmp(p.took, "LAST UPLOAD", 11) == 0);
        CHECK(p.proper_end);
    }

    { /* Windows needs long to look for a missing root: that is a timeout, not a
       * verdict, and it can be cancelled. */
        proxy_start(&p, GOODBYE, SP_PROT_TLS1_2_SERVER);
        pmx_tls_test_trust(NULL, 0);
        pmx_tls_test_slow_update(3000);
        for (int cancelled = 0; cancelled < 2; cancelled++) {
            pmx_waker *w = pmx_waker_create();
            pmx_deadline dl = pmx_deadline_in(cancelled ? 5000 : 400, w);
            pmx_socket sock = PMX_INVALID_SOCKET;
            CHECK(pmx_tcp_dial("127.0.0.1", p.tls.farm.port, &dl, &sock) == PMX_OK);
            pmx_stream *s = pmx_stream_from_socket(sock);
            pmx_thread *later = NULL;
            CHECK(!cancelled || pmx_thread_start(tf_wake_soon, w, &later) == PMX_OK);
            uint64_t t0 = pmx_now_ms();
            CHECK(pmx_tls_connect(&s, "127.0.0.1", &dl) ==
                  (cancelled ? PMX_ERR_STATE : PMX_ERR_TIMEOUT));
            CHECK(pmx_now_ms() - t0 < 2200); /* without waiting for the search */
            pmx_thread_join(later);
            pmx_stream_close(s, true);
            pmx_waker_destroy(w);
        }
        pmx_tls_test_slow_update(0);
        ts_tls_stop(&p.tls);
    }

    tf_stop(&echo);
    ts_keys_close();
    pmx_net_shutdown();
    return pmx_test_report();
}

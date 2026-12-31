#include "pmx_stream_impl.h"

#include <stdlib.h>
#include <string.h>

struct pmx_stream {
    const pmx_stream_ops *ops;
    void *impl;
    uint8_t *early; /* pushed back, delivered first */
    size_t early_off, early_len;
};

pmx_stream *pmx_stream_create(const pmx_stream_ops *ops, void *impl) {
    pmx_stream *s = (pmx_stream *)calloc(1, sizeof(*s));
    if (s != NULL) {
        s->ops = ops;
        s->impl = impl;
    }
    return s;
}

/* ---- plain TCP ---------------------------------------------------------- */

static pmx_socket sock_of(const void *impl) { return *(const pmx_socket *)impl; }

static pmx_io plain_recv(void *impl, void *buf, size_t cap, size_t *got) {
    return pmx_socket_try_recv(sock_of(impl), buf, cap, got);
}

static pmx_io plain_send(void *impl, const void *buf, size_t len, size_t *sent) {
    return pmx_socket_try_send(sock_of(impl), buf, len, sent);
}

static pmx_io plain_flush(void *impl) {
    (void)impl;
    return PMX_IO_OK;
}

static pmx_io plain_finish_send(void *impl) {
    pmx_socket_finish_send(sock_of(impl));
    return PMX_IO_OK;
}

static unsigned plain_wants(const void *impl, bool recv, bool send) {
    (void)impl;
    return (recv ? PMX_WANT_READ : 0u) | (send ? PMX_WANT_WRITE : 0u);
}

static void plain_close(void *impl, bool reset) {
    if (reset) {
        pmx_socket_reset(sock_of(impl));
    } else {
        pmx_socket_close(sock_of(impl));
    }
    free(impl);
}

static const pmx_stream_ops PLAIN = {plain_recv,  plain_send, plain_flush, plain_finish_send,
                                     plain_wants, sock_of,    plain_close, NULL};

pmx_stream *pmx_stream_from_socket(pmx_socket s) {
    pmx_socket *impl = (pmx_socket *)malloc(sizeof(*impl));
    pmx_stream *st = impl != NULL ? pmx_stream_create(&PLAIN, impl) : NULL;
    if (st == NULL) {
        free(impl);
        pmx_socket_reset(s);
        return NULL;
    }
    *impl = s;
    pmx_socket_set_nonblocking(s, true);
    return st;
}

/* ---- the interface ------------------------------------------------------- */

pmx_io pmx_stream_recv(pmx_stream *s, void *buf, size_t cap, size_t *got) {
    if (s->early_len > 0) {
        size_t n = s->early_len < cap ? s->early_len : cap;
        memcpy(buf, s->early + s->early_off, n);
        s->early_off += n;
        s->early_len -= n;
        if (s->early_len == 0) {
            free(s->early);
            s->early = NULL;
        }
        *got = n;
        return PMX_IO_OK;
    }
    *got = 0;
    return s->ops->recv(s->impl, buf, cap, got);
}

bool pmx_stream_pending(const pmx_stream *s) {
    return s->early_len > 0 || (s->ops->pending != NULL && s->ops->pending(s->impl));
}

pmx_io pmx_stream_send(pmx_stream *s, const void *buf, size_t len, size_t *sent) {
    *sent = 0;
    return s->ops->send(s->impl, buf, len, sent);
}

pmx_io pmx_stream_flush(pmx_stream *s) { return s->ops->flush(s->impl); }

pmx_io pmx_stream_finish_send(pmx_stream *s) { return s->ops->finish_send(s->impl); }

unsigned pmx_stream_wants(const pmx_stream *s, bool recv, bool send) {
    return s->ops->wants(s->impl, recv, send);
}

pmx_socket pmx_stream_socket(const pmx_stream *s) { return s->ops->socket(s->impl); }

pmx_status pmx_stream_unread(pmx_stream *s, const void *data, size_t len) {
    if (len == 0) {
        return PMX_OK;
    }
    uint8_t *b = (uint8_t *)malloc(len + s->early_len);
    if (b == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    memcpy(b, data, len);
    if (s->early_len > 0) {
        memcpy(b + len, s->early + s->early_off, s->early_len);
    }
    free(s->early);
    s->early = b;
    s->early_off = 0;
    s->early_len += len;
    return PMX_OK;
}

void pmx_stream_close(pmx_stream *s, bool reset) {
    if (s != NULL) {
        s->ops->close(s->impl, reset);
        free(s->early);
        free(s);
    }
}

/* ---- waiting versions ---------------------------------------------------- */

static pmx_status time_is_up(const pmx_deadline *dl) {
    if (dl->cancel != NULL && pmx_waker_is_set(dl->cancel)) {
        return PMX_ERR_STATE;
    }
    return pmx_deadline_left(dl) > 0 ? PMX_OK : PMX_ERR_TIMEOUT;
}

static pmx_status stream_wait(pmx_stream *s, bool recv, bool send, const pmx_deadline *dl) {
    pmx_pollfd p;
    pmx_status st = time_is_up(dl);
    if (st != PMX_OK || (recv && pmx_stream_pending(s))) {
        return st;
    }
    p.s = pmx_stream_socket(s);
    p.want = pmx_stream_wants(s, recv, send);
    return pmx_poll(&p, 1, pmx_deadline_left(dl), dl->cancel) < 0 ? PMX_ERR_NET : time_is_up(dl);
}

pmx_status pmx_stream_write_all(pmx_stream *s, const void *buf, size_t len,
                                const pmx_deadline *dl) {
    const uint8_t *p = (const uint8_t *)buf;
    for (;;) {
        size_t n = 0;
        pmx_io io = len > 0 ? pmx_stream_send(s, p, len, &n) : pmx_stream_flush(s);
        p += n;
        len -= n;
        if (io == PMX_IO_FAIL || io == PMX_IO_EOF) {
            return PMX_ERR_NET;
        }
        if (io == PMX_IO_OK && len == 0) {
            if (n == 0) {
                return PMX_OK; /* that was the flush */
            }
            continue;
        }
        if (io == PMX_IO_AGAIN) {
            pmx_status st = stream_wait(s, false, true, dl);
            if (st != PMX_OK) {
                return st;
            }
        }
    }
}

pmx_status pmx_stream_read_some(pmx_stream *s, void *buf, size_t cap, size_t *got,
                                const pmx_deadline *dl) {
    for (;;) {
        /* Checked even while data keeps arriving, or a peer that never stops
         * talking would never run out of time. */
        pmx_status st = time_is_up(dl);
        if (st != PMX_OK) {
            return st;
        }
        switch (pmx_stream_recv(s, buf, cap, got)) {
        case PMX_IO_OK:   return PMX_OK;
        case PMX_IO_EOF:  return PMX_ERR_PROXY_HANDSHAKE;
        case PMX_IO_FAIL: return PMX_ERR_NET;
        case PMX_IO_AGAIN: break;
        }
        st = stream_wait(s, true, false, dl);
        if (st != PMX_OK) {
            return st;
        }
    }
}

pmx_status pmx_stream_read_exact(pmx_stream *s, void *buf, size_t len,
                                 const pmx_deadline *dl) {
    size_t have = 0;
    while (have < len) {
        size_t n = 0;
        pmx_status st = pmx_stream_read_some(s, (uint8_t *)buf + have, len - have, &n, dl);
        if (st != PMX_OK) {
            return st;
        }
        have += n;
    }
    return PMX_OK;
}

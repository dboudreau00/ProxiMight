/*
 * pmx_net.h: small cross-platform socket layer.
 *
 * Two styles live here. The blocking helpers (pmx_tcp_connect, pmx_recv_exact,
 * ...) suit a one-off exchange. Everything that carries proxied traffic uses the
 * non-blocking calls with pmx_poll, a pmx_deadline for the total time allowed,
 * and a pmx_waker so another thread can end the wait at once. Winsock and BSD
 * sockets are hidden behind this API.
 */
#ifndef PROXIMIGHT_PMX_NET_H
#define PROXIMIGHT_PMX_NET_H

#include "proximight/pmx_error.h"

PMX_BEGIN_DECLS

/* Opaque socket handle. intptr_t holds both a POSIX int fd and a Winsock
 * SOCKET (which is a pointer-sized handle). */
typedef intptr_t pmx_socket;
#define PMX_INVALID_SOCKET ((pmx_socket)-1)

/* Process-wide init/teardown (WSAStartup on Windows). Reference-counted:
 * balanced init/shutdown calls are fine. */
pmx_status pmx_net_init(void);
void pmx_net_shutdown(void);

/* Connect to host:port (host may be a name or IP literal). Applies a total
 * timeout in milliseconds. On success *out holds a connected socket. */
pmx_status pmx_tcp_connect(const char *host, pmx_port port, int timeout_ms,
                           pmx_socket *out);

/* Like pmx_tcp_connect, but binds the local end to `local_port` first
 * (0 = let the OS choose). Useful when the caller must know the connection's
 * source port up front — which is exactly how the redirect layer correlates a
 * connection with the destination it recorded for it. */
pmx_status pmx_tcp_connect_from(const char *host, pmx_port port,
                                pmx_port local_port, int timeout_ms,
                                pmx_socket *out);

/* ---- waking and deadlines ------------------------------------------------ */

/* Something another thread can poke to end a pmx_poll(). Create returns NULL
 * only when out of memory. */
typedef struct pmx_waker pmx_waker;
pmx_waker *pmx_waker_create(void);
void pmx_waker_destroy(pmx_waker *w);
void pmx_waker_wake(pmx_waker *w);
void pmx_waker_clear(pmx_waker *w);        /* back to "not woken" */
bool pmx_waker_is_set(const pmx_waker *w); /* woken since the last clear */

/* A point in time that bounds a whole exchange, however many calls it takes.
 * `cancel` (optional) ends it early: waits then fail with PMX_ERR_STATE. */
typedef struct pmx_deadline {
    uint64_t at_ms;
    const pmx_waker *cancel;
} pmx_deadline;

pmx_deadline pmx_deadline_in(int ms, const pmx_waker *cancel);
int pmx_deadline_left(const pmx_deadline *d); /* milliseconds, 0 when over */

/* ---- non-blocking I/O ---------------------------------------------------- */

typedef enum pmx_io {
    PMX_IO_OK = 0,
    PMX_IO_AGAIN, /* nothing possible right now, wait first */
    PMX_IO_EOF,   /* the peer finished sending              */
    PMX_IO_FAIL   /* the connection is broken               */
} pmx_io;

#define PMX_WANT_READ 1u
#define PMX_WANT_WRITE 2u
#define PMX_POLL_MAX 256

typedef struct pmx_pollfd {
    pmx_socket s;   /* PMX_INVALID_SOCKET entries are skipped */
    unsigned want;  /* PMX_WANT_* */
    unsigned ready; /* out: PMX_WANT_* */
} pmx_pollfd;

/* Wait for any of up to PMX_POLL_MAX sockets, for `timeout_ms` (-1 = no limit),
 * or until `waker` (optional) is woken. Returns the number of ready sockets, 0
 * on timeout or wake-up (now and then for no reason), -1 on error. */
int pmx_poll(pmx_pollfd *fds, size_t n, int timeout_ms, const pmx_waker *waker);

pmx_io pmx_socket_try_recv(pmx_socket s, void *buf, size_t cap, size_t *got);
pmx_io pmx_socket_try_send(pmx_socket s, const void *buf, size_t len, size_t *sent);

void pmx_socket_set_nonblocking(pmx_socket s, bool on);
/* No Nagle delay, and keep-alive so a peer that vanished is noticed. */
void pmx_socket_tune(pmx_socket s);
/* Finish sending (FIN) and keep receiving. */
void pmx_socket_finish_send(pmx_socket s);
/* How much of the `given` bytes sent on this socket so far is still queued here,
 * because the peer does not take it. 0 where the system does not tell. */
uint64_t pmx_socket_unsent(pmx_socket s, uint64_t given);
/* Close with a reset, so the peer sees an error instead of a normal end. */
void pmx_socket_reset(pmx_socket s);

/* Connect within the deadline and return a NON-BLOCKING socket. Every address of
 * a name is tried, IPv6 and IPv4 alternating, a new attempt starting whenever
 * the previous one failed or has been silent for a moment, so one dead address
 * does not use up the time of the others. */
pmx_status pmx_tcp_dial(const char *host, pmx_port port, const pmx_deadline *dl,
                        pmx_socket *out);

/* The first IPv4 address of a name (or literal), as text. */
pmx_status pmx_net_resolve_v4(const char *host, const pmx_deadline *dl, char *ip, size_t cap);

/* Parse an IP literal, with or without [brackets]. Returns 4 or 6 and fills the
 * first 4 or all 16 bytes of `out` (network order), or 0 when `s` is not one. */
int pmx_ip_parse(const char *s, uint8_t out[16]);

/* Whether `s` can stand as a host NAME in a proxy request: not empty, at most 255
 * bytes, and free of spaces, control characters and address or URL punctuation. */
bool pmx_host_is_name(const char *s);

/* ---- blocking helpers ---------------------------------------------------- */

/* Send the whole buffer or fail. */
pmx_status pmx_send_all(pmx_socket s, const void *buf, size_t len);

/* Receive exactly `len` bytes (loops), honoring a per-call timeout. */
pmx_status pmx_recv_exact(pmx_socket s, void *buf, size_t len, int timeout_ms);

/* Receive up to `cap` bytes; *received holds the count (may be < cap). */
pmx_status pmx_recv_some(pmx_socket s, void *buf, size_t cap, size_t *received,
                         int timeout_ms);

/* Listen on bind_host:port for TCP, where bind_host is an IPv4 or IPv6 address
 * ("::" takes IPv6 only). port 0 picks an ephemeral port; *actual_port
 * (optional) receives the port actually bound. */
pmx_status pmx_tcp_listen(const char *bind_host, pmx_port port, pmx_socket *out,
                          pmx_port *actual_port);

/* Block until a client connects. *peer_port (optional) receives the client's
 * source port — used to correlate a redirected connection with the destination
 * the redirect layer recorded for it. Returns PMX_ERR_NET once the listener is
 * closed, which is how the accept loop is unblocked on shutdown. */
pmx_status pmx_tcp_accept(pmx_socket listener, pmx_socket *out,
                          pmx_port *peer_port);

/* Wait until either socket is readable. Returns a bitmask (1 = a, 2 = b),
 * 0 on timeout, -1 on error. */
int pmx_wait_two(pmx_socket a, pmx_socket b, int timeout_ms);

void pmx_socket_close(pmx_socket s);

/* Monotonic clock in milliseconds; only differences are meaningful. */
uint64_t pmx_now_ms(void);

/* Sleep the calling thread. */
void pmx_sleep_ms(int ms);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_NET_H */

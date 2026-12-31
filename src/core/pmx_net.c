#include "proximight/pmx_net.h"
#include "proximight/pmx_hostwatch.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
/* select(), not WSAPoll(): WSAPoll reports a half-closed socket as "hung up" on
 * every call, which turns waiting for the other direction into a busy loop. An
 * fd_set is a plain array on Windows, so its size is ours to choose. */
#define FD_SETSIZE (PMX_POLL_MAX + 1)
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
typedef int pmx_socklen;
#define SOCKET_CAST SOCKET
#define PMX_SOCK_ERR SOCKET_ERROR
#define pmx_closesocket closesocket
static int pmx_last_err(void) { return WSAGetLastError(); }
#define PMX_EWOULDBLOCK WSAEWOULDBLOCK
#define PMX_EINPROGRESS WSAEWOULDBLOCK
#define PMX_ECONNREFUSED WSAECONNREFUSED
#define PMX_ETIMEDOUT WSAETIMEDOUT
#define PMX_SEND_FLAGS 0
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
typedef socklen_t pmx_socklen;
#define SOCKET_CAST int
#define PMX_SOCK_ERR (-1)
#define pmx_closesocket close
static int pmx_last_err(void) { return errno; }
#define PMX_EWOULDBLOCK EWOULDBLOCK
#define PMX_EINPROGRESS EINPROGRESS
#define PMX_ECONNREFUSED ECONNREFUSED
#define PMX_ETIMEDOUT ETIMEDOUT
/* A write to a closed socket is an error to report, not a signal to die of. */
#if defined(MSG_NOSIGNAL)
#define PMX_SEND_FLAGS MSG_NOSIGNAL
#else
#define PMX_SEND_FLAGS 0
#endif
#endif

#define DIAL_MAX_ADDRS 16
#define DIAL_STAGGER_MS 250 /* RFC 8305 connection attempt delay */

/* ------------------------------------------------------------------- init */
#if defined(_WIN32)
/* Interlocked, NOT a plain int: init/shutdown are called from the GUI thread,
 * both checker workers, the MTR worker and the relay. A non-atomic ++/-- loses
 * updates under that concurrency, and an undercount eventually takes the
 * refcount to 0 while sockets are still open — WSACleanup() then deallocates
 * EVERY socket in the process (relay listener plus every live proxied
 * connection) and subsequent calls fail with WSANOTINITIALISED. Taking the
 * 0->1 and 1->0 edges from the interlocked result makes them exact. */
static volatile LONG g_wsa_refs = 0;
#endif

pmx_status pmx_net_init(void) {
#if defined(_WIN32)
    if (InterlockedIncrement(&g_wsa_refs) == 1) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            InterlockedDecrement(&g_wsa_refs);
            return PMX_ERR_NET;
        }
    }
#endif
    return PMX_OK;
}

void pmx_net_shutdown(void) {
#if defined(_WIN32)
    LONG refs = InterlockedDecrement(&g_wsa_refs);
    if (refs == 0) {
        WSACleanup();
    } else if (refs < 0) {
        /* Unbalanced shutdown: clamp at zero rather than letting the count go
         * negative (which would make a later 0->1 edge skip WSAStartup). */
        InterlockedIncrement(&g_wsa_refs);
    }
#endif
}

/* -------------------------------------------------------------- utilities */
void pmx_socket_set_nonblocking(pmx_socket s, bool on) {
#if defined(_WIN32)
    u_long mode = on ? 1 : 0;
    ioctlsocket((SOCKET)s, FIONBIO, &mode);
#else
    int flags = fcntl((int)s, F_GETFL, 0);
    if (flags < 0) {
        return;
    }
    fcntl((int)s, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
#endif
}

/* The VPN clients are started as child processes. A connection they inherited
 * would stay open after we closed our side of it. */
static void keep_private(pmx_socket s) {
#if defined(_WIN32)
    SetHandleInformation((HANDLE)(SOCKET)s, HANDLE_FLAG_INHERIT, 0);
#else
    fcntl((int)s, F_SETFD, FD_CLOEXEC);
#endif
}

static pmx_socket open_socket(int family, int type, int proto) {
    pmx_socket s = (pmx_socket)socket(family, type, proto);
    if (s != PMX_INVALID_SOCKET) {
        keep_private(s);
    }
    if (type == SOCK_STREAM && s != PMX_INVALID_SOCKET) {
        /* A byte marked as urgent (Telnet, FTP) is taken out of the stream otherwise, and
         * whoever only reads the stream never sees it. */
        int on = 1;
        setsockopt((SOCKET_CAST)s, SOL_SOCKET, SO_OOBINLINE, (const char *)&on, sizeof(on));
    }
    return s;
}

void pmx_socket_tune(pmx_socket s) {
    int on = 1;
    setsockopt((SOCKET_CAST)s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof(on));
#if defined(_WIN32)
    struct tcp_keepalive ka;
    DWORD out = 0;
    ka.onoff = 1;
    ka.keepalivetime = 60000;
    ka.keepaliveinterval = 10000;
    WSAIoctl((SOCKET)s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), NULL, 0, &out, NULL, NULL);
#else
    setsockopt((int)s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
#if defined(TCP_KEEPIDLE)
    int idle = 60, every = 10;
    setsockopt((int)s, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt((int)s, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof(every));
#endif
#if defined(SO_NOSIGPIPE)
    setsockopt((int)s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif
#endif
}

void pmx_socket_finish_send(pmx_socket s) {
#if defined(_WIN32)
    shutdown((SOCKET)s, SD_SEND);
#else
    shutdown((int)s, SHUT_WR);
#endif
}

uint64_t pmx_socket_unsent(pmx_socket s, uint64_t given) {
#if defined(_WIN32)
    TCP_INFO_v0 info;
    DWORD version = 0, out = 0;
    memset(&info, 0, sizeof(info));
    if (WSAIoctl((SOCKET)s, SIO_TCP_INFO, &version, sizeof(version), &info, sizeof(info), &out,
                 NULL, NULL) != 0) {
        return 0; /* before Windows 10 1703 */
    }
    uint64_t taken = info.BytesOut - info.BytesRetrans - info.BytesInFlight;
    return given > taken ? given - taken : 0;
#elif defined(TIOCOUTQ)
    int queued = 0;
    (void)given;
    return ioctl((int)s, TIOCOUTQ, &queued) == 0 && queued > 0 ? (uint64_t)queued : 0;
#else
    (void)s;
    (void)given;
    return 0;
#endif
}

void pmx_socket_reset(pmx_socket s) {
    if (s != PMX_INVALID_SOCKET) {
        struct linger l;
        l.l_onoff = 1;
        l.l_linger = 0;
        setsockopt((SOCKET_CAST)s, SOL_SOCKET, SO_LINGER, (const char *)&l, sizeof(l));
        pmx_closesocket((SOCKET_CAST)s);
    }
}

int pmx_ip_parse(const char *s, uint8_t out[16]) {
    char bare[INET6_ADDRSTRLEN + 1];
    if (s == NULL || out == NULL) {
        return 0;
    }
    size_t n = strlen(s);
    bool bracketed = n >= 2 && s[0] == '[' && s[n - 1] == ']';
    if (bracketed) {
        s++;
        n -= 2;
    }
    if (n >= sizeof(bare)) {
        return 0;
    }
    memcpy(bare, s, n);
    bare[n] = '\0';
    if (inet_pton(AF_INET6, bare, out) == 1) {
        return 6;
    }
    if (!bracketed && inet_pton(AF_INET, bare, out) == 1) {
        return 4;
    }
    return 0;
}

bool pmx_host_is_name(const char *s) {
    size_t n = 0;
    if (s == NULL) {
        return false;
    }
    for (; s[n] != '\0'; n++) {
        unsigned char c = (unsigned char)s[n];
        if (c <= 0x20 || c == 0x7F || strchr(":/\\@[]?#%", c) != NULL) {
            return false;
        }
    }
    return n > 0 && n <= 255;
}

/* ----------------------------------------------------------------- waking */

/* A UDP socket connected to itself: one datagram makes it readable, which is the
 * only thing select() and poll() can be woken by on every platform. The flag is
 * the truth; the socket only shortens the wait, so if loopback UDP is ever
 * blocked a waiter still notices within WAKER_TICK_MS. */
#define WAKER_TICK_MS 1000

struct pmx_waker {
    pmx_socket s;
#if defined(_WIN32)
    volatile LONG set;
#else
    int set;
#endif
};

pmx_waker *pmx_waker_create(void) {
    pmx_waker *w = (pmx_waker *)calloc(1, sizeof(*w));
    if (w == NULL) {
        return NULL;
    }
    pmx_net_init();
    w->s = open_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a;
    pmx_socklen len = (pmx_socklen)sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (w->s != PMX_INVALID_SOCKET) {
        SOCKET_CAST s = (SOCKET_CAST)w->s;
        if (bind(s, (struct sockaddr *)&a, len) != 0 ||
            getsockname(s, (struct sockaddr *)&a, &len) != 0 ||
            connect(s, (struct sockaddr *)&a, len) != 0) {
            pmx_closesocket(s);
            w->s = PMX_INVALID_SOCKET;
        } else {
            pmx_socket_set_nonblocking(w->s, true);
        }
    }
    return w;
}

void pmx_waker_destroy(pmx_waker *w) {
    if (w != NULL) {
        pmx_socket_close(w->s);
        pmx_net_shutdown();
        free(w);
    }
}

void pmx_waker_wake(pmx_waker *w) {
#if defined(_WIN32)
    InterlockedExchange(&w->set, 1);
#else
    __atomic_store_n(&w->set, 1, __ATOMIC_SEQ_CST);
#endif
    if (w->s != PMX_INVALID_SOCKET) {
        send((SOCKET_CAST)w->s, "w", 1, PMX_SEND_FLAGS);
    }
}

void pmx_waker_clear(pmx_waker *w) {
    char b[8];
#if defined(_WIN32)
    InterlockedExchange(&w->set, 0);
#else
    __atomic_store_n(&w->set, 0, __ATOMIC_SEQ_CST);
#endif
    if (w->s != PMX_INVALID_SOCKET) {
        while (recv((SOCKET_CAST)w->s, b, sizeof(b), 0) > 0) {
        }
    }
}

bool pmx_waker_is_set(const pmx_waker *w) {
#if defined(_WIN32)
    return w->set != 0; /* volatile: an aligned load is atomic */
#else
    return __atomic_load_n(&w->set, __ATOMIC_SEQ_CST) != 0;
#endif
}

pmx_deadline pmx_deadline_in(int ms, const pmx_waker *cancel) {
    pmx_deadline d;
    d.at_ms = pmx_now_ms() + (uint64_t)(ms > 0 ? ms : 0);
    d.cancel = cancel;
    return d;
}

int pmx_deadline_left(const pmx_deadline *d) {
    uint64_t now = pmx_now_ms();
    if (now >= d->at_ms) {
        return 0;
    }
    uint64_t left = d->at_ms - now;
    return left > 0x7FFFFFFF ? 0x7FFFFFFF : (int)left;
}

/* ------------------------------------------------------------------- poll */

#if defined(_WIN32)
static void mark_ready(pmx_pollfd *fds, size_t n, const fd_set *set, unsigned what) {
    /* After select() a set holds only its ready members. */
    for (u_int i = 0; i < set->fd_count; i++) {
        for (size_t j = 0; j < n; j++) {
            if (fds[j].want != 0 && (SOCKET)fds[j].s == set->fd_array[i]) {
                fds[j].ready |= what;
            }
        }
    }
}
#endif

static int poll_once(pmx_pollfd *fds, size_t n, int timeout_ms, pmx_socket wake,
                     bool *woken) {
    int ready = 0;
#if defined(_WIN32)
    fd_set rd, wr, ex;
    rd.fd_count = wr.fd_count = ex.fd_count = 0;
    for (size_t i = 0; i < n; i++) {
        fds[i].ready = 0;
        if (fds[i].s == PMX_INVALID_SOCKET) {
            fds[i].want = 0;
        }
        if (fds[i].want & PMX_WANT_READ) {
            rd.fd_array[rd.fd_count++] = (SOCKET)fds[i].s;
        }
        if (fds[i].want & PMX_WANT_WRITE) {
            wr.fd_array[wr.fd_count++] = (SOCKET)fds[i].s;
            ex.fd_array[ex.fd_count++] = (SOCKET)fds[i].s; /* a failed connect */
        }
    }
    if (wake != PMX_INVALID_SOCKET) {
        rd.fd_array[rd.fd_count++] = (SOCKET)wake;
    }
    if (rd.fd_count + wr.fd_count == 0) {
        Sleep((DWORD)timeout_ms); /* select() refuses three empty sets */
        return 0;
    }
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (select(0, &rd, &wr, &ex, timeout_ms < 0 ? NULL : &tv) == SOCKET_ERROR) {
        return -1;
    }
    *woken = wake != PMX_INVALID_SOCKET && FD_ISSET((SOCKET)wake, &rd);
    mark_ready(fds, n, &rd, PMX_WANT_READ);
    mark_ready(fds, n, &wr, PMX_WANT_WRITE);
    mark_ready(fds, n, &ex, PMX_WANT_WRITE);
#else
    struct pollfd p[PMX_POLL_MAX + 1];
    for (size_t i = 0; i < n; i++) {
        fds[i].ready = 0;
        p[i].fd = fds[i].want != 0 ? (int)fds[i].s : -1;
        p[i].events = (short)(((fds[i].want & PMX_WANT_READ) ? POLLIN : 0) |
                              ((fds[i].want & PMX_WANT_WRITE) ? POLLOUT : 0));
        p[i].revents = 0;
    }
    p[n].fd = (int)wake;
    p[n].events = POLLIN;
    p[n].revents = 0;
    if (poll(p, (nfds_t)(n + 1), timeout_ms) < 0) {
        return errno == EINTR ? 0 : -1;
    }
    *woken = p[n].revents != 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            fds[i].ready = fds[i].want; /* the next call on it says what is wrong */
        }
        fds[i].ready |= (p[i].revents & POLLIN) ? PMX_WANT_READ : 0u;
        fds[i].ready |= (p[i].revents & POLLOUT) ? PMX_WANT_WRITE : 0u;
    }
#endif
    for (size_t i = 0; i < n; i++) {
        ready += fds[i].ready != 0;
    }
    return ready;
}

int pmx_poll(pmx_pollfd *fds, size_t n, int timeout_ms, const pmx_waker *waker) {
    if (n > PMX_POLL_MAX) {
        return -1;
    }
    pmx_socket wake = waker != NULL ? waker->s : PMX_INVALID_SOCKET;
    uint64_t end = pmx_now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
    for (;;) {
        if (waker != NULL && pmx_waker_is_set(waker)) {
            timeout_ms = 0; /* still report what is ready */
        }
        int slice = timeout_ms;
        if (waker != NULL && (slice < 0 || slice > WAKER_TICK_MS)) {
            slice = WAKER_TICK_MS;
        }
        bool woken = false;
        int r = poll_once(fds, n, slice, wake, &woken);
        if (r != 0 || woken || slice == timeout_ms ||
            (waker != NULL && pmx_waker_is_set(waker))) {
            return r;
        }
        if (timeout_ms > 0) {
            uint64_t now = pmx_now_ms();
            if (now >= end) {
                return 0;
            }
            timeout_ms = (int)(end - now);
        }
    }
}

/* Wait until one socket is readable/writable, the deadline passes, or somebody
 * cancels. */
static pmx_status wait_ready_until(pmx_socket s, unsigned want, const pmx_deadline *dl) {
    pmx_pollfd p;
    p.s = s;
    p.want = want;
    p.ready = 0;
    int left = pmx_deadline_left(dl);
    if (dl->cancel != NULL && pmx_waker_is_set(dl->cancel)) {
        return PMX_ERR_STATE;
    }
    if (left == 0) {
        return PMX_ERR_TIMEOUT;
    }
    int n = pmx_poll(&p, 1, left, dl->cancel);
    if (n < 0) {
        return PMX_ERR_NET;
    }
    if (n > 0) {
        return PMX_OK;
    }
    return dl->cancel != NULL && pmx_waker_is_set(dl->cancel) ? PMX_ERR_STATE : PMX_ERR_TIMEOUT;
}

static pmx_status wait_ready(pmx_socket s, bool for_write, int timeout_ms) {
    pmx_deadline dl = pmx_deadline_in(timeout_ms, NULL);
    return wait_ready_until(s, for_write ? PMX_WANT_WRITE : PMX_WANT_READ, &dl);
}

pmx_io pmx_socket_try_recv(pmx_socket s, void *buf, size_t cap, size_t *got) {
    *got = 0;
    int n = (int)recv((SOCKET_CAST)s, (char *)buf, (int)cap, 0);
    if (n > 0) {
        *got = (size_t)n;
        return PMX_IO_OK;
    }
    if (n == 0) {
        return PMX_IO_EOF;
    }
    return pmx_last_err() == PMX_EWOULDBLOCK ? PMX_IO_AGAIN : PMX_IO_FAIL;
}

pmx_io pmx_socket_try_send(pmx_socket s, const void *buf, size_t len, size_t *sent) {
    *sent = 0;
    int n = (int)send((SOCKET_CAST)s, (const char *)buf, (int)len, PMX_SEND_FLAGS);
    if (n >= 0) {
        *sent = (size_t)n;
        return PMX_IO_OK;
    }
    return pmx_last_err() == PMX_EWOULDBLOCK ? PMX_IO_AGAIN : PMX_IO_FAIL;
}

/* ---------------------------------------------------------------- resolve */

typedef struct dial_addr {
    struct sockaddr_storage sa;
    pmx_socklen len;
} dial_addr;

typedef struct dial_list {
    dial_addr a[DIAL_MAX_ADDRS];
    size_t n;
} dial_list;

static void list_add(dial_list *l, const struct sockaddr *sa, size_t len) {
    if (l->n < DIAL_MAX_ADDRS && len <= sizeof(l->a[0].sa) &&
        (sa->sa_family == AF_INET || sa->sa_family == AF_INET6)) {
        memcpy(&l->a[l->n].sa, sa, len);
        l->a[l->n].len = (pmx_socklen)len;
        l->n++;
    }
}

/* Alternate the address families, keeping the system's order within each, so a
 * family that does not work costs one attempt instead of all of them. */
static void list_interleave(dial_list *l) {
    for (size_t i = 1; i < l->n; i++) {
        size_t j = i;
        while (j < l->n && l->a[j].sa.ss_family == l->a[i - 1].sa.ss_family) {
            j++;
        }
        if (j == l->n) {
            return;
        }
        dial_addr x = l->a[j];
        memmove(&l->a[i + 1], &l->a[i], (j - i) * sizeof(x));
        l->a[i] = x;
    }
}

static bool resolve_flags(const char *host, const char *port, int flags, dial_list *l) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = flags;
    if (getaddrinfo(host, port, &hints, &res) != 0) {
        return false;
    }
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        list_add(l, ai->ai_addr, (size_t)ai->ai_addrlen);
    }
    freeaddrinfo(res);
    return l->n > 0;
}

/* A lookup can take many seconds, so unlike getaddrinfo() it has to respect the
 * deadline and be cancellable. POSIX has no portable way; there it just blocks. */
static pmx_status resolve(const char *host, pmx_port port, const pmx_deadline *dl,
                          dial_list *l) {
    char bare[PMX_MAX_HOST], port_str[16];
    size_t n = strlen(host);
    l->n = 0;
    if (n >= 2 && host[0] == '[' && host[n - 1] == ']') {
        host++;
        n -= 2;
    }
    if (n == 0 || n >= sizeof(bare)) {
        return PMX_ERR_DNS;
    }
    memcpy(bare, host, n);
    bare[n] = '\0';
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    if (resolve_flags(bare, port_str, AI_NUMERICHOST, l)) {
        return PMX_OK;
    }
    /* While the kill switch is on, a proxy given by name is dialled at the
     * addresses the firewall opened for it, not at whatever DNS says now. */
    pmx_ip_text pinned[PMX_HOST_ADDRS];
    size_t pinned_count = 0;
    if (pmx_hostpin_get(bare, pinned, PMX_HOST_ADDRS, &pinned_count)) {
        for (size_t i = 0; i < pinned_count; i++) {
            resolve_flags(pinned[i], port_str, AI_NUMERICHOST, l);
        }
        list_interleave(l);
        return l->n > 0 ? PMX_OK : PMX_ERR_DNS;
    }
#if defined(_WIN32)
    wchar_t whost[PMX_MAX_HOST], wport[16];
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bare, -1, whost, PMX_MAX_HOST) == 0) {
        return PMX_ERR_DNS;
    }
    swprintf(wport, 16, L"%u", (unsigned)port);
    ADDRINFOEXW hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ov.hEvent == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    HANDLE query = NULL;
    pmx_status st = PMX_OK;
    int rc = GetAddrInfoExW(whost, wport, NS_ALL, NULL, &hints, &res, NULL, &ov, NULL, &query);
    if (rc == WSA_IO_PENDING) {
        while (WaitForSingleObject(ov.hEvent, 25) == WAIT_TIMEOUT) {
            if (dl->cancel != NULL && pmx_waker_is_set(dl->cancel)) {
                st = PMX_ERR_STATE;
            } else if (pmx_deadline_left(dl) == 0) {
                st = PMX_ERR_DNS; /* say which step used up the time */
            } else {
                continue;
            }
            /* `ov` and `res` belong to the query until its event fires. */
            GetAddrInfoExCancel(&query);
            WaitForSingleObject(ov.hEvent, INFINITE);
            break;
        }
        rc = GetAddrInfoExOverlappedResult(&ov);
    }
    CloseHandle(ov.hEvent);
    if (rc == NO_ERROR) {
        for (ADDRINFOEXW *ai = res; ai != NULL; ai = ai->ai_next) {
            list_add(l, ai->ai_addr, ai->ai_addrlen);
        }
    }
    if (res != NULL) {
        FreeAddrInfoExW(res);
    }
    if (st != PMX_OK) {
        return st;
    }
#else
    (void)dl;
    resolve_flags(bare, port_str, 0, l);
#endif
    list_interleave(l);
    return l->n > 0 ? PMX_OK : PMX_ERR_DNS;
}

pmx_status pmx_net_resolve_v4(const char *host, const pmx_deadline *dl, char *ip, size_t cap) {
    dial_list l;
    pmx_status st = resolve(host, 0, dl, &l);
    for (size_t i = 0; st == PMX_OK && i < l.n; i++) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&l.a[i].sa;
        if (a->sin_family == AF_INET && inet_ntop(AF_INET, &a->sin_addr, ip, cap) != NULL) {
            return PMX_OK;
        }
    }
    return st != PMX_OK ? st : PMX_ERR_DNS;
}

/* ------------------------------------------------------------------- dial */

static pmx_status connect_error(int err) {
    if (err == PMX_ECONNREFUSED) {
        return PMX_ERR_CONN_REFUSED;
    }
    return err == PMX_ETIMEDOUT ? PMX_ERR_TIMEOUT : PMX_ERR_NET;
}

/* Several addresses, several reasons: report the one that says most. */
static pmx_status worse(pmx_status a, pmx_status b) {
    if (a == PMX_ERR_CONN_REFUSED || b == PMX_ERR_CONN_REFUSED) {
        return PMX_ERR_CONN_REFUSED;
    }
    return a == PMX_ERR_TIMEOUT || b == PMX_ERR_TIMEOUT ? PMX_ERR_TIMEOUT : PMX_ERR_NET;
}

#if defined(_WIN32)
/* Windows repeats a refused SYN every 500 ms, as many times as it would repeat a
 * lost one, so by default a proxy that is down takes two seconds to say so, and
 * failover waits for this. One repeat is enough for a proxy whose backlog was full
 * for a moment. dial_list_connect() starts over if both went unanswered. */
static void refuse_fast(pmx_socket s) {
    TCP_INITIAL_RTO_PARAMETERS p;
    DWORD out = 0;
    p.Rtt = TCP_INITIAL_RTO_UNSPECIFIED_RTT;
    p.MaxSynRetransmissions = 1;
    WSAIoctl((SOCKET)s, SIO_TCP_INITIAL_RTO, &p, sizeof(p), NULL, 0, &out, NULL, NULL);
}
#endif

/* Begin a connection. Returns PMX_INVALID_SOCKET and sets *why when it already
 * failed; otherwise the socket becomes writable once it is decided. */
static pmx_socket dial_begin(const dial_addr *a, pmx_port local_port, pmx_status *why) {
    pmx_socket s = open_socket(a->sa.ss_family, SOCK_STREAM, IPPROTO_TCP);
    *why = PMX_ERR_NET;
    if (s == PMX_INVALID_SOCKET) {
        return s;
    }
    if (local_port != 0) {
        struct sockaddr_storage la;
        memset(&la, 0, sizeof(la));
        la.ss_family = a->sa.ss_family;
        if (la.ss_family == AF_INET6) {
            ((struct sockaddr_in6 *)&la)->sin6_port = htons(local_port);
        } else {
            ((struct sockaddr_in *)&la)->sin_port = htons(local_port);
        }
        if (bind((SOCKET_CAST)s, (struct sockaddr *)&la, a->len) != 0) {
            pmx_closesocket((SOCKET_CAST)s);
            return PMX_INVALID_SOCKET;
        }
    }
#if defined(_WIN32)
    refuse_fast(s);
#endif
    pmx_socket_set_nonblocking(s, true);
    if (connect((SOCKET_CAST)s, (const struct sockaddr *)&a->sa, a->len) != 0) {
        int err = pmx_last_err();
        if (err != PMX_EINPROGRESS && err != PMX_EWOULDBLOCK) {
            *why = connect_error(err);
            pmx_closesocket((SOCKET_CAST)s);
            return PMX_INVALID_SOCKET;
        }
    }
    return s;
}

static pmx_status dial_list_connect(const dial_list *l, pmx_port local_port,
                                    const pmx_deadline *dl, pmx_socket *out) {
    pmx_pollfd live[DIAL_MAX_ADDRS];
    size_t which[DIAL_MAX_ADDRS];   /* address of each live attempt */
    size_t todo[DIAL_MAX_ADDRS * 4]; /* addresses to try, in order   */
    size_t n = 0, next = 0, last_todo = l->n;
    uint64_t started = 0;
    pmx_status last = PMX_ERR_NET, result = PMX_ERR_NET;
    pmx_socket won = PMX_INVALID_SOCKET;
    for (size_t i = 0; i < l->n; i++) {
        todo[i] = i;
    }

    while (won == PMX_INVALID_SOCKET) {
        if (dl->cancel != NULL && pmx_waker_is_set(dl->cancel)) {
            result = PMX_ERR_STATE;
            break;
        }
        int left = pmx_deadline_left(dl);
        if (left == 0) {
            result = PMX_ERR_TIMEOUT;
            break;
        }
        uint64_t now = pmx_now_ms();
        /* A fixed local port can only be used by one attempt at a time. */
        bool due = n == 0 || (local_port == 0 && now - started >= DIAL_STAGGER_MS);
        if (next < last_todo && due) {
            pmx_status why = PMX_ERR_NET;
            pmx_socket s = dial_begin(&l->a[todo[next]], local_port, &why);
            which[n] = todo[next++];
            if (s == PMX_INVALID_SOCKET) {
                last = worse(last, why);
                continue;
            }
            live[n].s = s;
            live[n].want = PMX_WANT_WRITE;
            n++;
            started = now;
        }
        if (n == 0) {
            result = last;
            break;
        }
        if (next < last_todo && local_port == 0) {
            int stagger = DIAL_STAGGER_MS - (int)(now - started);
            left = stagger < left ? stagger : left;
        }
        if (pmx_poll(live, n, left > 0 ? left : 0, dl->cancel) < 0) {
            break;
        }
        for (size_t i = 0; i < n; i++) {
            if (live[i].ready == 0) {
                continue;
            }
            int err = 0;
            pmx_socklen len = (pmx_socklen)sizeof(err);
            if (getsockopt((SOCKET_CAST)live[i].s, SOL_SOCKET, SO_ERROR, (char *)&err, &len) ==
                    0 &&
                err == 0) {
                won = live[i].s;
                live[i].s = PMX_INVALID_SOCKET;
                break;
            }
            pmx_status why = connect_error(err);
            last = worse(last, why);
            pmx_closesocket((SOCKET_CAST)live[i].s);
            if (why == PMX_ERR_TIMEOUT && last_todo < PMX_ARRAY_LEN(todo)) {
                todo[last_todo++] = which[i]; /* unanswered is not refused */
            }
            n--;
            which[i] = which[n];
            live[i--] = live[n];
            started = 0; /* do not sit out the stagger after a failure */
        }
    }
    for (size_t i = 0; i < n; i++) {
        pmx_socket_reset(live[i].s);
    }
    if (won == PMX_INVALID_SOCKET) {
        return result;
    }
    pmx_socket_tune(won);
    *out = won;
    return PMX_OK;
}

pmx_status pmx_tcp_dial(const char *host, pmx_port port, const pmx_deadline *dl,
                        pmx_socket *out) {
    if (host == NULL || dl == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    *out = PMX_INVALID_SOCKET;
    dial_list l;
    pmx_status st = resolve(host, port, dl, &l);
    return st == PMX_OK ? dial_list_connect(&l, 0, dl, out) : st;
}

pmx_status pmx_tcp_connect(const char *host, pmx_port port, int timeout_ms,
                           pmx_socket *out) {
    return pmx_tcp_connect_from(host, port, 0, timeout_ms, out);
}

pmx_status pmx_tcp_connect_from(const char *host, pmx_port port,
                                pmx_port local_port, int timeout_ms,
                                pmx_socket *out) {
    if (host == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    *out = PMX_INVALID_SOCKET;
    /* One budget for the lookup and every address, as the header promises. */
    pmx_deadline dl = pmx_deadline_in(timeout_ms, NULL);
    dial_list l;
    pmx_status st = resolve(host, port, &dl, &l);
    if (st == PMX_OK) {
        st = dial_list_connect(&l, local_port, &dl, out);
    }
    if (st == PMX_OK) {
        pmx_socket_set_nonblocking(*out, false);
    }
    return st;
}

pmx_status pmx_send_all(pmx_socket s, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t sent = 0;
    while (sent < len) {
        int n = (int)send((SOCKET_CAST)s, p + sent, (int)(len - sent), PMX_SEND_FLAGS);
        if (n == PMX_SOCK_ERR || n <= 0) {
            return PMX_ERR_NET;
        }
        sent += (size_t)n;
    }
    return PMX_OK;
}

pmx_status pmx_recv_exact(pmx_socket s, void *buf, size_t len, int timeout_ms) {
    char *p = (char *)buf;
    size_t got = 0;
    /* `timeout_ms` bounds the WHOLE read, not each recv(). Re-arming it per
     * iteration made the total scale with the number of bytes: a peer that
     * dribbles one byte just under the limit could stretch a nominal 5 s read
     * into tens of minutes, pinning the single checker worker — and because the
     * lockdown state machine only advances on a COMPLETED health probe, a
     * hostile proxy could stall the kill switch instead of tripping it. */
    uint64_t start = pmx_now_ms();
    while (got < len) {
        int remaining = timeout_ms;
        if (timeout_ms > 0) {
            uint64_t elapsed = pmx_now_ms() - start;
            if (elapsed >= (uint64_t)timeout_ms) {
                return PMX_ERR_TIMEOUT;
            }
            remaining = (int)((uint64_t)timeout_ms - elapsed);
        }
        pmx_status w = wait_ready(s, false, remaining);
        if (w != PMX_OK) {
            return w;
        }
        int n = (int)recv((SOCKET_CAST)s, p + got, (int)(len - got), 0);
        if (n == 0) {
            return PMX_ERR_NET; /* peer closed */
        }
        if (n == PMX_SOCK_ERR || n < 0) {
            return PMX_ERR_NET;
        }
        got += (size_t)n;
    }
    return PMX_OK;
}

pmx_status pmx_recv_some(pmx_socket s, void *buf, size_t cap, size_t *received,
                         int timeout_ms) {
    if (received != NULL) {
        *received = 0;
    }
    pmx_status w = wait_ready(s, false, timeout_ms);
    if (w != PMX_OK) {
        return w;
    }
    int n = (int)recv((SOCKET_CAST)s, (char *)buf, (int)cap, 0);
    if (n == 0) {
        return PMX_ERR_NET;
    }
    if (n == PMX_SOCK_ERR || n < 0) {
        return PMX_ERR_NET;
    }
    if (received != NULL) {
        *received = (size_t)n;
    }
    return PMX_OK;
}

static pmx_port port_of(const struct sockaddr_storage *a) {
    return a->ss_family == AF_INET6 ? (pmx_port)ntohs(((const struct sockaddr_in6 *)a)->sin6_port)
                                    : (pmx_port)ntohs(((const struct sockaddr_in *)a)->sin_port);
}

pmx_status pmx_tcp_listen(const char *bind_host, pmx_port port, pmx_socket *out,
                          pmx_port *actual_port) {
    if (out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    *out = PMX_INVALID_SOCKET;
    const char *host = (bind_host != NULL && bind_host[0] != '\0') ? bind_host
                                                                   : "127.0.0.1";
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    dial_list l;
    l.n = 0;
    if (!resolve_flags(host, port_str, AI_PASSIVE | AI_NUMERICHOST, &l)) {
        return PMX_ERR_DNS;
    }

    pmx_socket s = open_socket(l.a[0].sa.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == PMX_INVALID_SOCKET) {
        return PMX_ERR_NET;
    }
    int on = 1;
    if (l.a[0].sa.ss_family == AF_INET6) {
        setsockopt((SOCKET_CAST)s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&on, sizeof(on));
    }
#if defined(_WIN32)
    /* Without this another process may bind the same port with SO_REUSEADDR and
     * receive connections meant for us. */
    setsockopt((SOCKET)s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&on, sizeof(on));
#endif
    /* A full backlog refuses connections on Windows, and a browser opens dozens
     * at a time. */
    if (bind((SOCKET_CAST)s, (struct sockaddr *)&l.a[0].sa, l.a[0].len) != 0 ||
        listen((SOCKET_CAST)s, SOMAXCONN) != 0) {
        pmx_closesocket((SOCKET_CAST)s);
        return PMX_ERR_NET;
    }
    if (actual_port != NULL) {
        struct sockaddr_storage a;
        pmx_socklen al = (pmx_socklen)sizeof(a);
        memset(&a, 0, sizeof(a));
        *actual_port = getsockname((SOCKET_CAST)s, (struct sockaddr *)&a, &al) == 0
                           ? port_of(&a)
                           : port;
    }
    *out = s;
    return PMX_OK;
}

pmx_status pmx_tcp_accept(pmx_socket listener, pmx_socket *out,
                          pmx_port *peer_port) {
    if (out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    struct sockaddr_storage a;
    pmx_socklen al = (pmx_socklen)sizeof(a);
    memset(&a, 0, sizeof(a));
    pmx_socket c =
        (pmx_socket)accept((SOCKET_CAST)listener, (struct sockaddr *)&a, &al);
    if (c == PMX_INVALID_SOCKET) {
        return PMX_ERR_NET;
    }
    keep_private(c);
    if (peer_port != NULL) {
        *peer_port = port_of(&a);
    }
    *out = c;
    return PMX_OK;
}

int pmx_wait_two(pmx_socket a, pmx_socket b, int timeout_ms) {
    pmx_pollfd p[2];
    p[0].s = a;
    p[1].s = b;
    p[0].want = p[1].want = PMX_WANT_READ;
    int n = pmx_poll(p, 2, timeout_ms, NULL);
    if (n <= 0) {
        return n;
    }
    return (p[0].ready ? 1 : 0) | (p[1].ready ? 2 : 0);
}

void pmx_socket_close(pmx_socket s) {
    if (s != PMX_INVALID_SOCKET) {
#if !defined(_WIN32)
        /* Unlike Winsock, POSIX close() leaves another thread parked in accept()
         * or recv() on this socket. */
        shutdown((SOCKET_CAST)s, SHUT_RDWR);
#endif
        pmx_closesocket((SOCKET_CAST)s);
    }
}

/* ---------------------------------------------------------------- clocks */
uint64_t pmx_now_ms(void) {
#if defined(_WIN32)
    LARGE_INTEGER freq, c;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&c);
    return (uint64_t)((c.QuadPart * 1000) / freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
#endif
}

void pmx_sleep_ms(int ms) {
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

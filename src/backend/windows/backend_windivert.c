/*
 * backend_windivert.c — Windows per-application traffic backend.
 *
 * STATUS: real per-app OBSERVATION is implemented; enforcement is not yet.
 *
 * What this does today (with the WinDivert SDK present):
 *   Opens a WinDivert handle at WINDIVERT_LAYER_SOCKET filtering outbound
 *   TCP/UDP. Every SOCKET_CONNECT event carries the owning ProcessId plus the
 *   local/remote endpoints, so we can build a fully attributed pmx_flow without
 *   any TCP-table correlation. The PID is resolved to an image name/path via
 *   pmx_procinfo. Flows are handed to the engine, which resolves them against
 *   the active profile's rules — so the Connections view shows REAL apps and
 *   REAL destinations, with the verdict each rule would produce.
 *
 *   It runs in SNIFF mode: it observes and cannot alter traffic. Nothing is
 *   proxied or blocked yet, so caps.real stays false and the UI keeps saying so.
 *
 * What enforcement still needs (the honest next step):
 *   1. A *synchronous* decision path. Today the engine resolves flows on its
 *      pump thread (which keeps the profile lock-free). To allow/deny a connect
 *      inline, the backend needs to ask for a verdict from its own thread —
 *      i.e. add a `decide` callback to pmx_backend that the engine services
 *      from a mutex-guarded snapshot of the rules.
 *   2. BLOCK: drop the SOCKET_CONNECT event (open without WINDIVERT_FLAG_SNIFF
 *      and simply do not WinDivertSend the address back).
 *   3. PROXY: a second handle at WINDIVERT_LAYER_NETWORK that NATs the
 *      connection to a local relay (rewrite dst -> 127.0.0.1:relay_port, keep a
 *      map keyed by source port, recompute checksums with
 *      WinDivertHelperCalcChecksums, and rewrite the return path). The relay
 *      then performs pmx_proxy_handshake() to the chosen proxy/chain and
 *      splices bytes.
 *
 * Requires Administrator (the driver). Gated behind PMX_HAVE_WINDIVERT, which
 * CMake defines automatically when it finds the SDK under third_party/windivert
 * (see docs/SETUP-WINDIVERT.md). Without it, the factory returns NULL and the
 * engine falls back to the stub backend.
 */
#include "proximight/pmx_backend.h"
#include "proximight/pmx_log.h"

#include <stddef.h>

#ifdef PMX_HAVE_WINDIVERT

#include "proximight/pmx_procinfo.h"
#include "proximight/pmx_thread.h"
#include "proximight/pmx_net.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "windivert.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

typedef struct wd_impl {
    HANDLE handle;
    pmx_flow_cb cb;
    void *cb_user;
    pmx_mutex *mutex;
    pmx_thread *pump;
    bool running;
    uint64_t counter;
} wd_impl;

static bool wd_running(wd_impl *im) {
    pmx_mutex_lock(im->mutex);
    bool r = im->running;
    pmx_mutex_unlock(im->mutex);
    return r;
}

static void wd_pump(void *arg) {
    pmx_backend *self = (pmx_backend *)arg;
    wd_impl *im = (wd_impl *)self->impl;

    while (wd_running(im)) {
        WINDIVERT_ADDRESS addr;
        UINT recv_len = 0;
        memset(&addr, 0, sizeof(addr));

        if (!WinDivertRecv(im->handle, NULL, 0, &recv_len, &addr)) {
            DWORD e = GetLastError();
            if (e == ERROR_NO_DATA) {
                break; /* handle shut down */
            }
            if (!wd_running(im)) {
                break;
            }
            pmx_sleep_ms(5);
            continue;
        }

        if (addr.Event != WINDIVERT_EVENT_SOCKET_CONNECT) {
            continue;
        }
        UINT8 proto = addr.Socket.Protocol;
        if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
            continue;
        }

        pmx_flow f;
        memset(&f, 0, sizeof(f));

        pmx_mutex_lock(im->mutex);
        f.flow_id = ++im->counter;
        pmx_flow_cb cb = im->cb;
        void *user = im->cb_user;
        pmx_mutex_unlock(im->mutex);

        f.pid = (uint32_t)addr.Socket.ProcessId;
        pmx_proc_info pi;
        if (pmx_procinfo_for_pid(f.pid, &pi) == PMX_OK && pi.name[0] != '\0') {
            pmx_strlcpy(f.app_name, pi.name, sizeof(f.app_name));
            pmx_strlcpy(f.app_path, pi.path, sizeof(f.app_path));
        } else {
            snprintf(f.app_name, sizeof(f.app_name), "pid %u", (unsigned)f.pid);
        }

        char host[128];
        host[0] = '\0';
        if (addr.IPv6) {
            WinDivertHelperFormatIPv6Address(addr.Socket.RemoteAddr, host,
                                             (UINT)sizeof(host));
        } else {
            WinDivertHelperFormatIPv4Address(addr.Socket.RemoteAddr[0], host,
                                             (UINT)sizeof(host));
        }
        pmx_strlcpy(f.dst_host, host, sizeof(f.dst_host));
        f.dst_port = (pmx_port)addr.Socket.RemotePort;
        f.udp = (proto == IPPROTO_UDP);
        f.created_ms = pmx_now_ms();

        if (cb != NULL) {
            cb(user, &f);
        }
    }
}

static pmx_status wd_start(pmx_backend *self, const pmx_backend_config *cfg) {
    (void)cfg;
    wd_impl *im = (wd_impl *)self->impl;
    if (wd_running(im)) {
        return PMX_OK;
    }

    /* SNIFF + RECV_ONLY: observe connects, never alter or inject. */
    HANDLE h = WinDivertOpen("outbound and (tcp or udp)", WINDIVERT_LAYER_SOCKET, 0,
                             WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_ACCESS_DENIED) {
            PMX_LOGE("[backend:windivert] access denied — ProxiMight must run as "
                     "Administrator to load the WinDivert driver.");
            return PMX_ERR_PERMISSION;
        }
        PMX_LOGE("[backend:windivert] WinDivertOpen failed (error %lu). Is "
                 "WinDivert.dll/.sys next to the executable?",
                 (unsigned long)e);
        return PMX_ERR_BACKEND;
    }

    pmx_mutex_lock(im->mutex);
    im->handle = h;
    im->running = true;
    pmx_mutex_unlock(im->mutex);

    if (pmx_thread_start(wd_pump, self, &im->pump) != PMX_OK) {
        pmx_mutex_lock(im->mutex);
        im->running = false;
        pmx_mutex_unlock(im->mutex);
        WinDivertClose(h);
        im->handle = NULL;
        return PMX_ERR_BACKEND;
    }

    PMX_LOGI("[backend:windivert] observing real per-app connections "
             "(sniff mode — traffic is NOT redirected or blocked yet)");
    return PMX_OK;
}

static pmx_status wd_stop(pmx_backend *self) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    bool was = im->running;
    im->running = false;
    HANDLE h = im->handle;
    pmx_thread *t = im->pump;
    im->pump = NULL;
    pmx_mutex_unlock(im->mutex);

    if (h != NULL) {
        /* Unblock a pending WinDivertRecv so the pump thread can exit. */
        WinDivertShutdown(h, WINDIVERT_SHUTDOWN_BOTH);
    }
    if (t != NULL) {
        pmx_thread_join(t);
    }
    if (h != NULL) {
        WinDivertClose(h);
        pmx_mutex_lock(im->mutex);
        im->handle = NULL;
        pmx_mutex_unlock(im->mutex);
    }
    if (was) {
        PMX_LOGI("[backend:windivert] stopped");
    }
    return PMX_OK;
}

static bool wd_is_active(pmx_backend *self) {
    return wd_running((wd_impl *)self->impl);
}

static void wd_set_flow_cb(pmx_backend *self, pmx_flow_cb cb, void *user) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    im->cb = cb;
    im->cb_user = user;
    pmx_mutex_unlock(im->mutex);
}

static pmx_status wd_apply_decision(pmx_backend *self, const pmx_flow *flow,
                                    const pmx_decision *d) {
    (void)self;
    /* Sniff mode cannot enforce. Record what we *would* have done so the
     * behaviour is auditable before enforcement lands. */
    PMX_LOGD("[backend:windivert] (observe-only) %s -> %s:%u would be %s via %s [%s]",
             flow->app_name, flow->dst_host, (unsigned)flow->dst_port,
             pmx_verdict_str(d->verdict), d->via_label, d->rule_name);
    return PMX_OK;
}

static void wd_destroy(pmx_backend *self) {
    if (self == NULL) {
        return;
    }
    wd_stop(self);
    wd_impl *im = (wd_impl *)self->impl;
    if (im != NULL) {
        pmx_mutex_destroy(im->mutex);
        free(im);
    }
    free(self);
}

pmx_backend *pmx_backend_windivert_create(void) {
    pmx_backend *b = (pmx_backend *)calloc(1, sizeof(*b));
    wd_impl *im = (wd_impl *)calloc(1, sizeof(*im));
    if (b == NULL || im == NULL) {
        free(b);
        free(im);
        return NULL;
    }
    im->mutex = pmx_mutex_create();
    if (im->mutex == NULL) {
        free(b);
        free(im);
        return NULL;
    }
    b->name = "windivert-monitor";
    b->impl = im;
    b->caps.per_app = true;   /* real PID attribution from the driver */
    b->caps.can_block = false; /* sniff mode                          */
    b->caps.killswitch = false;
    b->caps.real = false;      /* observes real traffic, does not redirect it */
    b->start = wd_start;
    b->stop = wd_stop;
    b->is_active = wd_is_active;
    b->set_flow_cb = wd_set_flow_cb;
    b->apply_decision = wd_apply_decision;
    b->destroy = wd_destroy;
    return b;
}

#else /* !PMX_HAVE_WINDIVERT */

pmx_backend *pmx_backend_windivert_create(void) {
    PMX_LOGI("[backend:windivert] not built. Install the WinDivert SDK under "
             "third_party/windivert and re-run CMake to enable real per-app "
             "connection monitoring (see docs/SETUP-WINDIVERT.md).");
    return NULL;
}

#endif

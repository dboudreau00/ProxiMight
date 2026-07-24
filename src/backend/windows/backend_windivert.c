/*
 * backend_windivert.c — Windows per-application traffic backend.
 *
 * STATUS: real per-app observation AND real blocking. Proxy redirection is the
 * one remaining piece (see "What's still missing" below).
 *
 * How it works
 * ------------
 * We open a WinDivert handle at WINDIVERT_LAYER_SOCKET filtering outbound
 * TCP/UDP. Every SOCKET_CONNECT event carries the owning ProcessId plus both
 * endpoints, so a fully attributed pmx_flow can be built without any TCP-table
 * correlation (pmx_procinfo resolves the PID to an image name/path).
 *
 * The handle is NOT opened in sniff mode, which means we decide the fate of
 * each connect inline:
 *   - allow  -> WinDivertSend() the address back, and the connect proceeds
 *   - block  -> simply don't send it, and the connect fails
 *
 * Because that decision has to happen on this thread, right now, we use the
 * engine's `decide` callback, which answers from a lock-protected snapshot of
 * the profile (see pmx_engine_decide). The flow is *also* reported through the
 * flow callback so the Connections view logs it; the engine re-resolves it
 * there for display, which is redundant but keeps the UI path unchanged.
 *
 * Verdict handling:
 *   DIRECT -> allow
 *   BLOCK  -> drop (the application sees the connection fail)
 *   PROXY  -> we cannot redirect yet. Rather than silently leak the connection
 *             out unproxied, the default is to fail closed and block it
 *             (cfg.block_when_cannot_proxy, which the engine derives from the
 *             lockdown mode). Set lockdown to "fail open" to allow direct
 *             instead — leaky, but explicit.
 *
 * What's still missing (Phase 1c)
 * -------------------------------
 * Actual proxying needs a second handle at WINDIVERT_LAYER_NETWORK that NATs
 * matched connections into the local relay:
 *   1. pmx_relay is already implemented and tested (tests/test_relay.c): give
 *      it the source port, real destination and chosen proxy via
 *      pmx_relay_register(), and it performs the proxy handshake and splices.
 *   2. The missing glue is the packet rewrite: on the outbound SYN, replace the
 *      destination with 127.0.0.1:<relay port>, remember the mapping keyed by
 *      source port, recompute checksums with WinDivertHelperCalcChecksums(),
 *      and rewrite the reverse path so replies appear to come from the original
 *      destination.
 * That rewrite is the part that cannot be verified without the driver and a
 * live machine, so it is deliberately not written blind.
 *
 * Requires Administrator. Gated behind PMX_HAVE_WINDIVERT, which CMake defines
 * when it finds the SDK (see docs/SETUP-WINDIVERT.md). Without it the factory
 * returns NULL and the engine falls back to the stub backend.
 *
 * NOTE: a non-sniff handle gates real connections system-wide. If this process
 * stops servicing the queue, matching connects stall until the handle closes.
 * Keep the pump loop free of blocking work.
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
    pmx_decide_fn decide;
    void *decide_user;
    pmx_mutex *mutex;
    pmx_thread *pump;
    bool running;
    bool block_when_cannot_proxy;
    uint64_t counter;
    uint64_t n_allowed, n_blocked;
} wd_impl;

static bool wd_running(wd_impl *im) {
    pmx_mutex_lock(im->mutex);
    bool r = im->running;
    pmx_mutex_unlock(im->mutex);
    return r;
}

/* Let the intercepted operation proceed. */
static void wd_allow(HANDLE h, const WINDIVERT_ADDRESS *addr) {
    UINT sent = 0;
    WinDivertSend(h, NULL, 0, &sent, addr);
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

        /* Anything that isn't an outbound connect just passes through. */
        UINT8 proto = addr.Socket.Protocol;
        if (addr.Event != WINDIVERT_EVENT_SOCKET_CONNECT ||
            (proto != IPPROTO_TCP && proto != IPPROTO_UDP)) {
            wd_allow(im->handle, &addr);
            continue;
        }

        pmx_flow f;
        memset(&f, 0, sizeof(f));

        pmx_mutex_lock(im->mutex);
        f.flow_id = ++im->counter;
        pmx_flow_cb cb = im->cb;
        void *cb_user = im->cb_user;
        pmx_decide_fn decide = im->decide;
        void *decide_user = im->decide_user;
        bool fail_closed = im->block_when_cannot_proxy;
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

        /* Report for the connections log. */
        if (cb != NULL) {
            cb(cb_user, &f);
        }

        /* Decide inline. Without a decider we must not silently gate traffic. */
        pmx_decision d;
        memset(&d, 0, sizeof(d));
        d.verdict = PMX_VERDICT_DIRECT;
        if (decide != NULL) {
            decide(decide_user, &f, &d);
        }

        bool allow = true;
        switch (d.verdict) {
        case PMX_VERDICT_DIRECT:
            allow = true;
            break;
        case PMX_VERDICT_BLOCK:
            allow = false;
            PMX_LOGI("[backend:windivert] BLOCKED %s -> %s:%u [%s]", f.app_name,
                     f.dst_host, (unsigned)f.dst_port, d.rule_name);
            break;
        case PMX_VERDICT_PROXY:
            allow = !fail_closed;
            PMX_LOGW("[backend:windivert] %s -> %s:%u should go via '%s' [%s], "
                     "but redirection isn't implemented yet — %s",
                     f.app_name, f.dst_host, (unsigned)f.dst_port, d.via_label,
                     d.rule_name,
                     allow ? "ALLOWING DIRECT (leaky; lockdown is fail-open)"
                           : "BLOCKING (fail closed)");
            break;
        default:
            allow = true;
            break;
        }

        if (allow) {
            wd_allow(im->handle, &addr);
            pmx_mutex_lock(im->mutex);
            im->n_allowed++;
            pmx_mutex_unlock(im->mutex);
        } else {
            /* Not sending the address back is what blocks the connect. */
            pmx_mutex_lock(im->mutex);
            im->n_blocked++;
            pmx_mutex_unlock(im->mutex);
        }
    }
}

static pmx_status wd_start(pmx_backend *self, const pmx_backend_config *cfg) {
    wd_impl *im = (wd_impl *)self->impl;
    if (wd_running(im)) {
        return PMX_OK;
    }

    pmx_mutex_lock(im->mutex);
    im->block_when_cannot_proxy = (cfg == NULL) ? true
                                                : cfg->block_when_cannot_proxy;
    pmx_decide_fn have_decide = im->decide;
    pmx_mutex_unlock(im->mutex);

    if (have_decide == NULL) {
        /* Refuse to gate real traffic with no way to decide its fate. */
        PMX_LOGE("[backend:windivert] no decision callback bound; refusing to "
                 "intercept traffic.");
        return PMX_ERR_STATE;
    }

    /* No SNIFF flag: we must be able to drop a connect to enforce BLOCK. */
    HANDLE h = WinDivertOpen("outbound and (tcp or udp)", WINDIVERT_LAYER_SOCKET,
                             0, 0);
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

    PMX_LOGW("[backend:windivert] ENFORCING: real connections are now gated by "
             "your rules. Direct/Block are enforced; Proxy rules %s until "
             "redirection lands.",
             im->block_when_cannot_proxy ? "FAIL CLOSED (blocked)"
                                         : "are allowed out DIRECT (leaky)");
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
    uint64_t allowed = im->n_allowed, blocked = im->n_blocked;
    pmx_mutex_unlock(im->mutex);

    if (h != NULL) {
        /* Shutdown releases anything queued so traffic isn't left gated. */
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
        PMX_LOGI("[backend:windivert] stopped (%llu allowed, %llu blocked)",
                 (unsigned long long)allowed, (unsigned long long)blocked);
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

static void wd_set_decide_cb(pmx_backend *self, pmx_decide_fn fn, void *user) {
    wd_impl *im = (wd_impl *)self->impl;
    pmx_mutex_lock(im->mutex);
    im->decide = fn;
    im->decide_user = user;
    pmx_mutex_unlock(im->mutex);
}

static pmx_status wd_apply_decision(pmx_backend *self, const pmx_flow *flow,
                                    const pmx_decision *d) {
    (void)self;
    /* Enforcement already happened inline in the pump; this is just the
     * engine's after-the-fact notification. */
    PMX_LOGD("[backend:windivert] #%llu %s -> %s:%u => %s via %s [%s]",
             (unsigned long long)flow->flow_id, flow->app_name, flow->dst_host,
             (unsigned)flow->dst_port, pmx_verdict_str(d->verdict), d->via_label,
             d->rule_name);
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
    im->block_when_cannot_proxy = true;
    b->name = "windivert";
    b->impl = im;
    b->caps.per_app = true;    /* exact PID attribution from the driver */
    b->caps.can_block = true;  /* non-sniff handle: we can drop connects */
    b->caps.killswitch = false;
    b->caps.real = false;      /* still cannot redirect a flow to a proxy */
    b->start = wd_start;
    b->stop = wd_stop;
    b->is_active = wd_is_active;
    b->set_flow_cb = wd_set_flow_cb;
    b->set_decide_cb = wd_set_decide_cb;
    b->apply_decision = wd_apply_decision;
    b->destroy = wd_destroy;
    return b;
}

#else /* !PMX_HAVE_WINDIVERT */

pmx_backend *pmx_backend_windivert_create(void) {
    PMX_LOGI("[backend:windivert] not built. Install the WinDivert SDK under "
             "third_party/windivert and re-run CMake to enable real per-app "
             "monitoring and blocking (see docs/SETUP-WINDIVERT.md).");
    return NULL;
}

#endif

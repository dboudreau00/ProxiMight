/*
 * backend_windivert.c — Windows per-application redirection (SCAFFOLD).
 *
 * Planned pragmatic design (no kernel driver of our own, no EV cert):
 *
 *   1. Load WinDivert (github.com/basil00/WinDivert) — a signed, redistributable
 *      capture/redirect driver. Open a handle at the NETWORK layer filtering
 *      "outbound and tcp and !loopback".
 *   2. For each new outbound SYN, look up the owning PID by correlating the
 *      4-tuple against the system TCP table:
 *          GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)  (iphlpapi)
 *      then resolve PID -> image name via QueryFullProcessImageNameW.
 *   3. Build a pmx_flow and hand it to the flow callback; the engine resolves a
 *      pmx_decision from the active profile's rules.
 *   4. Enforce:
 *        - DIRECT : re-inject the packet unmodified.
 *        - PROXY  : NAT the connection to a local relay socket that performs the
 *                   SOCKS5/HTTP CONNECT handshake to the chosen proxy, then
 *                   splices bytes (a small user-space tun2socks-style relay).
 *        - BLOCK  : drop the packet (and send RST) so the app fails fast.
 *
 * An alternative backend uses a Wintun adapter + a user-space TCP/IP stack
 * (lwIP / gVisor netstack) for full transparent proxying; that is a larger
 * lift and tracked separately in docs/ROADMAP.md.
 *
 * Everything above is gated behind PMX_HAVE_WINDIVERT so this file always
 * compiles. Until the SDK is dropped in third_party/windivert and the define is
 * set, the factory returns NULL and the engine falls back to the stub backend.
 */
#include "proximight/pmx_backend.h"
#include "proximight/pmx_log.h"

#include <stddef.h>

#ifdef PMX_HAVE_WINDIVERT

/* Real implementation lands here. Sketch of the shape:
 *
 *   typedef struct wd_impl { HANDLE divert; pmx_flow_cb cb; void *user;
 *                            pmx_thread *pump; volatile bool running; ... };
 *   static pmx_status wd_start(...)  { open WinDivert; spawn pump thread; }
 *   static void       wd_pump(...)   { WinDivertRecv loop -> PID lookup ->
 *                                      cb() -> relay/redirect/drop; }
 *   ... vtable ...
 */

pmx_backend *pmx_backend_windivert_create(void) {
    /* TODO: construct and return the real backend. */
    PMX_LOGW("[backend:windivert] PMX_HAVE_WINDIVERT set but implementation is "
             "still a scaffold; falling back to stub.");
    return NULL;
}

#else /* !PMX_HAVE_WINDIVERT */

pmx_backend *pmx_backend_windivert_create(void) {
    PMX_LOGI("[backend:windivert] not built. Drop the WinDivert SDK in "
             "third_party/windivert and define PMX_HAVE_WINDIVERT to enable real "
             "per-app redirection. Using the stub backend for now.");
    return NULL;
}

#endif

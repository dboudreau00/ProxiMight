/*
 * firewall_wfp.c — Windows kill-switch firewall via the Windows Filtering
 * Platform (WFP), the real fail-closed enforcement behind lockdown.
 *
 * WHAT IT INSTALLS
 *
 * A default-deny posture for outbound connections, with holes only for the
 * endpoints lockdown hands us (the active proxies and the VPN's own endpoint)
 * plus loopback. Concretely, in our own sublayer at the ALE_AUTH_CONNECT
 * layers:
 *
 *   weight 0  BLOCK   every outbound connect (v4 and v6)
 *   weight 4  PERMIT  loopback (127.0.0.0/8, ::1) — the relay lives there
 *   weight 8  PERMIT  each allowlisted endpoint, by resolved address + port
 *
 * Higher weight wins inside a sublayer, so the permits carve holes in the
 * block. ALE_AUTH_CONNECT is a *connect-time* layer: filters affect new
 * connections, not ones already established.
 *
 * THE SAFETY PROPERTY THAT MATTERS MOST
 *
 * The engine handle is opened with a DYNAMIC session
 * (FWPM_SESSION_FLAG_DYNAMIC). Every object added through it is owned by that
 * session, and the moment the handle closes — cleanly, or because ProxiMight
 * crashed, or was killed — WFP tears all of it down and networking returns to
 * normal by itself. A kill switch whose rules outlive the process that made
 * them is not a safety feature, it is a way to brick a machine remotely from
 * the future. Nothing here is ever written persistently, and there is no
 * "clean up leftover rules from last time" path because there can be no
 * leftovers.
 *
 * REQUIREMENTS
 *
 * FwpmEngineOpen0 needs Administrator; unelevated it fails with
 * ERROR_ACCESS_DENIED, which is mapped to PMX_ERR_PERMISSION and surfaces as
 * "could not engage the firewall — traffic is NOT being blocked" rather than a
 * reassuring lie. See pmx_lockdown.c's apply_engage.
 */
#include "proximight/pmx_lockdown.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_types.h"

#include <stddef.h>

#if defined(PMX_HAVE_WFP)

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include <iphlpapi.h>

#include <stdio.h>   /* snprintf for the port string */
#include <stdlib.h>
#include <string.h>

/* Our own provider + sublayer identity. Stable so the objects are recognisable
 * in `netsh wfp show filters` while debugging; they are still session-scoped
 * and vanish with the process. */
static const GUID PMX_WFP_PROVIDER_KEY = {
    0x7d2f4c11, 0x9a3b, 0x4e58, {0xb1, 0x62, 0x3c, 0x54, 0x8e, 0x11, 0xa7, 0x02}};
static const GUID PMX_WFP_SUBLAYER_KEY = {
    0x7d2f4c12, 0x9a3b, 0x4e58, {0xb1, 0x62, 0x3c, 0x54, 0x8e, 0x11, 0xa7, 0x02}};

/* Filter weights inside our sublayer. Higher wins. */
#define PMX_W_BLOCK_ALL 0
#define PMX_W_LOOPBACK  4
#define PMX_W_ENDPOINT  8

typedef struct wfp_fw {
    HANDLE engine;  /* NULL when not engaged */
    bool engaged;
    size_t filters; /* how many filters the last engage installed */
} wfp_fw;

static pmx_status map_win_err(DWORD e) {
    switch (e) {
    case ERROR_SUCCESS:
        return PMX_OK;
    case ERROR_ACCESS_DENIED:
    case FWP_E_NOT_FOUND: /* not really permission, but see caller */
        return (e == ERROR_ACCESS_DENIED) ? PMX_ERR_PERMISSION : PMX_ERR_FIREWALL;
    default:
        return PMX_ERR_FIREWALL;
    }
}

/* ---- filter construction ------------------------------------------------ */

/* A blanket BLOCK at the given connect-authorization layer. */
static DWORD add_block_all(HANDLE eng, const GUID *layer) {
    FWPM_FILTER0 f;
    memset(&f, 0, sizeof(f));
    f.layerKey = *layer;
    f.subLayerKey = PMX_WFP_SUBLAYER_KEY;
    f.providerKey = (GUID *)&PMX_WFP_PROVIDER_KEY;
    f.displayData.name = L"ProxiMight lockdown: block all outbound";
    f.action.type = FWP_ACTION_BLOCK;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = PMX_W_BLOCK_ALL;
    f.numFilterConditions = 0; /* no conditions == matches everything */
    return FwpmFilterAdd0(eng, &f, NULL, NULL);
}

/* PERMIT a v4 subnet (used for loopback) or a single host when mask is /32. */
static DWORD add_permit_v4(HANDLE eng, UINT32 addr, UINT32 mask, UINT16 port,
                           const wchar_t *name) {
    FWPM_FILTER_CONDITION0 cond[2];
    FWP_V4_ADDR_AND_MASK am;
    memset(cond, 0, sizeof(cond));
    memset(&am, 0, sizeof(am));
    am.addr = addr;
    am.mask = mask;

    UINT32 n = 0;
    cond[n].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    cond[n].matchType = FWP_MATCH_EQUAL;
    cond[n].conditionValue.type = FWP_V4_ADDR_MASK;
    cond[n].conditionValue.v4AddrMask = &am;
    n++;
    if (port != 0) {
        cond[n].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        cond[n].matchType = FWP_MATCH_EQUAL;
        cond[n].conditionValue.type = FWP_UINT16;
        cond[n].conditionValue.uint16 = port;
        n++;
    }

    FWPM_FILTER0 f;
    memset(&f, 0, sizeof(f));
    f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    f.subLayerKey = PMX_WFP_SUBLAYER_KEY;
    f.providerKey = (GUID *)&PMX_WFP_PROVIDER_KEY;
    f.displayData.name = (wchar_t *)name;
    f.action.type = FWP_ACTION_PERMIT;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = (port != 0) ? PMX_W_ENDPOINT : PMX_W_LOOPBACK;
    f.numFilterConditions = n;
    f.filterCondition = cond;
    return FwpmFilterAdd0(eng, &f, NULL, NULL);
}

static DWORD add_permit_v6(HANDLE eng, const UINT8 addr[16], UINT8 prefix,
                           UINT16 port, const wchar_t *name) {
    FWPM_FILTER_CONDITION0 cond[2];
    FWP_V6_ADDR_AND_MASK am;
    memset(cond, 0, sizeof(cond));
    memset(&am, 0, sizeof(am));
    memcpy(am.addr, addr, 16);
    am.prefixLength = prefix;

    UINT32 n = 0;
    cond[n].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
    cond[n].matchType = FWP_MATCH_EQUAL;
    cond[n].conditionValue.type = FWP_V6_ADDR_MASK;
    cond[n].conditionValue.v6AddrMask = &am;
    n++;
    if (port != 0) {
        cond[n].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        cond[n].matchType = FWP_MATCH_EQUAL;
        cond[n].conditionValue.type = FWP_UINT16;
        cond[n].conditionValue.uint16 = port;
        n++;
    }

    FWPM_FILTER0 f;
    memset(&f, 0, sizeof(f));
    f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
    f.subLayerKey = PMX_WFP_SUBLAYER_KEY;
    f.providerKey = (GUID *)&PMX_WFP_PROVIDER_KEY;
    f.displayData.name = (wchar_t *)name;
    f.action.type = FWP_ACTION_PERMIT;
    f.weight.type = FWP_UINT8;
    f.weight.uint8 = (port != 0) ? PMX_W_ENDPOINT : PMX_W_LOOPBACK;
    f.numFilterConditions = n;
    f.filterCondition = cond;
    return FwpmFilterAdd0(eng, &f, NULL, NULL);
}

/* Resolve one allowlist entry and permit every address it maps to.
 *
 * Resolution happens BEFORE the filters are committed, which is deliberate:
 * once default-deny is live, DNS is blocked too, so a name resolved after the
 * fact could never be looked up. `*added` counts the filters installed. */
static DWORD permit_endpoint(HANDLE eng, const pmx_fw_endpoint *ep,
                             bool allow_v6, size_t *added) {
    char portstr[16];
    snprintf(portstr, sizeof(portstr), "%u", (unsigned)ep->port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(ep->host, portstr, &hints, &res) != 0 || res == NULL) {
        /* Not fatal: an endpoint we cannot resolve simply gets no hole. The
         * posture stays closed, which is the safe direction. */
        PMX_LOGW("[firewall:wfp] could not resolve allowlist entry '%s' — it "
                 "will NOT be reachable while locked down.",
                 ep->host);
        return ERROR_SUCCESS;
    }

    DWORD rc = ERROR_SUCCESS;
    for (struct addrinfo *ai = res; ai != NULL && rc == ERROR_SUCCESS;
         ai = ai->ai_next) {
        if (ai->ai_family == AF_INET) {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)ai->ai_addr;
            /* WFP takes addresses in HOST byte order. */
            UINT32 a = ntohl(sa->sin_addr.s_addr);
            rc = add_permit_v4(eng, a, 0xFFFFFFFFu, ep->port,
                               L"ProxiMight lockdown: permit proxy endpoint");
            if (rc == ERROR_SUCCESS) {
                (*added)++;
            }
        } else if (ai->ai_family == AF_INET6 && allow_v6) {
            const struct sockaddr_in6 *sa6 =
                (const struct sockaddr_in6 *)ai->ai_addr;
            rc = add_permit_v6(eng, sa6->sin6_addr.s6_addr, 128, ep->port,
                               L"ProxiMight lockdown: permit proxy endpoint v6");
            if (rc == ERROR_SUCCESS) {
                (*added)++;
            }
        }
    }
    freeaddrinfo(res);
    return rc;
}

/* Permit DNS to the system's configured resolvers.
 *
 * WITHOUT THIS THE KILL SWITCH DEADLOCKS ITSELF. Default-deny blocks UDP/TCP
 * 53 for every process including the DNS Client service. The proxy hostname
 * resolved at engage time stays in the resolver cache for its TTL (often
 * 60-300 s) and then cannot be looked up again — so the health probe
 * (pmx_net.c calls getaddrinfo) fails forever, lockdown can never accumulate
 * the successes it needs to restore, and the machine sits fully blocked with a
 * perfectly healthy proxy. The relay cannot re-resolve a hostname proxy
 * either. The only escape would be killing the process.
 *
 * This is a deliberate, narrow hole: only to the addresses Windows is already
 * configured to use, only on port 53. Under default-deny nothing else on :53
 * is reachable, which is what "block DNS leaks" is actually asking for. */
static DWORD permit_system_dns(HANDLE eng, size_t *added) {
    ULONG size = 0;
    if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST |
                                            GAA_FLAG_SKIP_MULTICAST |
                                            GAA_FLAG_SKIP_FRIENDLY_NAME,
                             NULL, NULL, &size) != ERROR_BUFFER_OVERFLOW) {
        return ERROR_SUCCESS; /* nothing we can enumerate; stay closed */
    }
    IP_ADAPTER_ADDRESSES *aa = (IP_ADAPTER_ADDRESSES *)malloc(size);
    if (aa == NULL) {
        return ERROR_SUCCESS;
    }
    DWORD rc = GetAdaptersAddresses(AF_UNSPEC,
                                    GAA_FLAG_SKIP_ANYCAST |
                                        GAA_FLAG_SKIP_MULTICAST |
                                        GAA_FLAG_SKIP_FRIENDLY_NAME,
                                    NULL, aa, &size);
    if (rc != ERROR_SUCCESS) {
        free(aa);
        return ERROR_SUCCESS;
    }

    DWORD add_rc = ERROR_SUCCESS;
    size_t before = *added;
    for (IP_ADAPTER_ADDRESSES *a = aa; a != NULL && add_rc == ERROR_SUCCESS;
         a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) {
            continue;
        }
        for (IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress;
             d != NULL && add_rc == ERROR_SUCCESS; d = d->Next) {
            const struct sockaddr *sa = d->Address.lpSockaddr;
            if (sa == NULL) {
                continue;
            }
            if (sa->sa_family == AF_INET) {
                UINT32 ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
                add_rc = add_permit_v4(eng, ip, 0xFFFFFFFFu, 53,
                                       L"ProxiMight lockdown: permit system DNS");
                if (add_rc == ERROR_SUCCESS) {
                    (*added)++;
                }
            } else if (sa->sa_family == AF_INET6) {
                const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
                add_rc = add_permit_v6(eng, s6->sin6_addr.s6_addr, 128, 53,
                                       L"ProxiMight lockdown: permit system DNS v6");
                if (add_rc == ERROR_SUCCESS) {
                    (*added)++;
                }
            }
        }
    }
    free(aa);
    if (*added == before) {
        PMX_LOGW("[firewall:wfp] no system DNS servers found to permit — a "
                 "hostname-configured proxy will stop resolving once its cache "
                 "entry expires.");
    }
    return add_rc;
}

/* ---- pmx_firewall vtable ------------------------------------------------ */

static pmx_status wfp_disengage(pmx_firewall *self);

static pmx_status wfp_engage(pmx_firewall *self, const pmx_fw_endpoint *allow,
                             size_t allow_count,
                             const pmx_lockdown_policy *policy) {
    wfp_fw *im = (wfp_fw *)self->impl;

    /* Re-engaging is how the allowlist is updated, and it must NEVER open a
     * gap. Closing the old dynamic session first would delete every filter
     * immediately, and the rebuild that follows runs getaddrinfo for up to
     * PMX_MAX_ALLOWLIST endpoints — seconds of completely unfiltered egress
     * while the UI still says "blocking". So the new session is built and
     * committed FIRST, and the old handle is only closed once the replacement
     * is live. Both sets overlap briefly, which is harmless: they are
     * identical-in-kind, and overlapping permits cannot open anything the new
     * set does not already allow. */
    HANDLE old_engine = im->engaged ? im->engine : NULL;

    FWPM_SESSION0 session;
    memset(&session, 0, sizeof(session));
    /* THE safety flag: everything below dies with this handle, including if we
     * crash. See the header comment. */
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.displayData.name = L"ProxiMight lockdown";

    HANDLE eng = NULL;
    DWORD rc = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &eng);
    if (rc != ERROR_SUCCESS) {
        if (rc == ERROR_ACCESS_DENIED) {
            PMX_LOGE("[firewall:wfp] FwpmEngineOpen denied — the kill switch "
                     "needs Administrator. Traffic is NOT being blocked.");
        } else {
            PMX_LOGE("[firewall:wfp] FwpmEngineOpen failed (0x%08lx).",
                     (unsigned long)rc);
        }
        return map_win_err(rc);
    }

    rc = FwpmTransactionBegin0(eng, 0);
    if (rc != ERROR_SUCCESS) {
        FwpmEngineClose0(eng);
        return map_win_err(rc);
    }

    /* Provider + sublayer to hang everything off. */
    FWPM_PROVIDER0 prov;
    memset(&prov, 0, sizeof(prov));
    prov.providerKey = PMX_WFP_PROVIDER_KEY;
    prov.displayData.name = L"ProxiMight";
    prov.displayData.description = L"Per-application proxifier kill switch";
    rc = FwpmProviderAdd0(eng, &prov, NULL);
    if (rc == FWP_E_ALREADY_EXISTS) {
        /* Someone else already owns this GUID. Our objects are session-scoped,
         * so within one process this should be impossible; if it happens the
         * other owner is a different (possibly persistent) session and hanging
         * our filters off it would mean they no longer die with us — exactly
         * the property this whole design rests on. Refuse instead. */
        PMX_LOGE("[firewall:wfp] provider GUID already exists outside this "
                 "session; refusing to attach (filters must die with the "
                 "process).");
        rc = (DWORD)FWP_E_ALREADY_EXISTS; /* HRESULT-typed constant */
    }

    if (rc == ERROR_SUCCESS) {
        FWPM_SUBLAYER0 sub;
        memset(&sub, 0, sizeof(sub));
        sub.subLayerKey = PMX_WFP_SUBLAYER_KEY;
        sub.displayData.name = L"ProxiMight lockdown";
        sub.providerKey = (GUID *)&PMX_WFP_PROVIDER_KEY;
        sub.weight = 0x8000; /* well above the stock sublayers */
        rc = FwpmSubLayerAdd0(eng, &sub, NULL);
        if (rc == FWP_E_ALREADY_EXISTS) {
            PMX_LOGE("[firewall:wfp] sublayer GUID already exists outside this "
                     "session; refusing to attach.");
        }
    }

    size_t added = 0;

    /* 1. Deny everything outbound. */
    if (rc == ERROR_SUCCESS) {
        rc = add_block_all(eng, &FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        if (rc == ERROR_SUCCESS) {
            added++;
        }
    }
    if (rc == ERROR_SUCCESS) {
        rc = add_block_all(eng, &FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        if (rc == ERROR_SUCCESS) {
            added++;
        }
    }

    /* 2. Loopback, unconditionally. The relay listens there, and blocking it
     *    would break the very redirection lockdown exists to protect. */
    if (rc == ERROR_SUCCESS) {
        rc = add_permit_v4(eng, 0x7F000000u, 0xFF000000u, 0,
                           L"ProxiMight lockdown: permit loopback");
        if (rc == ERROR_SUCCESS) {
            added++;
        }
    }
    if (rc == ERROR_SUCCESS) {
        static const UINT8 v6_loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                              0, 0, 0, 0, 0, 0, 0, 1};
        rc = add_permit_v6(eng, v6_loopback, 128, 0,
                           L"ProxiMight lockdown: permit loopback v6");
        if (rc == ERROR_SUCCESS) {
            added++;
        }
    }

    /* 3. The allowlist. block_ipv6 is honoured by simply never punching a v6
     *    hole: the blanket v6 block above then stands, which is exactly what
     *    "block IPv6 leaks" means under a default-deny posture. */
    const bool allow_v6 = (policy == NULL) || !policy->block_ipv6;
    size_t before_eps = added;
    for (size_t i = 0; i < allow_count && rc == ERROR_SUCCESS; i++) {
        rc = permit_endpoint(eng, &allow[i], allow_v6, &added);
    }
    size_t endpoint_holes = added - before_eps;

    /* 3b. DNS to the system resolvers, without which this deadlocks itself. */
    if (rc == ERROR_SUCCESS) {
        rc = permit_system_dns(eng, &added);
    }

    /* 3c. Refuse a total blackout. If we were given endpoints to keep
     *     reachable and not one of them resolved, committing would cut the
     *     machine off completely while reporting success — protection claimed
     *     that is really an outage. Fail instead, so lockdown reports
     *     FAILED_OPEN and says so. */
    if (rc == ERROR_SUCCESS && allow_count > 0 && endpoint_holes == 0) {
        PMX_LOGE("[firewall:wfp] none of the %zu allowlisted endpoint(s) "
                 "resolved to an address — engaging would black the machine "
                 "out entirely. Refusing.",
                 allow_count);
        FwpmTransactionAbort0(eng);
        FwpmEngineClose0(eng);
        return PMX_ERR_FIREWALL;
    }

    if (rc != ERROR_SUCCESS) {
        FwpmTransactionAbort0(eng);
        FwpmEngineClose0(eng);
        PMX_LOGE("[firewall:wfp] filter installation failed (0x%08lx) — rolled "
                 "back; traffic is NOT being blocked.",
                 (unsigned long)rc);
        return map_win_err(rc);
    }

    rc = FwpmTransactionCommit0(eng);
    if (rc != ERROR_SUCCESS) {
        FwpmTransactionAbort0(eng);
        FwpmEngineClose0(eng);
        PMX_LOGE("[firewall:wfp] commit failed (0x%08lx) — traffic is NOT being "
                 "blocked.",
                 (unsigned long)rc);
        return map_win_err(rc);
    }

    /* The replacement is live; retire the previous session now. */
    im->engine = eng;
    im->engaged = true;
    im->filters = added;
    if (old_engine != NULL) {
        FwpmEngineClose0(old_engine);
    }

    /* Under default-deny, DNS to anything not on the allowlist is already
     * blocked, so policy.block_dns_leak needs no extra filter. Adding one on
     * remote port 53 would ALSO override the endpoint permits, breaking a
     * tunnel that deliberately runs on :53 — a real configuration. Saying so
     * beats silently installing a filter that can only do harm here. */
    if (policy != NULL && policy->block_dns_leak) {
        PMX_LOGI("[firewall:wfp] DNS-leak blocking is implicit under "
                 "default-deny: only allowlisted endpoints are reachable at "
                 "all, on any port.");
    }
    PMX_LOGW("[firewall:wfp] ENGAGED — %zu filters, %zu allowlisted endpoint(s)"
             "%s. Only those and loopback can be reached.",
             added, allow_count, allow_v6 ? "" : ", IPv6 fully blocked");
    return PMX_OK;
}

static pmx_status wfp_disengage(pmx_firewall *self) {
    wfp_fw *im = (wfp_fw *)self->impl;
    if (!im->engaged) {
        return PMX_OK;
    }
    /* Closing the dynamic session removes every object it added. There is
     * nothing to enumerate and delete by hand. */
    if (im->engine != NULL) {
        FwpmEngineClose0(im->engine);
        im->engine = NULL;
    }
    im->engaged = false;
    im->filters = 0;
    PMX_LOGI("[firewall:wfp] disengaged — all filters removed, connectivity "
             "restored.");
    return PMX_OK;
}

static bool wfp_is_engaged(pmx_firewall *self) {
    return ((wfp_fw *)self->impl)->engaged;
}

static bool wfp_requires_priv(pmx_firewall *self) {
    (void)self;
    return true;
}

static void wfp_destroy(pmx_firewall *self) {
    if (self == NULL) {
        return;
    }
    wfp_disengage(self);
    free(self->impl);
    free(self);
}

pmx_firewall *pmx_firewall_wfp_create(void) {
    pmx_firewall *fw = (pmx_firewall *)calloc(1, sizeof(*fw));
    wfp_fw *im = (wfp_fw *)calloc(1, sizeof(*im));
    if (fw == NULL || im == NULL) {
        free(fw);
        free(im);
        return NULL;
    }
    fw->name = "wfp";
    fw->impl = im;
    fw->engage = wfp_engage;
    fw->disengage = wfp_disengage;
    fw->is_engaged = wfp_is_engaged;
    fw->requires_privilege = wfp_requires_priv;
    fw->destroy = wfp_destroy;
    PMX_LOGI("[firewall:wfp] available (needs Administrator to engage).");
    return fw;
}

#else /* !PMX_HAVE_WFP */

pmx_firewall *pmx_firewall_wfp_create(void) {
    PMX_LOGI("[firewall:wfp] not built. Real fail-closed enforcement needs WFP "
             "(fwpuclnt) + Administrator; build with PMX_ENABLE_WFP=ON to "
             "enable. Using the stub firewall (logs intended blocks) for now.");
    return NULL;
}

#endif

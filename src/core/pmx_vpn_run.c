/*
 * pmx_vpn_run.c — bring tunnels up and down by driving the vendor client.
 *
 * WireGuard: `wireguard.exe /installtunnelservice <conf>` installs a Windows
 *   service that owns the tunnel; `/uninstalltunnelservice <name>` removes it.
 *   The service name is derived from the config's base name. Needs Admin.
 *
 * OpenVPN:  `openvpn.exe --config <conf>` run as a child. The OpenVPN
 *   interactive service (installed with the Community client) performs the
 *   privileged parts, so this generally works without elevating ProxiMight.
 *
 * Honesty note: "RUNNING" means the client process is alive / the tunnel
 * service is installed. It does NOT mean a handshake completed. Verifying that
 * needs WireGuard's transfer counters or OpenVPN's --management socket, which
 * is a separate step (see docs/ROADMAP.md).
 */
#include "proximight/pmx_vpn.h"
#include "proximight/pmx_proc.h"
#include "proximight/pmx_log.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#define PMX_VPN_MAX_TRACKED 8

typedef struct vpn_entry {
    pmx_id id;
    bool used;
    pmx_vpn_kind kind;
    pmx_vpn_state state;
    char message[PMX_MAX_MSG];
    char tunnel_name[64]; /* WireGuard service name */
    pmx_proc *proc;       /* OpenVPN child          */
    bool stopping;
} vpn_entry;

struct pmx_vpn_runner {
    vpn_entry entries[PMX_VPN_MAX_TRACKED];
};

const char *pmx_vpn_state_str(pmx_vpn_state s) {
    switch (s) {
    case PMX_VPN_DOWN:     return "Down";
    case PMX_VPN_STARTING: return "Starting";
    case PMX_VPN_RUNNING:  return "Client running";
    case PMX_VPN_FAILED:   return "Failed";
    case PMX_VPN_STATE__COUNT: break;
    }
    return "?";
}

static void base_name_no_ext(const char *path, char *out, size_t cap) {
    const char *base = path;
    const char *s1 = strrchr(path, '/');
    const char *s2 = strrchr(path, '\\');
    if (s1 != NULL && s1 + 1 > base) base = s1 + 1;
    if (s2 != NULL && s2 + 1 > base) base = s2 + 1;
    pmx_strlcpy(out, base, cap);
    char *dot = strrchr(out, '.');
    if (dot != NULL && dot != out) {
        *dot = '\0';
    }
}

static vpn_entry *entry_for(pmx_vpn_runner *r, pmx_id id, bool create) {
    for (size_t i = 0; i < PMX_VPN_MAX_TRACKED; i++) {
        if (r->entries[i].used && r->entries[i].id == id) {
            return &r->entries[i];
        }
    }
    if (!create) {
        return NULL;
    }
    for (size_t i = 0; i < PMX_VPN_MAX_TRACKED; i++) {
        if (!r->entries[i].used) {
            memset(&r->entries[i], 0, sizeof(r->entries[i]));
            r->entries[i].used = true;
            r->entries[i].id = id;
            r->entries[i].state = PMX_VPN_DOWN;
            return &r->entries[i];
        }
    }
    return NULL;
}

pmx_vpn_runner *pmx_vpn_runner_create(void) {
    return (pmx_vpn_runner *)calloc(1, sizeof(pmx_vpn_runner));
}

void pmx_vpn_runner_destroy(pmx_vpn_runner *r) {
    if (r == NULL) {
        return;
    }
    for (size_t i = 0; i < PMX_VPN_MAX_TRACKED; i++) {
        if (r->entries[i].proc != NULL) {
            /* Leaving a tunnel process orphaned would be worse than stopping
             * it: the user expects closing ProxiMight to not silently keep
             * rerouting their machine. */
            pmx_proc_free(r->entries[i].proc);
            r->entries[i].proc = NULL;
        }
    }
    free(r);
}

pmx_status pmx_vpn_up(pmx_vpn_runner *r, const pmx_vpn *v,
                      const pmx_vpn_client *client) {
    if (r == NULL || v == NULL || client == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (!client->found) {
        return PMX_ERR_NOT_FOUND;
    }
    char why[128];
    if (pmx_vpn_validate(v, why, sizeof(why)) != PMX_OK) {
        return PMX_ERR_INVALID_ARG;
    }

    vpn_entry *e = entry_for(r, v->id, true);
    if (e == NULL) {
        return PMX_ERR_STATE;
    }
    e->kind = v->kind;
    e->stopping = false;

    if (v->kind == PMX_VPN_WIREGUARD) {
        if (!pmx_proc_is_elevated()) {
            e->state = PMX_VPN_FAILED;
            pmx_strlcpy(e->message,
                        "WireGuard needs Administrator to install the tunnel "
                        "service — restart ProxiMight elevated.",
                        sizeof(e->message));
            PMX_LOGW("[vpn] %s", e->message);
            return PMX_ERR_PERMISSION;
        }
        base_name_no_ext(v->config_path, e->tunnel_name, sizeof(e->tunnel_name));

        char cmd[PMX_MAX_PATH + 128];
        snprintf(cmd, sizeof(cmd), "\"%s\" /installtunnelservice \"%s\"",
                 client->path, v->config_path);
        char out[512];
        int code = -1;
        e->state = PMX_VPN_STARTING;
        pmx_status st = pmx_proc_run(cmd, 20000, &code, out, sizeof(out));
        if (st == PMX_OK && code == 0) {
            e->state = PMX_VPN_RUNNING;
            snprintf(e->message, sizeof(e->message),
                     "tunnel service '%s' installed (handshake not verified)",
                     e->tunnel_name);
            PMX_LOGI("[vpn] WireGuard tunnel '%s' up", e->tunnel_name);
            return PMX_OK;
        }
        e->state = PMX_VPN_FAILED;
        snprintf(e->message, sizeof(e->message), "wireguard.exe exited %d%s%s",
                 code, out[0] ? ": " : "", out);
        PMX_LOGE("[vpn] %s", e->message);
        return PMX_ERR_STATE;
    }

    /* OpenVPN: long-running child; the interactive service does the
     * privileged work. */
    char cmd[PMX_MAX_PATH + 128];
    snprintf(cmd, sizeof(cmd), "\"%s\" --config \"%s\"", client->path,
             v->config_path);
    if (e->proc != NULL) {
        pmx_proc_free(e->proc);
        e->proc = NULL;
    }
    e->state = PMX_VPN_STARTING;
    pmx_status st = pmx_proc_spawn(cmd, &e->proc);
    if (st != PMX_OK) {
        e->state = PMX_VPN_FAILED;
        pmx_strlcpy(e->message,
                    st == PMX_ERR_PERMISSION
                        ? "openvpn.exe needs elevation (is the interactive "
                          "service running?)"
                        : "could not start openvpn.exe",
                    sizeof(e->message));
        PMX_LOGE("[vpn] %s", e->message);
        return st;
    }
    pmx_strlcpy(e->message, "openvpn client started (handshake not verified)",
                sizeof(e->message));
    PMX_LOGI("[vpn] OpenVPN client started for '%s'", v->label);
    return PMX_OK;
}

pmx_status pmx_vpn_down(pmx_vpn_runner *r, const pmx_vpn *v,
                        const pmx_vpn_client *client) {
    if (r == NULL || v == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    vpn_entry *e = entry_for(r, v->id, false);
    if (e == NULL) {
        return PMX_OK; /* never started */
    }
    e->stopping = true;

    if (v->kind == PMX_VPN_WIREGUARD) {
        if (client == NULL || !client->found) {
            return PMX_ERR_NOT_FOUND;
        }
        if (e->tunnel_name[0] == '\0') {
            base_name_no_ext(v->config_path, e->tunnel_name,
                             sizeof(e->tunnel_name));
        }
        char cmd[PMX_MAX_PATH + 128];
        snprintf(cmd, sizeof(cmd), "\"%s\" /uninstalltunnelservice \"%s\"",
                 client->path, e->tunnel_name);
        int code = -1;
        char out[256];
        pmx_proc_run(cmd, 20000, &code, out, sizeof(out));
        e->state = PMX_VPN_DOWN;
        pmx_strlcpy(e->message, "tunnel service removed", sizeof(e->message));
        PMX_LOGI("[vpn] WireGuard tunnel '%s' down", e->tunnel_name);
        return PMX_OK;
    }

    if (e->proc != NULL) {
        pmx_proc_free(e->proc); /* kills if still running */
        e->proc = NULL;
    }
    e->state = PMX_VPN_DOWN;
    pmx_strlcpy(e->message, "openvpn client stopped", sizeof(e->message));
    PMX_LOGI("[vpn] OpenVPN client stopped for '%s'", v->label);
    return PMX_OK;
}

void pmx_vpn_runner_poll(pmx_vpn_runner *r) {
    if (r == NULL) {
        return;
    }
    for (size_t i = 0; i < PMX_VPN_MAX_TRACKED; i++) {
        vpn_entry *e = &r->entries[i];
        if (!e->used || e->proc == NULL) {
            continue;
        }
        if (pmx_proc_running(e->proc)) {
            if (e->state == PMX_VPN_STARTING) {
                e->state = PMX_VPN_RUNNING;
            }
            continue;
        }
        /* The child exited on its own. */
        int code = pmx_proc_exit_code(e->proc);
        pmx_proc_free(e->proc);
        e->proc = NULL;
        if (e->stopping) {
            e->state = PMX_VPN_DOWN;
        } else {
            e->state = PMX_VPN_FAILED;
            snprintf(e->message, sizeof(e->message),
                     "openvpn exited unexpectedly (code %d) — check its log",
                     code);
            PMX_LOGW("[vpn] %s", e->message);
        }
    }
}

pmx_vpn_state pmx_vpn_runner_state(pmx_vpn_runner *r, pmx_id vpn_id) {
    if (r == NULL) {
        return PMX_VPN_DOWN;
    }
    vpn_entry *e = entry_for(r, vpn_id, false);
    return e != NULL ? e->state : PMX_VPN_DOWN;
}

const char *pmx_vpn_runner_message(pmx_vpn_runner *r, pmx_id vpn_id) {
    if (r == NULL) {
        return "";
    }
    vpn_entry *e = entry_for(r, vpn_id, false);
    return (e != NULL) ? e->message : "";
}

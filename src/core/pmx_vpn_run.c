/*
 * pmx_vpn_run.c: bring tunnels up and down by driving the vendor client.
 *
 * WireGuard: `wireguard.exe /installtunnelservice <conf>` installs a Windows
 *   service that owns the tunnel, `/uninstalltunnelservice <name>` removes it.
 *   The service name is the config's base name. Needs Administrator.
 *
 * OpenVPN: `openvpn.exe --config <conf> --management ...` runs as a child. Its
 *   control port is protected by a password made up for each start (pmx_ovpn.h).
 *   It has our rights and no more. OpenVPN's interactive service only helps
 *   clients that were started through that service, so setting addresses and
 *   routes usually needs an elevated ProxiMight.
 *
 * "RUNNING" means the client is alive, not that a tunnel is up. That is what
 * pmx_vpn_query_status() finds out.
 *
 * The interface polls from one thread while a worker starts, stops or asks, so
 * the entries are guarded by a mutex. It is never held across a wait: whoever
 * works on an entry for longer marks it busy, and the poll leaves it alone.
 */
#include "proximight/pmx_vpn.h"
#include "proximight/pmx_proc.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_protect.h"
#include "proximight/pmx_thread.h"
#include "pmx_ovpn.h"
#include "pmx_vpn_cmd.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

/* OpenVPN opens its control port within a second. After this long it is stuck,
 * for example asking for a password on a console nobody sees. */
#define PMX_OVPN_START_MS 30000
#define PMX_OVPN_CHECK_MS 100 /* how often to look for the port */
#define PMX_OVPN_ASK_MS 2000
/* A WireGuard link with no handshake this recent is not carrying traffic. */
#define PMX_WG_HANDSHAKE_FRESH_S 180

#define PMX_VPN_MAX_TRACKED 8

typedef struct vpn_entry {
    pmx_id id;
    bool used;
    pmx_vpn_kind kind;
    pmx_vpn_state state;
    char message[PMX_MAX_MSG];
    char shown[PMX_MAX_MSG]; /* the caller's copy, see runner_message */
    char tunnel_name[64];    /* WireGuard service name */
    bool busy;               /* a start or stop is under way */
    /* OpenVPN */
    pmx_proc *proc;
    pmx_port mgmt_port;
    pmx_ovpn_secret secret;
    uint64_t started_ms, checked_ms;
} vpn_entry;

struct pmx_vpn_runner {
    pmx_mutex *mutex;
    uint64_t start_limit_ms;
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
    /* No free slot. Slots were never released, so trying eight different
     * tunnels in one session permanently wedged the ninth. Reclaim a finished
     * one (DOWN or FAILED with no live child), keeping its status visible
     * until the space is actually needed. A RUNNING tunnel is never evicted. */
    for (size_t i = 0; i < PMX_VPN_MAX_TRACKED; i++) {
        vpn_entry *e = &r->entries[i];
        if (e->proc == NULL && !e->busy && e->secret.path[0] == '\0' &&
            (e->state == PMX_VPN_DOWN || e->state == PMX_VPN_FAILED)) {
            memset(e, 0, sizeof(*e));
            e->used = true;
            e->id = id;
            e->state = PMX_VPN_DOWN;
            return e;
        }
    }
    return NULL;
}

/* Everything of an OpenVPN child that has to go when it does. */
typedef struct ovpn_rest {
    pmx_proc *proc;
    pmx_ovpn_secret secret;
} ovpn_rest;

static ovpn_rest take_rest(vpn_entry *e) {
    ovpn_rest rest = {e->proc, e->secret};
    e->proc = NULL;
    e->mgmt_port = 0;
    pmx_protect_wipe(&e->secret, sizeof(e->secret));
    return rest;
}

/* Stops the child if it still runs. Can take seconds: call without the lock. */
static void end_rest(ovpn_rest *rest) {
    pmx_proc_free(rest->proc);
    pmx_ovpn_secret_wipe(&rest->secret);
}

pmx_vpn_runner *pmx_vpn_runner_create(void) {
    pmx_vpn_runner *r = (pmx_vpn_runner *)calloc(1, sizeof(*r));
    if (r == NULL) {
        return NULL;
    }
    r->mutex = pmx_mutex_create();
    if (r->mutex == NULL) {
        free(r);
        return NULL;
    }
    r->start_limit_ms = PMX_OVPN_START_MS;
    pmx_ovpn_secret_sweep();
    return r;
}

void pmx_vpn_runner_set_start_limit(pmx_vpn_runner *r, uint64_t ms) {
    r->start_limit_ms = ms;
}

void pmx_vpn_runner_destroy(pmx_vpn_runner *r) {
    if (r == NULL) {
        return;
    }
    for (size_t i = 0; i < PMX_VPN_MAX_TRACKED; i++) {
        /* Leaving a tunnel process orphaned would be worse than stopping it: the
         * user expects closing ProxiMight to not silently keep rerouting their
         * machine. */
        ovpn_rest rest = take_rest(&r->entries[i]);
        end_rest(&rest);
    }
    pmx_mutex_destroy(r->mutex);
    pmx_protect_wipe(r, sizeof(*r));
    free(r);
}

/* Record how a start or stop ended. */
static pmx_status settle(pmx_vpn_runner *r, vpn_entry *e, pmx_vpn_state state,
                         const char *message, pmx_status st) {
    pmx_mutex_lock(r->mutex);
    e->state = state;
    e->busy = false;
    pmx_strlcpy(e->message, message, sizeof(e->message));
    pmx_mutex_unlock(r->mutex);
    if (state == PMX_VPN_FAILED) {
        PMX_LOGE("[vpn] %s", message);
    } else {
        PMX_LOGI("[vpn] %s", message);
    }
    return st;
}

static pmx_status wireguard_up(pmx_vpn_runner *r, vpn_entry *e, const pmx_vpn *v,
                               const pmx_vpn_client *client) {
    char msg[PMX_MAX_MSG];
    if (!pmx_proc_is_elevated()) {
        return settle(r, e, PMX_VPN_FAILED,
                      "WireGuard needs Administrator to install the tunnel "
                      "service. Restart ProxiMight as administrator.",
                      PMX_ERR_PERMISSION);
    }
    char cmd[PMX_MAX_PATH * 2 + 128];
    const char *const args[] = {"/installtunnelservice", v->config_path};
    if (pmx_vpn_command(cmd, sizeof(cmd), client->path, args, 2) != PMX_OK) {
        return settle(r, e, PMX_VPN_FAILED,
                      "the path of the config or of wireguard.exe cannot be used",
                      PMX_ERR_INVALID_ARG);
    }
    char out[512];
    int code = -1;
    pmx_status st = pmx_proc_run(cmd, 20000, &code, out, sizeof(out));
    if (st == PMX_OK && code == 0) {
        snprintf(msg, sizeof(msg),
                 "tunnel service '%s' installed (handshake not verified)",
                 e->tunnel_name);
        return settle(r, e, PMX_VPN_RUNNING, msg, PMX_OK);
    }
    snprintf(msg, sizeof(msg), "wireguard.exe exited %d%s%.120s", code,
             out[0] ? ": " : "", out);
    return settle(r, e, PMX_VPN_FAILED, msg, PMX_ERR_STATE);
}

static pmx_status openvpn_up(pmx_vpn_runner *r, vpn_entry *e, const pmx_vpn *v,
                             const pmx_vpn_client *client) {
    char msg[PMX_MAX_MSG];
    pmx_status st = pmx_vpn_check_control(v->config_path, msg, sizeof(msg));
    if (st != PMX_OK) {
        return settle(r, e, PMX_VPN_FAILED, msg, st);
    }

    pmx_ovpn_secret secret;
    pmx_port port = 0;
    st = pmx_ovpn_secret_create(&secret);
    if (st == PMX_OK) {
        st = pmx_ovpn_free_port(&port);
    }
    if (st != PMX_OK) {
        pmx_ovpn_secret_wipe(&secret);
        return settle(r, e, PMX_VPN_FAILED,
                      "could not prepare OpenVPN's control port, so it was not "
                      "started",
                      st);
    }

    char cmd[PMX_MAX_PATH * 4 + 128];
    char port_text[8];
    snprintf(port_text, sizeof(port_text), "%u", (unsigned)port);
    if (pmx_vpn_openvpn_command(cmd, sizeof(cmd), client->path, v->config_path,
                                port_text, secret.path) != PMX_OK) {
        pmx_ovpn_secret_wipe(&secret);
        return settle(r, e, PMX_VPN_FAILED,
                      "the path of the config or of openvpn.exe cannot be used",
                      PMX_ERR_INVALID_ARG);
    }
    pmx_proc *proc = NULL;
    st = pmx_proc_spawn(cmd, &proc);
    if (st != PMX_OK) {
        pmx_ovpn_secret_wipe(&secret);
        return settle(r, e, PMX_VPN_FAILED,
                      st == PMX_ERR_PERMISSION
                          ? "openvpn.exe needs administrator rights. Restart "
                            "ProxiMight as administrator."
                          : "could not start openvpn.exe",
                      st);
    }

    /* pmx_vpn_runner_poll() deletes the file as soon as OpenVPN has read it. */
    pmx_mutex_lock(r->mutex);
    e->proc = proc;
    e->mgmt_port = port;
    e->secret = secret;
    e->started_ms = pmx_now_ms();
    e->checked_ms = 0;
    pmx_mutex_unlock(r->mutex);
    pmx_protect_wipe(&secret, sizeof(secret));
    snprintf(msg, sizeof(msg), "OpenVPN client started for '%s'", v->label);
    return settle(r, e, PMX_VPN_STARTING, msg, PMX_OK);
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

    pmx_mutex_lock(r->mutex);
    vpn_entry *e = entry_for(r, v->id, true);
    if (e == NULL || e->busy) {
        pmx_mutex_unlock(r->mutex);
        return PMX_ERR_STATE;
    }
    e->busy = true;
    e->kind = v->kind;
    e->state = PMX_VPN_STARTING;
    base_name_no_ext(v->config_path, e->tunnel_name, sizeof(e->tunnel_name));
    ovpn_rest old = take_rest(e); /* started again without a stop */
    pmx_mutex_unlock(r->mutex);
    end_rest(&old);

    return v->kind == PMX_VPN_WIREGUARD ? wireguard_up(r, e, v, client)
                                        : openvpn_up(r, e, v, client);
}

pmx_status pmx_vpn_down(pmx_vpn_runner *r, const pmx_vpn *v,
                        const pmx_vpn_client *client) {
    if (r == NULL || v == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    if (v->kind == PMX_VPN_WIREGUARD && (client == NULL || !client->found)) {
        return PMX_ERR_NOT_FOUND;
    }
    pmx_mutex_lock(r->mutex);
    vpn_entry *e = entry_for(r, v->id, false);
    if (e == NULL || e->busy) {
        pmx_status st = e == NULL ? PMX_OK /* never started */ : PMX_ERR_STATE;
        pmx_mutex_unlock(r->mutex);
        return st;
    }
    e->busy = true;
    if (e->tunnel_name[0] == '\0') {
        base_name_no_ext(v->config_path, e->tunnel_name, sizeof(e->tunnel_name));
    }
    ovpn_rest rest = take_rest(e);
    pmx_mutex_unlock(r->mutex);
    end_rest(&rest);

    char msg[PMX_MAX_MSG];
    if (v->kind == PMX_VPN_WIREGUARD) {
        char cmd[PMX_MAX_PATH + 256];
        char out[256];
        int code = -1;
        const char *const args[] = {"/uninstalltunnelservice", e->tunnel_name};
        pmx_status st = pmx_vpn_command(cmd, sizeof(cmd), client->path, args, 2);
        if (st == PMX_OK) {
            st = pmx_proc_run(cmd, 20000, &code, out, sizeof(out));
        }
        if (st != PMX_OK || code != 0) {
            /* Saying "down" here would hide a tunnel that is still up. */
            snprintf(msg, sizeof(msg),
                     "tunnel service '%s' could not be removed (exit %d)",
                     e->tunnel_name, code);
            return settle(r, e, PMX_VPN_FAILED, msg, PMX_ERR_STATE);
        }
        snprintf(msg, sizeof(msg), "tunnel service '%s' removed", e->tunnel_name);
        return settle(r, e, PMX_VPN_DOWN, msg, PMX_OK);
    }
    snprintf(msg, sizeof(msg), "OpenVPN client stopped for '%s'", v->label);
    return settle(r, e, PMX_VPN_DOWN, msg, PMX_OK);
}

/* One look at a running child, with the lock held. Returns true when it is over
 * and `rest` has to be ended. */
static bool poll_openvpn(vpn_entry *e, uint64_t now, uint64_t limit_ms,
                         ovpn_rest *rest) {
    if (!pmx_proc_running(e->proc)) {
        snprintf(e->message, sizeof(e->message),
                 "openvpn exited (code %d)%s", pmx_proc_exit_code(e->proc),
                 pmx_proc_is_elevated()
                     ? ". Check its config."
                     : ". It usually needs ProxiMight to run as administrator.");
        e->state = PMX_VPN_FAILED;
        *rest = take_rest(e);
        return true;
    }
    if (e->secret.path[0] == '\0' && e->state == PMX_VPN_RUNNING) {
        return false;
    }
    if (now - e->checked_ms < PMX_OVPN_CHECK_MS) {
        return false;
    }
    e->checked_ms = now;
    if (e->state == PMX_VPN_RUNNING ||
        pmx_ovpn_port_is_ours(e->mgmt_port, pmx_proc_pid(e->proc))) {
        /* The port is open, so the password has been read. */
        e->state = PMX_VPN_RUNNING;
        pmx_ovpn_secret_drop_file(&e->secret);
    } else if (now - e->started_ms > limit_ms) {
        pmx_strlcpy(e->message,
                    "openvpn did not open its control port in time, so it was "
                    "stopped. A config that asks for a password needs a file "
                    "with auth-user-pass or askpass.",
                    sizeof(e->message));
        e->state = PMX_VPN_FAILED;
        *rest = take_rest(e);
        return true;
    }
    return false;
}

void pmx_vpn_runner_poll(pmx_vpn_runner *r) {
    if (r == NULL) {
        return;
    }
    uint64_t now = pmx_now_ms();
    for (size_t i = 0; i < PMX_VPN_MAX_TRACKED; i++) {
        vpn_entry *e = &r->entries[i];
        ovpn_rest rest;
        char msg[PMX_MAX_MSG];
        pmx_mutex_lock(r->mutex);
        bool over = e->used && !e->busy && e->proc != NULL &&
                    poll_openvpn(e, now, r->start_limit_ms, &rest);
        if (over) {
            pmx_strlcpy(msg, e->message, sizeof(msg));
        }
        pmx_mutex_unlock(r->mutex);
        if (over) {
            end_rest(&rest);
            PMX_LOGW("[vpn] %s", msg);
        }
    }
}

pmx_vpn_state pmx_vpn_runner_state(pmx_vpn_runner *r, pmx_id vpn_id) {
    if (r == NULL) {
        return PMX_VPN_DOWN;
    }
    pmx_mutex_lock(r->mutex);
    vpn_entry *e = entry_for(r, vpn_id, false);
    pmx_vpn_state st = e != NULL ? e->state : PMX_VPN_DOWN;
    pmx_mutex_unlock(r->mutex);
    return st;
}

const char *pmx_vpn_runner_message(pmx_vpn_runner *r, pmx_id vpn_id) {
    if (r == NULL) {
        return "";
    }
    pmx_mutex_lock(r->mutex);
    vpn_entry *e = entry_for(r, vpn_id, false);
    if (e != NULL) {
        pmx_strlcpy(e->shown, e->message, sizeof(e->shown));
    }
    pmx_mutex_unlock(r->mutex);
    return e != NULL ? e->shown : "";
}

/* ------------------------------------------- handshake verification ------ */

/* Split `line` in place on `sep`. Returns the field count. */
static size_t split_fields(char *line, char sep, char **f, size_t max) {
    size_t n = 0;
    char *p = line;
    while (n < max) {
        f[n++] = p;
        char *s = strchr(p, sep);
        if (s == NULL) {
            break;
        }
        *s = '\0';
        p = s + 1;
    }
    return n;
}

/* Copy the next line out of *p (advancing it). Returns false at the end. */
static bool next_line(const char **p, char *line, size_t cap) {
    if (**p == '\0') {
        return false;
    }
    const char *nl = strchr(*p, '\n');
    size_t len = nl ? (size_t)(nl - *p) : strlen(*p);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(line, *p, len);
    line[len] = '\0';
    *p = nl ? nl + 1 : *p + strlen(*p);
    size_t l = strlen(line);
    while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == '\n')) {
        line[--l] = '\0';
    }
    return true;
}

pmx_status pmx_wg_parse_dump(const char *text, uint64_t now_epoch,
                             pmx_vpn_status *out) {
    if (text == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));

    bool saw_peer = false;
    const char *p = text;
    char line[1024];
    while (next_line(&p, line, sizeof(line))) {
        if (line[0] == '\0') {
            continue;
        }
        char *f[10];
        size_t n = split_fields(line, '\t', f, 10);
        /* The interface line has 4 fields; peers have 8. */
        if (n < 8) {
            continue;
        }
        saw_peer = true;
        uint64_t hs = strtoull(f[4], NULL, 10);
        if (hs > out->last_handshake_epoch) {
            out->last_handshake_epoch = hs;
        }
        out->rx_bytes += strtoull(f[5], NULL, 10);
        out->tx_bytes += strtoull(f[6], NULL, 10);
    }

    if (!saw_peer) {
        pmx_strlcpy(out->detail, "wg reported no peer", sizeof(out->detail));
        return PMX_ERR_PARSE;
    }
    out->verified = true;
    if (out->last_handshake_epoch == 0) {
        out->connected = false;
        pmx_strlcpy(out->detail, "no handshake yet", sizeof(out->detail));
        return PMX_OK;
    }
    uint64_t age = (now_epoch > out->last_handshake_epoch)
                       ? (now_epoch - out->last_handshake_epoch)
                       : 0;
    out->connected = (age <= PMX_WG_HANDSHAKE_FRESH_S);
    snprintf(out->detail, sizeof(out->detail),
             "handshake %llus ago, rx %llu / tx %llu bytes",
             (unsigned long long)age, (unsigned long long)out->rx_bytes,
             (unsigned long long)out->tx_bytes);
    return PMX_OK;
}

pmx_status pmx_ovpn_parse_state(const char *text, pmx_vpn_status *out) {
    if (text == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));

    bool found = false;
    const char *p = text;
    char line[1024];
    while (next_line(&p, line, sizeof(line))) {
        if (line[0] == '\0' || line[0] == '>' || strcmp(line, "END") == 0) {
            continue; /* async notices and the terminator */
        }
        /* A state line starts with a unix timestamp. */
        if (line[0] < '0' || line[0] > '9') {
            continue;
        }
        char *f[10];
        size_t n = split_fields(line, ',', f, 10);
        if (n < 2) {
            continue;
        }
        found = true;
        out->verified = true;
        out->connected = (strcmp(f[1], "CONNECTED") == 0);
        if (n > 3 && f[3][0] != '\0') {
            pmx_strlcpy(out->assigned_ip, f[3], sizeof(out->assigned_ip));
        }
        if (n > 2 && f[2][0] != '\0' && strcmp(f[2], "SUCCESS") != 0) {
            snprintf(out->detail, sizeof(out->detail), "%s (%s)", f[1], f[2]);
        } else if (out->assigned_ip[0] != '\0') {
            snprintf(out->detail, sizeof(out->detail), "%s, %s", f[1],
                     out->assigned_ip);
        } else {
            pmx_strlcpy(out->detail, f[1], sizeof(out->detail));
        }
        break; /* first state line wins */
    }
    if (!found) {
        pmx_strlcpy(out->detail, "no state line in management reply",
                    sizeof(out->detail));
        return PMX_ERR_PARSE;
    }
    return PMX_OK;
}

static pmx_status wireguard_query(const char *tunnel, const pmx_vpn_client *client,
                                  pmx_vpn_status *out) {
    if (client == NULL || !client->found) {
        pmx_strlcpy(out->detail, "WireGuard client not found",
                    sizeof(out->detail));
        return PMX_ERR_NOT_FOUND;
    }
    /* wg.exe ships beside wireguard.exe. */
    char wg[PMX_MAX_PATH + 8];
    pmx_strlcpy(wg, client->path, PMX_MAX_PATH);
    char *slash = strrchr(wg, '\\');
    if (slash == NULL) {
        slash = strrchr(wg, '/');
    }
    char *name = slash != NULL ? slash + 1 : wg;
    pmx_strlcpy(name, "wg.exe", sizeof(wg) - (size_t)(name - wg));

    /* The tunnel's name comes from a file name, so it can hold spaces. */
    char cmd[PMX_MAX_PATH + 256];
    const char *const args[] = {"show", tunnel, "dump"};
    char text[4096];
    int code = -1;
    pmx_status st = pmx_vpn_command(cmd, sizeof(cmd), wg, args, 3);
    if (st == PMX_OK) {
        st = pmx_proc_run(cmd, 5000, &code, text, sizeof(text));
    }
    if (st == PMX_OK && code == 0) {
        st = pmx_wg_parse_dump(text, (uint64_t)time(NULL), out);
    } else {
        snprintf(out->detail, sizeof(out->detail),
                 "wg show failed (exit %d). It usually needs Administrator.",
                 code);
        st = PMX_ERR_STATE;
    }
    /* The dump starts with the tunnel's private key. */
    pmx_protect_wipe(text, sizeof(text));
    return st;
}

pmx_status pmx_vpn_query_status(pmx_vpn_runner *r, const pmx_vpn *v,
                                const pmx_vpn_client *client,
                                pmx_vpn_status *out) {
    if (r == NULL || v == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));

    char tunnel[sizeof(((vpn_entry *)0)->tunnel_name)] = "";
    char password[PMX_OVPN_PASSWORD_LEN + 1] = "";
    pmx_port port = 0;
    uint32_t pid = 0;
    pmx_mutex_lock(r->mutex);
    vpn_entry *e = entry_for(r, v->id, false);
    if (e != NULL) {
        pmx_strlcpy(tunnel, e->tunnel_name, sizeof(tunnel));
        if (e->proc != NULL && !e->busy) {
            pmx_strlcpy(password, e->secret.password, sizeof(password));
            port = e->mgmt_port;
            pid = pmx_proc_pid(e->proc);
        }
    }
    pmx_mutex_unlock(r->mutex);
    if (e == NULL) {
        pmx_strlcpy(out->detail, "not started by ProxiMight",
                    sizeof(out->detail));
        return PMX_ERR_NOT_FOUND;
    }
    if (v->kind == PMX_VPN_WIREGUARD) {
        return wireguard_query(tunnel, client, out);
    }
    if (port == 0) {
        pmx_strlcpy(out->detail, "the OpenVPN client is not running",
                    sizeof(out->detail));
        return PMX_ERR_STATE;
    }

    char reply[4096];
    pmx_status st = pmx_ovpn_ask(port, pid, password, "state", PMX_OVPN_ASK_MS,
                                 reply, sizeof(reply), out->detail,
                                 sizeof(out->detail));
    pmx_protect_wipe(password, sizeof(password));
    return st == PMX_OK ? pmx_ovpn_parse_state(reply, out) : st;
}

/*
 * pmx_ovpn.h: the control port of an OpenVPN that ProxiMight started.
 *
 * Whoever reaches that port controls the tunnel, so it asks for a password. We
 * make one up for every start and hand it over in a file, because a command line
 * can be read by every program on the PC.
 *
 * Checked against the OpenVPN 2.6 manual (management-options) and manage.c:
 *   - the password is the first line of the file, and the file is read before the
 *     port is opened. A listening port therefore means the file has done its job.
 *     (OpenVPN reads it again only when a config maps a restart to SIGHUP. Such a
 *     restart then ends the client.)
 *   - a new connection gets "ENTER PASSWORD:" without a line end and nothing
 *     else, then "SUCCESS: password is correct" or "ERROR: bad password".
 */
#ifndef PROXIMIGHT_PMX_OVPN_H
#define PROXIMIGHT_PMX_OVPN_H

#include "proximight/pmx_error.h"
#include "proximight/pmx_net.h"

PMX_BEGIN_DECLS

#define PMX_OVPN_PASSWORD_LEN 64

typedef struct pmx_ovpn_secret {
    char password[PMX_OVPN_PASSWORD_LEN + 1];
    char path[PMX_MAX_PATH]; /* UTF-8; "" once the file is gone */
    void *file;              /* keeps others from replacing the file */
} pmx_ovpn_secret;

/* A new password, in a new file in the user's temp folder. Only the current user
 * can open it, or only administrators when this process is elevated. */
pmx_status pmx_ovpn_secret_create(pmx_ovpn_secret *s);
/* Delete the file, keep the password. False when it is still there: try again. */
bool pmx_ovpn_secret_drop_file(pmx_ovpn_secret *s);
/* Delete the file and wipe the password. */
void pmx_ovpn_secret_wipe(pmx_ovpn_secret *s);
/* Delete files left behind by a crash. */
void pmx_ovpn_secret_sweep(void);

/* A loopback port nobody uses right now. */
pmx_status pmx_ovpn_free_port(pmx_port *out);

/* True when process `pid`, and nobody else, listens on 127.0.0.1:port. */
bool pmx_ovpn_port_is_ours(pmx_port port, uint32_t pid);

/* Log in on a fresh connection, send one command and collect the reply up to its
 * "END" line. Reads a bounded amount for a bounded time. On failure `out` is empty
 * and `why` says what happened; neither ever holds the password.
 *   PMX_ERR_PARSE       it does not talk like OpenVPN asking for a password;
 *                       the password was not sent
 *   PMX_ERR_PERMISSION  the password was refused
 *   PMX_ERR_TIMEOUT     no complete answer in time */
pmx_status pmx_ovpn_exchange(pmx_socket s, const char *password,
                             const char *command, int timeout_ms, char *out,
                             size_t cap, char *why, size_t why_cap);

/* The same on a connection to 127.0.0.1:port, but only if its other end is held by
 * process `pid` alone. Otherwise nothing is sent: PMX_ERR_PERMISSION. */
pmx_status pmx_ovpn_exchange_with(pmx_socket s, pmx_port port, uint32_t pid,
                                  const char *password, const char *command,
                                  int timeout_ms, char *out, size_t cap, char *why,
                                  size_t why_cap);

/* Connect to the control port and do the above, but only if the connection ends
 * at process `pid`. Anything else on that port gets nothing from us and the call
 * returns PMX_ERR_PERMISSION. */
pmx_status pmx_ovpn_ask(pmx_port port, uint32_t pid, const char *password,
                        const char *command, int timeout_ms, char *out,
                        size_t cap, char *why, size_t why_cap);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_OVPN_H */

/*
 * pmx_vpn_cmd.h: what pmx_vpn.c and pmx_vpn_run.c share about starting a client.
 */
#ifndef PROXIMIGHT_PMX_VPN_CMD_H
#define PROXIMIGHT_PMX_VPN_CMD_H

#include "proximight/pmx_vpn.h"

PMX_BEGIN_DECLS

/* A quoted command line. Fails, with `out` empty, rather than shorten one. */
pmx_status pmx_vpn_command(char *out, size_t cap, const char *exe,
                           const char *const *args, size_t count);
/* Runs in the config's folder, where its relative file names belong. */
pmx_status pmx_vpn_openvpn_command(char *out, size_t cap, const char *exe,
                                   const char *config, const char *port,
                                   const char *password_file);

/* Does this OpenVPN config set anything about the control port itself? Returns the
 * line number and the option, or 0. A plain "management" line would lose against
 * our command line, but the others change how the port works: OpenVPN then waits
 * for a program that is not there, or connects out instead of listening. "config"
 * counts too, because it brings in a file nobody has looked at. A line OpenVPN
 * cannot read gives its number and "". */
int pmx_vpn_own_control(const char *text, char *what, size_t cap);
/* The same for a file, with a sentence for the user on failure. */
pmx_status pmx_vpn_check_control(const char *path, char *why, size_t cap);

/* How long OpenVPN may take to open its control port. For the tests. */
void pmx_vpn_runner_set_start_limit(pmx_vpn_runner *r, uint64_t ms);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_VPN_CMD_H */

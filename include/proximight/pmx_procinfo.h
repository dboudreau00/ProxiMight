/*
 * pmx_procinfo.h — attribute a connection to the owning OS process.
 *
 * This is the piece a per-application proxifier needs to answer "which app
 * opened this connection?". On Windows it reads the system's connection tables
 * (GetExtendedTcpTable, GetExtendedUdpTable) and resolves the PID to an image
 * name/path. The WinDivert backend learns most owners from the driver and asks
 * here when the driver's report is missing.
 *
 * Implemented for Windows. Other platforms return PMX_ERR_UNSUPPORTED.
 */
#ifndef PROXIMIGHT_PMX_PROCINFO_H
#define PROXIMIGHT_PMX_PROCINFO_H

#include "proximight/pmx_error.h"
#include "proximight/pmx_nat.h" /* pmx_conn_key */

#include <wchar.h>

PMX_BEGIN_DECLS

typedef struct pmx_proc_info {
    uint32_t pid;
    uint64_t started;       /* tells a reused pid; 0 for the system                 */
    char name[PMX_MAX_APP]; /* image base name, e.g. "chrome.exe"                   */
    char path[PMX_MAX_PATH]; /* full image path                                     */
    /* What is there is not the whole truth: it could not be read, does not fit or has
     * no spelling in UTF-8. A rule must not take it for a program it does not know. */
    bool name_unsure, path_unsure;
    /* Name and path are the ones it was started by. If its file goes by another name now,
     * this is it: updaters rename a program while it runs, and it can be started by a
     * short name like LONGNA~1.EXE. Rules for either name are meant for it. */
    char now_name[PMX_MAX_APP];
    char now_path[PMX_MAX_PATH];
} pmx_proc_info;

/* Resolve a PID to its image name/path. */
pmx_status pmx_procinfo_for_pid(uint32_t pid, pmx_proc_info *out);

/* Every UDP socket there is: `family` is what it can send as, so a socket for both
 * families comes twice. False when they cannot be listed. */
typedef void (*pmx_udp_port_fn)(void *user, uint8_t family, uint16_t lport, uint32_t pid);
bool pmx_procinfo_udp_ports(pmx_udp_port_fn fn, void *user);

/* Fill in the names from what Windows says, of any length and NULL when it does not:
 * the native path it was started by (\Device\HarddiskVolume2\...) and where its file is
 * now (C:\...). */
void pmx_procinfo_from_paths(pmx_proc_info *out, const wchar_t *started, const wchar_t *now);

/* Find the process owning the TCP connection with this local port (first
 * match). Addresses/ports are host byte order. Convenient for tests and for the
 * common case where the local port uniquely identifies a client socket. */
pmx_status pmx_procinfo_by_local_port(pmx_port local_port, pmx_proc_info *out);

/* Precise 4-tuple match (host byte order; pass 0 for a field to ignore it).
 * Preferred by the redirection backend, which knows the full tuple. */
pmx_status pmx_procinfo_for_tcp(uint32_t local_addr, pmx_port local_port,
                                uint32_t remote_addr, pmx_port remote_port,
                                pmx_proc_info *out);

/* The processes that can be behind an outbound connection, IPv4 or IPv6, TCP or UDP.
 * TCP needs all four endpoints to match, so there is one at most. UDP sockets have no
 * destination in the system's tables, and several processes can share a local address
 * and port: then it was one of them. Returns how many there are, which can be more than
 * `max`. */
size_t pmx_procinfo_owners(const pmx_conn_key *key, uint32_t *pid, size_t max);

/* The same when there is exactly one. PMX_ERR_STATE when there are several. */
pmx_status pmx_procinfo_owner(const pmx_conn_key *key, uint32_t *pid);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_PROCINFO_H */

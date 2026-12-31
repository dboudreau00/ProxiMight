/*
 * pmx_windivert_system.h: what the WinDivert backend needs from Windows.
 *
 * One table of functions, so that tests/test_windivert_backend.c can run the whole
 * backend with a driver of its own: without the real one, without administrator
 * rights, and without touching the connections or the DNS cache of the PC it runs on.
 */
#ifndef PROXIMIGHT_PMX_WINDIVERT_SYSTEM_H
#define PROXIMIGHT_PMX_WINDIVERT_SYSTEM_H

#include "pmx_windivert_api.h"
#include "proximight/pmx_nat.h"
#include "proximight/pmx_procinfo.h"

PMX_BEGIN_DECLS

typedef struct pmx_wd_server {
    uint8_t family; /* 4 or 6 */
    uint8_t ip[16]; /* as in pmx_conn_key */
} pmx_wd_server;

typedef void (*pmx_wd_connection_fn)(void *user, const pmx_conn_key *k);

typedef struct pmx_wd_system {
    /* The driver library, verified. NULL with the reason. Called at every start. */
    const pmx_wd_api *(*load)(pmx_platform_state *state, char *detail, size_t size);
    /* Around the first open, which is when Windows starts the driver. before_open makes
     * sure it will be the verified one, after_open that it was. Each says no with one
     * plain sentence. after_open follows every before_open that said yes, on the same
     * thread, also when the open failed. */
    bool (*before_open)(char *detail, size_t size);
    bool (*after_open)(bool opened, char *detail, size_t size);

    /* The DNS servers Windows is configured to use. False when they cannot be read. */
    bool (*dns_servers)(pmx_wd_server *out, size_t cap, size_t *count);
    void (*forget_names)(void); /* empty Windows' DNS cache */

    /* For pmx_reports_create(). */
    size_t report_reads;
    uint16_t (*mark)(void);

    /* As pmx_procinfo_udp_ports(). */
    bool (*udp_ports)(pmx_udp_port_fn fn, void *user);
    /* As pmx_procinfo_owners(): all processes that can be behind it, and how many. */
    size_t (*owners)(const pmx_conn_key *k, uint32_t *pid, size_t max);
    uint64_t (*started)(uint32_t pid); /* tells a reused process id, 0 = unknown */
    uint64_t (*now)(void);             /* on the same clock                      */
    bool (*program)(uint32_t pid, pmx_proc_info *info);

    /* Is this the DHCP server one of the adapters has its address from? */
    bool (*dhcp_server)(const pmx_conn_key *k);
    uint32_t (*dhcp_client)(void); /* the process of Windows' DHCP client, 0 = unknown */

    /* End a connection inside Windows, without a packet. False when that is not
     * possible: there is no such call for IPv6. */
    bool (*end_connection)(const pmx_conn_key *k);
    /* Every TCP connection of this PC that can still send something. False when they
     * cannot be listed. */
    bool (*each_connection)(pmx_wd_connection_fn fn, void *user);
} pmx_wd_system;

extern const pmx_wd_system pmx_wd_windows;

/* pmx_backend_platform_create() uses this with pmx_wd_windows. */
pmx_backend *pmx_backend_windivert_create_on(const pmx_wd_system *sys);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_WINDIVERT_SYSTEM_H */

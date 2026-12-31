/*
 * pmx_windivert_api.h: the part of the WinDivert 2.2 interface ProxiMight uses,
 * and the loader that fetches it at run time.
 *
 * The program neither ships the driver nor links against it. The user puts
 * WinDivert.dll and WinDivert64.sys beside the executable; without them everything
 * else works and pmx_backend_platform_probe() says what is missing. The
 * declarations below were written from the WinDivert 2.2 documentation. Their
 * layout is part of the driver's binary interface, so it is asserted.
 */
#ifndef PROXIMIGHT_PMX_WINDIVERT_API_H
#define PROXIMIGHT_PMX_WINDIVERT_API_H

#include "proximight/pmx_backend.h"

#include <winsock2.h>
#include <windows.h>

PMX_BEGIN_DECLS

/* Layers, events, flags, parameters: documentation sections 5.1, 5.2, 5.4, 5.11 */
enum { PMX_WD_LAYER_NETWORK = 0, PMX_WD_LAYER_SOCKET = 3 };
enum { PMX_WD_EVENT_SOCKET_CONNECT = 4, PMX_WD_EVENT_SOCKET_CLOSE = 7 };
#define PMX_WD_FLAG_SNIFF 0x0001u
#define PMX_WD_FLAG_DROP 0x0002u
#define PMX_WD_FLAG_RECV_ONLY 0x0004u
#define PMX_WD_FLAG_SEND_ONLY 0x0008u
enum {
    PMX_WD_PARAM_QUEUE_LENGTH = 0,
    PMX_WD_PARAM_QUEUE_TIME = 1,
    PMX_WD_PARAM_QUEUE_SIZE = 2,
    PMX_WD_PARAM_VERSION_MAJOR = 3,
    PMX_WD_PARAM_VERSION_MINOR = 4
};
enum { PMX_WD_SHUTDOWN_RECV = 1, PMX_WD_SHUTDOWN_BOTH = 3 };
#define PMX_WD_BATCH_MAX 255

typedef struct pmx_wd_network {
    UINT32 if_index;
    UINT32 sub_if_index;
} pmx_wd_network;

/* Addresses are host order, least significant word first; IPv4 is mapped into
 * IPv6 as ::ffff:a.b.c.d. */
typedef struct pmx_wd_socket {
    UINT64 endpoint;
    UINT64 parent_endpoint;
    UINT32 pid;
    UINT32 laddr[4];
    UINT32 raddr[4];
    UINT16 lport;
    UINT16 rport;
    UINT8 proto;
} pmx_wd_socket;

#pragma warning(push)
#pragma warning(disable : 4201 4214) /* nameless union, small bit fields */
typedef struct pmx_wd_address {
    INT64 timestamp;
    UINT32 layer : 8;
    UINT32 event : 8;
    UINT32 sniffed : 1;
    UINT32 outbound : 1;
    UINT32 loopback : 1;
    UINT32 impostor : 1;
    UINT32 ipv6 : 1;
    UINT32 ip_checksum : 1;
    UINT32 tcp_checksum : 1;
    UINT32 udp_checksum : 1;
    UINT32 reserved1 : 8;
    UINT32 reserved2;
    union {
        pmx_wd_network network;
        pmx_wd_socket socket;
        UINT8 reserved3[64];
    };
} pmx_wd_address;
#pragma warning(pop)

_Static_assert(sizeof(pmx_wd_address) == 80, "WINDIVERT_ADDRESS is 80 bytes");
_Static_assert(offsetof(pmx_wd_address, network) == 16, "layer data starts at 16");
_Static_assert(offsetof(pmx_wd_socket, pid) == 16, "Socket.ProcessId");
_Static_assert(offsetof(pmx_wd_socket, laddr) == 20, "Socket.LocalAddr");
_Static_assert(offsetof(pmx_wd_socket, raddr) == 36, "Socket.RemoteAddr");
_Static_assert(offsetof(pmx_wd_socket, lport) == 52, "Socket.LocalPort");
_Static_assert(offsetof(pmx_wd_socket, proto) == 56, "Socket.Protocol");

typedef struct pmx_wd_api {
    HANDLE (*open)(const char *filter, int layer, INT16 priority, UINT64 flags);
    BOOL (*recv_ex)(HANDLE h, void *packet, UINT size, UINT *received,
                    UINT64 flags, pmx_wd_address *addr, UINT *addr_size,
                    OVERLAPPED *ov);
    BOOL (*send_ex)(HANDLE h, const void *packet, UINT size, UINT *sent,
                    UINT64 flags, const pmx_wd_address *addr, UINT addr_size,
                    OVERLAPPED *ov);
    BOOL (*shutdown)(HANDLE h, int how);
    BOOL (*close)(HANDLE h);
    BOOL (*set_param)(HANDLE h, int param, UINT64 value);
    BOOL (*get_param)(HANDLE h, int param, UINT64 *value);
    HANDLE (*copy)(HANDLE h); /* another handle for the same open device, or NULL */
} pmx_wd_api;

/* Check the files beside the program without loading them. `dir` NULL means the
 * program's own folder. */
pmx_platform_state pmx_wd_check(const wchar_t *dir, char *detail, size_t size);

/* Load the library, once per process. Only the pinned release, only from the
 * program's own folder, and both files stay locked against change from before they
 * are hashed for as long as the program runs: an elevated process must not run
 * someone else's DLL. NULL on failure, with the reason in *state and `detail`. */
const pmx_wd_api *pmx_wd_load(pmx_platform_state *state, char *detail,
                              size_t size);

/* The verified WinDivert64.sys by its real path, once pmx_wd_load has succeeded. */
const wchar_t *pmx_wd_driver_path(void);

/* Whether an open file is the pinned WinDivert64.sys. */
bool pmx_wd_is_release_driver(HANDLE file);

/* One failed read means little. It is over when the handle was shut down or is not one
 * of the driver any more, or when nothing at all has worked for a while. *failing_ms is
 * for this function alone: 0 at first, and again after every read that works. */
bool pmx_wd_is_over(DWORD error, uint64_t *failing_ms);

/* What a failed open means, as one plain sentence. */
const char *pmx_wd_open_error(DWORD error);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_WINDIVERT_API_H */

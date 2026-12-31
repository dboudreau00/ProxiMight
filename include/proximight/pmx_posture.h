/*
 * pmx_posture.h: which holes the kill switch leaves open, decided away from the
 * operating system so it can be tested.
 *
 * Input: the allowlisted endpoints (already resolved to addresses), the policy
 * switches, and what the network adapters report. Output: a flat list of holes.
 * The platform firewall blocks everything and then opens exactly this list,
 * plus loopback.
 *
 * Holes are for connections that start here. A connection that starts anywhere
 * else is refused, whoever it comes from: its answers would leave the machine on a
 * port no hole is about. What has to be let in all the same is the DHCP server's
 * offer and the neighbour messages that keep an IPv6 link alive.
 *
 * Every hole and why it exists:
 *   ENDPOINT  a proxy or VPN endpoint, on its own port, for every program.
 *   PING      ICMP echo to the same address, for the checker and the path trace.
 *             Windows sends echoes on behalf of the program, so this hole cannot
 *             be limited to ProxiMight. It says no more to the proxy than a
 *             connection to its port does.
 *   DNS       port 53 of the DNS servers Windows is configured to use. Without
 *             it a proxy given by name could never be looked up again. With
 *             "block DNS" on, only ProxiMight may use it.
 *             The redirect takes ProxiMight's question off the wire and puts it
 *             back, and Windows then calls the sender "System". A second rule lets
 *             that in, but only from the source ports ProxiMight's own DNS client
 *             uses, or a program could have the real System send for it.
 *   DHCP      UDP 67 to the DHCP servers and to 255.255.255.255. Without it the
 *             machine loses its address when the lease ends.
 *   ND        neighbour solicitation and advertisement on the local link, what ARP
 *             is for IPv4. Also when IPv6 is blocked: Windows gives its router up
 *             after a minute without an answer, and then sends nothing over IPv6
 *             any more that the redirect could take to a proxy.
 *             Only when IPv6 is allowed: router solicitation, multicast listener
 *             reports, and DHCPv6 to its own multicast address. IPv6 does not
 *             work for long without them.
 */
#ifndef PROXIMIGHT_PMX_POSTURE_H
#define PROXIMIGHT_PMX_POSTURE_H

#include "proximight/pmx_lockdown.h"

PMX_BEGIN_DECLS

/* Network byte order; a v4 address uses the first four bytes. */
typedef struct pmx_addr {
    uint8_t b[16];
    bool v6;
} pmx_addr;

typedef struct pmx_net_prefix {
    pmx_addr net;
    uint8_t len;
} pmx_net_prefix;

typedef enum pmx_hole_kind {
    PMX_HOLE_ENDPOINT = 0,
    PMX_HOLE_PING,
    PMX_HOLE_DNS,
    PMX_HOLE_DHCP,
    PMX_HOLE_ND
} pmx_hole_kind;

#define PMX_PROTO_ANY 0
#define PMX_PROTO_ICMP 1
#define PMX_PROTO_TCP 6
#define PMX_PROTO_UDP 17
#define PMX_PROTO_ICMPV6 58

typedef struct pmx_hole {
    pmx_hole_kind kind;
    pmx_net_prefix to;
    uint8_t proto;  /* PMX_PROTO_ANY = every protocol                       */
    uint16_t port;  /* remote port, or the ICMP type; 0 = every one         */
    bool self_only; /* ProxiMight's own process                             */
} pmx_hole;

#define PMX_FACTS_MAX 64

/* What the adapters say right now. */
typedef struct pmx_net_facts {
    pmx_addr dns[PMX_FACTS_MAX];
    size_t dns_count;
    pmx_addr dhcp[PMX_FACTS_MAX];
    size_t dhcp_count;
    pmx_net_prefix onlink6[PMX_FACTS_MAX];
    size_t onlink6_count;
    pmx_addr own[PMX_FACTS_MAX]; /* this machine's addresses: always reachable */
    size_t own_count;
    uint16_t dns_from, dns_to; /* source ports of ProxiMight's DNS client; 0 = no
                                  such client                                */
} pmx_net_facts;

typedef struct pmx_posture {
    pmx_net_facts facts;
    pmx_hole *holes; /* owned */
    size_t count;
    size_t endpoints; /* endpoints that got a hole (loopback ones included)  */
    size_t rejected;  /* endpoints that are not a usable address: stay closed */
    size_t v6_closed; /* IPv6 endpoints closed by policy                     */
} pmx_posture;

/* Numeric addresses only. */
bool pmx_addr_parse(const char *text, pmx_addr *out);
bool pmx_addr_is_loopback(const pmx_addr *a);
bool pmx_addr_equal(const pmx_addr *a, const pmx_addr *b);

/* Adding a fact skips duplicates, loopback and unusable addresses. */
void pmx_facts_add_dns(pmx_net_facts *f, const pmx_addr *a);
void pmx_facts_add_dhcp(pmx_net_facts *f, const pmx_addr *a);
void pmx_facts_add_onlink6(pmx_net_facts *f, const pmx_addr *a, uint8_t len);
void pmx_facts_add_own(pmx_net_facts *f, const pmx_addr *a);
bool pmx_facts_equal(const pmx_net_facts *a, const pmx_net_facts *b);

pmx_status pmx_posture_build(const pmx_fw_endpoint *eps, size_t count,
                             const pmx_lockdown_policy *policy,
                             const pmx_net_facts *facts, pmx_posture *out);
void pmx_posture_free(pmx_posture *p);

/*
 * The same posture as the filter rules the platform installs, one to one.
 *
 * PACKET rules see every outgoing packet, but know neither ports nor programs.
 * CONNECT rules see each new connection or datagram exchange with both, and
 * narrow the addresses that PACKET opens. TRANSPORT does the same for every single TCP
 * segment, which knows no program: Windows answers a stranger's knock on a closed port
 * without asking CONNECT or ACCEPT. ACCEPT rules see what others start:
 * incoming connections, the first datagram of a stranger, pings. ICMP_ERROR is the
 * errors this machine sends about packets it got. FORWARD is traffic of virtual
 * machines behind this one. Within a layer the matching rule with the highest
 * weight decides, no match permits, and a packet needs every layer's permission.
 */
typedef enum pmx_rule_layer {
    PMX_RULE_PACKET = 0,
    PMX_RULE_CONNECT,
    PMX_RULE_TRANSPORT,
    PMX_RULE_ACCEPT,
    PMX_RULE_ICMP_ERROR,
    PMX_RULE_FORWARD,
    PMX_RULE__COUNT
} pmx_rule_layer;

typedef struct pmx_fw_rule {
    pmx_rule_layer layer;
    bool v6;
    bool permit;
    uint8_t weight;
    const char *why;
    bool loopback;     /* matches traffic that stays on this machine          */
    bool has_net;      /* false: every address                                */
    pmx_net_prefix to;
    uint8_t proto;     /* as in pmx_hole; not for PACKET                      */
    uint16_t port;     /* the other side's port, or the ICMP type; ditto      */
    uint16_t local_from; /* this side's port, a range; 0 = every one          */
    uint16_t local_to;
    bool self_only;    /* only ProxiMight's own process; CONNECT only         */
    bool put_back;     /* only what Windows calls "System"; CONNECT only      */
} pmx_fw_rule;

/* *out is allocated; free() it. The first PMX_BASE_RULES do not depend on any
 * address and include everything that blocks by default. */
#define PMX_BASE_RULES 22
pmx_status pmx_posture_rules(const pmx_posture *p, pmx_fw_rule **out,
                             size_t *count);

/* Would this packet get out? Answers what the rules above add up to, without
 * walking them; test_posture.c holds the two together. */
bool pmx_posture_permits(const pmx_posture *p, const pmx_addr *to, uint8_t proto,
                         uint16_t port, bool own_process);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_POSTURE_H */

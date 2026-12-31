/*
 * pmx_nat.h: the connection table behind transparent redirection.
 *
 * Every outbound connection the backend judges gets one entry, keyed by the five
 * values that identify it: address family and protocol, both addresses, both
 * ports. The entry holds the verdict and is what later packets are checked
 * against. A relayed TCP connection also owns an ALIAS, a port number that
 * stands for it on the relay's side:
 *
 *   application   10.0.0.5:52344 -> 93.184.216.34:443
 *   relay sees    127.0.0.1:<alias> -> 127.0.0.1:<relay>
 *
 * Aliases are unique per address family, so two connections that happen to share
 * a local port, or an IPv4 and an IPv6 connection with the same numbers, can
 * never be taken for each other.
 *
 * What the table guarantees: a packet of a relayed or refused connection is never
 * passed to its real destination, whatever is lost or runs out.
 *   - A full table refuses the new connection. It never forgets a live one.
 *   - A local port that carried a relayed or refused connection is GUARDED: a
 *     later packet from it that matches no entry is refused, not passed. The
 *     guard ends when a new connection from that port is judged direct. While a
 *     verdict is awaited such packets are dropped.
 *   - A packet from a port that was never guarded passes on one array lookup,
 *     which is what keeps ordinary traffic cheap.
 *
 * One thread owns the table; there are no locks. The clock is passed in and
 * nothing here touches the system, so tests/test_nat.c covers it completely.
 */
#ifndef PROXIMIGHT_PMX_NAT_H
#define PROXIMIGHT_PMX_NAT_H

#include "proximight/pmx_error.h"

PMX_BEGIN_DECLS

#define PMX_PROTO_TCP 6
#define PMX_PROTO_UDP 17

/* TCP header flags, as they sit in the header. */
#define PMX_TCP_FIN 0x01u
#define PMX_TCP_SYN 0x02u
#define PMX_TCP_RST 0x04u
#define PMX_TCP_ACK 0x10u

/* A connection as the application sees it. Zero the whole struct before filling
 * it in: it is hashed and compared as bytes. */
typedef struct pmx_conn_key {
    uint8_t family;    /* 4 or 6                                          */
    uint8_t proto;     /* PMX_PROTO_*                                     */
    uint16_t lport;    /* this machine's port, host order                 */
    uint16_t rport;    /* the destination's port, host order              */
    uint8_t laddr[16]; /* network order; IPv4 uses the first four bytes   */
    uint8_t raddr[16];
} pmx_conn_key;

typedef enum pmx_nat_state {
    PMX_NAT_FREE = 0,
    PMX_NAT_PENDING, /* first packet is held, no verdict yet               */
    PMX_NAT_DIRECT,  /* packets pass unchanged                             */
    PMX_NAT_REFUSED, /* nothing passes; the application is told            */
    PMX_NAT_RELAYED, /* packets go to the relay under `alias`              */
    PMX_NAT_DEAD     /* was relayed and is over; nothing passes            */
} pmx_nat_state;

typedef struct pmx_nat_entry {
    pmx_conn_key key;
    pmx_nat_state state;
    uint16_t alias;       /* TCP only: the relay-side port, 0 when none     */
    uint16_t dns_id[4];   /* UDP to port 53: ids of the latest questions    */
    uint8_t dns_n;        /* how many were stored, modulo the ring          */
    bool answered;        /* the relay has answered the SYN                 */
    bool fin_app, fin_relay;
    bool replaced;        /* a new connection has the key: see pmx_nat_settle */
    uint32_t isn;         /* sequence number of the SYN that opened it      */
    uint32_t app_ack;     /* the application's latest acknowledgment number */
    uint32_t app_next;    /* sequence number after its latest segment       */
    uint32_t relay_next;  /* same for what was sent to the application      */
    uint32_t if_index, sub_if_index; /* where answers must be injected      */
    uint64_t opened_ms, last_ms;
    int64_t born;         /* the driver's time stamp of the first packet    */
    uint64_t tag;         /* the caller's own id for this connection        */
    uint32_t generation;  /* changes every time the slot is reused          */
    uint32_t next;        /* hash chain, internal                           */
} pmx_nat_entry;

/* What to do with a packet. */
typedef enum pmx_nat_act {
    PMX_NAT_PASS = 0, /* send it on unchanged                               */
    PMX_NAT_ASK,      /* a new connection: hold the packet, get a verdict   */
    PMX_NAT_WAIT,     /* the verdict is still out: hold it, or ignore a
                         repeated SYN                                       */
    PMX_NAT_TO_RELAY, /* rewrite it to the relay                            */
    PMX_NAT_TO_APP,   /* rewrite it to the application                      */
    PMX_NAT_REFUSE,   /* do not send it, and tell the application           */
    PMX_NAT_DROP      /* do not send it                                     */
} pmx_nat_act;

typedef struct pmx_nat pmx_nat;

/* `capacity` connections in total. At most half of them may be UDP, and those are
 * recycled when the table is under pressure, so UDP can never starve TCP. */
pmx_nat *pmx_nat_create(size_t capacity);
void pmx_nat_destroy(pmx_nat *n);

/* The numbers of a TCP segment that the table follows. */
typedef struct pmx_tcp_info {
    uint8_t flags;
    uint32_t seq, ack;
    uint32_t payload;
    int64_t at; /* the driver's time stamp, filled in by the caller */
} pmx_tcp_info;

/* An outbound TCP segment from an application. *out is the entry it belongs to, or
 * NULL when the packet passes without one or the table is full.
 *
 * For TCP and UDP: the driver can deliver two packets in the wrong order. One that is
 * older than the entry, or than the last change of the UDP port's user, was sent by
 * somebody else, and is dropped. */
pmx_nat_act pmx_nat_tcp_out(pmx_nat *n, const pmx_conn_key *k,
                            const pmx_tcp_info *t, uint64_t now_ms,
                            pmx_nat_entry **out);

/* A segment from the relay to `alias`. TO_APP with the entry, or DROP. */
pmx_nat_act pmx_nat_tcp_from_relay(pmx_nat *n, uint8_t family, uint16_t alias,
                                   const pmx_tcp_info *t, uint64_t now_ms,
                                   pmx_nat_entry **out);

/* An outbound UDP datagram from an application, with the driver's time stamp. */
pmx_nat_act pmx_nat_udp_out(pmx_nat *n, const pmx_conn_key *k, uint64_t now_ms,
                            int64_t at, pmx_nat_entry **out);

/* Somebody else uses this UDP port since `at`, or nobody does. UDP has no first packet
 * that would tell one program's exchange from the next one's between the same
 * endpoints, so everything decided for an earlier datagram from this port is void. */
void pmx_nat_udp_user(pmx_nat *n, uint8_t family, uint16_t lport, int64_t at);
/* When that was last said, 0 = never. */
int64_t pmx_nat_udp_since(const pmx_nat *n, uint8_t family, uint16_t lport);

/* The same for every port: changes of the user may have been missed. */
void pmx_nat_udp_doubt(pmx_nat *n, int64_t at);

/* The entry for a key, or NULL. Does not count as traffic. */
pmx_nat_entry *pmx_nat_find(pmx_nat *n, const pmx_conn_key *k);

/* A stable reference to an entry that may be reused before the answer is back. */
uint32_t pmx_nat_slot(const pmx_nat *n, const pmx_nat_entry *e);
/* NULL when the slot has been reused since `generation`. */
pmx_nat_entry *pmx_nat_at(pmx_nat *n, uint32_t slot, uint32_t generation);

/* Settle a PENDING entry as DIRECT, REFUSED or RELAYED. False when it was not
 * pending any more. An entry whose key went to a new connection in the meantime can
 * still be settled, because packets may be held for it. It is `replaced`, nothing else
 * finds it, and the caller ends it with pmx_nat_forget(). */
bool pmx_nat_settle(pmx_nat *n, pmx_nat_entry *e, pmx_nat_state verdict,
                    uint64_t now_ms);

/* Drop a PENDING entry as if its first packet had never been seen, so that the
 * application's next attempt is judged afresh. Also for one that was replaced. */
void pmx_nat_forget(pmx_nat *n, pmx_nat_entry *e);

/* A relayed connection is over (it was reset). Nothing of it passes any more. */
void pmx_nat_kill(pmx_nat *n, pmx_nat_entry *e, uint64_t now_ms);

/* Free what has run its course. Looks at up to `budget` slots per call and picks
 * up where it left off. `on_free` (optional) sees each entry before it goes. */
typedef void (*pmx_nat_visit_fn)(void *user, pmx_nat_entry *e);
void pmx_nat_sweep(pmx_nat *n, uint64_t now_ms, size_t budget,
                   pmx_nat_visit_fn on_free, void *user);

/* Visit every entry in `state`. */
void pmx_nat_each(pmx_nat *n, pmx_nat_state state, pmx_nat_visit_fn fn,
                  void *user);

/* Never hand out this port as an alias (the relay's own port). */
void pmx_nat_reserve_alias(pmx_nat *n, uint8_t family, uint16_t port);

bool pmx_nat_guarded(const pmx_nat *n, uint8_t family, uint16_t lport);
size_t pmx_nat_count(const pmx_nat *n);
size_t pmx_nat_count_state(const pmx_nat *n, pmx_nat_state state);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_NAT_H */

/*
 * pmx_windivert_packet.h: reads and rewrites one IP packet in place.
 *
 * Pure functions over bytes, no driver and no system calls, so every offset and
 * checksum rule is covered by tests/test_packet.c. Ports, sequence and
 * acknowledgment numbers are host order. Addresses are network order in 16 bytes,
 * IPv4 in the first four with the rest zero, exactly as in pmx_conn_key.
 */
#ifndef PROXIMIGHT_PMX_WINDIVERT_PACKET_H
#define PROXIMIGHT_PMX_WINDIVERT_PACKET_H

#include "proximight/pmx_nat.h"

PMX_BEGIN_DECLS

typedef struct pmx_packet {
    uint8_t *ip;       /* first byte of the IP header                          */
    uint32_t size;     /* the whole packet, headers included                   */
    uint32_t l4;       /* offset of the TCP or UDP header                      */
    uint32_t data;     /* offset of what the application sent                  */
    uint32_t data_len;
    uint8_t family;    /* 4 or 6                                               */
    uint8_t proto;     /* PMX_PROTO_TCP or PMX_PROTO_UDP, 0 for anything else  */
    uint16_t sport, dport;
    pmx_tcp_info tcp;  /* TCP only                                             */
} pmx_packet;

/* Read the packet at `buf`. False when the bytes are not a complete IP packet;
 * `p->size` is valid whenever it returns true, also for protocols it does not
 * know, so a batch can be walked packet by packet. */
bool pmx_packet_parse(void *buf, size_t avail, pmx_packet *p);

/* The connection an outbound packet belongs to, as its sender sees it. */
void pmx_packet_key(const pmx_packet *p, pmx_conn_key *k);

/* Give a packet new endpoints and correct checksums. With `l4_ok` the TCP or UDP
 * checksum it carries is correct and is only adjusted, which spares reading the
 * payload; otherwise it is computed. The IPv4 header checksum is always computed. */
void pmx_packet_readdress(pmx_packet *p, const uint8_t src[16], uint16_t sport,
                          const uint8_t dst[16], uint16_t dport, bool l4_ok);

/* Compute both checksums from scratch. */
void pmx_packet_checksum(pmx_packet *p);

/* Whether the checksums in the packet are correct. IPv6 has none in its header and
 * counts as correct there. */
void pmx_packet_verify(const pmx_packet *p, bool *ip_ok, bool *l4_ok);

/* The segment size a SYN announces, or 0. */
uint16_t pmx_packet_mss(const pmx_packet *p);

/* Raise it to `most`, or to half of the window the SYN announces if that is smaller:
 * Windows acknowledges every second segment at once, but a single one only after some
 * 40 ms, and a program with a small receive buffer would wait that long for every
 * bufferful. False when there is nothing to raise. Leaves the checksum to the caller. */
bool pmx_packet_raise_mss(pmx_packet *p, uint16_t most);

/* Make a segment with an urgent byte (Telnet, FTP) an ordinary one: the byte then stays
 * in its place in the stream. Windows would hand it to the relay out of order when it
 * comes before the connection was accepted. False when it is not urgent. Leaves the
 * checksum to the caller. */
bool pmx_packet_not_urgent(pmx_packet *p);

#define PMX_PACKET_REPLY_MAX 1280

/* A bare TCP segment from the destination to the application of `k`. Returns its
 * size. `out` holds at least PMX_PACKET_REPLY_MAX bytes. */
size_t pmx_packet_build_tcp(uint8_t *out, const pmx_conn_key *k, uint8_t flags,
                            uint32_t seq, uint32_t ack, uint16_t window);

/* The ICMP answer "port unreachable" to `p`, from its destination to its
 * sender. */
size_t pmx_packet_build_unreachable(uint8_t *out, const pmx_packet *p);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_WINDIVERT_PACKET_H */

#include "pmx_windivert_packet.h"

#include <string.h>

#define IPV4_MIN 20u
#define IPV6_MIN 40u
#define TCP_MIN 20u
#define UDP_MIN 8u
#define ICMP_HDR 8u

static uint16_t rd16(const uint8_t *b) { return (uint16_t)((b[0] << 8) | b[1]); }
static uint32_t rd32(const uint8_t *b) {
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) | b[3];
}
static void wr16(uint8_t *b, uint16_t v) {
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}
static void wr32(uint8_t *b, uint32_t v) {
    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

/* ---- checksums ---------------------------------------------------------- */

/* One's complement sum in memory order, folded to 16 bits. The Internet checksum
 * does not care about byte order as long as every part agrees on one. `len` must
 * be even except for the last part. */
static uint64_t sum(const uint8_t *d, size_t len, uint64_t acc) {
    while (len >= 8) {
        uint64_t w;
        memcpy(&w, d, 8);
        acc += (w & 0xFFFFFFFFu) + (w >> 32);
        d += 8;
        len -= 8;
    }
    while (len >= 2) {
        uint16_t w;
        memcpy(&w, d, 2);
        acc += w;
        d += 2;
        len -= 2;
    }
    if (len != 0) {
        uint8_t last[2] = {d[0], 0};
        uint16_t w;
        memcpy(&w, last, 2);
        acc += w;
    }
    return acc;
}

static uint16_t fold(uint64_t acc) {
    while (acc >> 16) {
        acc = (acc & 0xFFFFu) + (acc >> 16);
    }
    return (uint16_t)acc;
}

/* RFC 1624: take the old words out of a correct checksum, put the new ones in. */
static void adjust(uint8_t *field, uint16_t removed, uint16_t added) {
    uint16_t c;
    memcpy(&c, field, 2);
    c = (uint16_t)~fold((uint64_t)(uint16_t)~c + (uint16_t)~removed + added);
    memcpy(field, &c, 2);
}

static uint8_t *l4_checksum_field(const pmx_packet *p) {
    return p->ip + p->l4 + (p->proto == PMX_PROTO_TCP ? 16u : 6u);
}

static void put_ip_checksum(uint8_t *ip) {
    uint16_t c;
    ip[10] = ip[11] = 0;
    c = (uint16_t)~fold(sum(ip, (size_t)(ip[0] & 0x0F) * 4, 0));
    memcpy(ip + 10, &c, 2);
}

/* `proto` is the number in the pseudo header. */
static uint16_t l4_checksum(const uint8_t *ip, uint8_t family, uint32_t l4,
                            uint32_t size, uint8_t proto) {
    uint32_t len = size - l4;
    uint8_t pseudo[8] = {0};
    wr32(pseudo, len);
    pseudo[7] = proto;
    uint64_t acc = sum(pseudo, 8, 0);
    acc = family == 4 ? sum(ip + 12, 8, acc) : sum(ip + 8, 32, acc);
    return (uint16_t)~fold(sum(ip + l4, len, acc));
}

void pmx_packet_checksum(pmx_packet *p) {
    if (p->family == 4) {
        put_ip_checksum(p->ip);
    }
    if (p->proto == 0) {
        return;
    }
    uint8_t *field = l4_checksum_field(p);
    field[0] = field[1] = 0;
    uint16_t c = l4_checksum(p->ip, p->family, p->l4, p->size, p->proto);
    if (c == 0 && p->proto == PMX_PROTO_UDP) {
        c = 0xFFFF; /* zero means "none" in UDP */
    }
    memcpy(field, &c, 2);
}

void pmx_packet_verify(const pmx_packet *p, bool *ip_ok, bool *l4_ok) {
    /* A correct checksum makes the sum over everything it covers all ones. */
    *ip_ok = p->family != 4 ||
             fold(sum(p->ip, (size_t)(p->ip[0] & 0x0F) * 4, 0)) == 0xFFFF;
    *l4_ok = p->proto != 0 &&
             l4_checksum(p->ip, p->family, p->l4, p->size, p->proto) == 0;
}

/* ---- reading ------------------------------------------------------------ */

bool pmx_packet_parse(void *buf, size_t avail, pmx_packet *p) {
    uint8_t *b = (uint8_t *)buf;
    memset(p, 0, sizeof(*p));
    if (avail < 1) {
        return false;
    }
    uint32_t off, size;
    uint8_t proto;
    bool first_fragment = true;
    if ((b[0] >> 4) == 4) {
        if (avail < IPV4_MIN) {
            return false;
        }
        off = (uint32_t)(b[0] & 0x0F) * 4;
        size = rd16(b + 2);
        if (off < IPV4_MIN || size < off || size > avail) {
            return false;
        }
        proto = b[9];
        first_fragment = (rd16(b + 6) & 0x1FFFu) == 0;
        p->family = 4;
    } else if ((b[0] >> 4) == 6) {
        if (avail < IPV6_MIN) {
            return false;
        }
        off = IPV6_MIN;
        size = IPV6_MIN + rd16(b + 4);
        if (size > avail) {
            return false;
        }
        proto = b[6];
        p->family = 6;
        /* Hop-by-hop, routing, destination options, authentication and fragment
         * headers may stand in front of the transport header. */
        while (proto == 0 || proto == 43 || proto == 60 || proto == 51 ||
               proto == 44) {
            if (off + 8 > size) {
                proto = 59;
                break;
            }
            uint32_t len;
            if (proto == 44) {
                len = 8;
                if ((rd16(b + off + 2) & 0xFFF8u) != 0) {
                    first_fragment = false;
                }
            } else if (proto == 51) {
                len = ((uint32_t)b[off + 1] + 2) * 4;
            } else {
                len = ((uint32_t)b[off + 1] + 1) * 8;
            }
            if (off + len > size) {
                proto = 59;
                break;
            }
            proto = b[off];
            off += len;
        }
    } else {
        return false;
    }
    p->ip = b;
    p->size = size;
    if (!first_fragment) {
        return true;
    }
    const uint8_t *h = b + off;
    if (proto == PMX_PROTO_TCP && off + TCP_MIN <= size) {
        uint32_t hl = (uint32_t)(h[12] >> 4) * 4;
        if (hl < TCP_MIN || off + hl > size) {
            return true;
        }
        p->tcp.flags = h[13];
        p->tcp.seq = rd32(h + 4);
        p->tcp.ack = rd32(h + 8);
        p->data = off + hl;
        p->data_len = size - p->data;
        p->tcp.payload = p->data_len;
    } else if (proto == PMX_PROTO_UDP && off + UDP_MIN <= size) {
        p->data = off + UDP_MIN;
        p->data_len = size - p->data;
    } else {
        return true;
    }
    p->proto = proto;
    p->l4 = off;
    p->sport = rd16(h);
    p->dport = rd16(h + 2);
    return true;
}

void pmx_packet_key(const pmx_packet *p, pmx_conn_key *k) {
    memset(k, 0, sizeof(*k));
    k->family = p->family;
    k->proto = p->proto;
    k->lport = p->sport;
    k->rport = p->dport;
    if (p->family == 4) {
        memcpy(k->laddr, p->ip + 12, 4);
        memcpy(k->raddr, p->ip + 16, 4);
    } else {
        memcpy(k->laddr, p->ip + 8, 16);
        memcpy(k->raddr, p->ip + 24, 16);
    }
}

/* ---- rewriting ---------------------------------------------------------- */

void pmx_packet_readdress(pmx_packet *p, const uint8_t src[16], uint16_t sport,
                          const uint8_t dst[16], uint16_t dport, bool l4_ok) {
    size_t alen = p->family == 4 ? 4 : 16;
    uint8_t *addrs = p->ip + (p->family == 4 ? 12 : 8);
    uint8_t *ports = p->ip + p->l4;

    uint16_t old_addrs = fold(sum(addrs, alen * 2, 0));
    uint16_t old_ports = fold(sum(ports, 4, 0));
    memcpy(addrs, src, alen);
    memcpy(addrs + alen, dst, alen);
    wr16(ports, sport);
    wr16(ports + 2, dport);
    p->sport = sport;
    p->dport = dport;
    uint16_t new_addrs = fold(sum(addrs, alen * 2, 0));
    uint16_t new_ports = fold(sum(ports, 4, 0));

    if (p->family == 4) {
        put_ip_checksum(p->ip);
    }
    uint8_t *field = l4_checksum_field(p);
    if (l4_ok && !(p->proto == PMX_PROTO_UDP && field[0] == 0 && field[1] == 0)) {
        adjust(field, fold((uint64_t)old_addrs + old_ports),
               fold((uint64_t)new_addrs + new_ports));
        return;
    }
    field[0] = field[1] = 0;
    uint16_t c = l4_checksum(p->ip, p->family, p->l4, p->size, p->proto);
    if (c == 0 && p->proto == PMX_PROTO_UDP) {
        c = 0xFFFF;
    }
    memcpy(field, &c, 2);
}

static uint8_t *mss_option(const pmx_packet *p) {
    if (p->proto != PMX_PROTO_TCP || !(p->tcp.flags & PMX_TCP_SYN)) {
        return NULL;
    }
    uint8_t *o = p->ip + p->l4 + TCP_MIN;
    uint8_t *end = p->ip + p->data;
    while (o < end && *o != 0) {
        if (*o == 1) {
            o++;
            continue;
        }
        if (o + 1 >= end || o[1] < 2 || o + o[1] > end) {
            return NULL;
        }
        if (*o == 2) {
            return o[1] == 4 ? o + 2 : NULL;
        }
        o += o[1];
    }
    return NULL;
}

uint16_t pmx_packet_mss(const pmx_packet *p) {
    const uint8_t *o = mss_option(p);
    return o != NULL ? rd16(o) : 0;
}

bool pmx_packet_raise_mss(pmx_packet *p, uint16_t most) {
    uint8_t *o = mss_option(p);
    if (o == NULL) {
        return false;
    }
    const uint16_t half = (uint16_t)(rd16(p->ip + p->l4 + 14) / 2);
    const uint16_t mss = half < most ? half : most;
    if (rd16(o) >= mss) {
        return false;
    }
    wr16(o, mss);
    return true;
}

bool pmx_packet_not_urgent(pmx_packet *p) {
    if (p->proto != PMX_PROTO_TCP || !(p->ip[p->l4 + 13] & 0x20)) {
        return false;
    }
    p->ip[p->l4 + 13] &= (uint8_t)~0x20;
    wr16(p->ip + p->l4 + 18, 0);
    return true;
}

/* ---- answers ------------------------------------------------------------ */

/* An IP header from the destination of a connection back to its sender. */
static uint32_t put_ip(uint8_t *out, uint8_t family, uint8_t proto,
                       const uint8_t *src, const uint8_t *dst, uint32_t body) {
    if (family == 4) {
        memset(out, 0, IPV4_MIN);
        out[0] = 0x45;
        wr16(out + 2, (uint16_t)(IPV4_MIN + body));
        out[6] = 0x40; /* do not fragment */
        out[8] = 128;
        out[9] = proto;
        memcpy(out + 12, src, 4);
        memcpy(out + 16, dst, 4);
        put_ip_checksum(out);
        return IPV4_MIN;
    }
    memset(out, 0, IPV6_MIN);
    out[0] = 0x60;
    wr16(out + 4, (uint16_t)body);
    out[6] = proto;
    out[7] = 128;
    memcpy(out + 8, src, 16);
    memcpy(out + 24, dst, 16);
    return IPV6_MIN;
}

size_t pmx_packet_build_tcp(uint8_t *out, const pmx_conn_key *k, uint8_t flags,
                            uint32_t seq, uint32_t ack, uint16_t window) {
    uint32_t l4 = put_ip(out, k->family, PMX_PROTO_TCP, k->raddr, k->laddr,
                         TCP_MIN);
    uint8_t *t = out + l4;
    memset(t, 0, TCP_MIN);
    wr16(t, k->rport);
    wr16(t + 2, k->lport);
    wr32(t + 4, seq);
    wr32(t + 8, ack);
    t[12] = (TCP_MIN / 4) << 4;
    t[13] = flags;
    wr16(t + 14, window);
    uint16_t c = l4_checksum(out, k->family, l4, l4 + TCP_MIN, PMX_PROTO_TCP);
    memcpy(t + 16, &c, 2);
    return l4 + TCP_MIN;
}

size_t pmx_packet_build_unreachable(uint8_t *out, const pmx_packet *p) {
    bool v4 = p->family == 4;
    const uint8_t *src = p->ip + (v4 ? 12 : 8);
    const uint8_t *dst = src + (v4 ? 4 : 16);
    /* Quote enough for the sender to recognise its own packet: the IP header and
     * eight bytes for IPv4, as much as fits a minimum MTU for IPv6. */
    uint32_t quote = v4 ? p->l4 + 8
                        : PMX_PACKET_REPLY_MAX - IPV6_MIN - ICMP_HDR;
    if (quote > p->size) {
        quote = p->size;
    }
    uint8_t proto = v4 ? 1 : 58;
    uint32_t l4 = put_ip(out, p->family, proto, dst, src, ICMP_HDR + quote);
    uint8_t *m = out + l4;
    memset(m, 0, ICMP_HDR);
    m[0] = v4 ? 3 : 1;
    m[1] = v4 ? 3 : 4; /* port unreachable */
    memcpy(m + ICMP_HDR, p->ip, quote);
    uint32_t size = l4 + ICMP_HDR + quote;
    uint16_t c = v4 ? (uint16_t)~fold(sum(m, ICMP_HDR + quote, 0))
                    : l4_checksum(out, 6, l4, size, proto);
    memcpy(m + 2, &c, 2);
    return size;
}

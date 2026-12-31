#include "proximight/pmx_posture.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

bool pmx_addr_parse(const char *text, pmx_addr *out) {
    if (text == NULL || out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET, text, out->b) == 1) {
        return true;
    }
    memset(out, 0, sizeof(*out));
    if (inet_pton(AF_INET6, text, out->b) != 1) {
        return false;
    }
    /* A mapped address travels as IPv4, so it needs the IPv4 hole. */
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    if (memcmp(out->b, mapped, sizeof(mapped)) == 0) {
        memmove(out->b, out->b + 12, 4);
        memset(out->b + 4, 0, 12);
        return true;
    }
    out->v6 = true;
    return true;
}

bool pmx_addr_equal(const pmx_addr *a, const pmx_addr *b) {
    return a->v6 == b->v6 && memcmp(a->b, b->b, sizeof(a->b)) == 0;
}

bool pmx_addr_is_loopback(const pmx_addr *a) {
    static const uint8_t one[16] = {0, 0, 0, 0, 0, 0, 0, 0,
                                    0, 0, 0, 0, 0, 0, 0, 1};
    return a->v6 ? memcmp(a->b, one, sizeof(one)) == 0 : a->b[0] == 127;
}

/* One host on the network: not "any", not multicast, not broadcast. */
static bool is_unicast(const pmx_addr *a) {
    static const uint8_t zero[16] = {0};
    if (memcmp(a->b, zero, sizeof(zero)) == 0) {
        return false;
    }
    return a->v6 ? a->b[0] != 0xFF : (a->b[0] != 0 && a->b[0] < 224);
}

static void add_fact(pmx_addr *list, size_t *count, const pmx_addr *a) {
    if (!is_unicast(a) || pmx_addr_is_loopback(a)) {
        return;
    }
    for (size_t i = 0; i < *count; i++) {
        if (pmx_addr_equal(&list[i], a)) {
            return;
        }
    }
    if (*count < PMX_FACTS_MAX) {
        list[(*count)++] = *a;
    }
}

void pmx_facts_add_dns(pmx_net_facts *f, const pmx_addr *a) {
    /* fec0:0:0:ffff::1..3 is what Windows lists when no IPv6 DNS is set. */
    if (a->v6 && a->b[0] == 0xFE && (a->b[1] & 0xC0) == 0xC0) {
        return;
    }
    add_fact(f->dns, &f->dns_count, a);
}

void pmx_facts_add_dhcp(pmx_net_facts *f, const pmx_addr *a) {
    if (!a->v6) {
        add_fact(f->dhcp, &f->dhcp_count, a);
    }
}

void pmx_facts_add_own(pmx_net_facts *f, const pmx_addr *a) {
    add_fact(f->own, &f->own_count, a);
}

static void mask_to_prefix(pmx_addr *a, uint8_t len) {
    for (size_t i = 0; i < sizeof(a->b); i++) {
        int keep = (int)len - (int)(i * 8);
        if (keep <= 0) {
            a->b[i] = 0;
        } else if (keep < 8) {
            a->b[i] = (uint8_t)(a->b[i] & (0xFF << (8 - keep)));
        }
    }
}

void pmx_facts_add_onlink6(pmx_net_facts *f, const pmx_addr *a, uint8_t len) {
    /* Shorter than /48 is no link; it would be a hole to the internet. */
    if (!a->v6 || !is_unicast(a) || pmx_addr_is_loopback(a) || len < 48 ||
        len > 128) {
        return;
    }
    pmx_net_prefix p = {*a, len};
    mask_to_prefix(&p.net, len);
    for (size_t i = 0; i < f->onlink6_count; i++) {
        if (f->onlink6[i].len == len && pmx_addr_equal(&f->onlink6[i].net, &p.net)) {
            return;
        }
    }
    if (f->onlink6_count < PMX_FACTS_MAX) {
        f->onlink6[f->onlink6_count++] = p;
    }
}

static bool has_addr(const pmx_addr *list, size_t n, const pmx_addr *a) {
    for (size_t i = 0; i < n; i++) {
        if (pmx_addr_equal(&list[i], a)) {
            return true;
        }
    }
    return false;
}

/* Adapters can be listed in any order, so compare as sets (they hold no
 * duplicates). */
static bool same_addrs(const pmx_addr *a, size_t an, const pmx_addr *b, size_t bn) {
    for (size_t i = 0; i < an; i++) {
        if (!has_addr(b, bn, &a[i])) {
            return false;
        }
    }
    return an == bn;
}

bool pmx_facts_equal(const pmx_net_facts *a, const pmx_net_facts *b) {
    if (a->onlink6_count != b->onlink6_count ||
        !same_addrs(a->dns, a->dns_count, b->dns, b->dns_count) ||
        !same_addrs(a->dhcp, a->dhcp_count, b->dhcp, b->dhcp_count) ||
        !same_addrs(a->own, a->own_count, b->own, b->own_count) ||
        a->dns_from != b->dns_from || a->dns_to != b->dns_to) {
        return false;
    }
    for (size_t i = 0; i < a->onlink6_count; i++) {
        bool found = false;
        for (size_t j = 0; j < b->onlink6_count && !found; j++) {
            found = a->onlink6[i].len == b->onlink6[j].len &&
                    pmx_addr_equal(&a->onlink6[i].net, &b->onlink6[j].net);
        }
        if (!found) {
            return false;
        }
    }
    return true;
}

static void add_hole(pmx_posture *p, pmx_hole_kind kind, const pmx_addr *net,
                     uint8_t len, uint8_t proto, uint16_t port, bool self_only) {
    for (size_t i = 0; i < p->count; i++) {
        const pmx_hole *h = &p->holes[i];
        if (h->to.len == len && pmx_addr_equal(&h->to.net, net) &&
            h->proto == proto && h->port == port && h->self_only == self_only) {
            return;
        }
    }
    pmx_hole *h = &p->holes[p->count++];
    h->kind = kind;
    h->to.net = *net;
    h->to.len = len;
    h->proto = proto;
    h->port = port;
    h->self_only = self_only;
}

/* Router solicitation, neighbour solicitation and advertisement, and the three
 * multicast listener messages. */
static const uint16_t kNdTypes[] = {133, 135, 136, 131, 132, 143};

pmx_status pmx_posture_build(const pmx_fw_endpoint *eps, size_t count,
                             const pmx_lockdown_policy *policy,
                             const pmx_net_facts *facts, pmx_posture *out) {
    if (out == NULL || policy == NULL || facts == NULL ||
        (eps == NULL && count > 0)) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->facts = *facts;
    const size_t nd_nets = 2 + facts->onlink6_count;
    const size_t max = count * 2 + facts->dns_count + facts->dhcp_count + 1 +
                       nd_nets * PMX_ARRAY_LEN(kNdTypes) + 1;
    out->holes = (pmx_hole *)calloc(max, sizeof(*out->holes));
    if (out->holes == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    const bool v6 = !policy->block_ipv6;

    for (size_t i = 0; i < count; i++) {
        pmx_addr a;
        if (!pmx_addr_parse(eps[i].host, &a) || eps[i].port == 0 ||
            (!pmx_addr_is_loopback(&a) && !is_unicast(&a))) {
            out->rejected++;
            continue;
        }
        if (pmx_addr_is_loopback(&a)) {
            out->endpoints++; /* loopback is always open */
            continue;
        }
        if (a.v6 && !v6) {
            out->v6_closed++;
            continue;
        }
        const uint8_t len = a.v6 ? 128 : 32;
        add_hole(out, PMX_HOLE_ENDPOINT, &a, len, PMX_PROTO_ANY, eps[i].port,
                 false);
        add_hole(out, PMX_HOLE_PING, &a, len,
                 a.v6 ? PMX_PROTO_ICMPV6 : PMX_PROTO_ICMP, a.v6 ? 128 : 8, false);
        out->endpoints++;
    }

    for (size_t i = 0; i < facts->dns_count; i++) {
        const pmx_addr *a = &facts->dns[i];
        if (a->v6 && !v6) {
            continue;
        }
        add_hole(out, PMX_HOLE_DNS, a, a->v6 ? 128 : 32, PMX_PROTO_ANY, 53,
                 policy->block_dns_leak);
    }

    for (size_t i = 0; i < facts->dhcp_count; i++) {
        add_hole(out, PMX_HOLE_DHCP, &facts->dhcp[i], 32, PMX_PROTO_UDP, 67,
                 false);
    }
    static const pmx_addr broadcast = {{255, 255, 255, 255}, false};
    add_hole(out, PMX_HOLE_DHCP, &broadcast, 32, PMX_PROTO_UDP, 67, false);

    if (v6) {
        static const pmx_addr link_local = {{0xFE, 0x80}, true};
        static const pmx_addr link_multicast = {{0xFF, 0x02}, true};
        for (size_t t = 0; t < PMX_ARRAY_LEN(kNdTypes); t++) {
            add_hole(out, PMX_HOLE_ND, &link_multicast, 16, PMX_PROTO_ICMPV6,
                     kNdTypes[t], false);
            add_hole(out, PMX_HOLE_ND, &link_local, 10, PMX_PROTO_ICMPV6,
                     kNdTypes[t], false);
            for (size_t i = 0; i < facts->onlink6_count; i++) {
                add_hole(out, PMX_HOLE_ND, &facts->onlink6[i].net,
                         facts->onlink6[i].len, PMX_PROTO_ICMPV6, kNdTypes[t],
                         false);
            }
        }
        static const pmx_addr dhcp_servers = {
            {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2}, true};
        add_hole(out, PMX_HOLE_ND, &dhcp_servers, 128, PMX_PROTO_UDP, 547, false);
    }
    return PMX_OK;
}

void pmx_posture_free(pmx_posture *p) {
    if (p != NULL) {
        free(p->holes);
        memset(p, 0, sizeof(*p));
    }
}

static bool in_network(const pmx_addr *a, const pmx_net_prefix *n) {
    pmx_addr masked = *a;
    mask_to_prefix(&masked, n->len);
    return a->v6 == n->net.v6 && pmx_addr_equal(&masked, &n->net);
}

bool pmx_posture_permits(const pmx_posture *p, const pmx_addr *to, uint8_t proto,
                         uint16_t port, bool own_process) {
    if (pmx_addr_is_loopback(to) ||
        has_addr(p->facts.own, p->facts.own_count, to)) {
        return true;
    }
    for (size_t i = 0; i < p->count; i++) {
        const pmx_hole *h = &p->holes[i];
        if ((own_process || !h->self_only) && in_network(to, &h->to) &&
            (h->proto == PMX_PROTO_ANY || h->proto == proto) &&
            (h->port == 0 || h->port == port)) {
            return true;
        }
    }
    return false;
}

/* ---- rules -------------------------------------------------------------- */

#define W_BLOCK_ALL 0
#define W_FENCE 4
#define W_HOLE 8
#define W_LOOPBACK 12

static const char *const kWhy[] = {
    "proxy or VPN endpoint", "ping of an endpoint",
    "system DNS", "DHCP", "IPv6 link upkeep"};

static const char *const kBlockWhy[PMX_RULE__COUNT] = {
    "block all", "", "", "block what others start", "block ICMP errors",
    "block forwarded traffic"};

/* What may start elsewhere. The DHCP server's offer is not an answer in the
 * filter engine's eyes, because the question went to a broadcast address. The rest
 * is multicast listener query, router advertisement, neighbour solicitation and
 * advertisement, and redirect. Taking them in also with IPv6 blocked costs nothing
 * (no answer gets out) and keeps the routes alive for afterwards. */
static const struct {
    bool v6;
    uint8_t proto;
    uint16_t port;
    uint16_t local_port;
} kLetIn[] = {{false, PMX_PROTO_UDP, 67, 68},    {true, PMX_PROTO_UDP, 547, 546},
              {true, PMX_PROTO_ICMPV6, 130, 0}, {true, PMX_PROTO_ICMPV6, 134, 0},
              {true, PMX_PROTO_ICMPV6, 135, 0}, {true, PMX_PROTO_ICMPV6, 136, 0},
              {true, PMX_PROTO_ICMPV6, 137, 0}};

pmx_status pmx_posture_rules(const pmx_posture *p, pmx_fw_rule **out,
                             size_t *count) {
    static const pmx_net_prefix kLoopback[] = {
        {{{127}, false}, 8},
        {{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, true}, 128}};
    if (p == NULL || out == NULL || count == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    /* A hole takes up to three rules, and opens and fences one network at most. */
    pmx_fw_rule *r = (pmx_fw_rule *)calloc(
        PMX_BASE_RULES + PMX_ARRAY_LEN(kLetIn) + p->count * 6, sizeof(*r));
    if (r == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    size_t n = 0;
    for (int v = 0; v < 2; v++) {
        for (int l = 0; l < PMX_RULE__COUNT; l++) {
            const pmx_rule_layer layer = (pmx_rule_layer)l;
            /* CONNECT and TRANSPORT block per address only: WinDivert has yet to
             * see what is headed elsewhere. */
            if (layer != PMX_RULE_CONNECT && layer != PMX_RULE_TRANSPORT) {
                r[n].layer = layer;
                r[n].v6 = v == 1;
                r[n].weight = W_BLOCK_ALL;
                r[n++].why = kBlockWhy[l];
            }
            if (layer != PMX_RULE_FORWARD) {
                r[n].layer = layer;
                r[n].v6 = v == 1;
                r[n].permit = true;
                r[n].weight = W_LOOPBACK;
                r[n].loopback = true;
                r[n++].why = "loopback";
            }
            /* By address as well as by flag: a packet that WinDivert readdressed
             * to loopback and sent out again did not start as a loopback
             * packet. */
            if (layer == PMX_RULE_PACKET || layer == PMX_RULE_ACCEPT) {
                r[n].layer = layer;
                r[n].v6 = v == 1;
                r[n].permit = true;
                r[n].weight = W_LOOPBACK;
                r[n].has_net = true;
                r[n].to = kLoopback[v];
                r[n++].why = "loopback";
            }
        }
    }
    for (size_t i = 0; i < PMX_ARRAY_LEN(kLetIn); i++) {
        r[n].layer = PMX_RULE_ACCEPT;
        r[n].v6 = kLetIn[i].v6;
        r[n].permit = true;
        r[n].weight = W_HOLE;
        r[n].why = kLetIn[i].proto == PMX_PROTO_UDP ? "DHCP answer"
                                                    : "IPv6 link upkeep";
        r[n].proto = kLetIn[i].proto;
        r[n].port = kLetIn[i].port;
        r[n].local_from = kLetIn[i].local_port;
        r[n++].local_to = kLetIn[i].local_port;
    }
    const size_t nets = n;
    for (size_t i = 0; i < p->count; i++) {
        const pmx_net_prefix *to = &p->holes[i].to;
        bool seen = false;
        for (size_t j = nets; j < n && !seen; j += 3) {
            seen = r[j].to.len == to->len && pmx_addr_equal(&r[j].to.net, &to->net);
        }
        if (seen) {
            continue;
        }
        for (int k = 0; k < 3; k++) {
            r[n].layer = k == 0   ? PMX_RULE_PACKET
                         : k == 1 ? PMX_RULE_CONNECT
                                  : PMX_RULE_TRANSPORT;
            r[n].proto = k == 2 ? PMX_PROTO_TCP : PMX_PROTO_ANY;
            r[n].v6 = to->net.v6;
            r[n].permit = k == 0;
            r[n].weight = k == 0 ? W_HOLE : W_FENCE;
            r[n].why = k == 0 ? "allowed address" : "other ports of an allowed address";
            r[n].has_net = true;
            r[n].to = *to;
            n++;
        }
    }
    for (size_t i = 0; i < p->count; i++) {
        const pmx_hole *h = &p->holes[i];
        r[n].layer = PMX_RULE_CONNECT;
        r[n].v6 = h->to.net.v6;
        r[n].permit = true;
        r[n].weight = W_HOLE;
        r[n].why = kWhy[h->kind];
        r[n].has_net = true;
        r[n].to = h->to;
        r[n].proto = h->proto;
        r[n].port = h->port;
        r[n].self_only = h->self_only;
        n++;
        if (h->proto == PMX_PROTO_ANY || h->proto == PMX_PROTO_TCP) {
            r[n] = r[n - 1];
            r[n].layer = PMX_RULE_TRANSPORT;
            r[n].proto = PMX_PROTO_TCP;
            r[n].self_only = false; /* CONNECT has seen to that */
            n++;
        }
        if (h->self_only && p->facts.dns_from != 0) {
            r[n] = r[n - 1];
            r[n].layer = PMX_RULE_CONNECT;
            r[n].self_only = false;
            r[n].put_back = true;
            r[n].proto = PMX_PROTO_UDP;
            r[n].local_from = p->facts.dns_from;
            r[n].local_to = p->facts.dns_to;
            n++;
        }
    }
    *out = r;
    *count = n;
    return PMX_OK;
}

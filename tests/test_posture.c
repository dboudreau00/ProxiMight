/* test_posture.c: what the kill switch leaves open, and that the filters it
 * installs add up to exactly what pmx_posture_permits() claims. */
#include "proximight/pmx_posture.h"
#include "pmx_test.h"

#include <stdlib.h>
#include <string.h>

static pmx_addr addr(const char *text) {
    pmx_addr a;
    CHECK(pmx_addr_parse(text, &a));
    return a;
}

static void facts_init(pmx_net_facts *f) {
    memset(f, 0, sizeof(*f));
    pmx_addr a = addr("10.77.0.1");
    pmx_facts_add_dns(f, &a);
    a = addr("fd77::53");
    pmx_facts_add_dns(f, &a);
    a = addr("10.77.0.1");
    pmx_facts_add_dhcp(f, &a);
    a = addr("10.77.0.51");
    pmx_facts_add_own(f, &a);
    pmx_facts_add_onlink6(f, &a, 24); /* IPv4: ignored */
    a = addr("fd77::51");
    pmx_facts_add_own(f, &a);
    pmx_facts_add_onlink6(f, &a, 64);
    f->dns_from = 20000;
    f->dns_to = 20999;
}

static pmx_fw_endpoint ep(const char *host, pmx_port port) {
    pmx_fw_endpoint e;
    memset(&e, 0, sizeof(e));
    pmx_strlcpy(e.host, host, sizeof(e.host));
    e.port = port;
    return e;
}

/* ---- the reference: walk the rules the way the filter engine does -------- */

typedef struct packet {
    const char *to;
    uint8_t proto;
    uint16_t port;
    bool own;
} packet;

static bool in_net(const pmx_addr *a, const pmx_net_prefix *n) {
    if (a->v6 != n->net.v6) {
        return false;
    }
    for (int bit = 0; bit < n->len; bit++) {
        const uint8_t m = (uint8_t)(0x80 >> (bit % 8));
        if ((a->b[bit / 8] & m) != (n->net.b[bit / 8] & m)) {
            return false;
        }
    }
    return true;
}

static bool layer_permits(const pmx_fw_rule *r, size_t n, pmx_rule_layer layer,
                          const packet *k, bool loopback) {
    const pmx_addr to = addr(k->to);
    int best = -1;
    bool permit = true;
    for (size_t i = 0; i < n; i++) {
        if (r[i].layer != layer || r[i].v6 != to.v6 ||
            (r[i].loopback && !loopback) ||
            (r[i].has_net && !in_net(&to, &r[i].to)) ||
            (r[i].proto != 0 && r[i].proto != k->proto) ||
            (r[i].port != 0 && r[i].port != k->port) ||
            (r[i].self_only && !k->own) || r[i].put_back) {
            continue;
        }
        /* Equal weights that disagree would make the outcome undefined. */
        CHECK(r[i].weight != best || r[i].permit == permit);
        if ((int)r[i].weight > best) {
            best = r[i].weight;
            permit = r[i].permit;
        }
    }
    return permit;
}

static bool rules_permit(const pmx_fw_rule *r, size_t n, const packet *k,
                         const pmx_net_facts *f) {
    const pmx_addr to = addr(k->to);
    bool loopback = pmx_addr_is_loopback(&to);
    for (size_t i = 0; i < f->own_count; i++) {
        loopback = loopback || pmx_addr_equal(&f->own[i], &to);
    }
    return layer_permits(r, n, PMX_RULE_PACKET, k, loopback) &&
           layer_permits(r, n, PMX_RULE_TRANSPORT, k, loopback) &&
           layer_permits(r, n, PMX_RULE_CONNECT, k, loopback);
}

static void test_rules_match_permits(void) {
    static const char *const kTo[] = {
        "10.77.0.2",       "10.77.0.3",   "10.77.0.4",   "10.77.0.1",
        "10.77.0.51",      "10.77.0.255", "203.0.113.10", "127.0.0.1",
        "127.9.9.9",       "128.0.0.1",   "126.255.255.255", "255.255.255.255",
        "224.0.0.252",     "0.0.0.0",     "8.8.8.8",     "::1",
        "::2",             "fd77::1",     "fd77::51",    "fd77::53",
        "fd77:0:0:1::1",   "fe80::1",     "febf::1",     "fec0::1",
        "ff02::1",         "ff02::1:2",   "ff02::fb",    "ff05::2",
        "2001:db8:113::10", "2001:db8:113::11"};
    static const uint8_t kProto[] = {PMX_PROTO_ICMP, PMX_PROTO_TCP, PMX_PROTO_UDP,
                                     PMX_PROTO_ICMPV6, 47};
    static const uint16_t kPort[] = {1080, 80, 53, 67, 547, 5353, 8, 128,
                                     133,  135, 136, 143, 134};
    const pmx_fw_endpoint eps[] = {ep("10.77.0.2", 1080), ep("10.77.0.3", 1080),
                                   ep("10.77.0.1", 8080),
                                   ep("2001:db8:113::10", 80),
                                   ep("127.0.0.1", 9050)};
    pmx_net_facts f;
    facts_init(&f);
    int cases = 0, open = 0;
    for (int mask = 0; mask < 8; mask++) {
        pmx_lockdown_policy pol;
        pmx_lockdown_policy_defaults(&pol);
        pol.block_ipv6 = (mask & 1) != 0;
        pol.block_dns_leak = (mask & 2) != 0;
        pmx_posture p;
        pmx_fw_rule *r = NULL;
        size_t n = 0;
        CHECK_EQ_INT(pmx_posture_build(eps, (mask & 4) ? 0 : PMX_ARRAY_LEN(eps),
                                       &pol, &f, &p), PMX_OK);
        CHECK_EQ_INT(pmx_posture_rules(&p, &r, &n), PMX_OK);
        for (size_t t = 0; t < PMX_ARRAY_LEN(kTo); t++) {
            for (size_t k = 0; k < PMX_ARRAY_LEN(kProto) * PMX_ARRAY_LEN(kPort) * 2;
                 k++) {
                packet pk;
                pk.to = kTo[t];
                pk.proto = kProto[k / 2 % PMX_ARRAY_LEN(kProto)];
                pk.port = kPort[k / 2 / PMX_ARRAY_LEN(kProto)];
                pk.own = k % 2 != 0;
                const pmx_addr to = addr(pk.to);
                const bool says = pmx_posture_permits(&p, &to, pk.proto, pk.port,
                                                      pk.own);
                const bool does = rules_permit(r, n, &pk, &f);
                if (says != does) {
                    fprintf(stderr, "  mask %d %s proto %d port %d own %d: says %d, "
                                    "filters %d\n", mask, pk.to, pk.proto, pk.port,
                            pk.own, says, does);
                }
                CHECK(says == does);
                cases++;
                open += does;
            }
        }
        free(r);
        pmx_posture_free(&p);
    }
    CHECK(cases > 30000);
    CHECK(open > 0 && open < cases / 2);
}

/* ---- what others start -------------------------------------------------- */

typedef struct incoming {
    const char *from;
    uint8_t proto;
    uint16_t port;       /* theirs, or the ICMP type */
    uint16_t local_port; /* ours */
    bool ok;
} incoming;

static bool accepts(const pmx_fw_rule *r, size_t n, pmx_rule_layer layer,
                    const incoming *k) {
    const pmx_addr from = addr(k->from);
    int best = -1;
    bool permit = true;
    for (size_t i = 0; i < n; i++) {
        if (r[i].layer != layer || r[i].v6 != from.v6 ||
            (r[i].loopback && !pmx_addr_is_loopback(&from)) ||
            (r[i].has_net && !in_net(&from, &r[i].to)) ||
            (r[i].proto != 0 && r[i].proto != k->proto) ||
            (r[i].port != 0 && r[i].port != k->port) ||
            (r[i].local_from != 0 && (k->local_port < r[i].local_from ||
                                      k->local_port > r[i].local_to))) {
            continue;
        }
        if ((int)r[i].weight > best) {
            best = r[i].weight;
            permit = r[i].permit;
        }
    }
    return permit;
}

/* The addresses that are open for what we start are closed for what they start.
 * A DNS server, a proxy or a neighbour that connects to a program here would
 * otherwise get its answer out on any port. */
static void test_nobody_starts_from_outside(void) {
    static const incoming kCases[] = {
        {"10.77.0.1", PMX_PROTO_TCP, 45120, 5555, false},  /* DNS server      */
        {"10.77.0.1", PMX_PROTO_TCP, 53, 5555, false},
        {"10.77.0.1", PMX_PROTO_UDP, 53, 5555, false},
        {"10.77.0.2", PMX_PROTO_TCP, 39701, 5556, false},  /* proxy           */
        {"10.77.0.2", PMX_PROTO_TCP, 1080, 5556, false},   /* its own port    */
        {"10.77.0.2", PMX_PROTO_ICMP, 8, 0, false},        /* ping            */
        {"203.0.113.10", PMX_PROTO_TCP, 1, 1, false},
        {"fd77::1", PMX_PROTO_TCP, 51594, 5557, false},    /* IPv6 neighbour  */
        {"fd77::1", PMX_PROTO_UDP, 5353, 5353, false},
        {"fd77::1", PMX_PROTO_ICMPV6, 128, 0, false},
        {"fe80::1", PMX_PROTO_TCP, 1, 445, false},
        {"10.77.0.1", PMX_PROTO_UDP, 67, 68, true},        /* DHCP            */
        {"10.77.0.1", PMX_PROTO_UDP, 67, 69, false},
        {"10.77.0.1", PMX_PROTO_UDP, 1067, 68, false},
        {"fe80::1", PMX_PROTO_UDP, 547, 546, true},
        {"fe80::1", PMX_PROTO_ICMPV6, 134, 0, true},       /* the link itself */
        {"fd77::1", PMX_PROTO_ICMPV6, 135, 0, true},
        {"fd77::1", PMX_PROTO_ICMPV6, 136, 0, true},
        {"127.0.0.1", PMX_PROTO_TCP, 4000, 1234, true},    /* the relay       */
        {"::1", PMX_PROTO_TCP, 4000, 1234, true}};
    const pmx_fw_endpoint eps[] = {ep("10.77.0.2", 1080), ep("fd77::9", 1080)};
    pmx_net_facts f;
    facts_init(&f);
    for (int mask = 0; mask < 4; mask++) {
        pmx_lockdown_policy pol;
        pmx_lockdown_policy_defaults(&pol);
        pol.block_ipv6 = (mask & 1) != 0;
        pol.block_dns_leak = (mask & 2) != 0;
        pmx_posture p;
        pmx_fw_rule *r = NULL;
        size_t n = 0;
        CHECK_EQ_INT(pmx_posture_build(eps, 2, &pol, &f, &p), PMX_OK);
        CHECK_EQ_INT(pmx_posture_rules(&p, &r, &n), PMX_OK);
        for (size_t i = 0; i < PMX_ARRAY_LEN(kCases); i++) {
            const bool got = accepts(r, n, PMX_RULE_ACCEPT, &kCases[i]);
            if (got != kCases[i].ok) {
                fprintf(stderr, "  case %d (%s), mask %d\n", (int)i, kCases[i].from,
                        mask);
            }
            CHECK(got == kCases[i].ok);
            /* Nothing at all is forwarded, and no error message leaves. */
            const bool local = kCases[i].from[0] == ':' ||
                               strncmp(kCases[i].from, "127.", 4) == 0;
            CHECK(!accepts(r, n, PMX_RULE_FORWARD, &kCases[i]));
            CHECK(accepts(r, n, PMX_RULE_ICMP_ERROR, &kCases[i]) == local);
        }
        /* The rules every check() looks at are the ones that block. */
        int blocks = 0, put_back = 0;
        for (size_t i = 0; i < n; i++) {
            const bool base = !r[i].permit && !r[i].has_net;
            CHECK(!base || i < PMX_BASE_RULES);
            blocks += base;
            CHECK(r[i].layer != PMX_RULE_PACKET ||
                  (r[i].proto == 0 && r[i].port == 0 && !r[i].self_only));
            /* The rule for what the redirect puts back exists only for our own
             * DNS question, and never without its source ports. */
            CHECK(!r[i].put_back ||
                  (r[i].layer == PMX_RULE_CONNECT && r[i].proto == PMX_PROTO_UDP &&
                   r[i].port == 53 && r[i].has_net && r[i].local_from == 20000 &&
                   r[i].local_to == 20999 && pol.block_dns_leak));
            put_back += r[i].put_back;
            CHECK(r[i].layer == PMX_RULE_ACCEPT || r[i].put_back ||
                  r[i].local_from == 0);
        }
        CHECK_EQ_INT(blocks, 2 * (PMX_RULE__COUNT - 2));
        /* "This port is closed", said by Windows to somebody who knocked. */
        static const packet kReset[] = {{"10.77.0.1", PMX_PROTO_TCP, 44261, false},
                                        {"10.77.0.2", PMX_PROTO_TCP, 39701, false},
                                        {"fd77::1", PMX_PROTO_TCP, 51594, false}};
        for (size_t i = 0; i < PMX_ARRAY_LEN(kReset); i++) {
            /* With IPv6 blocked the packet layer alone settles it. */
            CHECK(!layer_permits(r, n, PMX_RULE_TRANSPORT, &kReset[i], false) ||
                  !layer_permits(r, n, PMX_RULE_PACKET, &kReset[i], false));
        }
        static const packet kFine = {"10.77.0.2", PMX_PROTO_TCP, 1080, false};
        CHECK(layer_permits(r, n, PMX_RULE_TRANSPORT, &kFine, false));
        CHECK_EQ_INT(put_back, !pol.block_dns_leak ? 0 : pol.block_ipv6 ? 1 : 2);
        free(r);
        pmx_posture_free(&p);
    }
}

/* ---- the answers themselves, spelled out --------------------------------- */

static bool gets_out(const pmx_posture *p, const char *to, uint8_t proto,
                     uint16_t port, bool own) {
    const pmx_addr a = addr(to);
    return pmx_posture_permits(p, &a, proto, port, own);
}

static void test_holes(void) {
    const pmx_fw_endpoint eps[] = {ep("10.77.0.2", 1080), ep("fd77::9", 1080)};
    pmx_net_facts f;
    facts_init(&f);
    pmx_lockdown_policy pol;
    pmx_lockdown_policy_defaults(&pol);
    pmx_posture p;

    /* IPv6 blocked, DNS open: the defaults. */
    CHECK_EQ_INT(pmx_posture_build(eps, 2, &pol, &f, &p), PMX_OK);
    CHECK_EQ_INT(p.endpoints, 1);
    CHECK_EQ_INT(p.v6_closed, 1);
    CHECK(gets_out(&p, "10.77.0.2", PMX_PROTO_TCP, 1080, false));
    CHECK(!gets_out(&p, "10.77.0.2", PMX_PROTO_TCP, 8080, false));
    CHECK(!gets_out(&p, "10.77.0.2", PMX_PROTO_UDP, 40000, true)); /* nor we */
    CHECK(gets_out(&p, "10.77.0.2", PMX_PROTO_ICMP, 8, false));
    CHECK(!gets_out(&p, "203.0.113.10", PMX_PROTO_TCP, 1080, true));
    CHECK(gets_out(&p, "10.77.0.1", PMX_PROTO_UDP, 53, false));
    CHECK(!gets_out(&p, "10.77.0.1", PMX_PROTO_TCP, 80, false));
    CHECK(!gets_out(&p, "8.8.8.8", PMX_PROTO_UDP, 53, true));
    CHECK(gets_out(&p, "10.77.0.1", PMX_PROTO_UDP, 67, false));
    CHECK(gets_out(&p, "255.255.255.255", PMX_PROTO_UDP, 67, false));
    CHECK(!gets_out(&p, "255.255.255.255", PMX_PROTO_UDP, 137, false));
    CHECK(!gets_out(&p, "fd77::9", PMX_PROTO_TCP, 1080, true));
    /* IPv6 is blocked, but Windows still finds its neighbours, or it would give up the
     * router and never send what the redirect takes to a proxy. */
    CHECK(gets_out(&p, "ff02::1:ff00:1", PMX_PROTO_ICMPV6, 135, false));
    CHECK(gets_out(&p, "fd77::1", PMX_PROTO_ICMPV6, 135, false));
    CHECK(gets_out(&p, "fe80::1", PMX_PROTO_ICMPV6, 136, false));
    CHECK(!gets_out(&p, "2001:db8:113::10", PMX_PROTO_ICMPV6, 135, false)); /* beyond the link */
    CHECK(!gets_out(&p, "ff05::2", PMX_PROTO_ICMPV6, 135, false));
    CHECK(!gets_out(&p, "ff02::2", PMX_PROTO_ICMPV6, 133, false));
    CHECK(!gets_out(&p, "ff02::16", PMX_PROTO_ICMPV6, 143, false));
    CHECK(!gets_out(&p, "fd77::1", PMX_PROTO_ICMPV6, 128, false));
    CHECK(!gets_out(&p, "ff02::1:2", PMX_PROTO_UDP, 547, false));
    CHECK(!gets_out(&p, "fd77::53", PMX_PROTO_UDP, 53, false));
    CHECK(gets_out(&p, "::1", PMX_PROTO_TCP, 1, false));
    CHECK(gets_out(&p, "10.77.0.51", PMX_PROTO_TCP, 445, false));
    pmx_posture_free(&p);

    /* DNS blocked: ProxiMight may still ask, nobody else. */
    pol.block_dns_leak = true;
    CHECK_EQ_INT(pmx_posture_build(eps, 2, &pol, &f, &p), PMX_OK);
    CHECK(!gets_out(&p, "10.77.0.1", PMX_PROTO_UDP, 53, false));
    CHECK(gets_out(&p, "10.77.0.1", PMX_PROTO_UDP, 53, true));
    pmx_posture_free(&p);

    /* IPv6 allowed: the endpoint and what the link needs, nothing more. */
    pol.block_ipv6 = false;
    CHECK_EQ_INT(pmx_posture_build(eps, 2, &pol, &f, &p), PMX_OK);
    CHECK(gets_out(&p, "fd77::9", PMX_PROTO_TCP, 1080, false));
    CHECK(gets_out(&p, "ff02::1:ff00:1", PMX_PROTO_ICMPV6, 135, false));
    CHECK(gets_out(&p, "fd77::1", PMX_PROTO_ICMPV6, 136, false));
    CHECK(!gets_out(&p, "fd77::1", PMX_PROTO_ICMPV6, 128, false)); /* ping */
    CHECK(!gets_out(&p, "fd77::1", PMX_PROTO_TCP, 80, false));
    CHECK(!gets_out(&p, "ff02::fb", PMX_PROTO_UDP, 5353, false));
    CHECK(gets_out(&p, "ff02::1:2", PMX_PROTO_UDP, 547, false)); /* DHCPv6 */
    CHECK(!gets_out(&p, "ff02::1234", PMX_PROTO_UDP, 547, false));
    CHECK(!gets_out(&p, "2001:db8:113::10", PMX_PROTO_TCP, 80, false));
    pmx_posture_free(&p);
}

/* Addresses that must never become a hole, whatever a profile or adapter says. */
static void test_bad_input(void) {
    const pmx_fw_endpoint eps[] = {
        ep("0.0.0.0", 80),         ep("::", 80),   ep("255.255.255.255", 80),
        ep("224.0.0.1", 80),       ep("ff02::1", 80), ep("proxy.example", 80),
        ep("10.0.0.1/8", 80),      ep("", 80),     ep("10.0.0.1", 0),
        ep("::ffff:10.0.0.7", 80), ep("10.0.0.7", 80)};
    pmx_net_facts f;
    memset(&f, 0, sizeof(f));
    pmx_addr a = addr("fec0:0:0:ffff::1"); /* Windows' placeholder DNS servers */
    pmx_facts_add_dns(&f, &a);
    a = addr("127.0.0.1");
    pmx_facts_add_dns(&f, &a);
    a = addr("0.0.0.0");
    pmx_facts_add_dhcp(&f, &a);
    /* "Half the internet is on this link": a wrong or hostile prefix length. */
    a = addr("2001:db8::1");
    static const uint8_t kShort[] = {0, 1, 16, 32, 47, 129, 255};
    for (size_t i = 0; i < PMX_ARRAY_LEN(kShort); i++) {
        pmx_facts_add_onlink6(&f, &a, kShort[i]);
    }
    CHECK_EQ_INT(f.dns_count, 0);
    CHECK_EQ_INT(f.dhcp_count, 0);
    CHECK_EQ_INT(f.onlink6_count, 0);

    pmx_lockdown_policy pol;
    pmx_lockdown_policy_defaults(&pol);
    pol.block_ipv6 = false;
    pmx_posture p;
    CHECK_EQ_INT(pmx_posture_build(eps, PMX_ARRAY_LEN(eps), &pol, &f, &p), PMX_OK);
    CHECK_EQ_INT(p.rejected, 9);
    CHECK_EQ_INT(p.endpoints, 2); /* the mapped form is the same IPv4 host */
    CHECK(gets_out(&p, "10.0.0.7", PMX_PROTO_TCP, 80, false));
    /* And in the other direction: a mapped destination is judged as IPv4. */
    CHECK(!addr("::ffff:10.0.0.7").v6);
    CHECK(gets_out(&p, "::ffff:10.0.0.7", PMX_PROTO_TCP, 80, false));
    CHECK(!gets_out(&p, "::ffff:10.0.0.8", PMX_PROTO_TCP, 80, false));
    CHECK(!gets_out(&p, "10.0.0.8", PMX_PROTO_TCP, 80, false));
    CHECK(!gets_out(&p, "8.8.8.8", PMX_PROTO_TCP, 80, false));
    pmx_posture_free(&p);
}

static void test_facts_compare(void) {
    pmx_net_facts f, g;
    facts_init(&f);
    memset(&g, 0, sizeof(g));
    /* The same adapters, listed in another order. */
    pmx_addr a = addr("fd77::51");
    pmx_facts_add_own(&g, &a);
    pmx_facts_add_onlink6(&g, &a, 64);
    a = addr("10.77.0.51");
    pmx_facts_add_own(&g, &a);
    a = addr("fd77::53");
    pmx_facts_add_dns(&g, &a);
    a = addr("10.77.0.1");
    pmx_facts_add_dns(&g, &a);
    pmx_facts_add_dns(&g, &a);
    pmx_facts_add_dhcp(&g, &a);
    CHECK(!pmx_facts_equal(&f, &g)); /* no source ports for our DNS client yet */
    g.dns_from = f.dns_from;
    g.dns_to = f.dns_to;
    CHECK(pmx_facts_equal(&f, &g));
    a = addr("10.77.0.9");
    pmx_facts_add_dns(&g, &a);
    CHECK(!pmx_facts_equal(&f, &g));
    CHECK(!pmx_facts_equal(&g, &f));
}

int main(void) {
    test_rules_match_permits();
    test_nobody_starts_from_outside();
    test_holes();
    test_bad_input();
    test_facts_compare();
    return pmx_test_report();
}

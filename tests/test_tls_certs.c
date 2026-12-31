/*
 * test_tls_certs.c: which certificates of an HTTPS proxy are believed.
 *
 * Judged by the code a handshake uses. Everything is made here and kept in memory:
 * issuers, revocation lists, and a web server that a certificate names and that
 * nobody may visit.
 */
#include "pmx_test.h"
#include "test_tls_server.h"
#include "pmx_tls_test.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_tls.h"

static volatile LONG g_visits;

static void serve_visit(pmx_socket c, void *user) {
    char head[1024];
    (void)user;
    InterlockedIncrement(&g_visits);
    if (tf_http_head(c, head, sizeof(head))) {
        tf_send_str(c, "HTTP/1.1 404 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }
}

static void serve_nothing(pmx_socket c, void *user) {
    (void)user;
    tf_drain(c, NULL);
}

static ts_spec leaf(void) {
    ts_spec s;
    memset(&s, 0, sizeof(s));
    s.subject = L"CN=proxy";
    s.key = ts_leaf_key;
    s.dns = L"proxy.test";
    s.from = -1;
    s.to = 2;
    return s;
}

static void expect(const char *what, const ts_ca *ca, const ts_spec *s, const char *name,
                   pmx_status want) {
    BYTE der[2048];
    DWORD n = ts_issue(ca, s, der, sizeof(der));
    CHECK(n > 0);
    pmx_status got = pmx_tls_test_check(der, n, name);
    if (got != want) {
        fprintf(stderr, "  %s: %s\n", what, pmx_status_str(got));
    }
    CHECK(got == want);
}

/* Where to get the issuer, the revocation list and a live answer. */
static void add_urls(ts_spec *s, pmx_port port, const char *tag) {
    static wchar_t url[3][96];
    for (int i = 0; i < 3; i++) {
        /* New every time, or a remembered answer could hide a visit. */
        swprintf(url[i], 96, L"http://127.0.0.1:%u/%hs-%lu-%llu-%d", (unsigned)port, tag,
                 GetCurrentProcessId(), (unsigned long long)pmx_now_ms(), i);
    }
    CERT_ACCESS_DESCRIPTION d[2];
    memset(d, 0, sizeof(d));
    d[0].pszAccessMethod = (LPSTR)szOID_PKIX_CA_ISSUERS;
    d[0].AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
    d[0].AccessLocation.pwszURL = url[0];
    d[1].pszAccessMethod = (LPSTR)szOID_PKIX_OCSP;
    d[1].AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
    d[1].AccessLocation.pwszURL = url[1];
    CERT_AUTHORITY_INFO_ACCESS aia = {2, d};
    ts_extend(s, szOID_AUTHORITY_INFO_ACCESS, X509_AUTHORITY_INFO_ACCESS, &aia, 0);
    CERT_ALT_NAME_ENTRY e;
    memset(&e, 0, sizeof(e));
    e.dwAltNameChoice = CERT_ALT_NAME_URL;
    e.pwszURL = url[2];
    CRL_DIST_POINT point;
    memset(&point, 0, sizeof(point));
    point.DistPointName.dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME;
    point.DistPointName.FullName.cAltEntry = 1;
    point.DistPointName.FullName.rgAltEntry = &e;
    CRL_DIST_POINTS_INFO points = {1, &point};
    ts_extend(s, szOID_CRL_DIST_POINTS, X509_CRL_DIST_POINTS, &points, 0);
}

/* What Windows does with the same certificate when nobody holds it back. */
static void check_the_default_way(const BYTE *der, DWORD len) {
    PCCERT_CONTEXT c = CertCreateCertificateContext(X509_ASN_ENCODING, der, len);
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    if (CertGetCertificateChain(NULL, c, NULL, NULL, &para,
                                CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, NULL, &chain)) {
        CertFreeCertificateChain(chain);
    }
    CertFreeCertificateContext(c);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_net_init();
    CHECK(ts_keys_open());
    static ts_ca root, sub, unknown, banned, limited;
    CHECK(ts_ca_make(&root, L"CN=pmx test root"));
    CHECK(ts_ca_below(&sub, L"CN=pmx test sub", &root));
    CHECK(ts_ca_below(&unknown, L"CN=pmx test unknown", &root));
    ts_spec s;

    { /* A certificate never sends this machine anywhere: not for the missing
       * issuer, nor for revocation, whether Windows knows the root or not. */
        static tf_farm web;
        BYTE der[2048], der2[2048];
        CHECK(tf_start(&web, serve_visit, NULL));
        s = leaf();
        add_urls(&s, web.port, "a");
        DWORD n = ts_issue(&unknown, &s, der, sizeof(der));
        CHECK(n > 0);
        CHECK(pmx_tls_test_check(der, n, "proxy.test") == PMX_ERR_CERT_UNTRUSTED);
        pmx_tls_test_trust(root.der, root.der_len);
        CHECK(pmx_tls_test_check(der, n, "proxy.test") == PMX_ERR_CERT_UNTRUSTED);
        s = leaf();
        add_urls(&s, web.port, "b");
        n = ts_issue(&root, &s, der2, sizeof(der2));
        CHECK(pmx_tls_test_check(der2, n, "proxy.test") == PMX_OK);
        pmx_sleep_ms(100);
        CHECK_EQ_INT(g_visits, 0);
        /* The trap works: anything less careful does walk into it. */
        s = leaf();
        add_urls(&s, web.port, "c");
        n = ts_issue(&unknown, &s, der, sizeof(der));
        check_the_default_way(der, n);
        CHECK(g_visits > 0);
        tf_stop(&web);
    }

    /* Names. */
    s = leaf();
    expect("good", &root, &s, "proxy.test", PMX_OK);
    expect("other name", &root, &s, "other.test", PMX_ERR_CERT_NAME);
    s.dns = L"*.proxy.test";
    expect("wildcard", &root, &s, "a.proxy.test", PMX_OK);
    expect("wildcard, two levels", &root, &s, "a.b.proxy.test", PMX_ERR_CERT_NAME);

    /* Issuers. */
    s = leaf();
    expect("issuer not known", &sub, &s, "proxy.test", PMX_ERR_CERT_UNTRUSTED);
    pmx_tls_test_know(sub.der, sub.der_len, false);
    expect("issuer known", &sub, &s, "proxy.test", PMX_OK);
    { /* Somebody's ordinary certificate used as if it were an authority's. */
        static ts_ca fake;
        CHECK(ts_ca_make(&fake, L"CN=pmx test fake"));
        ts_spec f = leaf();
        f.subject = fake.name;
        f.key = fake.key;
        fake.der_len = ts_issue(&root, &f, fake.der, sizeof(fake.der));
        pmx_tls_test_know(fake.der, fake.der_len, false);
        expect("issued by a non-authority", &fake, &s, "proxy.test", PMX_ERR_CERT_UNTRUSTED);
    }
    { /* An authority that may only speak for other names. */
        CHECK(ts_ca_make(&limited, L"CN=pmx test limited"));
        ts_spec l = leaf();
        l.subject = limited.name;
        l.key = limited.key;
        l.is_ca = 1;
        CERT_GENERAL_SUBTREE tree;
        memset(&tree, 0, sizeof(tree));
        tree.Base.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
        tree.Base.pwszDNSName = L"elsewhere.test";
        CERT_NAME_CONSTRAINTS_INFO nc = {1, &tree, 0, NULL};
        ts_extend(&l, szOID_NAME_CONSTRAINTS, X509_NAME_CONSTRAINTS, &nc, 1);
        limited.der_len = ts_issue(&root, &l, limited.der, sizeof(limited.der));
        CHECK(limited.der_len > 0);
        pmx_tls_test_know(limited.der, limited.der_len, false);
        expect("outside the authority's names", &limited, &s, "proxy.test", PMX_ERR_CERT_NAME);
    }

    /* The certificate itself. */
    s = leaf();
    LPSTR client[] = {(LPSTR)szOID_PKIX_KP_CLIENT_AUTH};
    CERT_ENHKEY_USAGE usage = {1, client};
    ts_extend(&s, szOID_ENHANCED_KEY_USAGE, X509_ENHANCED_KEY_USAGE, &usage, 0);
    expect("for clients only", &root, &s, "proxy.test", PMX_ERR_CERT_UNTRUSTED);
    s = leaf();
    ts_extend(&s, "1.3.6.1.4.1.55555.1", NULL, NULL, 1);
    expect("critical and not understood", &root, &s, "proxy.test", PMX_ERR_CERT_UNTRUSTED);
    s = leaf();
    BYTE der[2048];
    DWORD n = ts_issue(&root, &s, der, sizeof(der));
    der[n - 3] ^= 1;
    CHECK(pmx_tls_test_check(der, n, "proxy.test") == PMX_ERR_CERT_UNTRUSTED);

    /* The rules can be content with a chain that has something wrong with it. Every
     * objection counts, except that nothing is known about revocation. */
    CHECK(pmx_tls_test_judge(0, 0) == PMX_OK);
    for (int bit = 0; bit < 32; bit++) {
        DWORD e = 1ul << bit;
        bool fine = e == CERT_TRUST_REVOCATION_STATUS_UNKNOWN || e == CERT_TRUST_IS_OFFLINE_REVOCATION;
        CHECK(pmx_tls_test_judge(0, e) == (fine ? PMX_OK : PMX_ERR_CERT_UNTRUSTED));
        CHECK(pmx_tls_test_judge((DWORD)CERT_E_UNTRUSTEDROOT, e) == PMX_ERR_CERT_UNTRUSTED);
    }
    CHECK(pmx_tls_test_judge((DWORD)CRYPT_E_REVOKED, 0) == PMX_ERR_CERT_UNTRUSTED);

    /* Revoked: refused as soon as the list is known, and nobody else with it. */
    s = leaf();
    s.serial = 66;
    expect("not revoked yet", &root, &s, "proxy.test", PMX_OK);
    CHECK(ts_ca_make(&banned, L"CN=pmx test banned"));
    ts_spec b = leaf();
    b.subject = banned.name;
    b.key = banned.key;
    b.is_ca = 1;
    b.serial = 66;
    banned.der_len = ts_issue(&root, &b, banned.der, sizeof(banned.der));
    pmx_tls_test_know(banned.der, banned.der_len, false);
    ts_spec below = leaf();
    expect("below an authority in good standing", &banned, &below, "proxy.test", PMX_OK);
    DWORD crl = ts_revoke(&root, 66, der, sizeof(der));
    CHECK(crl > 0);
    pmx_tls_test_know(der, crl, true);
    expect("revoked", &root, &s, "proxy.test", PMX_ERR_CERT_UNTRUSTED);
    expect("below a revoked authority", &banned, &below, "proxy.test", PMX_ERR_CERT_UNTRUSTED);
    s.serial = 67;
    expect("next to a revoked one", &root, &s, "proxy.test", PMX_OK);

    { /* The same through a handshake. */
        static tf_farm behind;
        static ts_tls srv;
        CHECK(tf_start(&behind, serve_nothing, NULL));
        s.serial = 66;
        s.dns = L"localhost";
        n = ts_issue(&root, &s, der, sizeof(der));
        CHECK(ts_tls_start(&srv, der, n, SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER,
                           behind.port));
        pmx_deadline dl = pmx_deadline_in(5000, NULL);
        pmx_stream *st = pmx_stream_from_socket(tf_connect_local(srv.farm.port));
        CHECK(pmx_tls_connect(&st, "localhost", &dl) == PMX_ERR_CERT_UNTRUSTED);
        pmx_stream_close(st, true);
        ts_tls_stop(&srv);
        tf_stop(&behind);
    }

    ts_keys_close();
    pmx_net_shutdown();
    return pmx_test_report();
}

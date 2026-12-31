/* pmx_tls_test.h: what the TLS tests can do that the program cannot. These exist
 * only in a copy of pmx_tls.c compiled with PMX_TLS_TEST_ROOT. */
#ifndef PMX_TLS_TEST_H
#define PMX_TLS_TEST_H

#include "proximight/pmx_error.h"

/* Trust this root and no other; NULL goes back to what Windows trusts. */
void pmx_tls_test_trust(const void *der, size_t len);

/* Make an issuer's certificate or a revocation list known, as if Windows had come
 * across it before. No certificate store of the machine is involved. */
void pmx_tls_test_know(const void *der, size_t len, bool crl);

/* Judge one certificate exactly as a handshake would. */
pmx_status pmx_tls_test_check(const void *der, size_t len, const char *name);

/* The verdict on what Windows says: a CertVerifyCertificateChainPolicy error and
 * CERT_TRUST_* error bits. */
pmx_status pmx_tls_test_judge(unsigned long policy, unsigned long trust);

/* Pretend that fetching a missing root takes this long. */
void pmx_tls_test_slow_update(int ms);

#endif /* PMX_TLS_TEST_H */

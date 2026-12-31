/*
 * test_tls_server.h: a TLS terminator built on Schannel, with its own CA.
 *
 * It accepts TLS and forwards the plaintext to a port on this machine, so any
 * plain test server can stand behind it. Certificates are made at run time and
 * live in memory. The one thing that touches disk is the server's private key,
 * because Schannel does the server handshake in another process: it is a named
 * key of the current user, deleted at the end (and leftovers of a crashed run at
 * the next start). No certificate store is opened or changed.
 */
#ifndef PMX_TEST_TLS_SERVER_H
#define PMX_TEST_TLS_SERVER_H

#include "test_farm.h"

#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#include <windows.h>
#include <winternl.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <sspi.h>
#include <schannel.h>

#define TS_KEY_PREFIX L"pmx-tls-test-"

static NCRYPT_PROV_HANDLE ts_prov;
static NCRYPT_KEY_HANDLE ts_leaf_key;
static wchar_t ts_key_name[64];

static inline int ts_keys_open(void) {
    if (NCryptOpenStorageProvider(&ts_prov, MS_KEY_STORAGE_PROVIDER, 0) != 0) {
        return 0;
    }
    for (int again = 1; again;) {
        NCryptKeyName *k = NULL;
        PVOID state = NULL;
        again = 0;
        while (!again && NCryptEnumKeys(ts_prov, NULL, &k, &state, NCRYPT_SILENT_FLAG) == 0) {
            size_t n = wcslen(TS_KEY_PREFIX);
            if (wcsncmp(k->pszName, TS_KEY_PREFIX, n) == 0) {
                HANDLE p = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)_wtoi(k->pszName + n));
                NCRYPT_KEY_HANDLE h = 0;
                if (p == NULL && NCryptOpenKey(ts_prov, &h, k->pszName, 0, 0) == 0) {
                    again = NCryptDeleteKey(h, 0) == 0;
                }
                if (p != NULL) {
                    CloseHandle(p);
                }
            }
            NCryptFreeBuffer(k);
        }
        if (state != NULL) {
            NCryptFreeBuffer(state);
        }
    }
    swprintf(ts_key_name, 64, L"%s%lu", TS_KEY_PREFIX, GetCurrentProcessId());
    return NCryptCreatePersistedKey(ts_prov, &ts_leaf_key, BCRYPT_ECDSA_P256_ALGORITHM, ts_key_name,
                                    0, NCRYPT_OVERWRITE_KEY_FLAG) == 0 &&
           NCryptFinalizeKey(ts_leaf_key, NCRYPT_SILENT_FLAG) == 0;
}

static inline void ts_keys_close(void) {
    NCryptDeleteKey(ts_leaf_key, 0);
    NCryptFreeObject(ts_prov);
}

typedef struct ts_ca {
    NCRYPT_KEY_HANDLE key; /* in memory only */
    BYTE der[1024];
    DWORD der_len;
    const wchar_t *name;
} ts_ca;

typedef struct ts_spec {
    const wchar_t *subject;
    NCRYPT_KEY_HANDLE key; /* whose certificate it is */
    wchar_t *dns;          /* names and addresses, NULL for none */
    const BYTE *ip4;
    int is_ca;
    int from, to; /* days relative to now */
    BYTE serial;  /* 0: any */
    DWORD more_n; /* further extensions */
    CERT_EXTENSION more[4];
} ts_spec;

/* Append an extension encoded from one of the CryptoAPI structures. */
static inline void ts_extend(ts_spec *s, const char *oid, LPCSTR type, const void *info,
                             int critical) {
    CERT_EXTENSION *e = &s->more[s->more_n++];
    e->pszObjId = (LPSTR)oid;
    e->fCritical = critical;
    e->Value.pbData = NULL;
    if (type != NULL) {
        CryptEncodeObjectEx(X509_ASN_ENCODING, type, info, CRYPT_ENCODE_ALLOC_FLAG, NULL,
                            &e->Value.pbData, &e->Value.cbData);
    } else { /* any bytes will do */
        static BYTE null[2] = {5, 0};
        e->Value.pbData = null;
        e->Value.cbData = 2;
    }
}

static inline FILETIME ts_day(int days) {
    ULARGE_INTEGER t;
    GetSystemTimeAsFileTime((FILETIME *)&t);
    t.QuadPart = (ULONGLONG)((long long)t.QuadPart + days * 864000000000ll);
    FILETIME f = {t.LowPart, t.HighPart};
    return f;
}

static inline DWORD ts_name(const wchar_t *text, BYTE *out, DWORD cap) {
    CertStrToNameW(X509_ASN_ENCODING, text, CERT_X500_NAME_STR, NULL, out, &cap, NULL);
    return cap;
}

/* A certificate signed by `ca`. Returns its length, 0 on failure. */
static inline DWORD ts_issue(const ts_ca *ca, const ts_spec *s, BYTE *der, DWORD cap) {
    BYTE issuer[256], subj[256], pub[512], san[256], bc[64], serial[8];
    BYTE ip6[16] = {0};
    CERT_INFO ci;
    CERT_EXTENSION ext[8];
    memset(&ci, 0, sizeof(ci));
    ci.dwVersion = CERT_V3;
    LARGE_INTEGER q;
    QueryPerformanceCounter(&q);
    memcpy(serial, &q, 8);
    serial[7] = 1;
    if (s->serial != 0) {
        serial[0] = s->serial;
    }
    ci.SerialNumber.pbData = serial;
    ci.SerialNumber.cbData = s->serial != 0 ? 1 : 8;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_ECDSA_SHA256;
    ci.Issuer.pbData = issuer;
    ci.Issuer.cbData = ts_name(ca->name, issuer, sizeof(issuer));
    ci.Subject.pbData = subj;
    ci.Subject.cbData = ts_name(s->subject, subj, sizeof(subj));
    ci.NotBefore = ts_day(s->from);
    ci.NotAfter = ts_day(s->to);
    CERT_PUBLIC_KEY_INFO *pki = (CERT_PUBLIC_KEY_INFO *)pub;
    DWORD n = sizeof(pub);
    if (!CryptExportPublicKeyInfo(s->key, 0, X509_ASN_ENCODING, pki, &n)) {
        return 0;
    }
    ci.SubjectPublicKeyInfo = *pki;
    ci.rgExtension = ext;
    if (s->is_ca) {
        CERT_BASIC_CONSTRAINTS2_INFO info = {TRUE, FALSE, 0};
        n = sizeof(bc);
        CryptEncodeObject(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &info, bc, &n);
        ext[0].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2;
        ext[0].fCritical = TRUE;
        ext[0].Value.pbData = bc;
        ext[0].Value.cbData = n;
        ci.cExtension = 1;
    } else {
        CERT_ALT_NAME_ENTRY e[3];
        CERT_ALT_NAME_INFO info = {0, e};
        memset(e, 0, sizeof(e));
        if (s->dns != NULL) {
            e[info.cAltEntry].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            e[info.cAltEntry++].pwszDNSName = s->dns;
        }
        if (s->ip4 != NULL) {
            e[info.cAltEntry].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            e[info.cAltEntry].IPAddress.cbData = 4;
            e[info.cAltEntry++].IPAddress.pbData = (BYTE *)s->ip4;
            ip6[15] = 1;
            e[info.cAltEntry].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            e[info.cAltEntry].IPAddress.cbData = 16;
            e[info.cAltEntry++].IPAddress.pbData = ip6;
        }
        n = sizeof(san);
        CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &info, san, &n);
        ext[0].pszObjId = (LPSTR)szOID_SUBJECT_ALT_NAME2;
        ext[0].fCritical = FALSE;
        ext[0].Value.pbData = san;
        ext[0].Value.cbData = n;
        ci.cExtension = 1;
    }
    for (DWORD i = 0; i < s->more_n; i++) {
        ext[ci.cExtension++] = s->more[i];
    }
    n = cap;
    return CryptSignAndEncodeCertificate(ca->key, 0, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci,
                                         &ci.SignatureAlgorithm, NULL, der, &n)
               ? n
               : 0;
}

static inline DWORD ts_sign(const ts_ca *ca, const wchar_t *subject, NCRYPT_KEY_HANDLE subject_key,
                            wchar_t *dns, const BYTE *ip4, int is_ca, int from, int to, BYTE *der,
                            DWORD cap) {
    ts_spec s;
    memset(&s, 0, sizeof(s));
    s.subject = subject;
    s.key = subject_key;
    s.dns = dns;
    s.ip4 = ip4;
    s.is_ca = is_ca;
    s.from = from;
    s.to = to;
    return ts_issue(ca, &s, der, cap);
}

/* A revocation list by `ca` with one serial number on it. */
static inline DWORD ts_revoke(const ts_ca *ca, BYTE serial, BYTE *der, DWORD cap) {
    BYTE issuer[256];
    CRL_ENTRY e;
    CRL_INFO ci;
    memset(&e, 0, sizeof(e));
    memset(&ci, 0, sizeof(ci));
    e.SerialNumber.pbData = &serial;
    e.SerialNumber.cbData = 1;
    e.RevocationDate = ts_day(-1);
    ci.dwVersion = CRL_V2;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_ECDSA_SHA256;
    ci.Issuer.pbData = issuer;
    ci.Issuer.cbData = ts_name(ca->name, issuer, sizeof(issuer));
    ci.ThisUpdate = ts_day(-1);
    ci.NextUpdate = ts_day(5);
    ci.cCRLEntry = 1;
    ci.rgCRLEntry = &e;
    return CryptSignAndEncodeCertificate(ca->key, 0, X509_ASN_ENCODING, X509_CERT_CRL_TO_BE_SIGNED,
                                         &ci, &ci.SignatureAlgorithm, NULL, der, &cap)
               ? cap
               : 0;
}

static inline int ts_ca_make(ts_ca *ca, const wchar_t *name) {
    memset(ca, 0, sizeof(*ca));
    ca->name = name;
    if (NCryptCreatePersistedKey(ts_prov, &ca->key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) != 0 ||
        NCryptFinalizeKey(ca->key, NCRYPT_SILENT_FLAG) != 0) {
        return 0;
    }
    ca->der_len =
        ts_sign(ca, name, ca->key, NULL, NULL, 1, -1, 2, ca->der, (DWORD)sizeof(ca->der));
    return ca->der_len > 0;
}

/* The same below another authority. */
static inline int ts_ca_below(ts_ca *ca, const wchar_t *name, const ts_ca *parent) {
    memset(ca, 0, sizeof(*ca));
    ca->name = name;
    if (NCryptCreatePersistedKey(ts_prov, &ca->key, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0, 0) != 0 ||
        NCryptFinalizeKey(ca->key, NCRYPT_SILENT_FLAG) != 0) {
        return 0;
    }
    ca->der_len = ts_sign(parent, name, ca->key, NULL, NULL, 1, -1, 2, ca->der,
                          (DWORD)sizeof(ca->der));
    return ca->der_len > 0;
}

/* ---- the terminator ------------------------------------------------------ */

typedef struct ts_tls {
    tf_farm farm;
    CredHandle cred;
    PCCERT_CONTEXT cert;
    pmx_port behind;     /* where the plaintext goes */
    char hello[4096];    /* first flight of the last client */
    volatile LONG hello_len;
    volatile LONG completed; /* handshakes the client went through with */
    int chunk;               /* most plaintext per record sent, 0 = as it comes */
    DWORD protocol;
} ts_tls;

typedef struct ts_session {
    ts_tls *srv;
    pmx_socket net, plain;
    CtxtHandle ctx;
    SecPkgContext_StreamSizes sizes;
    char in[70000];
    size_t in_len;
} ts_session;

#define TS_ASC                                                                                   \
    (ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |                 \
     ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM)

static inline SECURITY_STATUS ts_accept_step(ts_session *s, int first, int with_input) {
    SecBuffer in[2] = {{(DWORD)s->in_len, SECBUFFER_TOKEN, s->in}, {0, SECBUFFER_EMPTY, NULL}};
    SecBuffer out = {0, SECBUFFER_TOKEN, NULL};
    SecBufferDesc ind = {SECBUFFER_VERSION, 2, in}, outd = {SECBUFFER_VERSION, 1, &out};
    DWORD attrs = 0;
    SECURITY_STATUS ss =
        AcceptSecurityContext(&s->srv->cred, first ? NULL : &s->ctx, with_input ? &ind : NULL, TS_ASC,
                              0, &s->ctx, &outd, &attrs, NULL);
    if (out.pvBuffer != NULL) {
        if (out.cbBuffer > 0) {
            tf_send_all(s->net, out.pvBuffer, out.cbBuffer);
        }
        FreeContextBuffer(out.pvBuffer);
    }
    if (with_input && (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED)) {
        size_t extra = in[1].BufferType == SECBUFFER_EXTRA ? in[1].cbBuffer : 0;
        memmove(s->in, s->in + s->in_len - extra, extra);
        s->in_len = extra;
    }
    return ss;
}

static inline int ts_more(ts_session *s) {
    int n = s->in_len < sizeof(s->in)
                ? tf_recv(s->net, s->in + s->in_len, sizeof(s->in) - s->in_len)
                : -1;
    s->in_len += n > 0 ? (size_t)n : 0;
    return n;
}

static inline int ts_handshake(ts_session *s) {
    int first = 1;
    SECURITY_STATUS ss = SEC_E_INCOMPLETE_MESSAGE;
    while (ss != SEC_E_OK) {
        if ((ss == SEC_E_INCOMPLETE_MESSAGE || s->in_len == 0) && ts_more(s) <= 0) {
            return 0;
        }
        if (first) {
            size_t n = s->in_len < sizeof(s->srv->hello) ? s->in_len : sizeof(s->srv->hello);
            memcpy(s->srv->hello, s->in, n);
            InterlockedExchange(&s->srv->hello_len, (LONG)n);
        }
        ss = ts_accept_step(s, first, 1);
        if (ss != SEC_E_OK && ss != SEC_I_CONTINUE_NEEDED && ss != SEC_E_INCOMPLETE_MESSAGE) {
            return 0;
        }
        first = first && ss == SEC_E_INCOMPLETE_MESSAGE;
    }
    SecPkgContext_ConnectionInfo ci;
    memset(&ci, 0, sizeof(ci));
    QueryContextAttributesW(&s->ctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
    s->srv->protocol = ci.dwProtocol;
    InterlockedIncrement(&s->srv->completed);
    return QueryContextAttributesW(&s->ctx, SECPKG_ATTR_STREAM_SIZES, &s->sizes) == SEC_E_OK;
}

static inline void ts_decrypt_loop(void *arg) {
    ts_session *s = (ts_session *)arg;
    int need = s->in_len == 0;
    for (;;) {
        if (need && ts_more(s) <= 0) {
            break;
        }
        SecBuffer b[4] = {{(DWORD)s->in_len, SECBUFFER_DATA, s->in}};
        SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
        SECURITY_STATUS ss = DecryptMessage(&s->ctx, &d, 0, NULL);
        if (ss == SEC_E_INCOMPLETE_MESSAGE) {
            need = 1;
            continue;
        }
        if (ss != SEC_E_OK) {
            break; /* close_notify, or garbage */
        }
        size_t extra = 0;
        int ok = 1;
        for (int i = 1; i < 4; i++) {
            if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer > 0) {
                ok = tf_send_all(s->plain, b[i].pvBuffer, b[i].cbBuffer);
            } else if (b[i].BufferType == SECBUFFER_EXTRA) {
                extra = b[i].cbBuffer;
            }
        }
        memmove(s->in, s->in + s->in_len - extra, extra);
        s->in_len = extra;
        need = extra == 0;
        if (!ok) {
            break;
        }
    }
    tf_finish_send(s->plain);
}

/* Encrypt one record into `rec`. `data` may already be in place. */
static inline size_t ts_seal(ts_session *s, char *rec, const char *data, size_t n) {
    size_t h = s->sizes.cbHeader;
    if (n > 0 && data != rec + h) {
        memcpy(rec + h, data, n);
    }
    SecBuffer b[4] = {{(DWORD)h, SECBUFFER_STREAM_HEADER, rec},
                      {(DWORD)n, SECBUFFER_DATA, rec + h},
                      {s->sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + h + n},
                      {0, SECBUFFER_EMPTY, NULL}};
    SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
    if (EncryptMessage(&s->ctx, 0, &d, 0) != SEC_E_OK) {
        return 0;
    }
    return (size_t)b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer;
}

static inline void ts_say_goodbye(ts_session *s) {
    DWORD what = SCHANNEL_SHUTDOWN;
    SecBuffer b = {sizeof(what), SECBUFFER_TOKEN, &what};
    SecBufferDesc d = {SECBUFFER_VERSION, 1, &b};
    ApplyControlToken(&s->ctx, &d);
    ts_accept_step(s, 0, 0);
}

static inline void ts_encrypt_loop(ts_session *s) {
    size_t h = s->sizes.cbHeader, max = s->sizes.cbMaximumMessage;
    char *rec = (char *)malloc(h + max + s->sizes.cbTrailer);
    int n;
    while ((n = tf_recv(s->plain, rec + h, max)) > 0) {
        int ok;
        if (s->srv->chunk > 0) { /* many small records, sent in one go */
            size_t step = (size_t)s->srv->chunk, total = (size_t)n, len = 0;
            char *part = (char *)malloc(total), *all = (char *)malloc((total / step + 1) * (step + 64));
            memcpy(part, rec + h, total);
            for (size_t at = 0; at < total; at += step) {
                size_t one = ts_seal(s, rec, part + at, total - at < step ? total - at : step);
                memcpy(all + len, rec, one);
                len += one;
            }
            ok = tf_send_all(s->net, all, len);
            free(part);
            free(all);
        } else {
            size_t len = ts_seal(s, rec, rec + h, (size_t)n);
            ok = len > 0 && tf_send_all(s->net, rec, len);
        }
        if (!ok) {
            break;
        }
    }
    free(rec);
    if (n == 0) {
        ts_say_goodbye(s);
    }
    tf_finish_send(s->net);
}

static inline void ts_serve(pmx_socket c, void *user) {
    ts_session *s = (ts_session *)calloc(1, sizeof(*s));
    s->srv = (ts_tls *)user;
    s->net = c;
    s->plain = PMX_INVALID_SOCKET;
    if (ts_handshake(s)) {
        /* Connect only once there is something to forward: a client that rejects
         * the certificate must not show up behind the terminator at all. */
        if (s->in_len > 0 || ts_more(s) > 0) {
            s->plain = tf_connect_local(s->srv->behind);
            pmx_thread *t = NULL;
            if (pmx_thread_start(ts_decrypt_loop, s, &t) == PMX_OK) {
                ts_encrypt_loop(s);
                pmx_thread_join(t);
            }
            pmx_socket_close(s->plain);
        }
    }
    DeleteSecurityContext(&s->ctx);
    free(s);
}

/* Serve `der` with the shared leaf key, speaking only `protocols`. */
static inline int ts_tls_start(ts_tls *t, const BYTE *der, DWORD len, DWORD protocols,
                               pmx_port behind) {
    memset(t, 0, sizeof(*t));
    t->behind = behind;
    t->cert = CertCreateCertificateContext(X509_ASN_ENCODING, der, len);
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = ts_key_name;
    kpi.pwszProvName = (LPWSTR)MS_KEY_STORAGE_PROVIDER;
    if (t->cert == NULL ||
        !CertSetCertificateContextProperty(t->cert, CERT_KEY_PROV_INFO_PROP_ID, 0, &kpi)) {
        return 0;
    }
    TLS_PARAMETERS tp;
    memset(&tp, 0, sizeof(tp));
    tp.grbitDisabledProtocols = ~protocols;
    SCH_CREDENTIALS sc;
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCH_CREDENTIALS_VERSION;
    sc.cCreds = 1;
    sc.paCred = &t->cert;
    sc.dwFlags = SCH_USE_STRONG_CRYPTO;
    sc.cTlsParameters = 1;
    sc.pTlsParameters = &tp;
    return AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL,
                                     NULL, &t->cred, NULL) == SEC_E_OK &&
           tf_start(&t->farm, ts_serve, t);
}

static inline void ts_tls_stop(ts_tls *t) {
    tf_stop(&t->farm);
    FreeCredentialsHandle(&t->cred);
    CertFreeCertificateContext(t->cert);
}

#endif /* PMX_TEST_TLS_SERVER_H */

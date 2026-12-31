#include "proximight/pmx_tls.h"

#if defined(_WIN32)

#include "pmx_stream_impl.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_protect.h"

#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS /* SCH_CREDENTIALS, the only way to TLS 1.3 */
#include <windows.h>
#include <winternl.h>
#include <wincrypt.h>
#include <sspi.h>
#include <schannel.h>

#include <stdlib.h>
#include <string.h>

/* A certificate chain can be long, but not endless. */
#define TLS_IN_MAX (128 * 1024)
#define TLS_IN_START (18 * 1024) /* one full record */
#define TLS_OUT_MAX (64 * 1024)
/* Records and messages that carry nothing for the application are legal, but more
 * than this many in a row are an attempt to keep us busy. */
#define TLS_EMPTY_MAX 32
#define TLS_STEPS 64 /* records opened or pieces read per call */

#define TLS_REQUEST                                                                              \
    (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |                 \
     ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS |                     \
     ISC_REQ_MANUAL_CRED_VALIDATION | ISC_REQ_EXTENDED_ERROR)

typedef struct tls {
    pmx_stream *lower;
    CredHandle cred;
    CtxtHandle ctx;
    bool have_cred, have_ctx;
    bool tls13;
    wchar_t *target; /* the server name, NULL for an address */
    SecPkgContext_StreamSizes sizes;

    /* Received: [consumed][plain ...][rest: ciphertext after that record] */
    uint8_t *in;
    size_t in_len, in_cap;
    size_t plain_off, plain_len;
    size_t rest; /* bytes at the end of `in` that follow the plaintext */
    bool partial; /* the ciphertext at the front is not a whole record yet */
    bool post;    /* ... or belongs to a post-handshake message */
    bool eof;
    int empty; /* records without payload since the last one that had some */

    /* Encrypted, not yet taken by the stream below. */
    uint8_t *out;
    size_t out_off, out_len, out_cap;
    bool closing; /* close_notify sent */
} tls;

/* ---- credentials --------------------------------------------------------- */

/* A handle per connection, because Schannel's session cache lives in the handle.
 * It files sessions by server name only, so with a shared one two proxies given by
 * address, or two ports of one host, are offered each other's sessions, and a
 * proxy that no longer speaks the TLS version of a cached one is refused. */
static bool open_credentials(CredHandle *out) {
    /* The certificate is checked by verify() instead of Schannel, which would not
     * tell the reasons apart. NO_DEFAULT_CREDS: never offer the user's own
     * certificates to a proxy. */
    const DWORD flags =
        SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;
    TLS_PARAMETERS tp;
    memset(&tp, 0, sizeof(tp));
    tp.grbitDisabledProtocols = ~(DWORD)(SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT);
    SCH_CREDENTIALS now;
    memset(&now, 0, sizeof(now));
    now.dwVersion = SCH_CREDENTIALS_VERSION;
    now.dwFlags = flags;
    now.cTlsParameters = 1;
    now.pTlsParameters = &tp;
    if (AcquireCredentialsHandleW(NULL, UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &now, NULL, NULL,
                                  out, NULL) == SEC_E_OK) {
        return true;
    }
    /* Windows 10 before 1809 has neither that structure nor TLS 1.3. */
    SCHANNEL_CRED old;
    memset(&old, 0, sizeof(old));
    old.dwVersion = SCHANNEL_CRED_VERSION;
    old.dwFlags = flags;
    old.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    return AcquireCredentialsHandleW(NULL, UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &old, NULL,
                                     NULL, out, NULL) == SEC_E_OK;
}

/* ---- verification -------------------------------------------------------- */

static HCERTCHAINENGINE g_engine; /* NULL: the current user's view of the machine */

#if defined(PMX_TLS_TEST_ROOT)
/* Compiled only into the TLS tests, which build their own copy of this file. The
 * program contains no way to trust anything Windows does not. */
#include "pmx_tls_test.h"

static HCERTSTORE g_known; /* issuers and revocation lists, in memory */
static DWORD g_update_delay;

void pmx_tls_test_trust(const void *der, size_t len) {
    if (g_engine != NULL) {
        CertFreeCertificateChainEngine(g_engine);
        g_engine = NULL;
    }
    if (der == NULL) {
        return;
    }
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, (const BYTE *)der, (DWORD)len,
                                     CERT_STORE_ADD_ALWAYS, NULL);
    if (g_known == NULL) {
        g_known = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    }
    CERT_CHAIN_ENGINE_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cbSize = sizeof(cfg);
    cfg.hExclusiveRoot = store;
    cfg.cAdditionalStore = 1;
    cfg.rghAdditionalStore = &g_known;
    CertCreateCertificateChainEngine(&cfg, &g_engine);
    CertCloseStore(store, 0);
}

void pmx_tls_test_know(const void *der, size_t len, bool crl) {
    if (g_known == NULL) {
        g_known = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    }
    if (crl) {
        CertAddEncodedCRLToStore(g_known, X509_ASN_ENCODING, (const BYTE *)der, (DWORD)len,
                                 CERT_STORE_ADD_ALWAYS, NULL);
    } else {
        CertAddEncodedCertificateToStore(g_known, X509_ASN_ENCODING, (const BYTE *)der, (DWORD)len,
                                         CERT_STORE_ADD_ALWAYS, NULL);
    }
}

void pmx_tls_test_slow_update(int ms) { g_update_delay = (DWORD)ms; }
#endif

/* The certificate has to list the very address. Windows only compares names. */
static bool lists_address(PCCERT_CONTEXT cert, const uint8_t *ip, DWORD len) {
    bool found = false;
    CERT_ALT_NAME_INFO *alt = NULL;
    DWORD size = 0;
    const CERT_EXTENSION *e = CertFindExtension(szOID_SUBJECT_ALT_NAME2, cert->pCertInfo->cExtension,
                                                cert->pCertInfo->rgExtension);
    if (e == NULL || !CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, e->Value.pbData,
                                          e->Value.cbData, CRYPT_DECODE_ALLOC_FLAG, NULL, &alt,
                                          &size)) {
        return false;
    }
    for (DWORD i = 0; i < alt->cAltEntry; i++) {
        const CERT_ALT_NAME_ENTRY *a = &alt->rgAltEntry[i];
        found = found || (a->dwAltNameChoice == CERT_ALT_NAME_IP_ADDRESS &&
                          a->IPAddress.cbData == len && memcmp(a->IPAddress.pbData, ip, len) == 0);
    }
    LocalFree(alt);
    return found;
}

/* Windows answers twice: what its rules for a TLS server make of the chain, and
 * what is wrong with the chain at all. Only both together being content is good
 * enough. Not knowing about a revocation is no objection, as nobody was asked. */
static pmx_status judge(DWORD policy, DWORD trust) {
    const DWORD unknown = CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
    switch (policy) {
    case 0: return (trust & ~unknown) == 0 ? PMX_OK : PMX_ERR_CERT_UNTRUSTED;
    case (DWORD)CERT_E_EXPIRED:
    case (DWORD)CERT_E_VALIDITYPERIODNESTING: return PMX_ERR_CERT_EXPIRED;
    case (DWORD)CERT_E_CN_NO_MATCH: return PMX_ERR_CERT_NAME;
    default: return PMX_ERR_CERT_UNTRUSTED;
    }
}

/* `name` is NULL when the caller checks an address itself. */
static pmx_status check_chain(PCCERT_CONTEXT cert, wchar_t *name, DWORD extra_flags) {
    /* Nothing here may fetch a URL that the certificate names: whoever made the
     * certificate would choose where this machine connects, past every proxy. So
     * no issuer downloads, and revocation only as far as Windows knows already. */
    const DWORD flags = CERT_CHAIN_DISABLE_AIA | CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT |
                        CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY | extra_flags;
    LPSTR usage[] = {(LPSTR)szOID_PKIX_KP_SERVER_AUTH};
    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof(para));
    para.cbSize = sizeof(para);
    para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    para.RequestedUsage.Usage.cUsageIdentifier = 1;
    para.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    if (!CertGetCertificateChain(g_engine, cert, NULL, cert->hCertStore, &para, flags, NULL,
                                 &chain)) {
        return PMX_ERR_CERT_UNTRUSTED;
    }

    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl;
    memset(&ssl, 0, sizeof(ssl));
    ssl.cbSize = sizeof(ssl);
    ssl.dwAuthType = AUTHTYPE_SERVER;
    ssl.pwszServerName = name;
    CERT_CHAIN_POLICY_PARA pp;
    memset(&pp, 0, sizeof(pp));
    pp.cbSize = sizeof(pp);
    pp.dwFlags = CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS;
    pp.pvExtraPolicyPara = &ssl;
    CERT_CHAIN_POLICY_STATUS ps;
    memset(&ps, 0, sizeof(ps));
    ps.cbSize = sizeof(ps);
    pmx_status st = PMX_ERR_CERT_UNTRUSTED;
    if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pp, &ps)) {
        st = judge(ps.dwError, chain->TrustStatus.dwErrorStatus);
    }
    CertFreeCertificateChain(chain);
    return st;
}

/* Windows ships without most of its trusted roots and gets each one from
 * Microsoft when it is first needed. That can block for many seconds and cannot
 * be cancelled, so it runs on a pool thread that may be left behind. */
typedef struct root_job {
    volatile LONG refs;
    PCCERT_CONTEXT cert;
    wchar_t *name;
    HANDLE done;
    pmx_status st;
} root_job;

static void root_job_release(root_job *j) {
    if (InterlockedDecrement(&j->refs) == 0) {
        CertFreeCertificateContext(j->cert);
        CloseHandle(j->done);
        free(j->name);
        free(j);
    }
}

static void CALLBACK root_job_run(PTP_CALLBACK_INSTANCE inst, PVOID arg) {
    root_job *j = (root_job *)arg;
    CallbackMayRunLong(inst);
#if defined(PMX_TLS_TEST_ROOT)
    Sleep(g_update_delay);
#endif
    j->st = check_chain(j->cert, j->name, 0);
    SetEvent(j->done);
    root_job_release(j);
}

static pmx_status check_with_root_update(PCCERT_CONTEXT cert, const wchar_t *name,
                                         const pmx_deadline *dl) {
    root_job *j = (root_job *)calloc(1, sizeof(*j));
    if (j == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    j->refs = 1;
    j->cert = CertDuplicateCertificateContext(cert);
    j->name = name != NULL ? _wcsdup(name) : NULL;
    j->done = CreateEventW(NULL, TRUE, FALSE, NULL);
    j->st = PMX_ERR_CERT_UNTRUSTED;
    pmx_status st = PMX_ERR_NO_MEMORY;
    if (j->done != NULL && (name == NULL || j->name != NULL)) {
        InterlockedIncrement(&j->refs);
        if (TrySubmitThreadpoolCallback(root_job_run, j, NULL)) {
            for (st = PMX_OK; st == PMX_OK;) {
                if (WaitForSingleObject(j->done, 25) == WAIT_OBJECT_0) {
                    st = j->st;
                    break;
                }
                /* No verdict yet, so not a word about the certificate. */
                if (dl->cancel != NULL && pmx_waker_is_set(dl->cancel)) {
                    st = PMX_ERR_STATE;
                } else if (pmx_deadline_left(dl) == 0) {
                    st = PMX_ERR_TIMEOUT;
                }
            }
        } else {
            root_job_release(j);
        }
    }
    root_job_release(j);
    return st;
}

#if defined(PMX_TLS_TEST_ROOT)
pmx_status pmx_tls_test_judge(unsigned long policy, unsigned long trust) {
    return judge(policy, trust);
}

pmx_status pmx_tls_test_check(const void *der, size_t len, const char *name) {
    wchar_t wide[PMX_MAX_HOST];
    MultiByteToWideChar(CP_UTF8, 0, name, -1, wide, PMX_MAX_HOST);
    PCCERT_CONTEXT cert =
        CertCreateCertificateContext(X509_ASN_ENCODING, (const BYTE *)der, (DWORD)len);
    pmx_deadline dl = pmx_deadline_in(20000, NULL);
    pmx_status st = check_chain(cert, wide, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE);
    if (st == PMX_ERR_CERT_UNTRUSTED && g_engine == NULL) {
        st = check_with_root_update(cert, wide, &dl);
    }
    CertFreeCertificateContext(cert);
    return st;
}
#endif

static pmx_status verify(tls *t, const uint8_t *ip, int family, const pmx_deadline *dl) {
    PCCERT_CONTEXT cert = NULL;
    if (QueryContextAttributesW(&t->ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert) != SEC_E_OK ||
        cert == NULL) {
        return PMX_ERR_CERT_UNTRUSTED;
    }
    pmx_status st = check_chain(cert, t->target, CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE);
    if (st == PMX_ERR_CERT_UNTRUSTED && g_engine == NULL) {
        st = check_with_root_update(cert, t->target, dl);
    }
    if (st == PMX_OK && family != 0 && !lists_address(cert, ip, family == 6 ? 16 : 4)) {
        st = PMX_ERR_CERT_NAME;
    }
    CertFreeCertificateContext(cert);
    return st;
}

/* ---- buffers ------------------------------------------------------------- */

static bool grow(uint8_t **buf, size_t *cap, size_t need, size_t max) {
    if (need <= *cap) {
        return true;
    }
    if (need > max) {
        return false;
    }
    size_t n = *cap * 2 > need ? *cap * 2 : need;
    n = n > max ? max : n;
    uint8_t *b = (uint8_t *)malloc(n);
    if (b == NULL) {
        return false;
    }
    if (*buf != NULL) { /* not realloc(): it could leave a copy of the plaintext */
        memcpy(b, *buf, *cap);
        pmx_protect_wipe(*buf, *cap);
        free(*buf);
    }
    *buf = b;
    *cap = n;
    return true;
}

/* Room for at least one more read. */
static bool in_room(tls *t) {
    return grow(&t->in, &t->in_cap, t->in_len < TLS_IN_START ? TLS_IN_START : t->in_len + 4096,
                TLS_IN_MAX);
}

/* Keep only the last `n` received bytes. */
static void in_keep(tls *t, size_t n) {
    if (n > 0 && n < t->in_len) {
        memmove(t->in, t->in + t->in_len - n, n);
    }
    t->in_len = n;
}

/* Queue what Schannel wants sent, and give its buffer back. Nothing may follow our
 * close_notify, so after that only the buffer is given back: what is in the queue
 * is still to be sent, the end of an upload perhaps. */
static bool take_token(tls *t, SecBuffer *b) {
    bool ok = true;
    if (b->pvBuffer != NULL) {
        if (b->cbBuffer > 0 && !t->closing) {
            if (t->out_len == 0) {
                t->out_off = 0;
            }
            size_t end = t->out_off + t->out_len;
            ok = grow(&t->out, &t->out_cap, end + b->cbBuffer, TLS_OUT_MAX);
            if (ok) {
                memcpy(t->out + end, b->pvBuffer, b->cbBuffer);
                t->out_len += b->cbBuffer;
            }
        }
        FreeContextBuffer(b->pvBuffer);
    }
    return ok;
}

static void tls_free(tls *t) {
    if (t->have_ctx) {
        DeleteSecurityContext(&t->ctx);
    }
    if (t->have_cred) {
        FreeCredentialsHandle(&t->cred);
    }
    if (t->in != NULL) {
        pmx_protect_wipe(t->in, t->in_cap);
    }
    if (t->out != NULL) {
        pmx_protect_wipe(t->out, t->out_cap);
    }
    free(t->in);
    free(t->out);
    free(t->target);
    free(t);
}

/* Feed the received bytes to the handshake. Consumes what it used and queues the
 * answer. */
static SECURITY_STATUS step(tls *t) {
    SecBuffer in[2], out[1];
    SecBufferDesc ind = {SECBUFFER_VERSION, 2, in}, outd = {SECBUFFER_VERSION, 1, out};
    DWORD attrs = 0;
    in[0].BufferType = SECBUFFER_TOKEN;
    in[0].pvBuffer = t->in;
    in[0].cbBuffer = (DWORD)t->in_len;
    in[1].BufferType = SECBUFFER_EMPTY;
    in[1].pvBuffer = NULL;
    in[1].cbBuffer = 0;
    out[0].BufferType = SECBUFFER_TOKEN;
    out[0].pvBuffer = NULL;
    out[0].cbBuffer = 0;
    SECURITY_STATUS ss = InitializeSecurityContextW(
        &t->cred, t->have_ctx ? &t->ctx : NULL, t->target, TLS_REQUEST, 0, 0,
        t->have_ctx ? &ind : NULL, 0, &t->ctx, &outd, &attrs, NULL);
    if (!t->have_ctx) {
        t->have_ctx = ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_OK;
    } else if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED) {
        in_keep(t, in[1].BufferType == SECBUFFER_EXTRA ? in[1].cbBuffer : 0);
    }
    if (!take_token(t, &out[0]) && !FAILED(ss)) {
        ss = SEC_E_INSUFFICIENT_MEMORY;
    }
    return ss;
}

/* ---- the stream ---------------------------------------------------------- */

static pmx_io tls_flush(void *impl) {
    tls *t = (tls *)impl;
    while (t->out_len > 0) {
        size_t n = 0;
        pmx_io io = pmx_stream_send(t->lower, t->out + t->out_off, t->out_len, &n);
        t->out_off += n;
        t->out_len -= n;
        if (io != PMX_IO_OK) {
            return io;
        }
    }
    return pmx_stream_flush(t->lower);
}

/* Decrypt the record at the front of `in`. AGAIN: it is not complete yet. */
static pmx_io open_record(tls *t) {
    SECURITY_STATUS ss;
    if (!t->post) {
        SecBuffer b[4];
        SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
        memset(b, 0, sizeof(b)); /* SECBUFFER_EMPTY */
        b[0].BufferType = SECBUFFER_DATA;
        b[0].pvBuffer = t->in;
        b[0].cbBuffer = (DWORD)t->in_len;
        ss = DecryptMessage(&t->ctx, &d, 0, NULL);
        if (ss == SEC_E_INCOMPLETE_MESSAGE) {
            return PMX_IO_AGAIN;
        }
        if (ss != SEC_E_OK && ss != SEC_I_CONTEXT_EXPIRED && ss != SEC_I_RENEGOTIATE) {
            return PMX_IO_FAIL;
        }
        t->rest = 0;
        t->plain_len = 0;
        for (int i = 1; i < 4; i++) {
            if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer > 0) {
                t->plain_off = (size_t)((uint8_t *)b[i].pvBuffer - t->in);
                t->plain_len = b[i].cbBuffer;
            } else if (b[i].BufferType == SECBUFFER_EXTRA) {
                t->rest = b[i].cbBuffer;
            }
        }
        if (ss == SEC_I_CONTEXT_EXPIRED) {
            t->eof = true;
            return PMX_IO_OK;
        }
        if (ss == SEC_E_OK) {
            if (t->plain_len == 0) {
                in_keep(t, t->rest);
            }
            return PMX_IO_OK;
        }
        /* In TLS 1.3 this is housekeeping (session tickets, key updates). Before
         * that it is a renegotiation, which could swap the verified certificate
         * for another one, so it ends the connection. */
        if (!t->tls13 || t->plain_len > 0) {
            return PMX_IO_FAIL;
        }
        if (t->rest > 0) { /* else, says the documentation, the buffer as it is */
            in_keep(t, t->rest);
        }
        t->post = true;
    }
    ss = step(t);
    if (ss == SEC_E_INCOMPLETE_MESSAGE) {
        return PMX_IO_AGAIN;
    }
    if (ss != SEC_E_OK && ss != SEC_I_CONTINUE_NEEDED) {
        return PMX_IO_FAIL;
    }
    t->post = ss == SEC_I_CONTINUE_NEEDED;
    return tls_flush(t) == PMX_IO_FAIL ? PMX_IO_FAIL : PMX_IO_OK;
}

static bool tls_pending(const void *impl) {
    const tls *t = (const tls *)impl;
    return t->plain_len > 0 || (t->in_len > 0 && !t->partial) || pmx_stream_pending(t->lower);
}

static pmx_io tls_recv(void *impl, void *buf, size_t cap, size_t *got) {
    tls *t = (tls *)impl;
    for (int steps = 0; steps < TLS_STEPS; steps++) {
        if (t->plain_len > 0) {
            size_t n = t->plain_len < cap ? t->plain_len : cap;
            memcpy(buf, t->in + t->plain_off, n);
            t->plain_off += n;
            t->plain_len -= n;
            if (t->plain_len == 0) {
                in_keep(t, t->rest);
            }
            *got = n;
            return PMX_IO_OK;
        }
        if (t->eof) {
            return PMX_IO_EOF;
        }
        if (t->in_len > 0 && !t->partial) {
            pmx_io io = open_record(t);
            if (io == PMX_IO_FAIL) {
                return PMX_IO_FAIL;
            }
            t->partial = io == PMX_IO_AGAIN;
            if (t->plain_len > 0) {
                t->empty = 0;
            } else if (!t->partial && !t->eof && ++t->empty > TLS_EMPTY_MAX) {
                return PMX_IO_FAIL;
            }
            continue;
        }
        size_t n = 0;
        if (!in_room(t)) {
            return PMX_IO_FAIL;
        }
        pmx_io io = pmx_stream_recv(t->lower, t->in + t->in_len, t->in_cap - t->in_len, &n);
        if (io != PMX_IO_OK) {
            /* An end without close_notify is what a proxy that died looks like, and
             * what anybody on the way can fake. Never pass it on as a proper end. */
            return io == PMX_IO_EOF ? PMX_IO_FAIL : io;
        }
        t->in_len += n;
        t->partial = false;
    }
    return PMX_IO_AGAIN; /* others want their turn: see tls_pending() */
}

static pmx_io tls_send(void *impl, const void *buf, size_t len, size_t *sent) {
    tls *t = (tls *)impl;
    pmx_io io = tls_flush(t);
    if (io != PMX_IO_OK) {
        return io;
    }
    const size_t head = t->sizes.cbHeader, tail = t->sizes.cbTrailer;
    const size_t max = t->sizes.cbMaximumMessage;
    size_t n = len < max ? len : max;
    if (t->closing || !grow(&t->out, &t->out_cap, head + n + tail, TLS_OUT_MAX)) {
        return PMX_IO_FAIL;
    }
    SecBuffer b[4];
    SecBufferDesc d = {SECBUFFER_VERSION, 4, b};
    b[0].BufferType = SECBUFFER_STREAM_HEADER;
    b[0].pvBuffer = t->out;
    b[0].cbBuffer = (DWORD)head;
    b[1].BufferType = SECBUFFER_DATA;
    b[1].pvBuffer = t->out + head;
    b[1].cbBuffer = (DWORD)n;
    b[2].BufferType = SECBUFFER_STREAM_TRAILER;
    b[2].pvBuffer = t->out + head + n;
    b[2].cbBuffer = (DWORD)tail;
    b[3].BufferType = SECBUFFER_EMPTY;
    b[3].pvBuffer = NULL;
    b[3].cbBuffer = 0;
    memcpy(t->out + head, buf, n);
    if (EncryptMessage(&t->ctx, 0, &d, 0) != SEC_E_OK) {
        return PMX_IO_FAIL;
    }
    t->out_off = 0;
    t->out_len = (size_t)b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer;
    *sent = n;
    return tls_flush(t) == PMX_IO_FAIL ? PMX_IO_FAIL : PMX_IO_OK;
}

static pmx_io tls_finish_send(void *impl) {
    tls *t = (tls *)impl;
    if (!t->closing) {
        DWORD what = SCHANNEL_SHUTDOWN, attrs = 0;
        SecBuffer b = {sizeof(what), SECBUFFER_TOKEN, &what}, out = {0, SECBUFFER_TOKEN, NULL};
        SecBufferDesc d = {SECBUFFER_VERSION, 1, &b}, outd = {SECBUFFER_VERSION, 1, &out};
        if (ApplyControlToken(&t->ctx, &d) != SEC_E_OK) {
            return PMX_IO_FAIL;
        }
        InitializeSecurityContextW(&t->cred, &t->ctx, t->target, TLS_REQUEST, 0, 0, NULL, 0, &t->ctx,
                                   &outd, &attrs, NULL);
        if (!take_token(t, &out)) {
            return PMX_IO_FAIL;
        }
        t->closing = true;
    }
    pmx_io io = tls_flush(t);
    return io == PMX_IO_OK ? pmx_stream_finish_send(t->lower) : io;
}

static unsigned tls_wants(const void *impl, bool recv, bool send) {
    const tls *t = (const tls *)impl;
    return pmx_stream_wants(t->lower, recv, send || t->out_len > 0);
}

static pmx_socket tls_socket(const void *impl) {
    return pmx_stream_socket(((const tls *)impl)->lower);
}

static void tls_close(void *impl, bool reset) {
    tls *t = (tls *)impl;
    pmx_stream_close(t->lower, reset);
    tls_free(t);
}

static const pmx_stream_ops TLS_OPS = {tls_recv,  tls_send,   tls_flush, tls_finish_send,
                                       tls_wants, tls_socket, tls_close, tls_pending};

/* ---- connecting ---------------------------------------------------------- */

static pmx_status handshake(tls *t, const pmx_deadline *dl) {
    bool asked = false;
    for (;;) {
        size_t had = t->in_len;
        SECURITY_STATUS ss = step(t);
        if (t->out_len > 0) { /* also an alert that says what went wrong */
            pmx_status st = pmx_stream_write_all(t->lower, t->out + t->out_off, t->out_len, dl);
            t->out_len = 0;
            if (st != PMX_OK) {
                return st == PMX_ERR_NET ? PMX_ERR_TLS : st;
            }
        }
        if (ss == SEC_E_OK) {
            return PMX_OK;
        }
        if (ss == SEC_I_INCOMPLETE_CREDENTIALS && !asked) {
            asked = true; /* it would like a client certificate: carry on without */
            continue;
        }
        if (ss != SEC_I_CONTINUE_NEEDED && ss != SEC_E_INCOMPLETE_MESSAGE) {
            PMX_LOGD("[tls] handshake failed: 0x%08lx", (unsigned long)ss);
            return PMX_ERR_TLS;
        }
        /* Not even one byte used: asking again would change nothing. */
        if (ss == SEC_E_INCOMPLETE_MESSAGE || t->in_len == 0 || t->in_len == had) {
            size_t n = 0;
            if (!in_room(t)) {
                return PMX_ERR_TLS;
            }
            pmx_status st = pmx_stream_read_some(t->lower, t->in + t->in_len,
                                                 t->in_cap - t->in_len, &n, dl);
            if (st != PMX_OK) {
                return st == PMX_ERR_PROXY_HANDSHAKE || st == PMX_ERR_NET ? PMX_ERR_TLS : st;
            }
            t->in_len += n;
        }
    }
}

/* The name to ask for (SNI) and to find in the certificate, or the address. */
static pmx_status set_target(tls *t, const char *host, uint8_t ip[16], int *family) {
    char name[PMX_MAX_HOST];
    pmx_strlcpy(name, host, sizeof(name));
    char *scope = strchr(name, '%');
    if (scope != NULL) {
        *scope = '\0';
    }
    *family = pmx_ip_parse(name, ip);
    if (*family != 0) {
        return PMX_OK; /* an address is never sent as SNI */
    }
    size_t n = strlen(name);
    if (n > 0 && name[n - 1] == '.') {
        name[--n] = '\0';
    }
    if (scope != NULL || !pmx_host_is_name(name)) {
        return PMX_ERR_INVALID_ARG;
    }
    t->target = (wchar_t *)calloc(n + 1, sizeof(wchar_t));
    if (t->target == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)name[i] > 0x7E) {
            return PMX_ERR_INVALID_ARG; /* the xn-- form is what certificates use */
        }
        t->target[i] = (wchar_t)name[i];
    }
    return PMX_OK;
}

bool pmx_tls_available(void) { return true; }

pmx_status pmx_tls_connect(pmx_stream **s, const char *host, const pmx_deadline *dl) {
    uint8_t ip[16];
    int family = 0;
    if (s == NULL || *s == NULL || host == NULL || dl == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    tls *t = (tls *)calloc(1, sizeof(*t));
    if (t == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    t->lower = *s;
    pmx_status st = set_target(t, host, ip, &family);
    if (st == PMX_OK) {
        t->have_cred = open_credentials(&t->cred);
        st = t->have_cred ? handshake(t, dl) : PMX_ERR_TLS;
    }
    if (st == PMX_OK) {
        SecPkgContext_ConnectionInfo info;
        memset(&info, 0, sizeof(info));
        if (QueryContextAttributesW(&t->ctx, SECPKG_ATTR_STREAM_SIZES, &t->sizes) != SEC_E_OK ||
            QueryContextAttributesW(&t->ctx, SECPKG_ATTR_CONNECTION_INFO, &info) != SEC_E_OK ||
            (info.dwProtocol & (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT)) == 0) {
            st = PMX_ERR_TLS;
        }
        t->tls13 = (info.dwProtocol & SP_PROT_TLS1_3_CLIENT) != 0;
    }
    if (st == PMX_OK) {
        st = verify(t, ip, family, dl);
    }
    pmx_stream *top = st == PMX_OK ? pmx_stream_create(&TLS_OPS, t) : NULL;
    if (top == NULL) {
        tls_free(t);
        return st == PMX_OK ? PMX_ERR_NO_MEMORY : st;
    }
    *s = top;
    return PMX_OK;
}

#else /* !_WIN32 */

bool pmx_tls_available(void) { return false; }

pmx_status pmx_tls_connect(pmx_stream **s, const char *host, const pmx_deadline *dl) {
    (void)s;
    (void)host;
    (void)dl;
    return PMX_ERR_UNSUPPORTED;
}

#endif

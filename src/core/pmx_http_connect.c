#include "proximight/pmx_http_connect.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_protect.h"

#include <string.h>
#include <stdio.h>

static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pmx_status pmx_base64_encode(const uint8_t *in, size_t in_len, char *out,
                             size_t out_cap, size_t *out_len) {
    if (out == NULL || (in == NULL && in_len > 0)) {
        return PMX_ERR_INVALID_ARG;
    }
    size_t need = ((in_len + 2) / 3) * 4;
    if (out_cap < need + 1) {
        return PMX_ERR_INVALID_ARG;
    }
    size_t o = 0;
    size_t i = 0;
    while (i + 3 <= in_len) {
        uint32_t n = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     (uint32_t)in[i + 2];
        out[o++] = B64[(n >> 18) & 0x3F];
        out[o++] = B64[(n >> 12) & 0x3F];
        out[o++] = B64[(n >> 6) & 0x3F];
        out[o++] = B64[n & 0x3F];
        i += 3;
    }
    size_t rem = in_len - i;
    if (rem == 1) {
        uint32_t n = (uint32_t)in[i] << 16;
        out[o++] = B64[(n >> 18) & 0x3F];
        out[o++] = B64[(n >> 12) & 0x3F];
        out[o++] = '=';
        out[o++] = '=';
    } else if (rem == 2) {
        uint32_t n = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = B64[(n >> 18) & 0x3F];
        out[o++] = B64[(n >> 12) & 0x3F];
        out[o++] = B64[(n >> 6) & 0x3F];
        out[o++] = '=';
    }
    out[o] = '\0';
    if (out_len != NULL) {
        *out_len = o;
    }
    return PMX_OK;
}

pmx_status pmx_http_build_connect(char *buf, size_t cap, size_t *out_len,
                                  const char *host, pmx_port port,
                                  const char *user, const char *pass) {
    if (buf == NULL || host == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    /* An IPv6 address needs brackets, or its last group reads as the port. */
    uint8_t ip[16];
    int family = pmx_ip_parse(host, ip);
    if (family == 0 && !pmx_host_is_name(host)) {
        return PMX_ERR_INVALID_ARG; /* also what keeps CR and LF out */
    }
    bool wrap = family == 6 && host[0] != '[';
    char authority[PMX_MAX_HOST + 16];
    snprintf(authority, sizeof(authority), "%s%s%s:%u", wrap ? "[" : "", host, wrap ? "]" : "",
             (unsigned)port);

    /* "user:pass" -> Base64 -> Proxy-Authorization: Basic <b64> */
    char creds[PMX_MAX_USER + PMX_MAX_PASS + 2] = "";
    char b64[((sizeof(creds) + 2) / 3) * 4 + 1] = "";
    bool auth = user != NULL && user[0] != '\0';
    pmx_status st = PMX_OK;
    if (auth) {
        int cn = snprintf(creds, sizeof(creds), "%s:%s", user, pass != NULL ? pass : "");
        st = cn < 0 || (size_t)cn >= sizeof(creds)
                 ? PMX_ERR_INVALID_ARG
                 : pmx_base64_encode((const uint8_t *)creds, (size_t)cn, b64, sizeof(b64), NULL);
    }
    if (st == PMX_OK) {
        int n = snprintf(buf, cap,
                         "CONNECT %s HTTP/1.1\r\n"
                         "Host: %s\r\n"
                         "Proxy-Connection: keep-alive\r\n"
                         "%s%s%s"
                         "\r\n",
                         authority, authority, auth ? "Proxy-Authorization: Basic " : "", b64,
                         auth ? "\r\n" : "");
        if (n < 0 || (size_t)n >= cap) {
            st = PMX_ERR_INVALID_ARG;
        } else if (out_len != NULL) {
            *out_len = (size_t)n;
        }
    }
    pmx_protect_wipe(creds, sizeof(creds));
    pmx_protect_wipe(b64, sizeof(b64));
    return st;
}

size_t pmx_http_head_end(const char *buf, size_t len) {
    for (size_t i = 0; i + 1 < len; i++) {
        if (buf[i] != '\n') {
            continue;
        }
        if (buf[i + 1] == '\n') {
            return i + 2;
        }
        if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n') {
            return i + 3;
        }
    }
    return 0;
}

static bool is_digit(char c) { return c >= '0' && c <= '9'; }

pmx_status pmx_http_parse_connect_reply(const char *buf, size_t len,
                                        int *out_code) {
    static const char want[] = "HTTP/";
    if (buf == NULL) {
        return PMX_ERR_PARSE;
    }
    for (size_t i = 0; i < 5 && i < len; i++) {
        if (buf[i] != want[i]) {
            return PMX_ERR_PROXY_HANDSHAKE; /* no need to wait for more */
        }
    }
    if (len < 13) {
        return PMX_ERR_PARSE; /* "HTTP/1.x NNN" and whatever ends the number */
    }
    if (!is_digit(buf[5]) || buf[6] != '.' || !is_digit(buf[7]) || buf[8] != ' ' ||
        !is_digit(buf[9]) || !is_digit(buf[10]) || !is_digit(buf[11]) || is_digit(buf[12])) {
        return PMX_ERR_PROXY_HANDSHAKE;
    }
    int code = (buf[9] - '0') * 100 + (buf[10] - '0') * 10 + (buf[11] - '0');
    if (out_code != NULL) {
        *out_code = code;
    }
    if (code >= 200 && code < 300) {
        return PMX_OK;
    }
    return code == 407   ? PMX_ERR_PROXY_AUTH
           : code == 403 ? PMX_ERR_PROXY_FORBIDS
                         : PMX_ERR_PROXY_REFUSED;
}

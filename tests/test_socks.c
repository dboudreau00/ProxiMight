#include "pmx_test.h"
#include "proximight/pmx_socks.h"
#include "proximight/pmx_http_connect.h"

#include <string.h>

int main(void) {
    uint8_t buf[64];
    size_t len = 0;

    /* SOCKS5 greeting, no auth. */
    CHECK(pmx_socks5_build_greeting(buf, sizeof(buf), &len, false) == PMX_OK);
    CHECK_EQ_INT(len, 3);
    CHECK_EQ_INT(buf[0], 0x05);
    CHECK_EQ_INT(buf[1], 0x01);
    CHECK_EQ_INT(buf[2], 0x00);

    /* SOCKS5 greeting, with auth. */
    CHECK(pmx_socks5_build_greeting(buf, sizeof(buf), &len, true) == PMX_OK);
    CHECK_EQ_INT(len, 4);
    CHECK_EQ_INT(buf[1], 0x02);
    CHECK_EQ_INT(buf[3], 0x02);

    /* SOCKS5 CONNECT to an IPv4 literal. */
    CHECK(pmx_socks5_build_connect(buf, sizeof(buf), &len, "1.2.3.4", 80) == PMX_OK);
    CHECK_EQ_INT(len, 10);
    CHECK_EQ_INT(buf[3], 0x01); /* ATYP IPv4 */
    CHECK_EQ_INT(buf[4], 1);
    CHECK_EQ_INT(buf[7], 4);
    CHECK_EQ_INT(buf[8], 0x00); /* port hi */
    CHECK_EQ_INT(buf[9], 0x50); /* port lo = 80 */

    /* SOCKS5 CONNECT to a hostname. */
    CHECK(pmx_socks5_build_connect(buf, sizeof(buf), &len, "example.com", 443) ==
          PMX_OK);
    CHECK_EQ_INT(buf[3], 0x03);          /* DOMAINNAME */
    CHECK_EQ_INT(buf[4], 11);            /* len("example.com") */
    CHECK_EQ_INT(len, 4 + 1 + 11 + 2);
    CHECK_EQ_INT(buf[len - 2], 0x01);    /* 443 hi */
    CHECK_EQ_INT(buf[len - 1], 0xBB);    /* 443 lo */

    /* SOCKS5 user/pass. */
    CHECK(pmx_socks5_build_userpass(buf, sizeof(buf), &len, "u", "pw") == PMX_OK);
    CHECK_EQ_INT(len, 1 + 1 + 1 + 1 + 2);
    CHECK_EQ_INT(buf[0], 0x01);
    CHECK_EQ_INT(buf[1], 1);
    CHECK_EQ_INT(buf[2], 'u');
    CHECK_EQ_INT(buf[3], 2);

    /* SOCKS5 reply parsing. */
    uint8_t okrep[4] = {0x05, 0x00, 0x00, 0x01};
    uint8_t reprep[4] = {0x05, 0x05, 0x00, 0x01};
    uint8_t r = 0;
    CHECK(pmx_socks5_parse_connect_reply(okrep, 4, &r) == PMX_OK);
    CHECK(pmx_socks5_parse_connect_reply(reprep, 4, &r) == PMX_ERR_CONN_REFUSED);
    /* Only "not allowed by the rules" says that the proxy itself is fine. */
    static const uint8_t vague[] = {0x01, 0x07, 0x08, 0x09, 0xFF};
    reprep[1] = 0x02;
    CHECK(pmx_socks5_parse_connect_reply(reprep, 4, &r) == PMX_ERR_PROXY_FORBIDS);
    for (size_t i = 0; i < sizeof(vague); i++) {
        reprep[1] = vague[i];
        CHECK(pmx_socks5_parse_connect_reply(reprep, 4, &r) == PMX_ERR_PROXY_REFUSED);
    }
    reprep[0] = 0x04; /* another protocol's reply is not a refusal */
    CHECK(pmx_socks5_parse_connect_reply(reprep, 4, &r) == PMX_ERR_PROXY_HANDSHAKE);

    /* SOCKS4 CONNECT (IPv4). */
    CHECK(pmx_socks4_build_connect(buf, sizeof(buf), &len, "1.2.3.4", 80, false,
                                   "") == PMX_OK);
    CHECK_EQ_INT(len, 9);
    CHECK_EQ_INT(buf[0], 0x04);
    CHECK_EQ_INT(buf[1], 0x01);
    CHECK_EQ_INT(buf[8], 0x00); /* userid NUL */

    /* Plain SOCKS4 cannot carry a hostname. */
    CHECK(pmx_socks4_build_connect(buf, sizeof(buf), &len, "example.com", 80, false,
                                   "") == PMX_ERR_UNSUPPORTED);

    /* SOCKS4a CONNECT (hostname). */
    CHECK(pmx_socks4_build_connect(buf, sizeof(buf), &len, "example.com", 80, true,
                                   "me") == PMX_OK);
    CHECK_EQ_INT(buf[4], 0x00);
    CHECK_EQ_INT(buf[5], 0x00);
    CHECK_EQ_INT(buf[6], 0x00);
    CHECK_EQ_INT(buf[7], 0x01);           /* 0.0.0.1 sentinel */
    CHECK_EQ_INT(buf[len - 1], 0x00);     /* trailing hostname NUL */

    /* SOCKS4 reply. */
    uint8_t s4ok[8] = {0x00, 0x5A, 0, 0, 0, 0, 0, 0};
    uint8_t s4rej[8] = {0x00, 0x5B, 0, 0, 0, 0, 0, 0};
    CHECK(pmx_socks4_parse_reply(s4ok, 8) == PMX_OK);
    CHECK(pmx_socks4_parse_reply(s4rej, 8) == PMX_ERR_PROXY_REFUSED);

    /* Base64. */
    char b64[16];
    size_t bl = 0;
    CHECK(pmx_base64_encode((const uint8_t *)"Man", 3, b64, sizeof(b64), &bl) ==
          PMX_OK);
    CHECK_STR_EQ(b64, "TWFu");
    CHECK(pmx_base64_encode((const uint8_t *)"M", 1, b64, sizeof(b64), &bl) ==
          PMX_OK);
    CHECK_STR_EQ(b64, "TQ==");

    /* HTTP CONNECT reply parsing. */
    int code = 0;
    const char *ok = "HTTP/1.1 200 Connection established\r\n\r\n";
    const char *auth = "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
    CHECK(pmx_http_parse_connect_reply(ok, strlen(ok), &code) == PMX_OK);
    CHECK_EQ_INT(code, 200);
    CHECK(pmx_http_parse_connect_reply(auth, strlen(auth), &code) ==
          PMX_ERR_PROXY_AUTH);
    CHECK_EQ_INT(code, 407);
    /* 403 is a proxy with rules. The others can be a web server that is none. */
    static const char *const other[] = {"302", "400", "401", "404", "405",
                                        "402", "406", "500", "501", "503"};
    char line[40];
    CHECK(pmx_http_parse_connect_reply("HTTP/1.1 403 Forbidden\r\n\r\n", 26, &code) ==
          PMX_ERR_PROXY_FORBIDS);
    for (size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++) {
        snprintf(line, sizeof(line), "HTTP/1.1 %s No\r\n\r\n", other[i]);
        CHECK(pmx_http_parse_connect_reply(line, strlen(line), &code) ==
              PMX_ERR_PROXY_REFUSED);
    }

    /* HTTP CONNECT request builder. */
    char req[256];
    size_t rl = 0;
    CHECK(pmx_http_build_connect(req, sizeof(req), &rl, "example.com", 443, NULL,
                                 NULL) == PMX_OK);
    CHECK(strstr(req, "CONNECT example.com:443 HTTP/1.1") == req);
    CHECK(strstr(req, "Host: example.com:443") != NULL);

    /* IPv6: address type 4 in SOCKS5, brackets in CONNECT, and no SOCKS4. */
    static const char *const v6[] = {"2001:db8::7", "[2001:db8::7]"};
    for (int i = 0; i < 2; i++) {
        static const uint8_t want[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                         0,    0,    0,    0,    0, 0, 0, 7};
        CHECK(pmx_socks5_build_connect(buf, sizeof(buf), &len, v6[i], 443) == PMX_OK);
        CHECK_EQ_INT(len, 4 + 16 + 2);
        CHECK_EQ_INT(buf[3], 0x04);
        CHECK(memcmp(buf + 4, want, 16) == 0);
        CHECK(pmx_http_build_connect(req, sizeof(req), &rl, v6[i], 443, NULL, NULL) == PMX_OK);
        CHECK(strstr(req, "CONNECT [2001:db8::7]:443 HTTP/1.1\r\nHost: [2001:db8::7]:443\r\n") ==
              req);
        CHECK(pmx_socks4_build_connect(buf, sizeof(buf), &len, v6[i], 443, false, "") ==
              PMX_ERR_UNSUPPORTED);
        CHECK(pmx_socks4_build_connect(buf, sizeof(buf), &len, v6[i], 443, true, "") ==
              PMX_ERR_UNSUPPORTED);
    }
    /* Neither an address nor a name: refused, not sent as something else. */
    static const char *const junk[] = {"",        "a b",      "a.test\r\nX: y", "1:2:3",
                                       "[a.test]", "a.test:80", "http://a.test"};
    for (size_t i = 0; i < sizeof(junk) / sizeof(junk[0]); i++) {
        CHECK(pmx_socks5_build_connect(buf, sizeof(buf), &len, junk[i], 1) == PMX_ERR_INVALID_ARG);
        CHECK(pmx_socks4_build_connect(buf, sizeof(buf), &len, junk[i], 1, true, "") ==
              PMX_ERR_INVALID_ARG);
        CHECK(pmx_http_build_connect(req, sizeof(req), &rl, junk[i], 1, NULL, NULL) ==
              PMX_ERR_INVALID_ARG);
    }
    /* 0.0.0.x would announce a SOCKS4a name that never comes. */
    CHECK(pmx_socks4_build_connect(buf, sizeof(buf), &len, "0.0.0.5", 1, true, "") ==
          PMX_ERR_INVALID_ARG);

    /* The longest host and credentials still make one complete request. */
    char host[256], user[PMX_MAX_USER], pass[PMX_MAX_PASS], big[PMX_HTTP_CONNECT_MAX];
    memset(host, 'h', 255);
    memset(user, 'u', sizeof(user) - 1);
    memset(pass, 'p', sizeof(pass) - 1);
    host[255] = user[sizeof(user) - 1] = pass[sizeof(pass) - 1] = '\0';
    CHECK(pmx_http_build_connect(big, sizeof(big), &rl, host, 65535, user, pass) == PMX_OK);
    CHECK_EQ_INT(strlen(big), rl);
    CHECK(pmx_http_head_end(big, rl) == rl);
    CHECK(strstr(big, "Proxy-Authorization: Basic dXV1") != NULL);

    /* Where the header ends, and where the tunnel begins. */
    CHECK_EQ_INT(pmx_http_head_end("a\r\nb\r\n\r\nrest", 12), 8);
    CHECK_EQ_INT(pmx_http_head_end("a\n\nrest", 7), 3);
    CHECK_EQ_INT(pmx_http_head_end("a\r\nb\r\n\r", 7), 0);
    CHECK(pmx_http_parse_connect_reply("HTTP/1.1 20", 11, &code) == PMX_ERR_PARSE);
    CHECK(pmx_http_parse_connect_reply("SSH-", 4, &code) == PMX_ERR_PROXY_HANDSHAKE);

    return pmx_test_report();
}

#include "pmx_ip.h"

#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

static const unsigned char k_v4_prefix[12] = {0, 0, 0, 0, 0, 0,
                                              0, 0, 0, 0, 0xFF, 0xFF};

bool pmx_ip_mapped(const char *text, unsigned char out[16]) {
    if (text == NULL) {
        return false;
    }
    char buf[PMX_MAX_IP];
    size_t n = strlen(text);
    if (n >= 2 && text[0] == '[' && text[n - 1] == ']') {
        text++;
        n -= 2;
    }
    const char *zone = (const char *)memchr(text, '%', n);
    if (zone != NULL) {
        n = (size_t)(zone - text);
    }
    if (n == 0 || n >= sizeof(buf)) {
        return false;
    }
    memcpy(buf, text, n);
    buf[n] = '\0';

    struct in_addr v4;
    if (inet_pton(AF_INET, buf, &v4) == 1) {
        memcpy(out, k_v4_prefix, sizeof(k_v4_prefix));
        memcpy(out + 12, &v4, 4);
        return true;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, buf, &v6) == 1) {
        memcpy(out, &v6, 16);
        return true;
    }
    return false;
}

bool pmx_ip_canonical(const char *text, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) {
        return false;
    }
    out[0] = '\0';
    unsigned char ip[16];
    if (!pmx_ip_mapped(text, ip)) {
        return false;
    }
    char buf[PMX_MAX_IP];
    const char *s;
    if (memcmp(ip, k_v4_prefix, sizeof(k_v4_prefix)) == 0) {
        struct in_addr v4;
        memcpy(&v4, ip + 12, 4);
        s = inet_ntop(AF_INET, &v4, buf, sizeof(buf));
    } else {
        struct in6_addr v6;
        memcpy(&v6, ip, 16);
        s = inet_ntop(AF_INET6, &v6, buf, sizeof(buf));
    }
    if (s == NULL || strlen(s) >= out_size) {
        return false;
    }
    pmx_strlcpy(out, s, out_size);
    return true;
}

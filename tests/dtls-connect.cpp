// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
// Minimal wire fixtures, independent of either gateway's packet parser.
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

static void check(bool ok, const char* operation)
{
    if (!ok) {
        std::fprintf(stderr, "Failed: %s\n", operation);
        std::exit(1);
    }
}

int main(int argc, char** argv)
{
    check(argc == 6, "usage: dtls-connect 1|2 port ca.pem group expected-group");
    const bool v2 = std::strcmp(argv[1], "2") == 0;
    check(v2 || std::strcmp(argv[1], "1") == 0, "MQTT-SN version");
    sockaddr_in peer = {};
    peer.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer.sin_port = htons(std::atoi(argv[2]));
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    check(fd >= 0 && connect(fd, (sockaddr*)&peer, sizeof(peer)) == 0, "UDP connect");

    check(wolfSSL_Init() == WOLFSSL_SUCCESS, "wolfSSL_Init");
    std::unique_ptr<WOLFSSL_CTX, decltype(&wolfSSL_CTX_free)> ctx(
        wolfSSL_CTX_new(wolfDTLSv1_3_client_method()), wolfSSL_CTX_free);
    check(ctx != nullptr, "DTLS 1.3 context");
    wolfSSL_CTX_set_verify(ctx.get(), WOLFSSL_VERIFY_PEER, nullptr);
    check(wolfSSL_CTX_load_verify_locations(ctx.get(), argv[3], nullptr) == WOLFSSL_SUCCESS, "trust anchor");
    check(wolfSSL_CTX_set1_groups_list(ctx.get(), argv[4]) == WOLFSSL_SUCCESS, "named group");
    std::unique_ptr<WOLFSSL, decltype(&wolfSSL_free)> s(wolfSSL_new(ctx.get()), wolfSSL_free);
    auto ssl = s.get();
    check(ssl && wolfSSL_check_domain_name(ssl, "localhost") == WOLFSSL_SUCCESS, "hostname");
    check(wolfSSL_dtls_set_peer(ssl, &peer, sizeof(peer)) == WOLFSSL_SUCCESS &&
          wolfSSL_set_dtls_fd_connected(ssl, fd) == WOLFSSL_SUCCESS, "connected socket");
    check(wolfSSL_NoKeyShares(ssl) == WOLFSSL_SUCCESS, "request HelloRetryRequest");
    check(wolfSSL_connect(ssl) == WOLFSSL_SUCCESS, "DTLS handshake");
    const char* group = wolfSSL_get_curve_name(ssl);
    std::printf("MQTT-SN %s, %s, %s\n", v2 ? "2.0" : "1.2", wolfSSL_get_version(ssl),
                group ? group : "unknown");
    check(group && std::strcmp(group, argv[5]) == 0, "negotiated group");
    const unsigned char sn1[] = {11, 4, 4, 1, 0, 60, 'p','r','o','b','e'};
    const unsigned char sn2[] = {15, 1, 1, 0, 1, 2, 0, 60, 4, 0, 'p','r','o','b','e'};
    const int length = v2 ? sizeof(sn2) : sizeof(sn1);
    check(wolfSSL_write(ssl, v2 ? sn2 : sn1, length) == length, "CONNECT");
    unsigned char reply[256] = {};
    int n = wolfSSL_read(ssl, reply, sizeof(reply));
    check(n == reply[0] && (v2 ? (n >= 6 && reply[1] == 2 && reply[5] == 0)
                               : (n == 3 && reply[1] == 5 && reply[2] == 0)), "success CONNACK");
    wolfSSL_shutdown(ssl);
    close(fd);
    return 0;
}

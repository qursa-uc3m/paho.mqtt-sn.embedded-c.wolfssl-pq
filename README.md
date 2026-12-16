# MQTT-SN gateways with wolfSSL DTLS 1.3

This research fork of [Eclipse Paho](https://github.com/eclipse-paho/paho.mqtt-sn.embedded-c/tree/4c9da82f6d5ae3abf55777d0fcc432aff1018217) shares a [wolfSSL transport](shared/wolfssl/dtls/SensorNetwork.cpp) between two separate gateways. Both can negotiate post-quantum and hybrid key exchange on the sensor link. The MQTT broker connection is a separate link.

| Sensor protocol | Gateway executable | Client |
|---|---|---|
| MQTT-SN 1.2 | `MQTTSNGateway/bin/MQTT-SNGateway` | [wolfMQTT-based clients](https://github.com/qursa-uc3m/pq-mqtt-sn-clients) or the 1.2 GatewayTester |
| MQTT-SN 2.0 | `MQTTSN2Gateway/bin/MQTT-SN2Gateway` | Paho's experimental [2.0 packet library](MQTTSN2Packet) or the CONNECT probe below |

Choose the gateway to match the client's wire format. wolfMQTT 2.2.0 speaks MQTT-SN 1.2. Run the two gateways on separate ports if using them concurrently. Paho's 2.0 PROTECTION feature uses OpenSSL libcrypto independently of DTLS.

## Build and test on Linux

Install a C++ compiler, CMake, Git, Autotools, libtool, OpenSSL development headers, the OpenSSL command-line tools and Mosquitto 2.x. The following profile uses upstream wolfSSL 5.9.4 and requires no liboqs installation.

```bash
git clone --branch v5.9.4-stable --depth 1 https://github.com/wolfSSL/wolfssl.git wolfssl
prefix="$PWD/build/wolf"
(
  cd wolfssl
  ./autogen.sh
  ./configure --prefix="$prefix" --enable-all --disable-rpk \
    --enable-dtls --enable-dtls13 --enable-dtls-frag-ch --enable-dtls-mtu \
    --enable-experimental --enable-mlkem=all,512,768,1024 \
    --enable-pqc-hybrids --enable-tls-mlkem-standalone --disable-examples
  make -j 4
  make install
)
cmake -S . -B build/pqc -DSENSORNET=dtls -DSSL_LIB=wolfssl -DCMAKE_PREFIX_PATH="$prefix"
cmake --build build/pqc --target MQTT-SNGateway MQTT-SN2Gateway dtls-connect -j 4
tests/dtls-smoke.sh build/pqc
tests/dtls-smoke.sh build/pqc ML_KEM_768
```

The [smoke test](tests/dtls-smoke.sh) uses temporary ECDSA credentials, a local broker and ports 31000, 31883 and 31884. It checks rejection of an unknown group, verifies the gateway certificate and hostname, checks the negotiated group at both peers and requires a successful CONNACK for each packet format. It exercises connectivity only. It does not establish full 2.0 conformance or measure performance.

For the upstream UDP build use `cmake -S . -B build/udp -DSENSORNET=udp`, then `cmake --build build/udp`. For OpenSSL DTLS select `-DSENSORNET=dtls -DSSL_LIB=openssl`. Paho writes gateway executables into the source tree. Use a clean rebuild when switching transports.

## Run a gateway

Copy the desired version's `gateway.conf` and set `GatewayPortNo`, `BrokerName`, `BrokerPortNo`, `DtlsCertsKey` and `DtlsPrivKey`. Use absolute PEM paths and a certificate whose subject alternative names match the server address the sensor verifies. This profile authenticates the gateway only. Keep the broker on a trusted local link for the plain TCP configuration.

```bash
MQTTSN_DTLS_BIND=127.0.0.1 MQTTSN_DTLS_TRACE=1 \
  MQTTSNGateway/bin/MQTT-SNGateway -f "$PWD/gateway.conf"
```

| Setting | Meaning |
|---|---|
| CMake `WOLFSSL_GROUPS` | Colon-separated default list. Defaults to `SecP256r1MLKEM768`. |
| `MQTTSN_DTLS_GROUPS` | Process-specific replacement list. Explicit classical groups enable comparison runs. |
| `MQTTSN_DTLS_BIND` | Local IPv4 address for the listener. Set this for concurrent clients. The default is wildcard. |
| `MQTTSN_DTLS_TRACE` | When present, report version, group and cipher after each handshake. Omit for timing runs. |
| `MQTTSN_BROKER_WAKEUP` | Linux defaults to `eventfd`. Use `poll` for Paho's original scheduling. Other platforms use polling. |

The initial datagram must fit the configured 1152-byte DTLS MTU. The tested clients omit initial key shares, then answer HelloRetryRequest on a connected peer socket. This permits fragmented post-quantum key shares. The gateway still accepts handshakes serially in its receive task. Include this constraint when interpreting multi-client results.

## Optional integrations

The [CMake transport selection](shared/Transport.cmake) accepts an optional `WOLFSSL_CONTEXT_SOURCE` file implementing `extern "C" int mqttsn_configure_wolfssl(WOLFSSL_CTX*)`. It must return `WOLFSSL_SUCCESS` during context construction. The [benchmark](https://github.com/qursa-uc3m/libcoap-pqc-bench/tree/final_test) uses this for an ML-KEM implementation comparison. Additional groups such as HQC and FrodoKEM require a matching [experimental wolfSSL build](https://github.com/qursa-uc3m/wolfssl-oqs-groups) on both peers. These private groups are for controlled experiments.

For the fork's original 1.2 tester, build from `MQTTSNGateway/GatewayTester` with `WOLFSSL_PREFIX="$prefix" ./build.sh dtls wolfssl`. Set `MQTTSN_DTLS_CA_FILE` and `MQTTSN_DTLS_SERVER_NAME` before running `Build/MQTT-SNPub` or `Build/MQTT-SNSub`.

## Research Paper

An earlier version of the MQTT-SN 1.2 integration and preliminary benchmarks appear in this [conference paper](https://ieeexplore.ieee.org/abstract/document/10733716/).

> Blanco-Romero, J., Lorenzo, V., Almenares, F., Díaz-Sánchez, D., Campo, C., & García-Rubio, C. (2024). "Integrating Post-Quantum Cryptography into CoAP and MQTT-SN Protocols." In 2024 IEEE Symposium on Computers and Communications (ISCC), pp. 1-6.

#!/usr/bin/env bash
# Run in a private test network. Paho also opens a multicast socket.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
build=$(cd "${1:?pass the CMake build directory}" && pwd)
group=${2:-SecP256r1MLKEM768}
expected=${3:-$group}
tmp=$(mktemp -d)
broker=
gateway=
stop() {
    if [[ -n $1 ]]; then
        kill -INT "$1" 2>/dev/null || true
        for ((i=0; i<80; ++i)); do
            kill -0 "$1" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$1" 2>/dev/null || true
        wait "$1" 2>/dev/null || true
    fi
}
cleanup() {
    stop "$gateway"
    stop "$broker"
    if [[ $1 != 0 ]]; then cat "$tmp"/*.log >&2; fi
    rm -rf -- "$tmp"
}
trap 'cleanup $?' EXIT
cd "$tmp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost -days 1 \
    -keyout key.pem -out cert.pem 2>cert.log
# Mosquitto 2.x without a config file uses local-only mode. This also
# works on hosts that restrict which configuration files the broker can read.
mosquitto -p 31883 -v >broker.log 2>&1 &
broker=$!
sed -e 's/^BrokerName=.*/BrokerName=127.0.0.1/' -e 's/^BrokerPortNo=.*/BrokerPortNo=31883/' \
    -e 's/^GatewayPortNo=.*/GatewayPortNo=31000/' -e 's/^MulticastPortNo=.*/MulticastPortNo=31884/' \
    "$root/MQTTSN2Gateway/test-gateway.conf" > gateway.conf
printf '\nDtlsCertsKey=%s/cert.pem\nDtlsPrivKey=%s/key.pem\n' "$tmp" "$tmp" >> gateway.conf
for version in 1 2; do
    name=MQTTSNGateway
    binary=MQTT-SNGateway
    if [[ $version == 2 ]]; then name=MQTTSN2Gateway; binary=MQTT-SN2Gateway; fi
    # Invalid configuration must abort before a client can negotiate a fallback.
    badlog="invalid$version.log"
    MQTTSN_DTLS_GROUPS=invalid-group timeout -k 1 4 "$root/$name/bin/$binary" \
        -f "$tmp/gateway.conf" >"$badlog" 2>&1 || true
    grep -Fq 'Invalid or unavailable wolfSSL named groups' "$badlog"
    MQTTSN_DTLS_BIND=127.0.0.1 MQTTSN_DTLS_TRACE=1 MQTTSN_DTLS_GROUPS="$group" \
        "$root/$name/bin/$binary" -f "$tmp/gateway.conf" >"gateway$version.log" 2>&1 &
    gateway=$!
    sleep 1
    kill -0 "$broker"
    kill -0 "$gateway"
    timeout 12 "$build/dtls-connect" "$version" 31000 cert.pem "$group" "$expected"
    grep -Fq "group=$expected " "gateway$version.log"
    stop "$gateway"
    gateway=
done

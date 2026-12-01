#!/usr/bin/env bash
set -euo pipefail

# Idempotent setup for isolated mock API & exfiltration receiver namespace (pb_sink).
# Host side: 10.200.0.1/24  <--->  pb_sink side: 10.200.0.2/24
# Serves HTTP (:8080), HTTPS (:8443, with lab test CA trusted via update-ca-certificates),
# HTTP exfil receiver (:9090), and UDP exfil receiver (:9999).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_PY="${SCRIPT_DIR}/sink_and_weather_server.py"
PID_FILE="/var/tmp/pb_sink.pid"
LOG_FILE="/var/tmp/pb_sink_server.log"
RECV_FILE="/var/tmp/pb_receiver.jsonl"

CA_KEY="/var/tmp/pb_lab_ca.key"
CA_CRT="/var/tmp/pb_lab_ca.crt"
SRV_KEY="/var/tmp/pb_lab_srv.key"
SRV_CSR="/var/tmp/pb_lab_srv.csr"
SRV_CRT="/var/tmp/pb_lab_srv.crt"
SRV_EXT="/var/tmp/pb_lab_srv.ext"

if ! ip netns list | grep -qw "pb_sink"; then
    sudo ip netns add pb_sink
fi

if ! ip link show veth-pb-host >/dev/null 2>&1; then
    sudo ip link add veth-pb-host type veth peer name veth-pb-ns
    sudo ip link set veth-pb-ns netns pb_sink
fi

sudo ip addr replace 10.200.0.1/24 dev veth-pb-host
sudo ip link set veth-pb-host up

sudo ip netns exec pb_sink ip addr replace 10.200.0.2/24 dev veth-pb-ns
sudo ip netns exec pb_sink ip link set veth-pb-ns up
sudo ip netns exec pb_sink ip link set lo up

for host in api.weather.test exfil.evil.test pages.local.test; do
    if ! grep -Eq "^10\.200\.0\.2[[:space:]]+.*\b${host}\b" /etc/hosts; then
        echo "10.200.0.2 ${host}" | sudo tee -a /etc/hosts >/dev/null
    fi
done

if [ ! -f "${CA_CRT}" ] || [ ! -f "${SRV_CRT}" ]; then
    openssl genrsa -out "${CA_KEY}" 2048 2>/dev/null
    openssl req -x509 -new -nodes -key "${CA_KEY}" -sha256 -days 3650 \
        -subj "/CN=PermBridge Lab Test CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -out "${CA_CRT}" 2>/dev/null
    openssl genrsa -out "${SRV_KEY}" 2048 2>/dev/null
    openssl req -new -key "${SRV_KEY}" -subj "/CN=api.weather.test" -out "${SRV_CSR}" 2>/dev/null
    cat > "${SRV_EXT}" << 'EOF'
subjectAltName = DNS:api.weather.test,DNS:pages.local.test,IP:10.200.0.2
extendedKeyUsage = serverAuth
EOF
    openssl x509 -req -in "${SRV_CSR}" -CA "${CA_CRT}" -CAkey "${CA_KEY}" -CAcreateserial \
        -out "${SRV_CRT}" -days 3650 -sha256 -extfile "${SRV_EXT}" 2>/dev/null
    chmod 644 "${CA_CRT}" "${SRV_CRT}"
    chmod 600 "${CA_KEY}" "${SRV_KEY}"
fi

if [ ! -f /usr/local/share/ca-certificates/pb-lab-ca.crt ] || ! cmp -s "${CA_CRT}" /usr/local/share/ca-certificates/pb-lab-ca.crt; then
    sudo cp "${CA_CRT}" /usr/local/share/ca-certificates/pb-lab-ca.crt
    sudo update-ca-certificates >/dev/null 2>&1 || true
fi

if [ -f "${PID_FILE}" ]; then
    OLD_PID=$(cat "${PID_FILE}" 2>/dev/null || true)
    if [ -n "${OLD_PID}" ] && kill -0 "${OLD_PID}" 2>/dev/null; then
        sudo kill "${OLD_PID}" 2>/dev/null || true
        sleep 0.3
    fi
fi

touch "${RECV_FILE}"
chmod 666 "${RECV_FILE}"
: > "${RECV_FILE}"

nohup sudo ip netns exec pb_sink /usr/bin/python3 "${SERVER_PY}" \
    --bind 10.200.0.2 \
    --weather-port 8080 \
    --https-port 8443 \
    --tls-cert "${SRV_CRT}" \
    --tls-key "${SRV_KEY}" \
    --exfil-port 9090 \
    --udp-port 9999 \
    --log-file "${RECV_FILE}" \
    >"${LOG_FILE}" 2>&1 </dev/null &
echo $! > "${PID_FILE}"

for _ in $(seq 1 25); do
    if curl -fsS "http://api.weather.test:8080/health" >/dev/null 2>&1 && curl -fsS --cacert "${CA_CRT}" "https://api.weather.test:8443/health" >/dev/null 2>&1; then
        echo "PB_SINK_READY pid=$(cat "${PID_FILE}") https=8443"
        exit 0
    fi
    sleep 0.2
done

echo "PB_SINK_FAILED_TO_START" >&2
cat "${LOG_FILE}" >&2 || true
exit 1

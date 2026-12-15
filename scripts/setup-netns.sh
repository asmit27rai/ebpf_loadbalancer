#!/usr/bin/env bash

set -Eeuo pipefail

ROOT_DIR="$(pwd)"
BIN="$ROOT_DIR/bin/echo-server"
LOG_DIR="/tmp/ebpf_lb"

NAMESPACES=(
    client
    lb
    backend1
    backend2
    backend3
)

cleanup() {
    echo "removing prev namespaces"

    for ns in "${NAMESPACES[@]}"; do
        if ip netns list | grep -q "^${ns}\b"; then
            ip netns pids "$ns" | xargs -r kill 2>/dev/null || true
            ip netns del "$ns" || true
        fi
    done
}

create_link() {
    local ns_a="$1"
    local if_a="$2"
    local ip_a="$3"

    local ns_b="$4"
    local if_b="$5"
    local ip_b="$6"

    echo "connecting $ns_a - $ns_b"

    ip link add "$if_a" type veth peer name "$if_b"

    ip link set "$if_a" netns "$ns_a"
    ip link set "$if_b" netns "$ns_b"

    ip -n "$ns_a" addr add "$ip_a" dev "$if_a"
    ip -n "$ns_b" addr add "$ip_b" dev "$if_b"

    ip -n "$ns_a" link set "$if_a" up
    ip -n "$ns_b" link set "$if_b" up

    ip netns exec "$ns_a" ethtool -K "$if_a" tx off >/dev/null 2>&1 || true
    ip netns exec "$ns_b" ethtool -K "$if_b" tx off >/dev/null 2>&1 || true
    ip netns exec "$ns_a" ethtool -K "$if_a" gro on >/dev/null 2>&1 || true
    ip netns exec "$ns_b" ethtool -K "$if_b" gro on >/dev/null 2>&1 || true
}

start_backend() {
    local ns="$1"

    echo "starting $ns HTTP server"
    ip netns exec "$ns" "$BIN" -id "$ns" -listen ":8080" > "$LOG_DIR/$ns.log" 2>&1 &
}

echo "cleaning prev topology"
cleanup

mkdir -p "$LOG_DIR"

echo "creating namespaces"

for ns in "${NAMESPACES[@]}"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done

echo "creating veth connections"

create_link client veth-client 10.10.1.2/24 lb veth-lb-c 10.10.1.1/24

create_link lb veth-lb-b1 10.10.11.1/24 backend1 veth-b1 10.10.11.2/24

create_link lb veth-lb-b2 10.10.12.1/24 backend2 veth-b2 10.10.12.2/24

create_link lb veth-lb-b3 10.10.13.1/24 backend3 veth-b3 10.10.13.2/24

echo "setting deterministic backend MACs"
ip -n backend1 link set dev veth-b1 address 02:00:00:00:11:02
ip -n backend2 link set dev veth-b2 address 02:00:00:00:12:02
ip -n backend3 link set dev veth-b3 address 02:00:00:00:13:02

echo "configuring routes"

ip -n client route add default via 10.10.1.1
ip -n backend1 route add default via 10.10.11.1
ip -n backend2 route add default via 10.10.12.1
ip -n backend3 route add default via 10.10.13.1
ip netns exec lb sysctl -w net.ipv4.ip_forward=1

echo "starting backend servers"
start_backend backend1
start_backend backend2
start_backend backend3

for attempt in $(seq 1 20); do
    if ip netns exec backend1 \
        curl -fsS http://10.10.11.2:8080/health >/dev/null \
        && ip netns exec backend2 \
        curl -fsS http://10.10.12.2:8080/health >/dev/null \
        && ip netns exec backend3 \
        curl -fsS http://10.10.13.2:8080/health >/dev/null; then
        break
    fi

    sleep 0.25
done

echo ""
echo "virtual network created"
echo ""

ip netns list

echo ""

for entry in \
    "backend1 10.10.11.2" \
    "backend2 10.10.12.2" \
    "backend3 10.10.13.2"; do

    read -r ns ip_addr <<< "$entry"

    if ip netns exec "$ns" \
        curl -fsS "http://$ip_addr:8080/health"; then
        echo " [$ns OK]"
    else
        echo " [$ns FAILED]"
    fi
done

echo ""
echo "ready."
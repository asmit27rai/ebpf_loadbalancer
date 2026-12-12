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

for ns in "${NAMESPACES[@]}"; do

    if ip netns list | grep -q "^${ns}\b"; then

        echo "stopping processes in $ns"

        ip netns pids "$ns" | xargs -r kill 2>/dev/null || true

        echo "deleting namespace $ns"

        ip netns del "$ns"
    else
        echo "$ns does not exist"
    fi

done

#!/usr/bin/env bash
# CAN arayüzünü aç: bash scripts/can_up.sh can0  |  bash scripts/can_up.sh vcan0
set -euo pipefail
IF=${1:-can0}
BITRATE=${BITRATE:-500000}

if [[ "$IF" == vcan* ]]; then
  sudo modprobe vcan
  ip link show "$IF" >/dev/null 2>&1 || sudo ip link add dev "$IF" type vcan
  sudo ip link set up "$IF"
else
  sudo ip link set "$IF" down 2>/dev/null || true
  sudo ip link set "$IF" up type can bitrate "$BITRATE" restart-ms 100
  sudo ip link set "$IF" txqueuelen 1000
fi
ip -details -statistics link show "$IF" | head -20

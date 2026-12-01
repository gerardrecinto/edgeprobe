#!/usr/bin/env bash
# Add ethtool and smartctl output to a snapshot directory from this host.
# Usage: scripts/collect_hardware_extra.sh OUTDIR   (read-only; smartctl needs root)
set -u
out="${1:?usage: collect_hardware_extra.sh OUTDIR}"
mkdir -p "$out"
if command -v ethtool >/dev/null 2>&1; then
  : > "$out/ethtool.txt"
  for dev in /sys/class/net/*; do
    iface="$(basename "$dev")"
    [ -e "$dev/device" ] || continue
    { echo "== $iface"; ethtool "$iface" 2>/dev/null; ethtool -S "$iface" 2>/dev/null; } >> "$out/ethtool.txt"
  done
fi
if command -v smartctl >/dev/null 2>&1; then
  : > "$out/smartctl.txt"
  for disk in $(lsblk -dno NAME,TYPE | awk '$2=="disk"{print "/dev/"$1}'); do
    { echo "== $disk"; smartctl -H -A "$disk" 2>/dev/null; } >> "$out/smartctl.txt"
  done
fi
echo "wrote $out"

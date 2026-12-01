#!/usr/bin/env bash
# Add BMC and ECC files to a snapshot directory from this host.
# Usage: scripts/collect_hardware.sh OUTDIR   (read-only; needs ipmitool and root for the BMC files)
set -u
out="${1:?usage: collect_hardware.sh OUTDIR}"
mkdir -p "$out"
if command -v ipmitool >/dev/null 2>&1; then
  ipmitool sel list > "$out/ipmi_sel.txt" 2>/dev/null || rm -f "$out/ipmi_sel.txt"
  ipmitool sdr > "$out/ipmi_sdr.txt" 2>/dev/null || rm -f "$out/ipmi_sdr.txt"
fi
for f in /sys/devices/system/edac/mc/mc*/ce_count /sys/devices/system/edac/mc/mc*/ue_count; do
  [ -r "$f" ] && echo "$(basename "$(dirname "$f")") $(basename "$f") $(cat "$f")"
done > "$out/edac_counts.txt"
[ -s "$out/edac_counts.txt" ] || rm -f "$out/edac_counts.txt"
echo "wrote $out"

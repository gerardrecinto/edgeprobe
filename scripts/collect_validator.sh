#!/usr/bin/env bash
# Add validator tuning files to a snapshot directory from this host.
# Usage: scripts/collect_validator.sh OUTDIR [SYSTEMD_UNIT]   (read-only; unit defaults to sol.service)
set -u
out="${1:?usage: collect_validator.sh OUTDIR [UNIT]}"
unit="${2:-sol.service}"
mkdir -p "$out"
sysctl net.core.rmem_max net.core.wmem_max vm.max_map_count fs.nr_open > "$out/sysctl.txt" 2>/dev/null
if systemctl cat "$unit" >/dev/null 2>&1; then
  systemctl show "$unit" -p LimitNOFILE > "$out/nofile.txt"
else
  echo "LimitNOFILE=$(ulimit -n)" > "$out/nofile.txt"
fi
echo "wrote $out"

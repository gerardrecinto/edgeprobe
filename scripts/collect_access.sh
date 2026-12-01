#!/usr/bin/env bash
# Add SSH and audit rule files to a snapshot directory from this host.
# Usage: scripts/collect_access.sh OUTDIR   (read-only; needs root for sshd -T and auditctl)
set -u
out="${1:?usage: collect_access.sh OUTDIR}"
mkdir -p "$out"
command -v sshd >/dev/null 2>&1 && sshd -T 2>/dev/null | grep -iE '^(passwordauthentication|permitrootlogin|permitemptypasswords|loglevel|trustedusercakeys|authorizedprincipalsfile) ' > "$out/sshd_config.txt"
command -v auditctl >/dev/null 2>&1 && auditctl -l > "$out/auditd_rules.txt" 2>/dev/null
echo "wrote $out"

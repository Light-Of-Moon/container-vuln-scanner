#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Run as root: sudo ./clean_firewall.sh"
  exit 1
fi

echo "[+] Cleaning iptables filter/nat/mangle/raw tables"
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -t mangle -F
iptables -t mangle -X
iptables -t raw -F
iptables -t raw -X

iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT

echo "[+] Cleaning nftables ruleset (if present)"
if command -v nft >/dev/null 2>&1; then
  nft flush ruleset || true
fi

echo "[+] Disabling active WireGuard interfaces (if any)"
if command -v wg >/dev/null 2>&1 && command -v wg-quick >/dev/null 2>&1; then
  while read -r iface; do
    [[ -z "${iface}" ]] && continue
    wg-quick down "${iface}" || true
  done < <(wg show interfaces 2>/dev/null | tr ' ' '\n')
fi

echo "[OK] Firewall state cleaned"

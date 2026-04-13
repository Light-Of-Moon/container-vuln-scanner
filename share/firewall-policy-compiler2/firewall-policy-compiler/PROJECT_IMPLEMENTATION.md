# Firewall Policy Compiler - Implementation Documentation

## 1. Policy Input (YAML/JSON)
- Supported policy formats: YAML and JSON.
- Input supports:
  - Roles/groups via `groups`.
  - Natural language rules via `rules`.
  - Structured rules via `policy_rules`.
  - Explicit blocked ports via `blocked_ports`.
- Natural language examples supported:
  - Guests may access HTTP only.
  - Admins may SSH to DMZ.
  - Block port 21.

## 2. Policy Compiler
- Compiles high-level policy to:
  - iptables filter rules.
  - nftables ruleset.
- Handles:
  - INPUT, FORWARD, OUTPUT chains.
  - Stateful filtering (`RELATED,ESTABLISHED`).
  - Protocol-aware rules (`tcp`, `udp`, `icmp`).

## 3. Firewall Core System
- Real system application via `iptables-restore`.
- Default policy baseline:
  - INPUT: DROP
  - FORWARD: DROP
  - OUTPUT: ACCEPT
- Added explicit logging before terminal drops.

## 4. DMZ / NAT / VPN
- Interface-aware NAT generation using configured interfaces.
- SNAT/MASQUERADE for internal networks.
- DNAT/port publishing for DMZ services.
- WireGuard config generation and apply path from GUI.
- Default interface mapping configured for current host:
  - external: `ens33`
  - internal: `br-d6efefc1a095`
  - dmz: `br-d7625cc77133`

## 5. Test Harness (Real Enforcement)
- Nmap + netcat tests.
- Uses external namespace probe mode (when run as root) to avoid loopback false positives.
- Reports:
  - Rule presence check.
  - Nmap results.
  - Service reachability status.

## 6. Rule Validation and Security Checks
- Auditor checks:
  - Shadowing/redundancy.
  - Broad unsafe allows.
- Compiler warnings/logging for broad or risky behavior are surfaced through audit and logs.

## 7. Logging and Monitoring
- Runtime logs go to first writable target among:
  - `/var/log/firewall-compiler.log`
  - local project `firewall-compiler.log`
  - `/tmp/firewall-compiler.log`
- Firewall drop logs use `LOG` targets with prefixes:
  - `FW_DROP_INPUT:`
  - `FW_DROP_FORWARD:`

## 8. Rollback / Safe Apply
- Backup before apply.
- Safe apply workflow in GUI:
  1. backup
  2. clean existing rules
  3. apply policy
  4. run tests
  5. rollback if blocked ports are still reachable

## 9. Cleanup Script
- Added `clean_firewall.sh`:
  - Flushes iptables filter/nat/mangle/raw.
  - Resets default policies to ACCEPT.
  - Flushes nftables ruleset if present.
  - Attempts to bring down active WireGuard interfaces.

## 10. GUI Enhancements
- All critical workflows can be run from GUI:
  - Parse, audit, compile.
  - Block port and persist to policy.
  - Clean firewall state.
  - Apply firewall + NAT.
  - Apply VPN.
  - Safe apply + verify + rollback.
  - Auto-detect interfaces from host.
  - Save network config into policy.
  - Export full verification report.

## 11. Reports
- GUI can export a full verification report containing:
  - Policy snapshot.
  - Active iptables rules dump.
  - Latest test results.

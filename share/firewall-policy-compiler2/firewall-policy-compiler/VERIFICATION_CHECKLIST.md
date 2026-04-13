# Verification Checklist

Use this checklist after any policy change.

## A. Preconditions
- [ ] Run GUI as root for real apply and namespace-based testing.
- [ ] Confirm policy file is loaded.
- [ ] Confirm network interfaces are correct in Network Config.

## B. Policy Validation
- [ ] Click Parse Policy.
- [ ] Click Audit Rules and review findings.
- [ ] Resolve HIGH severity findings before apply.

## C. Compile Output
- [ ] Compile iptables output.
- [ ] Compile nftables output.
- [ ] Confirm intended INPUT/FORWARD/OUTPUT behavior in generated rules.

## D. Clean + Apply
- [ ] Click Clean Firewall.
- [ ] Click Apply Firewall+NAT.
- [ ] Click Apply VPN (if VPN policy is enabled).

## E. Active Enforcement Verification
- [ ] Click Run Test Suite.
- [ ] Confirm report shows namespace probe mode enabled.
- [ ] Confirm blocked ports are reported BLOCKED.
- [ ] Confirm allowed services are reported REACHABLE.

## F. Manual Spot Checks (Optional)
- [ ] `iptables -L -n -v` shows expected chains and counters.
- [ ] `iptables -S` contains intended DROP/ACCEPT rules.
- [ ] `iptables -t nat -S` contains expected SNAT/DNAT rules.
- [ ] `wg show` confirms VPN interface and peers when enabled.

## G. Safe Apply Mode
- [ ] Click Safe Apply.
- [ ] Verify success message appears.
- [ ] If failed, verify rollback was executed and connectivity restored.

## H. Reporting and Evidence
- [ ] Export full verification report from GUI.
- [ ] Save audit report from Audit tab.
- [ ] Save compiled rules from Compilation tab.

## I. Attack Simulation
- [ ] Block a known port (for example 21 or 23) in policy.
- [ ] Apply policy.
- [ ] Re-run test suite.
- [ ] Confirm blocked service is not reachable.

# VPN, DMZ, and Interface Testing Guide

## Active Interfaces In This App

Based on the host you provided, the app is configured around these interfaces:

- `ens33` - External/WAN interface
- `br-d6efefc1a095` - Internal/LAN bridge used for internal traffic
- `br-d7625cc77133` - DMZ bridge used for isolated hosted services
- `docker0` - Docker default bridge, useful for containerized test services
- `br-06eea7074e96` and `br-d6efefc1a095` / `br-d7625cc77133` - Docker/bridge networks that may appear in policy auto-detection and should be reviewed before saving

## Role Of Each Interface

- `ens33`: Main outbound interface to the physical network and internet.
- `br-d6efefc1a095`: Internal trusted network segment. Use this for LAN clients and internal services.
- `br-d7625cc77133`: DMZ segment for public-facing or semi-trusted services such as web servers.
- `docker0`: Container bridge. Only include it in policy if you intentionally want firewall coverage for Docker containers.
- `lo`: Loopback. Never use it for external verification because it bypasses normal network exposure behavior.

## VPN Testing

### What should happen
- WireGuard config should be generated from the Network Config tab.
- The VPN private key must be a real key, not a placeholder.
- VPN clients should only reach allowed internal subnets.
- Access to restricted subnets should be blocked by policy.

### How to test in the GUI
1. Open the Network Config tab.
2. Set the VPN interface to `wg0` or your chosen interface.
3. Replace `SET_SERVER_PRIVATE_KEY` with a real WireGuard private key.
4. Set peer public key and allowed IPs.
5. Click `Generate VPN Config`.
6. Click `Apply VPN`.
7. Use `Run Test Suite` or `Safe Apply + Verify` to confirm policy behavior.

### Expected verification
- `wg show` should display the interface and peer.
- Allowed VPN subnets should be reachable.
- Restricted VPN destinations should be blocked.
- The GUI test output should show allowed vs blocked traffic clearly.

## DMZ Testing

### What should happen
- DMZ publishing rules should create DNAT entries.
- DMZ hosts should be reachable from WAN only on explicitly published ports.
- LAN to DMZ access should be limited by policy.
- Unapproved DMZ access must be blocked and logged.

### How to test in the GUI
1. Set the DMZ publishing entries in the Network Config tab.
2. Confirm `dmz` points to the DMZ bridge interface.
3. Click `Generate NAT Rules`.
4. Click `Apply Firewall+NAT`.
5. Run `Safe Apply + Verify`.
6. Use `Generate Full Report` to export evidence.

### Expected verification
- Published DMZ ports should appear in the NAT rule output.
- `iptables -t nat -S` should show DNAT rules.
- Nmap from the external probe path should show only published DMZ ports.
- Non-published DMZ ports should be blocked.

## Firewall Verification Flow

Use the GUI in this order:
1. `Auto-Detect Interfaces`
2. `Save Network to Policy`
3. `Parse Policy`
4. `Audit Rules`
5. `Compile to iptables`
6. `Clean Firewall`
7. `Apply Firewall+NAT`
8. `Run Test Suite`
9. `Safe Apply + Verify`
10. `Generate Full Verification Report`

## Notes

- Always run the GUI as root when applying rules or running real enforcement tests.
- Do not use placeholder VPN keys when applying the VPN config.
- If the test harness is not run as root, it may fall back to less reliable local checks.

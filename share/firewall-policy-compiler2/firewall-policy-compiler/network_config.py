class NetworkConfigGenerator:
    def __init__(self, config_data):
        self.config = config_data

    def _get_interfaces(self):
        interfaces = self.config.get('interfaces', {})
        external = interfaces.get('external', self.config.get('external_interface', 'eth0'))
        internal = interfaces.get('internal', self.config.get('internal_interface', 'eth1'))
        return external, internal

    def generate_nat_rules(self):
        """
        Generates SNAT and DNAT rules.
        """
        nat_rules = ["*nat", ":PREROUTING ACCEPT [0:0]", ":POSTROUTING ACCEPT [0:0]", ":OUTPUT ACCEPT [0:0]"]
        external_if, _ = self._get_interfaces()
        
        # SNAT (Masquerade) for internal networks
        for net in self.config.get('internal_networks', []):
            nat_rules.append(f"-A POSTROUTING -s {net} -o {external_if} -j MASQUERADE")
            
        # DNAT (Port Forwarding / DMZ Publishing)
        for rule in self.config.get('dmz_publishing', []):
            # Example: { 'public_port': 80, 'internal_ip': '172.16.0.10', 'internal_port': 80 }
            protocol = rule.get('protocol', 'tcp')
            nat_rules.append(
                f"-A PREROUTING -i {external_if} -p {protocol} --dport {rule['public_port']} "
                f"-j DNAT --to-destination {rule['internal_ip']}:{rule['internal_port']}"
            )
            
        nat_rules.append("COMMIT")
        return "\n".join(nat_rules)

    def generate_vpn_config(self):
        """
        Generates a basic WireGuard-like configuration snippet.
        """
        vpn = self.config.get('vpn', {})
        external_if, internal_if = self._get_interfaces()
        interface_name = vpn.get('interface', 'wg0')
        vpn_cidr = vpn.get('address', '10.8.0.1/24')
        peers = vpn.get('peers', [])
        if not peers and vpn.get('peer_public_key'):
            peers = [{
                'public_key': vpn.get('peer_public_key'),
                'allowed_ips': vpn.get('allowed_ips', '10.8.0.2/32'),
                'endpoint': vpn.get('endpoint', '')
            }]

        config = [
            "[Interface]",
            f"PrivateKey = {vpn.get('private_key', '<PRIVATE_KEY>')}",
            f"Address = {vpn_cidr}",
            f"ListenPort = {vpn.get('port', 51820)}",
            f"PostUp = iptables -A FORWARD -i {interface_name} -o {external_if} -j ACCEPT",
            f"PostUp = iptables -A FORWARD -i {external_if} -o {interface_name} -m state --state RELATED,ESTABLISHED -j ACCEPT",
            f"PostUp = iptables -t nat -A POSTROUTING -s {vpn_cidr} -o {external_if} -j MASQUERADE",
            f"PostDown = iptables -D FORWARD -i {interface_name} -o {external_if} -j ACCEPT",
            f"PostDown = iptables -D FORWARD -i {external_if} -o {interface_name} -m state --state RELATED,ESTABLISHED -j ACCEPT",
            f"PostDown = iptables -t nat -D POSTROUTING -s {vpn_cidr} -o {external_if} -j MASQUERADE"
        ]

        # Keep internal interface visible in the config comments for deployment mapping.
        config.append(f"# Internal interface for routed VPN traffic: {internal_if}")

        for peer in peers:
            config.extend([
                "",
                "[Peer]",
                f"PublicKey = {peer.get('public_key', '<PEER_PUBLIC_KEY>')}",
                f"AllowedIPs = {peer.get('allowed_ips', '10.8.0.2/32')}"
            ])
            endpoint = peer.get('endpoint')
            if endpoint:
                config.append(f"Endpoint = {endpoint}")

        return "\n".join(config)

if __name__ == "__main__":
    test_config = {
        'internal_networks': ['192.168.1.0/24', '10.0.0.0/24'],
        'dmz_publishing': [
            {'public_port': 80, 'internal_ip': '172.16.0.10', 'internal_port': 80},
            {'public_port': 2222, 'internal_ip': '172.16.0.20', 'internal_port': 22}
        ],
        'vpn': {
            'address': '10.8.0.1/24',
            'port': 51820
        }
    }
    gen = NetworkConfigGenerator(test_config)
    print("--- NAT RULES ---")
    print(gen.generate_nat_rules())
    print("\n--- VPN CONFIG ---")
    print(gen.generate_vpn_config())

class FirewallCompiler:
    def __init__(self, parsed_rules):
        self.rules = parsed_rules

    def compile_iptables(self):
        commands = [
            "*filter",
            ":INPUT DROP [0:0]",
            ":FORWARD DROP [0:0]",
            ":OUTPUT ACCEPT [0:0]",
            "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-A OUTPUT -m state --state RELATED,ESTABLISHED -j ACCEPT",
            "-A INPUT -i lo -j ACCEPT"
        ]
        
        for rule in self.rules:
            chain = str(rule.get('chain', 'FORWARD')).upper()
            cmd = f"-A {chain}"
            if rule['source'] != 'any':
                cmd += f" -s {rule['source']}"
            if rule['destination'] != 'any':
                cmd += f" -d {rule['destination']}"
            if rule['port']:
                proto = str(rule.get('protocol', 'tcp')).lower()
                if proto in {'tcp', 'udp'}:
                    cmd += f" -p {proto} --dport {rule['port']}"
                elif proto == 'icmp':
                    cmd += " -p icmp"
                else:
                    cmd += f" --dport {rule['port']}"
            cmd += f" -j {rule['action']}"
            commands.append(cmd)

        # Logging rules before terminal drops to capture denied traffic.
        commands.append('-A INPUT -m limit --limit 5/min -j LOG --log-prefix "FW_DROP_INPUT: "')
        commands.append('-A FORWARD -m limit --limit 5/min -j LOG --log-prefix "FW_DROP_FORWARD: "')
        commands.append("-A INPUT -j DROP")
        commands.append("-A FORWARD -j DROP")
        
        commands.append("COMMIT")
        return "\n".join(commands)

    def compile_nftables(self):
        config = [
            "table inet filter {",
            "    chain input {",
            "        type filter hook input priority 0; policy drop;",
            "        ct state established,related accept",
            "        iif lo accept",
            "    }",
            "    chain forward {",
            "        type filter hook forward priority 0; policy drop;"
        ]
        
        for rule in self.rules:
            line = "        "
            chain = str(rule.get('chain', 'FORWARD')).lower()
            if rule['source'] != 'any':
                line += f"ip saddr {rule['source']} "
            if rule['destination'] != 'any':
                line += f"ip daddr {rule['destination']} "
            if rule['port']:
                proto = str(rule.get('protocol', 'tcp')).lower()
                if proto in {'tcp', 'udp'}:
                    line += f"{proto} dport {rule['port']} "
                elif proto == 'icmp':
                    line += "icmp type echo-request "
            line += f"{rule['action'].lower()}"
            if chain == 'input':
                config.insert(5, line)
            else:
                config.append(line)
            
        config.append("    }")
        config.append("}")
        return "\n".join(config)

if __name__ == "__main__":
    # Mock rules for testing
    mock_rules = [
        {'source': '192.168.1.0/24', 'destination': 'any', 'port': 80, 'action': 'ACCEPT'},
        {'source': '10.0.0.0/24', 'destination': '172.16.0.0/24', 'port': 22, 'action': 'ACCEPT'}
    ]
    compiler = FirewallCompiler(mock_rules)
    print("--- IPTABLES ---")
    print(compiler.compile_iptables())
    print("\n--- NFTABLES ---")
    print(compiler.compile_nftables())

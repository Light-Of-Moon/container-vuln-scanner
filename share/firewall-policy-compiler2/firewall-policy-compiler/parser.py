import yaml
import re
import json

class PolicyParser:
    def __init__(self, policy_file):
        self.policy_file = policy_file
        self.raw_policy = self._load_policy()
        self.parsed_rules = []

    def _load_policy(self):
        with open(self.policy_file, 'r') as f:
            raw_text = f.read()

        # Support both YAML and JSON policy files.
        if self.policy_file.lower().endswith('.json'):
            return json.loads(raw_text)

        try:
            return yaml.safe_load(raw_text)
        except Exception:
            return json.loads(raw_text)

    def parse(self):
        """
        Parses the YAML policy into a structured list of rules.
        Expected YAML format:
        groups:
          guests: 192.168.1.0/24
          admins: 10.0.0.0/24
          dmz: 172.16.0.0/24
        rules:
          - "Guests may access HTTP only"
          - "Admins may SSH to DMZ"
          - "VPN users may reach internal subnet A but not B"
        """
        groups = self.raw_policy.get('groups', {})
        raw_rules = self.raw_policy.get('rules', [])
        structured_rules = self.raw_policy.get('policy_rules', [])
        blocked_ports = self.raw_policy.get('blocked_ports', [])

        for rule_str in raw_rules:
            parsed = self._parse_rule_string(rule_str, groups)
            if parsed:
                self.parsed_rules.append(parsed)

        for blocked in blocked_ports:
            parsed_block = self._parse_blocked_port_entry(blocked)
            if parsed_block:
                self.parsed_rules.append(parsed_block)

        for obj_rule in structured_rules:
            parsed_obj = self._parse_structured_rule(obj_rule, groups)
            if parsed_obj:
                self.parsed_rules.append(parsed_obj)
        
        return self.parsed_rules

    def _resolve_endpoint(self, value, groups):
        if value is None:
            return 'any'

        text = str(value).strip()
        lower_text = text.lower()
        if lower_text in {'any', '0.0.0.0/0'}:
            return 'any'
        if lower_text in groups:
            return groups[lower_text]
        return text

    def _parse_structured_rule(self, rule, groups):
        """Parse object-style policy rules from YAML/JSON policy files."""
        if not isinstance(rule, dict):
            return None

        service_map = {
            'http': (80, 'tcp'),
            'https': (443, 'tcp'),
            'ssh': (22, 'tcp'),
            'dns': (53, 'udp'),
            'ftp': (21, 'tcp'),
            'smtp': (25, 'tcp'),
            'rdp': (3389, 'tcp')
        }

        source = self._resolve_endpoint(rule.get('source', rule.get('source_role', 'any')), groups)
        destination = self._resolve_endpoint(rule.get('destination', rule.get('destination_role', 'any')), groups)

        service = str(rule.get('service', '')).lower().strip()
        port = rule.get('port')
        protocol = str(rule.get('protocol', 'tcp')).lower().strip()

        if service in service_map and port is None:
            port, protocol = service_map[service]

        if port is not None:
            port = int(port)

        action = str(rule.get('action', 'ACCEPT')).upper().strip()
        chain = str(rule.get('chain', 'FORWARD')).upper().strip()

        return {
            'original': rule.get('name', f"{source}->{destination}:{port or 'any'} {action}"),
            'source': source,
            'destination': destination,
            'port': port,
            'protocol': protocol,
            'action': action,
            'chain': chain
        }

    def _parse_blocked_port_entry(self, entry):
        """Parse structured blocked_ports YAML entries into normalized rules."""
        if not isinstance(entry, dict):
            return None

        port = entry.get('port')
        if port is None:
            return None

        return {
            'original': f"block port {port}",
            'source': entry.get('source', 'any'),
            'destination': entry.get('destination', 'any'),
            'port': int(port),
            'protocol': str(entry.get('protocol', 'tcp')).lower(),
            'action': str(entry.get('action', 'DROP')).upper(),
            'chain': str(entry.get('chain', 'INPUT')).upper()
        }

    def _parse_rule_string(self, rule_str, groups):
        rule_str = rule_str.lower()
        service_map = {'http': 80, 'https': 443, 'ssh': 22, 'dns': 53, 'ftp': 21}
        
        # Improved source/destination extraction
        source = 'any'
        destination = 'any'
        port = None
        protocol = 'tcp'
        action = 'ACCEPT'

        # Find source (usually the first group mentioned)
        for group_name, cidr in groups.items():
            if group_name.lower() in rule_str:
                source = cidr
                break

        # Find destination (after "to" or "reach")
        dest_match = re.search(r'(?:to|reach)\s+(\w+)', rule_str)
        if dest_match:
            dest_name = dest_match.group(1)
            if dest_name in groups:
                destination = groups[dest_name]

        # Find port
        for service, p in service_map.items():
            if service in rule_str:
                port = p
                break

        # Accept direct numeric ports (e.g. "block port 8080")
        if port is None:
            port_match = re.search(r'port\s+(\d{1,5})', rule_str)
            if port_match:
                port = int(port_match.group(1))

        if 'udp' in rule_str:
            protocol = 'udp'
        elif 'icmp' in rule_str:
            protocol = 'icmp'

        # Action
        if 'not' in rule_str or 'block' in rule_str or 'deny' in rule_str:
            action = 'DROP'

        return {
            'original': rule_str,
            'source': source,
            'destination': destination,
            'port': port,
            'protocol': protocol,
            'action': action,
            'chain': 'FORWARD'
        }

if __name__ == "__main__":
    # Test the parser
    test_policy = """
groups:
  guests: 192.168.1.0/24
  admins: 10.0.0.0/24
  dmz: 172.16.0.0/24
  internal_a: 10.1.1.0/24
  internal_b: 10.1.2.0/24
rules:
  - "Guests may access HTTP only"
  - "Admins may SSH to DMZ"
  - "VPN users may reach internal_a but not internal_b"
"""
    with open('test_policy.yaml', 'w') as f:
        f.write(test_policy)
    
    parser = PolicyParser('test_policy.yaml')
    rules = parser.parse()
    for r in rules:
        print(r)

class RuleAuditor:
    def __init__(self, rules):
        self.rules = rules

    def audit(self):
        reports = []
        
        # 1. Shadowing detection (simple version: same source, dest, port, but different action)
        seen_rules = []
        for i, rule in enumerate(self.rules):
            for j, prev_rule in enumerate(seen_rules):
                if (rule['source'] == prev_rule['source'] and 
                    rule['destination'] == prev_rule['destination'] and 
                    rule['port'] == prev_rule['port']):
                    
                    if rule['action'] != prev_rule['action']:
                        reports.append(f"SHADOWING: Rule {i+1} ('{rule['original']}') is shadowed by Rule {j+1} ('{prev_rule['original']}') with a different action.")
                    else:
                        reports.append(f"REDUNDANCY: Rule {i+1} ('{rule['original']}') is redundant with Rule {j+1} ('{prev_rule['original']}').")
            seen_rules.append(rule)

        # 2. Unsafe broad permits
        for i, rule in enumerate(self.rules):
            if rule['source'] == 'any' and rule['destination'] == 'any' and rule['action'] == 'ACCEPT':
                reports.append(f"UNSAFE: Rule {i+1} ('{rule['original']}') allows all traffic from any to any.")
            elif rule['source'] == 'any' and rule['action'] == 'ACCEPT' and rule['port'] is None:
                reports.append(f"UNSAFE: Rule {i+1} ('{rule['original']}') allows all ports from any source.")

        return reports

if __name__ == "__main__":
    test_rules = [
        {'original': 'Guests may access HTTP', 'source': '192.168.1.0/24', 'destination': 'any', 'port': 80, 'action': 'ACCEPT'},
        {'original': 'Guests block HTTP', 'source': '192.168.1.0/24', 'destination': 'any', 'port': 80, 'action': 'DROP'},
        {'original': 'Allow all', 'source': 'any', 'destination': 'any', 'port': None, 'action': 'ACCEPT'}
    ]
    auditor = RuleAuditor(test_rules)
    for report in auditor.audit():
        print(report)

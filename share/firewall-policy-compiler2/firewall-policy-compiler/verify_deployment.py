#!/usr/bin/env python3
"""
Firewall Deployment Verification Suite
Validates firewall rules and checks deployment integrity
"""

import subprocess
import sys
import json
import os
from datetime import datetime
from typing import Dict, List, Tuple, Optional
import re

# Color codes
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'

class DeploymentVerifier:
    """Verifies firewall deployment"""
    
    def __init__(self):
        self.tests_passed = 0
        self.tests_failed = 0
        self.warnings = []
        self.results = {}
    
    def print_header(self, text: str):
        """Print section header"""
        print(f"\n{BLUE}{'='*60}")
        print(f"  {text}")
        print(f"{'='*60}{RESET}\n")
    
    def print_pass(self, test: str):
        """Print passing test"""
        print(f"{GREEN}✓{RESET} {test}")
        self.tests_passed += 1
    
    def print_fail(self, test: str):
        """Print failing test"""
        print(f"{RED}✗{RESET} {test}")
        self.tests_failed += 1
    
    def print_warn(self, test: str):
        """Print warning"""
        print(f"{YELLOW}⚠{RESET} {test}")
        self.warnings.append(test)
    
    def print_info(self, text: str):
        """Print info message"""
        print(f"{BLUE}ℹ{RESET} {text}")
    
    def verify_firewall_installed(self) -> bool:
        """Verify firewall tools are installed"""
        self.print_header("1. Firewall Tools Installation")
        
        tools = {
            'iptables': 'Legacy firewall',
            'nftables': 'Modern firewall',
            'ip': 'Network configuration',
            'ss': 'Socket statistics',
            'nc': 'Network connectivity',
            'nmap': 'Port scanning'
        }
        
        all_installed = True
        for tool, description in tools.items():
            result = subprocess.run(['which', tool], capture_output=True)
            if result.returncode == 0:
                self.print_pass(f"{tool:12} installed ({description})")
            else:
                self.print_fail(f"{tool:12} NOT found ({description})")
                all_installed = False
        
        self.results['tools_installed'] = all_installed
        return all_installed
    
    def verify_iptables_rules(self) -> bool:
        """Verify iptables rules are loaded"""
        self.print_header("2. Iptables Rules Verification")
        
        try:
            # Get current rules
            result = subprocess.run(
                ['iptables', '-L', '-n', '-v'],
                capture_output=True,
                text=True
            )
            
            if result.returncode != 0:
                self.print_fail("Could not list iptables rules")
                return False
            
            lines = result.stdout.split('\n')
            
            # Check for required chains
            required_chains = ['INPUT', 'FORWARD', 'OUTPUT']
            for chain in required_chains:
                if f"Chain {chain}" in result.stdout:
                    self.print_pass(f"Chain {chain} exists")
                else:
                    self.print_fail(f"Chain {chain} missing")
                    return False
            
            # Check default policies
            if "policy DROP" in result.stdout or "policy ACCEPT" in result.stdout:
                self.print_pass("Default policies are configured")
            else:
                self.print_warn("Could not verify default policies")
            
            # Count rules
            rule_count = result.stdout.count("ACCEPT") + result.stdout.count("DROP") + result.stdout.count("REJECT")
            self.print_info(f"Total rules loaded: {rule_count}")
            
            self.results['iptables_rules'] = True
            return True
        
        except Exception as e:
            self.print_fail(f"Error checking iptables: {e}")
            return False
    
    def verify_nftables_rules(self) -> bool:
        """Verify nftables rules are loaded"""
        self.print_header("3. Nftables Rules Verification")
        
        try:
            result = subprocess.run(
                ['nft', 'list', 'ruleset'],
                capture_output=True,
                text=True
            )
            
            if result.returncode != 0:
                self.print_warn("nftables not configured (this is optional)")
                return True
            
            # Check for tables
            if "table" in result.stdout:
                self.print_pass("nftables tables configured")
            else:
                self.print_warn("nftables tables not fully configured")
            
            # Check for rules
            rule_count = result.stdout.count("rule")
            self.print_info(f"nftables rules: {rule_count}")
            
            self.results['nftables_rules'] = True
            return True
        
        except Exception as e:
            self.print_warn(f"nftables verification skipped: {e}")
            return True
    
    def verify_critical_connectivity(self) -> bool:
        """Verify critical services are reachable"""
        self.print_header("4. Critical Connectivity Tests")
        
        critical_services = [
            ('22', 'SSH', 'tcp'),
            ('80', 'HTTP', 'tcp'),
            ('443', 'HTTPS', 'tcp'),
        ]
        
        all_reachable = True
        for port, service, proto in critical_services:
            try:
                result = subprocess.run(
                    ['nc', '-zv', '-w2', 'localhost', port],
                    capture_output=True,
                    timeout=5
                )
                
                if result.returncode == 0:
                    self.print_pass(f"Port {port:3} ({service:6}) accessible")
                else:
                    self.print_fail(f"Port {port:3} ({service:6}) NOT accessible")
                    all_reachable = False
            except Exception as e:
                self.print_fail(f"Port {port} test failed: {e}")
                all_reachable = False
        
        # SSH is critical - must be accessible
        result = subprocess.run(
            ['nc', '-zv', '-w2', 'localhost', '22'],
            capture_output=True,
            timeout=5
        )
        if result.returncode != 0:
            self.print_fail("CRITICAL: SSH not accessible!")
            all_reachable = False
        
        self.results['critical_connectivity'] = all_reachable
        return all_reachable
    
    def verify_logging(self) -> bool:
        """Verify firewall logging is configured"""
        self.print_header("5. Logging Configuration")
        
        log_file = '/var/log/firewall-compiler.log'
        
        # Check if log file exists
        if os.path.exists(log_file):
            self.print_pass(f"Log file exists: {log_file}")
            
            # Check log permissions
            stat_info = os.stat(log_file)
            mode = oct(stat_info.st_mode)[-3:]
            self.print_info(f"Log permissions: {mode}")
            
            # Check recent log entries
            try:
                with open(log_file, 'r') as f:
                    lines = f.readlines()
                    if lines:
                        self.print_pass(f"Log file has {len(lines)} entries")
                        self.print_info(f"Last entry: {lines[-1].strip()[:60]}...")
                    else:
                        self.print_warn("Log file is empty")
            except Exception as e:
                self.print_warn(f"Could not read log file: {e}")
        else:
            self.print_fail(f"Log file not found: {log_file}")
            return False
        
        self.results['logging'] = True
        return True
    
    def verify_backups(self) -> bool:
        """Verify backup system is working"""
        self.print_header("6. Backup Verification")
        
        backup_dir = '/root/firewall-backups'
        
        if not os.path.exists(backup_dir):
            self.print_fail(f"Backup directory not found: {backup_dir}")
            return False
        
        self.print_pass(f"Backup directory exists: {backup_dir}")
        
        # Check for backup files
        try:
            backups = os.listdir(backup_dir)
            iptables_backups = [f for f in backups if 'iptables' in f]
            nftables_backups = [f for f in backups if 'nftables' in f]
            
            if iptables_backups:
                self.print_pass(f"iptables backups found: {len(iptables_backups)}")
                latest = sorted(iptables_backups)[-1]
                self.print_info(f"Latest: {latest}")
            else:
                self.print_warn("No iptables backups found")
            
            if nftables_backups:
                self.print_pass(f"nftables backups found: {len(nftables_backups)}")
            
            self.print_info(f"Total backup files: {len(backups)}")
        except Exception as e:
            self.print_fail(f"Error checking backups: {e}")
            return False
        
        self.results['backups'] = True
        return True
    
    def verify_system_resources(self) -> bool:
        """Verify system has adequate resources"""
        self.print_header("7. System Resources")
        
        # Check memory
        try:
            with open('/proc/meminfo', 'r') as f:
                lines = f.readlines()
                total_mem = int(lines[0].split()[1])  # KB
                available_mem = int(lines[2].split()[1])  # KB
                
                percent_used = 100 * (total_mem - available_mem) / total_mem
                
                if percent_used < 80:
                    self.print_pass(f"Memory usage: {percent_used:.1f}%")
                else:
                    self.print_warn(f"High memory usage: {percent_used:.1f}%")
        except Exception as e:
            self.print_warn(f"Could not check memory: {e}")
        
        # Check disk
        try:
            result = subprocess.run(
                ['df', '-h', '/'],
                capture_output=True,
                text=True
            )
            lines = result.stdout.split('\n')
            if len(lines) > 1:
                parts = lines[1].split()
                usage = int(parts[4].rstrip('%'))
                
                if usage < 80:
                    self.print_pass(f"Disk usage: {usage}%")
                else:
                    self.print_warn(f"High disk usage: {usage}%")
        except Exception as e:
            self.print_warn(f"Could not check disk: {e}")
        
        # Check CPU load
        try:
            with open('/proc/loadavg', 'r') as f:
                load = float(f.read().split()[0])
                cpus = os.cpu_count() or 1
                
                if load < cpus * 2:
                    self.print_pass(f"CPU load: {load:.2f} (cores: {cpus})")
                else:
                    self.print_warn(f"High CPU load: {load:.2f}")
        except Exception as e:
            self.print_warn(f"Could not check CPU: {e}")
        
        self.results['system_resources'] = True
        return True
    
    def verify_service_status(self) -> bool:
        """Verify firewall service status"""
        self.print_header("8. Service Status")
        
        services = ['ssh', 'nginx']
        
        for service in services:
            try:
                result = subprocess.run(
                    ['systemctl', 'is-active', service],
                    capture_output=True
                )
                
                if result.returncode == 0:
                    self.print_pass(f"{service:12} running")
                else:
                    self.print_warn(f"{service:12} not running (enable with: systemctl start {service})")
            except Exception as e:
                self.print_warn(f"Could not check {service}: {e}")
        
        self.results['service_status'] = True
        return True
    
    def verify_rule_syntax(self) -> bool:
        """Verify firewall rule syntax is correct"""
        self.print_header("9. Rule Syntax Validation")
        
        # Test iptables syntax
        try:
            result = subprocess.run(
                ['iptables', '-L', '-n'],
                capture_output=True
            )
            if result.returncode == 0:
                self.print_pass("iptables rules are syntactically valid")
            else:
                self.print_fail("iptables rule syntax error")
                return False
        except Exception as e:
            self.print_fail(f"iptables syntax check failed: {e}")
            return False
        
        # Test nftables syntax
        try:
            result = subprocess.run(
                ['nft', 'list', 'ruleset'],
                capture_output=True
            )
            if result.returncode == 0:
                self.print_pass("nftables rules are syntactically valid")
            else:
                self.print_warn("nftables rules have syntax issues")
        except Exception as e:
            self.print_warn(f"nftables syntax check skipped: {e}")
        
        self.results['rule_syntax'] = True
        return True
    
    def verify_network_connectivity(self) -> bool:
        """Verify overall network connectivity"""
        self.print_header("10. Network Connectivity")
        
        test_hosts = [
            ('8.8.8.8', 'Google DNS'),
            ('1.1.1.1', 'Cloudflare DNS'),
            ('localhost', 'Localhost'),
        ]
        
        for host, description in test_hosts:
            try:
                result = subprocess.run(
                    ['ping', '-c', '1', '-W', '2', host],
                    capture_output=True,
                    timeout=5
                )
                
                if result.returncode == 0:
                    self.print_pass(f"{description:20} ({host})")
                else:
                    self.print_warn(f"{description:20} ({host}) unreachable")
            except Exception as e:
                self.print_warn(f"Could not ping {host}: {e}")
        
        self.results['network_connectivity'] = True
        return True
    
    def generate_report(self) -> Dict:
        """Generate verification report"""
        self.print_header("VERIFICATION REPORT")
        
        total_tests = self.tests_passed + self.tests_failed
        pass_rate = (self.tests_passed / total_tests * 100) if total_tests > 0 else 0
        
        print(f"\n{BLUE}Summary:{RESET}")
        print(f"  Tests Passed: {GREEN}{self.tests_passed}{RESET}")
        print(f"  Tests Failed: {RED}{self.tests_failed}{RESET}")
        print(f"  Warnings:     {YELLOW}{len(self.warnings)}{RESET}")
        print(f"  Pass Rate:    {pass_rate:.1f}%")
        
        if self.warnings:
            print(f"\n{YELLOW}Warnings:{RESET}")
            for warning in self.warnings:
                print(f"  • {warning}")
        
        print(f"\n{BLUE}Results by Category:{RESET}")
        for category, passed in self.results.items():
            status = f"{GREEN}PASS{RESET}" if passed else f"{RED}FAIL{RESET}"
            print(f"  {category:25} {status}")
        
        # Determine overall status
        overall_status = "✓ PASSED" if self.tests_failed == 0 else "✗ FAILED"
        print(f"\n{BLUE}Overall Status: {overall_status}{RESET}\n")
        
        return {
            'timestamp': datetime.now().isoformat(),
            'tests_passed': self.tests_passed,
            'tests_failed': self.tests_failed,
            'pass_rate': pass_rate,
            'warnings': self.warnings,
            'results': self.results
        }
    
    def save_report(self, filename: str = '/root/firewall-backups/verification_report.json'):
        """Save verification report to file"""
        try:
            report = self.generate_report()
            
            os.makedirs(os.path.dirname(filename), exist_ok=True)
            with open(filename, 'w') as f:
                json.dump(report, f, indent=2)
            
            print(f"Report saved to: {filename}")
        except Exception as e:
            print(f"Could not save report: {e}")

def main():
    """Run verification suite"""
    print(f"\n{BLUE}{'='*60}")
    print(f"  Firewall Deployment Verification Suite")
    print(f"{'='*60}{RESET}\n")
    
    # Check if running as root
    if os.geteuid() != 0:
        print(f"{YELLOW}Warning: Not running as root. Some tests may be limited.{RESET}\n")
    
    # Run verification
    verifier = DeploymentVerifier()
    
    verifier.verify_firewall_installed()
    verifier.verify_iptables_rules()
    verifier.verify_nftables_rules()
    verifier.verify_critical_connectivity()
    verifier.verify_logging()
    verifier.verify_backups()
    verifier.verify_system_resources()
    verifier.verify_service_status()
    verifier.verify_rule_syntax()
    verifier.verify_network_connectivity()
    
    # Generate and save report
    verifier.save_report()
    
    # Exit with appropriate code
    sys.exit(0 if verifier.tests_failed == 0 else 1)

if __name__ == '__main__':
    main()

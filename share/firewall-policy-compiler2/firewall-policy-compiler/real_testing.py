#!/usr/bin/env python3
"""
Real Network Testing & Simulation Suite
Performs actual network tests against deployed firewall rules
"""

import subprocess
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class RealNetworkTester:
    """Perform real network tests"""
    
    def __init__(self, target_host='127.0.0.1', results_dir='/root/firewall-test-results'):
        self.target = target_host
        self.results_dir = Path(results_dir)
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.results = {}
    
    def test_port_connectivity(self, port: int, protocol: str = 'tcp',
                              timeout: int = 3) -> Dict:
        """Test if port is accessible"""
        logger.info(f"Testing {protocol.upper()} port {port} on {self.target}...")
        
        try:
            if protocol.lower() == 'tcp':
                cmd = f"nc -zv -w {timeout} {self.target} {port}"
            else:
                cmd = f"nc -zu -w {timeout} {self.target} {port}"
            
            result = subprocess.run(cmd, shell=True, capture_output=True, 
                                  text=True, timeout=timeout+1)
            
            accessible = result.returncode == 0
            return {
                'port': port,
                'protocol': protocol,
                'accessible': accessible,
                'response': result.stdout + result.stderr,
                'timestamp': datetime.now().isoformat()
            }
        except subprocess.TimeoutExpired:
            return {'port': port, 'protocol': protocol, 'accessible': False, 
                   'reason': 'timeout', 'timestamp': datetime.now().isoformat()}
        except Exception as e:
            return {'port': port, 'protocol': protocol, 'error': str(e),
                   'timestamp': datetime.now().isoformat()}
    
    def test_http_service(self, port: int = 80, path: str = '/',
                         timeout: int = 5) -> Dict:
        """Test HTTP service"""
        logger.info(f"Testing HTTP on port {port}...")
        
        try:
            cmd = f"curl -I -v http://{self.target}:{port}{path} --connect-timeout {timeout}"
            result = subprocess.run(cmd, shell=True, capture_output=True,
                                  text=True, timeout=timeout+2)
            
            # Extract status code
            status_code = None
            for line in result.stdout.split('\n'):
                if 'HTTP/' in line:
                    parts = line.split()
                    if len(parts) > 1:
                        status_code = parts[1]
                        break
            
            return {
                'service': 'HTTP',
                'port': port,
                'connected': result.returncode == 0,
                'status_code': status_code,
                'response': result.stdout,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'service': 'HTTP', 'port': port, 'error': str(e),
                   'timestamp': datetime.now().isoformat()}
    
    def test_https_service(self, port: int = 443, timeout: int = 5) -> Dict:
        """Test HTTPS service"""
        logger.info(f"Testing HTTPS on port {port}...")
        
        try:
            cmd = f"curl -I -k -v https://{self.target}:{port}/ --connect-timeout {timeout}"
            result = subprocess.run(cmd, shell=True, capture_output=True,
                                  text=True, timeout=timeout+2)
            
            return {
                'service': 'HTTPS',
                'port': port,
                'connected': result.returncode == 0,
                'response': result.stdout,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'service': 'HTTPS', 'port': port, 'error': str(e),
                   'timestamp': datetime.now().isoformat()}
    
    def test_ssh_service(self, port: int = 22, timeout: int = 3) -> Dict:
        """Test SSH service"""
        logger.info(f"Testing SSH on port {port}...")
        
        try:
            result = subprocess.run(['timeout', str(timeout), 'nc', '-zv',
                                   self.target, str(port)],
                                  capture_output=True, text=True)
            
            return {
                'service': 'SSH',
                'port': port,
                'accessible': result.returncode == 0,
                'response': result.stdout + result.stderr,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'service': 'SSH', 'port': port, 'error': str(e),
                   'timestamp': datetime.now().isoformat()}
    
    def test_dns_service(self, port: int = 53, timeout: int = 3) -> Dict:
        """Test DNS service"""
        logger.info(f"Testing DNS on port {port}...")
        
        try:
            cmd = f"dig @{self.target} -p {port} google.com +short"
            result = subprocess.run(cmd, shell=True, capture_output=True,
                                  text=True, timeout=timeout)
            
            return {
                'service': 'DNS',
                'port': port,
                'working': result.returncode == 0 and result.stdout.strip(),
                'response': result.stdout,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'service': 'DNS', 'port': port, 'error': str(e),
                   'timestamp': datetime.now().isoformat()}
    
    def test_ftp_service(self, port: int = 21, timeout: int = 3) -> Dict:
        """Test FTP service"""
        logger.info(f"Testing FTP on port {port}...")
        
        try:
            result = subprocess.run(['timeout', str(timeout), 'nc', '-zv',
                                   self.target, str(port)],
                                  capture_output=True, text=True)
            
            return {
                'service': 'FTP',
                'port': port,
                'accessible': result.returncode == 0,
                'response': result.stdout + result.stderr,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'service': 'FTP', 'port': port, 'error': str(e),
                   'timestamp': datetime.now().isoformat()}
    
    def run_full_test_suite(self) -> Dict:
        """Run comprehensive test suite"""
        logger.info("=" * 60)
        logger.info("STARTING FULL NETWORK TEST SUITE")
        logger.info("=" * 60)
        
        results = {
            'timestamp': datetime.now().isoformat(),
            'target': self.target,
            'tests': {}
        }
        
        # TCP port tests
        logger.info("\n[*] TCP Port Tests")
        tcp_ports = {22: 'SSH', 80: 'HTTP', 443: 'HTTPS', 
                     3306: 'MySQL', 5432: 'PostgreSQL', 21: 'FTP', 53: 'DNS'}
        
        results['tests']['tcp_ports'] = []
        for port, service in tcp_ports.items():
            test = self.test_port_connectivity(port, 'tcp')
            test['service'] = service
            results['tests']['tcp_ports'].append(test)
            time.sleep(0.5)  # Rate limit
        
        # Service-specific tests
        logger.info("\n[*] Service-Specific Tests")
        results['tests']['services'] = {
            'http': self.test_http_service(),
            'https': self.test_https_service(),
            'ssh': self.test_ssh_service(),
            'dns': self.test_dns_service(),
            'ftp': self.test_ftp_service()
        }
        
        # Save results
        self._save_results(results)
        
        logger.info("\n[✓] Test suite complete - results saved")
        return results
    
    def _save_results(self, results: Dict):
        """Save test results to file"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        result_file = self.results_dir / f'network_test_{timestamp}.json'
        
        with open(result_file, 'w') as f:
            json.dump(results, f, indent=2, default=str)
        
        logger.info(f"Results saved to {result_file}")
    
    def compare_before_after(self, baseline: Dict, current: Dict) -> Dict:
        """Compare baseline vs current test results"""
        logger.info("Comparing baseline vs current results...")
        
        comparison = {
            'timestamp': datetime.now().isoformat(),
            'differences': []
        }
        
        # Compare TCP ports
        baseline_ports = {t['port']: t['accessible'] 
                         for t in baseline.get('tests', {}).get('tcp_ports', [])}
        current_ports = {t['port']: t['accessible'] 
                        for t in current.get('tests', {}).get('tcp_ports', [])}
        
        for port in set(list(baseline_ports.keys()) + list(current_ports.keys())):
            before = baseline_ports.get(port, 'unknown')
            after = current_ports.get(port, 'unknown')
            
            if before != after:
                comparison['differences'].append({
                    'port': port,
                    'before': before,
                    'after': after,
                    'status': 'BLOCKED' if not after else 'ALLOWED'
                })
        
        return comparison


class AttackSimulator:
    """Simulate various network attacks to test firewall"""
    
    def __init__(self, target='127.0.0.1'):
        self.target = target
    
    def port_scan_attempt(self) -> Dict:
        """Simulate port scanning attack"""
        logger.info("Simulating port scan attack...")
        
        try:
            result = subprocess.run(['nmap', '-p', '1-1000', '-T4', self.target],
                                  capture_output=True, text=True, timeout=30)
            
            return {
                'attack': 'port_scan',
                'detected_ports': result.stdout,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'attack': 'port_scan', 'error': str(e)}
    
    def syn_flood_attempt(self, port: int = 80, packets: int = 100) -> Dict:
        """Simulate SYN flood attack (requires hping3)"""
        logger.info(f"Simulating SYN flood on port {port}...")
        
        try:
            cmd = f"hping3 -S -p {port} -c {packets} --flood {self.target}"
            result = subprocess.run(cmd, shell=True, capture_output=True, timeout=10)
            
            return {
                'attack': 'syn_flood',
                'port': port,
                'packets': packets,
                'result': result.stdout.decode('utf-8', errors='ignore'),
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'attack': 'syn_flood', 'error': str(e)}
    
    def connect_to_blocked_port(self, port: int) -> Dict:
        """Attempt to connect to blocked port"""
        logger.info(f"Attempting connection to blocked port {port}...")
        
        try:
            cmd = f"timeout 3 nc -v {self.target} {port}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            return {
                'attack': 'direct_connect',
                'port': port,
                'blocked': result.returncode != 0,
                'response': result.stderr,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'attack': 'direct_connect', 'port': port, 'error': str(e)}


class LogAnalyzer:
    """Analyze firewall logs"""
    
    def __init__(self, log_file='/var/log/syslog'):
        self.log_file = log_file
    
    def get_blocked_connections(self, lines: int = 100) -> List[Dict]:
        """Extract blocked connections from logs"""
        try:
            cmd = f"grep -i 'blocked\\|dropped\\|reject' {self.log_file} | tail -n {lines}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            blocked = []
            for line in result.stdout.split('\n'):
                if line.strip():
                    blocked.append({'log': line, 'timestamp': datetime.now().isoformat()})
            
            return blocked
        except Exception as e:
            return [{'error': str(e)}]
    
    def get_connection_stats(self) -> Dict:
        """Get connection statistics"""
        try:
            # Count connections by state
            cmd = "ss -s | grep TCP"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            return {
                'stats': result.stdout,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'error': str(e)}


if __name__ == '__main__':
    print("[*] Real Network Testing Suite")
    print("[*] WARNING: These tests will attempt real network connections\n")
    
    # Example usage
    tester = RealNetworkTester(target='127.0.0.1')
    
    # Run tests
    results = tester.run_full_test_suite()
    
    # Show summary
    print("\n" + "=" * 60)
    print("TEST SUMMARY")
    print("=" * 60)
    
    tcp_tests = results.get('tests', {}).get('tcp_ports', [])
    passed = sum(1 for t in tcp_tests if t.get('accessible'))
    total = len(tcp_tests)
    
    print(f"TCP Port Tests: {passed}/{total} ports accessible")
    
    for test in tcp_tests:
        status = "✓ ALLOW" if test.get('accessible') else "✗ BLOCK"
        print(f"  {status}: {test.get('service', 'Unknown')} (port {test['port']})")

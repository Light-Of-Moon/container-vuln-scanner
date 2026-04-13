#!/usr/bin/env python3
"""
System Integration Layer - Real Firewall Operations
Handles actual iptables/nftables rules, system state, and network operations
WARNING: Requires root/sudo privileges to execute
"""

import subprocess
import os
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Tuple, Optional


# Configure logging with a writable file fallback so importing this module
# doesn't fail for non-root users.
def _configure_logging_handlers():
    handlers = [logging.StreamHandler()]
    candidate_paths = [
        '/var/log/firewall-compiler.log',
        str(Path.cwd() / 'firewall-compiler.log'),
        '/tmp/firewall-compiler.log',
    ]

    for log_path in candidate_paths:
        try:
            handlers.insert(0, logging.FileHandler(log_path))
            break
        except Exception:
            continue

    return handlers


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=_configure_logging_handlers()
)
logger = logging.getLogger(__name__)


class SystemRequirements:
    """Check system requirements and permissions"""
    
    @staticmethod
    def check_root():
        """Verify root privileges"""
        if os.geteuid() != 0:
            logger.error("ERROR: This script requires root privileges!")
            logger.error("Run with: sudo python3 system_integration.py")
            return False
        return True
    
    @staticmethod
    def check_tools():
        """Verify required tools are installed"""
        required_tools = {
            'iptables': 'sudo apt-get install iptables',
            'nft': 'sudo apt-get install nftables',
            'nmap': 'sudo apt-get install nmap',
            'nc': 'sudo apt-get install netcat-openbsd',
            'ip': 'sudo apt-get install iproute2',
            'wg': 'sudo apt-get install wireguard',
        }
        
        missing = []
        for tool, install_cmd in required_tools.items():
            try:
                subprocess.run(['which', tool], capture_output=True, check=True)
                logger.info(f"✓ {tool} found")
            except:
                logger.warning(f"✗ {tool} NOT found - Install with: {install_cmd}")
                missing.append(tool)
        
        return len(missing) == 0, missing
    
    @staticmethod
    def check_network_interfaces():
        """List available network interfaces"""
        try:
            result = subprocess.run(['ip', 'link', 'show'], 
                                  capture_output=True, text=True, check=True)
            logger.info("Available network interfaces:")
            logger.info(result.stdout)
            return True
        except Exception as e:
            logger.error(f"Error listing network interfaces: {e}")
            return False


class IptablesManager:
    """Manage actual iptables rules"""
    
    def __init__(self, backup_dir='/root/firewall-backups'):
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.backup_dir / 'current_state.json'
    
    def backup_current_state(self) -> bool:
        """Backup current iptables state"""
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_file = self.backup_dir / f'iptables_backup_{timestamp}.rules'
            
            result = subprocess.run(['iptables-save'], 
                                  capture_output=True, text=True, check=True)
            
            backup_file.write_text(result.stdout)
            logger.info(f"✓ Backup saved to {backup_file}")
            
            # Update current state tracker
            self._save_state_info(backup_file)
            return True
        except Exception as e:
            logger.error(f"✗ Backup failed: {e}")
            return False
    
    def _save_state_info(self, backup_file: Path):
        """Track backup in state file"""
        state = {
            'last_backup': str(backup_file),
            'timestamp': datetime.now().isoformat(),
            'user': os.getenv('USER'),
        }
        self.state_file.write_text(json.dumps(state, indent=2))
    
    def apply_rules(self, rules_content: str) -> bool:
        """Apply iptables rules from compiled output"""
        try:
            # Backup first
            if not self.backup_current_state():
                logger.error("Backup failed - aborting rule application")
                return False
            
            # Validate rules format
            if not self._validate_rules(rules_content):
                logger.error("Rules validation failed")
                return False
            
            logger.info("Applying compiled rules...")
            
            # Create temporary rules file
            temp_file = Path('/tmp/compiled_rules.rules')
            temp_file.write_text(rules_content)
            
            # Apply rules
            result = subprocess.run(['iptables-restore', str(temp_file)], 
                                  capture_output=True, text=True)
            
            if result.returncode != 0:
                logger.error(f"✗ Failed to apply rules: {result.stderr}")
                self.rollback()
                return False
            
            logger.info("✓ Rules applied successfully")
            
            # Verify rules applied
            self.verify_rules()
            return True
        
        except Exception as e:
            logger.error(f"✗ Exception while applying rules: {e}")
            self.rollback()
            return False
    
    def _validate_rules(self, rules_content: str) -> bool:
        """Validate iptables rules format"""
        try:
            if '*filter' not in rules_content or 'COMMIT' not in rules_content:
                logger.error("Invalid iptables format")
                return False
            
            # Check for obviously bad rules
            bad_patterns = ['FORWARD ACCEPT [0:0]']  # Default FORWARD ACCEPT is dangerous
            for pattern in bad_patterns:
                if pattern in rules_content and ':FORWARD ACCEPT' in rules_content:
                    logger.warning("WARNING: Forward chain set to ACCEPT by default")
            
            return True
        except Exception as e:
            logger.error(f"Validation error: {e}")
            return False
    
    def verify_rules(self) -> Dict:
        """Verify applied rules"""
        try:
            result = subprocess.run(['iptables', '-L', '-n'], 
                                  capture_output=True, text=True, check=True)
            
            # Parse output to count rules
            lines = result.stdout.split('\n')
            stats = {
                'input_rules': sum(1 for l in lines if l.startswith('-A INPUT')),
                'forward_rules': sum(1 for l in lines if l.startswith('-A FORWARD')),
                'output_rules': sum(1 for l in lines if l.startswith('-A OUTPUT')),
            }
            
            logger.info(f"✓ Rules verified: {stats}")
            return stats
        except Exception as e:
            logger.error(f"Verification failed: {e}")
            return {}
    
    def rollback(self, backup_file: Optional[str] = None) -> bool:
        """Rollback to previous state"""
        try:
            if backup_file is None:
                # Find most recent backup
                backups = sorted(self.backup_dir.glob('iptables_backup_*.rules'), 
                               reverse=True)
                if not backups:
                    logger.error("No backup files found for rollback")
                    return False
                backup_file = str(backups[0])
            
            logger.info(f"Rolling back to {backup_file}...")
            
            with open(backup_file, 'r') as f:
                result = subprocess.run(['iptables-restore'], 
                                      input=f.read(), text=True)
            
            if result.returncode != 0:
                logger.error(f"✗ Rollback failed")
                return False
            
            logger.info("✓ Rollback successful")
            return True
        
        except Exception as e:
            logger.error(f"Rollback error: {e}")
            return False
    
    def flush_all_rules(self) -> bool:
        """Flush all current rules (DANGEROUS)"""
        try:
            logger.warning("WARNING: Flushing all firewall rules")
            subprocess.run(['iptables', '-F'], check=True)
            subprocess.run(['iptables', '-X'], check=True)
            subprocess.run(['iptables', '-t', 'nat', '-F'], check=True)
            subprocess.run(['iptables', '-t', 'nat', '-X'], check=True)
            subprocess.run(['iptables', '-t', 'mangle', '-F'], check=True)
            subprocess.run(['iptables', '-t', 'mangle', '-X'], check=True)
            subprocess.run(['iptables', '-t', 'raw', '-F'], check=True)
            subprocess.run(['iptables', '-t', 'raw', '-X'], check=True)

            # Reset default policies to ACCEPT during cleanup to avoid accidental lockout.
            subprocess.run(['iptables', '-P', 'INPUT', 'ACCEPT'], check=True)
            subprocess.run(['iptables', '-P', 'FORWARD', 'ACCEPT'], check=True)
            subprocess.run(['iptables', '-P', 'OUTPUT', 'ACCEPT'], check=True)
            logger.info("✓ All rules flushed")
            return True
        except Exception as e:
            logger.error(f"Flush failed: {e}")
            return False

    def clean_before_apply(self) -> bool:
        """Clean all existing firewall tables before applying a new policy."""
        logger.info("Cleaning existing firewall rules before policy apply...")
        return self.flush_all_rules()

    def dump_active_rules(self) -> str:
        """Return active rule dump for reporting and verification."""
        try:
            result = subprocess.run(['iptables-save'], capture_output=True, text=True, check=True)
            return result.stdout
        except Exception as e:
            logger.error(f"Unable to dump active rules: {e}")
            return ""


class NftablesManager:
    """Manage nftables rules (modern firewall)"""
    
    def __init__(self, backup_dir='/root/firewall-backups'):
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
    
    def backup_current_state(self) -> bool:
        """Backup current nftables state"""
        try:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_file = self.backup_dir / f'nftables_backup_{timestamp}.nft'
            
            result = subprocess.run(['nft', 'list', 'ruleset'], 
                                  capture_output=True, text=True, check=True)
            
            backup_file.write_text(result.stdout)
            logger.info(f"✓ nftables backup saved to {backup_file}")
            return True
        except Exception as e:
            logger.error(f"nftables backup failed: {e}")
            return False
    
    def apply_rules(self, rules_content: str) -> bool:
        """Apply nftables rules"""
        try:
            if not self.backup_current_state():
                logger.error("Backup failed - aborting rule application")
                return False
            
            logger.info("Applying nftables rules...")
            
            # Create temporary rules file
            temp_file = Path('/tmp/compiled_rules.nft')
            temp_file.write_text(rules_content)
            
            # Validate syntax
            result = subprocess.run(['nft', '-f', str(temp_file), '-c'], 
                                  capture_output=True, text=True)
            
            if result.returncode != 0:
                logger.error(f"✗ nftables syntax error: {result.stderr}")
                return False
            
            # Apply rules
            result = subprocess.run(['nft', '-f', str(temp_file)], 
                                  capture_output=True, text=True, check=True)
            
            logger.info("✓ nftables rules applied successfully")
            return True
        
        except Exception as e:
            logger.error(f"✗ nftables apply failed: {e}")
            return False


class NetworkScanner:
    """Real network scanning and testing"""
    
    def __init__(self, target='127.0.0.1'):
        self.target = target
    
    def scan_ports_nmap(self) -> Dict:
        """Run real nmap scan"""
        try:
            logger.info(f"Running nmap scan on {self.target}...")
            
            result = subprocess.run(['nmap', '-sS', '-p', '1-65535', '--top-ports', '20',
                                   '-v', self.target],
                                  capture_output=True, text=True, timeout=60)
            
            # Parse results
            open_ports = []
            for line in result.stdout.split('\n'):
                if '/tcp' in line and 'open' in line:
                    parts = line.split()
                    if parts:
                        port = parts[0].split('/')[0]
                        service = parts[-1] if len(parts) > 1 else 'unknown'
                        open_ports.append({'port': port, 'service': service})
            
            logger.info(f"✓ Scan complete: {len(open_ports)} ports open")
            return {
                'target': self.target,
                'timestamp': datetime.now().isoformat(),
                'open_ports': open_ports,
                'raw_output': result.stdout
            }
        
        except Exception as e:
            logger.error(f"nmap scan failed: {e}")
            return {'error': str(e)}
    
    def test_service(self, port: int, service_name: str, 
                     timeout: int = 3) -> Dict:
        """Test if service is reachable"""
        try:
            logger.info(f"Testing {service_name} on port {port}...")
            
            result = subprocess.run(['nc', '-zv', '-w', str(timeout), 
                                   self.target, str(port)],
                                  capture_output=True, text=True)
            
            success = result.returncode == 0
            return {
                'service': service_name,
                'port': port,
                'reachable': success,
                'message': result.stdout + result.stderr
            }
        
        except Exception as e:
            logger.error(f"Service test failed: {e}")
            return {'service': service_name, 'port': port, 'error': str(e)}
    
    def test_all_services(self) -> Dict:
        """Test common services"""
        services = {
            80: 'HTTP',
            443: 'HTTPS',
            22: 'SSH',
            53: 'DNS',
            21: 'FTP',
            3306: 'MySQL',
            5432: 'PostgreSQL',
        }
        
        results = {
            'timestamp': datetime.now().isoformat(),
            'target': self.target,
            'tests': []
        }
        
        for port, name in services.items():
            result = self.test_service(port, name)
            results['tests'].append(result)
        
        return results
    
    def test_http_request(self, port: int = 80) -> Dict:
        """Test HTTP connectivity"""
        try:
            logger.info(f"Testing HTTP on port {port}...")
            
            result = subprocess.run(['curl', '-v', f'http://{self.target}:{port}/', 
                                   '--connect-timeout', '3'],
                                  capture_output=True, text=True, timeout=5)
            
            return {
                'service': 'HTTP',
                'port': port,
                'success': result.returncode == 0,
                'status_code': result.returncode,
                'output': result.stdout + result.stderr
            }
        
        except Exception as e:
            logger.error(f"HTTP test failed: {e}")
            return {'service': 'HTTP', 'port': port, 'error': str(e)}


class VPNManager:
    """Manage WireGuard VPN"""
    
    def __init__(self, interface_name='wg0'):
        self.interface = interface_name
        self.config_dir = Path(f'/etc/wireguard')
    
    def generate_keypair(self) -> Tuple[str, str]:
        """Generate WireGuard keypair"""
        try:
            # Generate private key
            privkey_result = subprocess.run(['wg', 'genkey'],
                                          capture_output=True, text=True, check=True)
            privkey = privkey_result.stdout.strip()
            
            # Generate public key from private
            pubkey_result = subprocess.run(['wg', 'pubkey'],
                                         input=privkey, text=True,
                                         capture_output=True, check=True)
            pubkey = pubkey_result.stdout.strip()
            
            logger.info(f"✓ Generated WireGuard keypair")
            return privkey, pubkey
        
        except Exception as e:
            logger.error(f"Keypair generation failed: {e}")
            return '', ''
    
    def create_interface(self, private_key: str, address: str = '10.0.0.1/24',
                        listen_port: int = 51820) -> bool:
        """Create WireGuard interface"""
        try:
            logger.info(f"Creating WireGuard interface {self.interface}...")
            
            # Create interface
            subprocess.run(['ip', 'link', 'add', self.interface, 'type', 'wireguard'],
                         check=True)
            
            # Set private key
            subprocess.run(['wg', 'set', self.interface, 'private-key', '/dev/stdin'],
                         input=private_key, text=True, check=True)
            
            # Set address
            subprocess.run(['ip', 'addr', 'add', address, 'dev', self.interface],
                         check=True)
            
            # Bring up interface
            subprocess.run(['ip', 'link', 'set', self.interface, 'up'],
                         check=True)
            
            logger.info(f"✓ WireGuard interface {self.interface} created")
            return True
        
        except Exception as e:
            logger.error(f"Failed to create WireGuard interface: {e}")
            return False
    
    def add_peer(self, peer_pubkey: str, peer_address: str,
                allowed_ips: str = '10.0.0.2/32') -> bool:
        """Add WireGuard peer"""
        try:
            logger.info(f"Adding WireGuard peer...")
            
            subprocess.run(['wg', 'set', self.interface, 'peer', peer_pubkey,
                          'allowed-ips', allowed_ips, 'endpoint', f'{peer_address}:51820'],
                         check=True)
            
            logger.info("✓ Peer added successfully")
            return True
        
        except Exception as e:
            logger.error(f"Failed to add peer: {e}")
            return False
    
    def teardown(self) -> bool:
        """Teardown WireGuard interface"""
        try:
            logger.info(f"Tearing down {self.interface}...")
            subprocess.run(['ip', 'link', 'set', self.interface, 'down'],
                         check=True)
            subprocess.run(['ip', 'link', 'delete', self.interface],
                         check=True)
            logger.info(f"✓ {self.interface} removed")
            return True
        except Exception as e:
            logger.error(f"Teardown failed: {e}")
            return False


class SystemMonitor:
    """Monitor firewall state and system health"""
    
    def get_iptables_status(self) -> Dict:
        """Get current iptables status"""
        try:
            result = subprocess.run(['iptables', '-L', '-n', '-v'],
                                  capture_output=True, text=True, check=True)
            
            return {
                'status': 'active',
                'rules': result.stdout,
                'timestamp': datetime.now().isoformat()
            }
        except Exception as e:
            return {'status': 'error', 'error': str(e)}
    
    def get_connection_stats(self) -> Dict:
        """Get network connection statistics"""
        try:
            result = subprocess.run(['ss', '-s'],
                                  capture_output=True, text=True, check=True)
            
            return {
                'timestamp': datetime.now().isoformat(),
                'stats': result.stdout
            }
        except Exception as e:
            return {'error': str(e)}
    
    def get_interface_stats(self) -> Dict:
        """Get network interface statistics"""
        try:
            result = subprocess.run(['ip', 'link', 'show'],
                                  capture_output=True, text=True, check=True)
            
            return {
                'timestamp': datetime.now().isoformat(),
                'interfaces': result.stdout
            }
        except Exception as e:
            return {'error': str(e)}
    
    def get_system_info(self) -> Dict:
        """Get system information"""
        return {
            'timestamp': datetime.now().isoformat(),
            'hostname': subprocess.run(['hostname'], capture_output=True, text=True).stdout.strip(),
            'user': os.getenv('USER'),
            'platform': os.uname().sysname,
        }


# CLI Interface
if __name__ == '__main__':
    print("[*] Firewall Policy Compiler - System Integration Layer")
    print("[*] This module requires root privileges\n")
    
    # Check requirements
    if not SystemRequirements.check_root():
        exit(1)
    
    print("\n[*] Checking system requirements...")
    tools_ok, missing = SystemRequirements.check_tools()
    
    if not tools_ok:
        print(f"\n[!] Missing tools: {', '.join(missing)}")
        print("[!] Please install missing tools before proceeding")
        exit(1)
    
    print("\n[✓] All system requirements met!")
    
    # Example usage
    print("\n[*] Available Components:")
    print("  - IptablesManager: Apply real iptables rules")
    print("  - NftablesManager: Apply real nftables rules")
    print("  - NetworkScanner: Perform real network scans")
    print("  - VPNManager: Manage WireGuard VPN")
    print("  - SystemMonitor: Monitor firewall state")

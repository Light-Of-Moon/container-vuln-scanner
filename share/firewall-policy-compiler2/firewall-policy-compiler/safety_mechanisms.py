"""
Safety Mechanisms & Automatic Rollback System
Ensures firewall changes are safe, reversible, and monitored
"""

import json
import subprocess
import threading
import time
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from enum import Enum
import os
import sys

# ============================================================================
# Configuration
# ============================================================================

BACKUP_DIR = "/root/firewall-backups"
STATE_FILE = f"{BACKUP_DIR}/current_state.json"
HEALTH_CHECK_INTERVAL = 30  # seconds
AUTO_ROLLBACK_TIMEOUT = 300  # 5 minutes
HEALTH_CHECK_FAILURE_THRESHOLD = 3  # failures before rollback

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler('/var/log/firewall-compiler.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# ============================================================================
# Enums
# ============================================================================

class RollbackReason(Enum):
    """Reasons for automatic rollback"""
    HEALTH_CHECK_FAILURE = "health_check_failure"
    CONNECTIVITY_LOSS = "connectivity_loss"
    HIGH_PACKET_DROP = "high_packet_drop"
    CONNECTION_TRACKING_EXHAUSTION = "connection_tracking_exhaustion"
    MANUAL_TRIGGER = "manual_trigger"
    SERVICE_DEGRADATION = "service_degradation"
    SSH_UNREACHABLE = "ssh_unreachable"  # Critical - always rollback

class DeploymentState(Enum):
    """States during deployment process"""
    PENDING = "pending"
    BACKING_UP = "backing_up"
    DEPLOYING = "deploying"
    VALIDATING = "validating"
    COMMITTED = "committed"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"

# ============================================================================
# Health Checks
# ============================================================================

class HealthChecker:
    """
    Performs health checks on firewall deployment
    Monitors connectivity, packet drops, and system metrics
    """
    
    def __init__(self, critical_ports: List[int] = None):
        """
        Initialize health checker
        
        Args:
            critical_ports: List of ports that MUST remain accessible (e.g., [22, 80])
        """
        self.critical_ports = critical_ports or [22, 80, 443]
        self.baseline_metrics = {}
        self.checks_failed = 0
        self.is_healthy = True
        
    def establish_baseline(self) -> Dict:
        """
        Establish baseline metrics before deployment
        
        Returns:
            Dict with baseline metrics
        """
        logger.info("Establishing baseline metrics...")
        
        metrics = {
            'timestamp': datetime.now().isoformat(),
            'connection_count': self._get_connection_count(),
            'packet_drops': self._get_packet_drops(),
            'memory_usage': self._get_memory_usage(),
            'cpu_load': self._get_cpu_load(),
            'ssh_reachable': self._check_ssh_connectivity(),
            'critical_services': self._check_critical_services()
        }
        
        self.baseline_metrics = metrics
        logger.info(f"Baseline established: {metrics}")
        return metrics
    
    def perform_health_check(self) -> Tuple[bool, Dict]:
        """
        Perform comprehensive health check
        
        Returns:
            Tuple of (is_healthy, metrics_dict)
        """
        logger.info("Performing health check...")
        
        checks = {
            'timestamp': datetime.now().isoformat(),
            'ssh_connectivity': self._check_ssh_connectivity(),
            'critical_ports': self._check_critical_ports(),
            'packet_drop_rate': self._check_packet_drop_rate(),
            'connection_count': self._get_connection_count(),
            'memory_usage': self._get_memory_usage(),
            'cpu_load': self._get_cpu_load(),
            'connection_tracking': self._check_connection_tracking(),
            'packet_rate': self._get_packet_rate()
        }
        
        # Determine overall health
        is_healthy = (
            checks['ssh_connectivity'] and
            checks['critical_ports']['all_reachable'] and
            not checks['packet_drop_rate']['too_high'] and
            checks['connection_tracking']['safe'] and
            checks['memory_usage']['safe'] and
            checks['cpu_load']['safe']
        )
        
        if not is_healthy:
            self.checks_failed += 1
            logger.warning(f"Health check failed ({self.checks_failed}/{HEALTH_CHECK_FAILURE_THRESHOLD}): {checks}")
        else:
            self.checks_failed = 0
            logger.info("Health check passed")
        
        self.is_healthy = is_healthy
        return is_healthy, checks
    
    def _check_ssh_connectivity(self) -> bool:
        """Check if SSH is accessible (CRITICAL)"""
        try:
            result = subprocess.run(
                ['nc', '-zv', '-w1', 'localhost', '22'],
                capture_output=True,
                timeout=5
            )
            is_reachable = result.returncode == 0
            if not is_reachable:
                logger.error("Critical: SSH unreachable - immediate rollback required!")
            return is_reachable
        except Exception as e:
            logger.error(f"SSH connectivity check failed: {e}")
            return False
    
    def _check_critical_ports(self) -> Dict:
        """Check if critical ports are reachable"""
        results = {'ports': {}, 'all_reachable': True}
        
        for port in self.critical_ports:
            try:
                result = subprocess.run(
                    ['nc', '-zv', '-w1', 'localhost', str(port)],
                    capture_output=True,
                    timeout=5
                )
                reachable = result.returncode == 0
                results['ports'][port] = reachable
                
                if not reachable:
                    results['all_reachable'] = False
                    logger.warning(f"Critical port {port} unreachable")
            except Exception as e:
                results['ports'][port] = False
                results['all_reachable'] = False
                logger.warning(f"Could not check port {port}: {e}")
        
        return results
    
    def _check_packet_drop_rate(self) -> Dict:
        """Check packet drop rate (alert if elevated)"""
        try:
            # Get dropped packets from iptables statistics
            result = subprocess.run(
                ['iptables', '-L', '-n', '-v', '-z'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            # Parse output for dropped packets
            lines = result.stdout.split('\n')
            total_dropped = 0
            for line in lines:
                if 'DROP' in line or 'REJECT' in line:
                    parts = line.split()
                    if parts:
                        try:
                            total_dropped += int(parts[0])  # packet count
                        except ValueError:
                            pass
            
            # Check if drop rate is elevated
            # Compare to baseline if available
            baseline_drops = self.baseline_metrics.get('packet_drops', 0)
            drop_increase = total_dropped - baseline_drops
            too_high = drop_increase > 1000  # arbitrary threshold
            
            return {
                'dropped_packets': total_dropped,
                'increase_from_baseline': drop_increase,
                'too_high': too_high
            }
        except Exception as e:
            logger.warning(f"Could not check packet drop rate: {e}")
            return {'dropped_packets': 0, 'increase_from_baseline': 0, 'too_high': False}
    
    def _check_connection_tracking(self) -> Dict:
        """Check netfilter connection tracking state"""
        try:
            with open('/proc/net/nf_conntrack', 'r') as f:
                current_conn = len(f.readlines())
            
            with open('/proc/sys/net/netfilter/nf_conntrack_max', 'r') as f:
                max_conn = int(f.read().strip())
            
            utilization = current_conn / max_conn if max_conn > 0 else 0
            safe = utilization < 0.9  # Alert at 90% usage
            
            if not safe:
                logger.warning(f"Connection tracking at {utilization*100:.1f}% capacity")
            
            return {
                'current': current_conn,
                'max': max_conn,
                'utilization_percent': utilization * 100,
                'safe': safe
            }
        except Exception as e:
            logger.warning(f"Could not check connection tracking: {e}")
            return {'current': 0, 'max': 0, 'utilization_percent': 0, 'safe': True}
    
    def _get_memory_usage(self) -> Dict:
        """Get system memory usage"""
        try:
            result = subprocess.run(
                ['free', '-b'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            lines = result.stdout.strip().split('\n')
            mem_line = lines[1].split()
            
            total = int(mem_line[1])
            used = int(mem_line[2])
            utilization = used / total if total > 0 else 0
            safe = utilization < 0.85
            
            return {
                'total_mb': total // (1024*1024),
                'used_mb': used // (1024*1024),
                'utilization_percent': utilization * 100,
                'safe': safe
            }
        except Exception as e:
            logger.warning(f"Could not get memory usage: {e}")
            return {'total_mb': 0, 'used_mb': 0, 'utilization_percent': 0, 'safe': True}
    
    def _get_cpu_load(self) -> Dict:
        """Get CPU load average"""
        try:
            with open('/proc/loadavg', 'r') as f:
                load = f.read().split()
            
            load_avg = float(load[0])  # 1-minute average
            # Get CPU count
            result = subprocess.run(
                ['nproc'],
                capture_output=True,
                text=True,
                timeout=5
            )
            cpu_count = int(result.stdout.strip())
            
            util_percent = (load_avg / cpu_count * 100) if cpu_count > 0 else 0
            safe = util_percent < 80
            
            return {
                'load_average': load_avg,
                'cpu_count': cpu_count,
                'utilization_percent': util_percent,
                'safe': safe
            }
        except Exception as e:
            logger.warning(f"Could not get CPU load: {e}")
            return {'load_average': 0, 'cpu_count': 0, 'utilization_percent': 0, 'safe': True}
    
    def _get_connection_count(self) -> int:
        """Get total established connections"""
        try:
            result = subprocess.run(
                ['ss', '-s'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            # Parse TCP established connections
            for line in result.stdout.split('\n'):
                if 'estab' in line:
                    parts = line.split()
                    for i, part in enumerate(parts):
                        if part == 'estab':
                            return int(parts[i+1])
            return 0
        except Exception as e:
            logger.warning(f"Could not get connection count: {e}")
            return 0
    
    def _get_packet_drops(self) -> int:
        """Get total dropped packets"""
        try:
            result = subprocess.run(
                ['iptables', '-L', '-n', '-v'],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            total_dropped = 0
            for line in result.stdout.split('\n'):
                if 'DROP' in line:
                    parts = line.split()
                    if parts:
                        try:
                            total_dropped += int(parts[0])
                        except ValueError:
                            pass
            return total_dropped
        except Exception as e:
            logger.warning(f"Could not get packet drops: {e}")
            return 0
    
    def _get_packet_rate(self) -> Dict:
        """Get packet processing rate"""
        try:
            result = subprocess.run(
                ['cat', '/proc/net/dev'],
                capture_output=True,
                text=True,
                timeout=5
            )
            
            total_packets = 0
            for line in result.stdout.split('\n')[2:]:  # Skip header
                try:
                    parts = line.split()
                    if len(parts) >= 10:
                        # Sum all interface packets
                        total_packets += int(parts[1]) + int(parts[9])
                except (IndexError, ValueError):
                    pass
            
            return {'total_packets': total_packets}
        except Exception as e:
            logger.warning(f"Could not get packet rate: {e}")
            return {'total_packets': 0}

# ============================================================================
# Automatic Rollback System
# ============================================================================

class AutomaticRollback:
    """
    Automatically detects failed deployments and rolls back to safe state
    """
    
    def __init__(self, health_checker: HealthChecker):
        """
        Initialize automatic rollback system
        
        Args:
            health_checker: HealthChecker instance for monitoring
        """
        self.health_checker = health_checker
        self.monitoring_active = False
        self.monitor_thread = None
        self.rollback_triggered = False
        self.current_backup = None
    
    def start_monitoring(self, duration_seconds: int = AUTO_ROLLBACK_TIMEOUT):
        """
        Start post-deployment monitoring
        
        Args:
            duration_seconds: How long to monitor before committing
        """
        logger.info(f"Starting {duration_seconds}s deployment monitoring...")
        
        self.monitoring_active = True
        self.rollback_triggered = False
        
        self.monitor_thread = threading.Thread(
            target=self._monitor_loop,
            args=(duration_seconds,),
            daemon=False
        )
        self.monitor_thread.start()
    
    def stop_monitoring(self, force: bool = False) -> bool:
        """
        Stop monitoring (commit changes)
        
        Args:
            force: Force stop without waiting
            
        Returns:
            True if successfully stopped without rollback
        """
        self.monitoring_active = False
        
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=10)
        
        if self.rollback_triggered:
            logger.error("Deployment rolled back during monitoring period")
            return False
        
        logger.info("Monitoring completed successfully - changes committed")
        return True
    
    def _monitor_loop(self, duration_seconds: int):
        """Monitor loop that runs in background thread"""
        start_time = time.time()
        
        while self.monitoring_active and time.time() - start_time < duration_seconds:
            is_healthy, metrics = self.health_checker.perform_health_check()
            
            # Check if we should trigger rollback
            if self.health_checker.checks_failed >= HEALTH_CHECK_FAILURE_THRESHOLD:
                logger.error(f"Health check failed {HEALTH_CHECK_FAILURE_THRESHOLD} times - triggering rollback")
                self._trigger_rollback(RollbackReason.HEALTH_CHECK_FAILURE)
                break
            
            # Critical: Check if SSH is down
            if not metrics.get('ssh_connectivity', False):
                logger.error("Critical: SSH connectivity lost - triggering immediate rollback")
                self._trigger_rollback(RollbackReason.SSH_UNREACHABLE)
                break
            
            time.sleep(HEALTH_CHECK_INTERVAL)
        
        self.monitoring_active = False
    
    def _trigger_rollback(self, reason: RollbackReason):
        """Trigger automatic rollback to previous state"""
        logger.error(f"AUTOMATIC ROLLBACK TRIGGERED: {reason.value}")
        self.rollback_triggered = True
        
        if self.current_backup:
            self._perform_rollback(self.current_backup, reason)
        else:
            logger.error("No backup available for rollback!")
    
    def _perform_rollback(self, backup_file: str, reason: RollbackReason):
        """
        Perform actual rollback operation
        
        Args:
            backup_file: Path to backup file to restore
            reason: Reason for rollback
        """
        try:
            logger.warning(f"Restoring from backup: {backup_file}")
            
            if backup_file.endswith('.nftables'):
                # Restore nftables
                with open(backup_file, 'r') as f:
                    rules = f.read()
                
                result = subprocess.run(
                    ['nft', '-f', '-'],
                    input=rules,
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                
                if result.returncode != 0:
                    raise Exception(f"nftables restore failed: {result.stderr}")
            else:
                # Restore iptables
                with open(backup_file, 'r') as f:
                    result = subprocess.run(
                        ['iptables-restore'],
                        stdin=f,
                        capture_output=True,
                        timeout=30
                    )
                
                if result.returncode != 0:
                    raise Exception(f"iptables restore failed")
            
            logger.info(f"Rollback completed successfully")
            
            # Log rollback event
            self._log_rollback_event(backup_file, reason)
            
        except Exception as e:
            logger.error(f"Rollback failed: {e}")
            # Send alert to administrators
            self._send_alert(f"Rollback failed: {e}", severity="CRITICAL")
    
    def _log_rollback_event(self, backup_file: str, reason: RollbackReason):
        """Log rollback event for audit purposes"""
        event = {
            'timestamp': datetime.now().isoformat(),
            'action': 'ROLLBACK',
            'reason': reason.value,
            'backup_file': backup_file,
            'user': os.getenv('USER', 'system')
        }
        
        try:
            log_file = f"{BACKUP_DIR}/rollback_events.json"
            events = []
            
            if os.path.exists(log_file):
                with open(log_file, 'r') as f:
                    events = json.load(f)
            
            events.append(event)
            
            with open(log_file, 'w') as f:
                json.dump(events, f, indent=2)
            
            logger.info(f"Rollback event logged")
        except Exception as e:
            logger.error(f"Could not log rollback event: {e}")
    
    def _send_alert(self, message: str, severity: str = "WARNING"):
        """Send alert to administrators"""
        logger.warning(f"[{severity}] {message}")
        # In production, this would send email, SMS, or Slack notifications

# ============================================================================
# Safe Deployment Manager
# ============================================================================

class SafeDeploymentManager:
    """
    Manages safe deployment of firewall rules with backup and rollback
    """
    
    def __init__(self):
        """Initialize deployment manager"""
        self.health_checker = HealthChecker(critical_ports=[22, 80, 443])
        self.rollback_system = AutomaticRollback(self.health_checker)
        self.deployment_state = DeploymentState.PENDING
        self.current_backup = None
        
        os.makedirs(BACKUP_DIR, exist_ok=True)
    
    def deploy_rules(self, rules_content: str, rules_type: str = 'iptables') -> bool:
        """
        Safely deploy firewall rules
        
        Args:
            rules_content: Firewall rules as string
            rules_type: 'iptables' or 'nftables'
            
        Returns:
            True if deployment successful and committed
        """
        logger.info(f"Starting safe deployment ({rules_type})...")
        
        try:
            # Step 1: Establish baseline
            logger.info("Step 1/5: Establishing baseline metrics")
            self.deployment_state = DeploymentState.PENDING
            baseline = self.health_checker.establish_baseline()
            
            # Step 2: Backup current state
            logger.info("Step 2/5: Backing up current firewall state")
            self.deployment_state = DeploymentState.BACKING_UP
            self.current_backup = self._create_backup(rules_type)
            self.rollback_system.current_backup = self.current_backup
            
            # Step 3: Deploy new rules
            logger.info("Step 3/5: Deploying new firewall rules")
            self.deployment_state = DeploymentState.DEPLOYING
            self._apply_rules(rules_content, rules_type)
            
            # Step 4: Start monitoring
            logger.info("Step 4/5: Starting health monitoring")
            self.deployment_state = DeploymentState.VALIDATING
            self.rollback_system.start_monitoring(duration_seconds=AUTO_ROLLBACK_TIMEOUT)
            
            # Wait for monitoring to complete
            self.rollback_system.monitor_thread.join()
            
            if self.rollback_system.rollback_triggered:
                self.deployment_state = DeploymentState.ROLLED_BACK
                logger.error("Deployment rolled back due to health check failures")
                return False
            
            # Step 5: Commit deployment
            logger.info("Step 5/5: Committing deployment")
            self.deployment_state = DeploymentState.COMMITTED
            self._save_deployment_state()
            
            logger.info("✓ Safe deployment completed successfully")
            return True
            
        except Exception as e:
            logger.error(f"Deployment failed: {e}")
            self.deployment_state = DeploymentState.FAILED
            
            # Attempt emergency rollback
            if self.current_backup:
                logger.warning("Attempting emergency rollback...")
                self.rollback_system._trigger_rollback(RollbackReason.MANUAL_TRIGGER)
            
            return False
    
    def _create_backup(self, rules_type: str) -> str:
        """Create backup of current firewall state"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        try:
            if rules_type == 'nftables':
                backup_file = f"{BACKUP_DIR}/nftables_{timestamp}.backup"
                result = subprocess.run(
                    ['nft', 'list', 'ruleset'],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                content = result.stdout
            else:
                backup_file = f"{BACKUP_DIR}/iptables_{timestamp}.backup"
                result = subprocess.run(
                    ['iptables-save'],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                content = result.stdout
            
            with open(backup_file, 'w') as f:
                f.write(content)
            
            logger.info(f"Backup created: {backup_file}")
            return backup_file
        
        except Exception as e:
            logger.error(f"Backup creation failed: {e}")
            raise
    
    def _apply_rules(self, rules_content: str, rules_type: str):
        """Apply firewall rules"""
        try:
            if rules_type == 'nftables':
                result = subprocess.run(
                    ['nft', '-f', '-'],
                    input=rules_content,
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                if result.returncode != 0:
                    raise Exception(f"nftables apply failed: {result.stderr}")
            else:
                result = subprocess.run(
                    ['iptables-restore'],
                    input=rules_content,
                    capture_output=True,
                    timeout=30
                )
                if result.returncode != 0:
                    raise Exception("iptables apply failed")
            
            logger.info("Firewall rules applied successfully")
        
        except Exception as e:
            logger.error(f"Rule application failed: {e}")
            raise
    
    def _save_deployment_state(self):
        """Save deployment state for audit"""
        state = {
            'timestamp': datetime.now().isoformat(),
            'state': self.deployment_state.value,
            'backup_file': self.current_backup,
            'user': os.getenv('USER', 'system')
        }
        
        try:
            with open(STATE_FILE, 'w') as f:
                json.dump(state, f, indent=2)
            logger.info("Deployment state saved")
        except Exception as e:
            logger.warning(f"Could not save deployment state: {e}")

# ============================================================================
# Circuit Breaker
# ============================================================================

class CircuitBreaker:
    """
    Prevents repeated attempts to apply broken rules
    """
    
    def __init__(self, failure_threshold: int = 3, reset_timeout: int = 300):
        """
        Initialize circuit breaker
        
        Args:
            failure_threshold: Number of failures before opening
            reset_timeout: Seconds before attempting again
        """
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self.failure_count = 0
        self.last_failure_time = None
        self.is_open = False
    
    def record_failure(self):
        """Record a failure"""
        self.failure_count += 1
        self.last_failure_time = time.time()
        
        if self.failure_count >= self.failure_threshold:
            self.is_open = True
            logger.error(f"Circuit breaker OPEN after {self.failure_count} failures")
    
    def record_success(self):
        """Record a success"""
        self.failure_count = 0
        self.is_open = False
        logger.info("Circuit breaker reset")
    
    def can_attempt(self) -> bool:
        """Check if we should attempt deployment"""
        if not self.is_open:
            return True
        
        # Check if reset timeout has elapsed
        if self.last_failure_time:
            elapsed = time.time() - self.last_failure_time
            if elapsed > self.reset_timeout:
                logger.info("Circuit breaker reset timeout elapsed - attempting again")
                self.is_open = False
                self.failure_count = 0
                return True
        
        return False

# ============================================================================
# Example Usage
# ============================================================================

if __name__ == '__main__':
    # Example: Safe deployment of rules
    
    # Create manager
    manager = SafeDeploymentManager()
    
    # Example rules
    example_rules = """
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]

# Allow loopback
-A INPUT -i lo -j ACCEPT
-A OUTPUT -o lo -j ACCEPT

# Allow established connections
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
-A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT

# Allow SSH (critical)
-A INPUT -p tcp --dport 22 -j ACCEPT

# Allow HTTP/HTTPS
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT

COMMIT
"""
    
    # Deploy safely
    success = manager.deploy_rules(example_rules, rules_type='iptables')
    
    if success:
        print("✓ Deployment successful and committed")
    else:
        print("✗ Deployment rolled back")

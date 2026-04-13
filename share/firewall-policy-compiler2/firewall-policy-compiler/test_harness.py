import subprocess
import json
import os
import shutil
import ipaddress
import re
from typing import List

class TestHarness:
    def __init__(self, target_ip='127.0.0.1', network_config=None):
        self.target_ip = target_ip
        self.network_config = network_config or {}
        self.ns_name = 'fwscan'
        self.host_veth = 'fwscan-veth0'
        self.ns_veth = 'fwscan-veth1'
        self.host_probe_ip = '198.18.0.1'
        self.ns_probe_ip = '198.18.0.2'
        self._ns_ready = False

    def _run_cmd(self, cmd: List[str], timeout: int = 10):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

    def _has_cmd(self, cmd_name: str) -> bool:
        return shutil.which(cmd_name) is not None

    def _is_root(self) -> bool:
        return hasattr(os, 'geteuid') and os.geteuid() == 0

    def _cleanup_namespace(self):
        # Best-effort cleanup to avoid stale namespaces/interfaces.
        subprocess.run(['ip', 'netns', 'del', self.ns_name], capture_output=True, text=True)
        subprocess.run(['ip', 'link', 'del', self.host_veth], capture_output=True, text=True)
        self._ns_ready = False

    def _setup_namespace_probe(self):
        """
        Create a temporary scanner namespace so scans hit INPUT from an external path,
        not loopback acceptance rules.
        """
        if self._ns_ready:
            return True

        if not (self._is_root() and self._has_cmd('ip')):
            return False

        self._cleanup_namespace()

        cmds = [
            ['ip', 'netns', 'add', self.ns_name],
            ['ip', 'link', 'add', self.host_veth, 'type', 'veth', 'peer', 'name', self.ns_veth],
            ['ip', 'link', 'set', self.ns_veth, 'netns', self.ns_name],
            ['ip', 'addr', 'add', f'{self.host_probe_ip}/30', 'dev', self.host_veth],
            ['ip', 'link', 'set', self.host_veth, 'up'],
            ['ip', 'netns', 'exec', self.ns_name, 'ip', 'link', 'set', 'lo', 'up'],
            ['ip', 'netns', 'exec', self.ns_name, 'ip', 'addr', 'add', f'{self.ns_probe_ip}/30', 'dev', self.ns_veth],
            ['ip', 'netns', 'exec', self.ns_name, 'ip', 'link', 'set', self.ns_veth, 'up'],
        ]

        for cmd in cmds:
            result = self._run_cmd(cmd)
            if result.returncode != 0:
                self._cleanup_namespace()
                return False

        self._ns_ready = True
        return True

    def _effective_target(self):
        # Use namespace probe target if available, otherwise keep existing behavior.
        if self._setup_namespace_probe():
            return self.host_probe_ip
        return self.target_ip

    def _rule_presence_check(self):
        """Check if explicit DROP rules exist for common blocked service ports."""
        if not self._has_cmd('iptables'):
            return "Rule check skipped: iptables command not available."

        result = self._run_cmd(['iptables', '-S', 'INPUT'])
        if result.returncode != 0:
            return "Rule check skipped: cannot read INPUT chain (run tests as root for full verification)."

        lines = result.stdout.splitlines()
        blocked = []
        for port in [21, 23, 25, 3389]:
            needle = f"--dport {port}"
            has_drop = any(needle in line and ' -j DROP' in line for line in lines)
            if has_drop:
                blocked.append(str(port))

        if blocked:
            return f"Detected DROP rules in INPUT for ports: {', '.join(blocked)}"
        return "No explicit INPUT DROP rule detected for common blocked ports."

    def _nat_rule_presence_check(self):
        """Validate NAT table has expected MASQUERADE and DNAT entries."""
        if not self._has_cmd('iptables'):
            return "NAT check skipped: iptables command not available."

        result = self._run_cmd(['iptables', '-t', 'nat', '-S'])
        if result.returncode != 0:
            return "NAT check skipped: cannot read nat table (run tests as root for full verification)."

        lines = result.stdout.splitlines()
        if not lines:
            return "NAT table is empty."

        expected = []
        matched = []

        interfaces = self.network_config.get('interfaces', {}) if isinstance(self.network_config, dict) else {}
        external_if = interfaces.get('external', self.network_config.get('external_interface', 'eth0')) if isinstance(self.network_config, dict) else 'eth0'

        normalized_nets = []
        seen_nets = set()
        for raw_net in (self.network_config.get('internal_networks', []) if isinstance(self.network_config, dict) else []):
            try:
                net_obj = ipaddress.ip_network(str(raw_net), strict=False)
                net = str(net_obj)
            except Exception:
                # Keep original value if parsing fails so user still sees what is wrong.
                net = str(raw_net)

            if net in seen_nets:
                continue
            seen_nets.add(net)
            normalized_nets.append(net)

        for net in normalized_nets:
            expected.append(f"MASQUERADE {net} -> {external_if}")
            needle = f"-A POSTROUTING -s {net} -o {external_if} -j MASQUERADE"
            if any(needle in line for line in lines):
                matched.append(f"MASQUERADE {net} -> {external_if}")

        for rule in (self.network_config.get('dmz_publishing', []) if isinstance(self.network_config, dict) else []):
            if not isinstance(rule, dict):
                continue
            proto = rule.get('protocol', 'tcp')
            public_port = rule.get('public_port')
            internal_ip = rule.get('internal_ip')
            internal_port = rule.get('internal_port')
            if public_port is None or not internal_ip or internal_port is None:
                continue

            expect_label = f"DNAT {proto}/{public_port} -> {internal_ip}:{internal_port} on {external_if}"
            expected.append(expect_label)
            dnat_pattern = re.compile(
                rf"^-A PREROUTING .*?-i {re.escape(str(external_if))} .*?-p {re.escape(str(proto))} "
                rf"(?:-m {re.escape(str(proto))} )?--dport {re.escape(str(public_port))} "
                rf"-j DNAT --to-destination {re.escape(str(internal_ip))}:{re.escape(str(internal_port))}$"
            )
            if any(dnat_pattern.search(line) for line in lines):
                matched.append(expect_label)

        if not expected:
            nat_rules = [line for line in lines if line.startswith('-A PREROUTING') or line.startswith('-A POSTROUTING')]
            if nat_rules:
                return f"NAT entries detected ({len(nat_rules)} rules), but no expected NAT config was provided to tester."
            return "NAT table loaded, but no PREROUTING/POSTROUTING entries detected."

        missing = [item for item in expected if item not in matched]
        status = [f"NAT expected: {len(expected)} | matched in kernel: {len(matched)}"]
        if missing:
            status.append("Missing NAT entries: " + "; ".join(missing))
        else:
            status.append("All expected NAT entries are present in iptables nat table.")

        return "\n".join(status)

    def _forwarding_status_check(self):
        """Check Linux IP forwarding state required for routed/NAT traffic."""
        try:
            with open('/proc/sys/net/ipv4/ip_forward', 'r', encoding='utf-8') as f:
                val = f.read().strip()
            if val == '1':
                return "IPv4 forwarding: ENABLED"
            return "IPv4 forwarding: DISABLED (set net.ipv4.ip_forward=1 for NAT routing)."
        except Exception as e:
            return f"IPv4 forwarding check failed: {e}"

    def run_nmap_scan(self):
        """
        Runs an nmap scan to see which ports are open.
        """
        target = self._effective_target()
        print(f"Running nmap scan on {target}...")
        try:
            # -F for fast scan (top 100 ports)
            if self._ns_ready:
                result = subprocess.run(['ip', 'netns', 'exec', self.ns_name, 'nmap', '-F', target], capture_output=True, text=True)
            else:
                result = subprocess.run(['nmap', '-F', target], capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            return f"Error running nmap: {str(e)}"

    def test_service(self, port, service_name):
        """
        Tests if a specific service is reachable using netcat.
        """
        target = self._effective_target()
        print(f"Testing {service_name} on port {port}...")
        try:
            # -z for scan mode, -w 1 for 1 second timeout
            if self._ns_ready:
                result = subprocess.run(['ip', 'netns', 'exec', self.ns_name, 'nc', '-zv', '-w', '1', target, str(port)], capture_output=True, text=True)
            else:
                result = subprocess.run(['nc', '-zv', '-w', '1', target, str(port)], capture_output=True, text=True)
            if result.returncode == 0:
                return f"SUCCESS: {service_name} (port {port}) is REACHABLE."
            else:
                return f"FAILURE: {service_name} (port {port}) is BLOCKED."
        except Exception as e:
            return f"Error testing {service_name}: {str(e)}"

    def run_full_test_suite(self):
        results = []
        if not self._is_root():
            results.append("WARNING: Tests are running without root privileges.")
            results.append("Loopback can bypass INPUT DROP rules due to -i lo ACCEPT.")
            results.append("Run as root for external-namespace validation with real firewall enforcement.\n")

        results.append("--- FIREWALL RULE CHECK ---")
        results.append(self._rule_presence_check())

        results.append("\n--- NAT/ROUTING CHECK ---")
        results.append(self._nat_rule_presence_check())
        results.append(self._forwarding_status_check())

        results.append("--- NMAP SCAN RESULTS ---")
        results.append(self.run_nmap_scan())
        
        results.append("\n--- SERVICE REACHABILITY TESTS ---")
        services = {
            80: 'HTTP',
            443: 'HTTPS',
            22: 'SSH',
            53: 'DNS',
            21: 'FTP'
        }
        for port, name in services.items():
            results.append(self.test_service(port, name))

        if self._ns_ready:
            results.append("\nNamespace probe mode: ENABLED (external path validation)")
        else:
            results.append("\nNamespace probe mode: DISABLED (fallback/local path)")

        self._cleanup_namespace()
            
        return "\n".join(results)

if __name__ == "__main__":
    harness = TestHarness()
    print(harness.run_full_test_suite())

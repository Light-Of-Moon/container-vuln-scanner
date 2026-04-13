import subprocess
import os

class FirewallManager:
    def __init__(self, backup_file='/tmp/iptables_backup.txt'):
        self.backup_file = backup_file

    def backup(self):
        """
        Backs up current iptables rules.
        """
        print("Backing up current iptables rules...")
        try:
            with open(self.backup_file, 'w') as f:
                subprocess.run(['sudo', 'iptables-save'], stdout=f)
            return True
        except Exception as e:
            print(f"Backup failed: {str(e)}")
            return False

    def rollback(self):
        """
        Restores iptables rules from backup.
        """
        print("Rolling back iptables rules...")
        if not os.path.exists(self.backup_file):
            print("No backup file found.")
            return False
        try:
            with open(self.backup_file, 'r') as f:
                subprocess.run(['sudo', 'iptables-restore'], stdin=f)
            return True
        except Exception as e:
            print(f"Rollback failed: {str(e)}")
            return False

    def apply_rules(self, rules_str):
        """
        Applies new iptables rules.
        """
        print("Applying new iptables rules...")
        temp_file = '/tmp/new_rules.txt'
        with open(temp_file, 'w') as f:
            f.write(rules_str)
        
        try:
            with open(temp_file, 'r') as f:
                subprocess.run(['sudo', 'iptables-restore'], stdin=f)
            return True
        except Exception as e:
            print(f"Failed to apply rules: {str(e)}")
            return False

    def log_blocked_packets(self):
        """
        Adds a logging rule for blocked packets.
        """
        print("Adding logging for blocked packets...")
        subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-j', 'LOG', '--log-prefix', 'IPTABLES_BLOCKED: '])
        subprocess.run(['sudo', 'iptables', '-A', 'FORWARD', '-j', 'LOG', '--log-prefix', 'IPTABLES_BLOCKED: '])

if __name__ == "__main__":
    manager = FirewallManager()
    if manager.backup():
        print("Backup successful.")
    # Example of applying a simple rule
    rules = "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
    if manager.apply_rules(rules):
        print("Rules applied.")
    if manager.rollback():
        print("Rollback successful.")

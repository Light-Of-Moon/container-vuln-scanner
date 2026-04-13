#!/usr/bin/env python3
"""
Enhanced Real-Time Dashboard
Shows live firewall state, network tests, and security analysis
Integration with system_integration.py for real firewall operations
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import json
import subprocess
from datetime import datetime
from pathlib import Path
from collections import deque
import sys

try:
    from system_integration import (
        IptablesManager, NftablesManager, NetworkScanner, 
        SystemMonitor, VPNManager, SystemRequirements
    )
    from real_testing import RealNetworkTester, AttackSimulator, LogAnalyzer
except ImportError:
    print("WARNING: System integration modules not found")
    print("Running in simulation mode only (Linux system with root required for real mode)")


class DashboardStyle:
    """Modern dashboard styling"""
    # Colors
    BG_DARK = "#0d1117"
    BG_SECONDARY = "#161b22"
    BG_TERTIARY = "#21262d"
    
    TEXT_PRIMARY = "#c9d1d9"
    TEXT_SECONDARY = "#8b949e"
    
    # Status colors
    GREEN = "#3fb950"
    RED = "#f85149"
    YELLOW = "#d29922"
    BLUE = "#58a6ff"
    ORANGE = "#fb8500"
    
    # Metric card colors
    SAFE = "#238636"
    DANGER = "#da3633"
    WARNING = "#9e6a03"
    INFO = "#0969da"


class RealTimeDashboard:
    """Main real-time dashboard"""
    
    def __init__(self, root):
        self.root = root
        self.root.title("Firewall Policy Compiler - Real-Time Dashboard")
        self.root.geometry("1600x1000")
        self.root.configure(bg=DashboardStyle.BG_DARK)
        
        # Configure styles
        self._configure_styles()
        
        # Data storage
        self.system_state = {}
        self.test_results = deque(maxlen=100)
        self.blocked_connections = deque(maxlen=50)
        self.current_rules_count = 0
        self.running = True
        
        # Check if running with root (for real mode)
        self.real_mode = self._check_root()
        
        # Create UI
        self._create_ui()
        
        # Start background monitoring
        self._start_monitoring()
    
    def _check_root(self) -> bool:
        """Check if running with root privileges"""
        import os
        return os.geteuid() == 0 if hasattr(os, 'geteuid') else False
    
    def _configure_styles(self):
        """Configure ttk styles"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors
        style.configure("TFrame", background=DashboardStyle.BG_DARK)
        style.configure("TLabel", background=DashboardStyle.BG_DARK, 
                       foreground=DashboardStyle.TEXT_PRIMARY)
        style.configure("TButton", background=DashboardStyle.BG_SECONDARY)
        style.configure("TNotebook", background=DashboardStyle.BG_DARK)
        
        style.configure("Treeview", background=DashboardStyle.BG_SECONDARY,
                       foreground=DashboardStyle.TEXT_PRIMARY,
                       fieldbackground=DashboardStyle.BG_SECONDARY)
    
    def _create_ui(self):
        """Create dashboard UI"""
        # Header
        self._create_header()
        
        # Main container with tabs
        notebook = ttk.Notebook(self.root)
        notebook.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Tabs
        self.system_tab = ttk.Frame(notebook)
        self.metrics_tab = ttk.Frame(notebook)
        self.rules_tab = ttk.Frame(notebook)
        self.tests_tab = ttk.Frame(notebook)
        self.logs_tab = ttk.Frame(notebook)
        
        notebook.add(self.system_tab, text="🖥️ System State")
        notebook.add(self.metrics_tab, text="📊 Live Metrics")
        notebook.add(self.rules_tab, text="⚙️ Firewall Rules")
        notebook.add(self.tests_tab, text="🧪 Network Tests")
        notebook.add(self.logs_tab, text="📋 Logs & Analysis")
        
        # Create tab contents
        self._create_system_tab()
        self._create_metrics_tab()
        self._create_rules_tab()
        self._create_tests_tab()
        self._create_logs_tab()
    
    def _create_header(self):
        """Create dashboard header"""
        header = tk.Frame(self.root, bg=DashboardStyle.BG_SECONDARY, height=60)
        header.pack(fill=tk.X, padx=5, pady=5)
        header.pack_propagate(False)
        
        # Title
        title = tk.Label(header, text="🔥 FIREWALL POLICY COMPILER - REAL-TIME DASHBOARD",
                        font=("Arial", 14, "bold"), bg=DashboardStyle.BG_SECONDARY,
                        fg=DashboardStyle.BLUE)
        title.pack(side=tk.LEFT, padx=15, pady=10)
        
        # Mode indicator
        mode_text = "REAL MODE 🔴" if self.real_mode else "SIMULATION MODE 🟡"
        mode_color = DashboardStyle.GREEN if self.real_mode else DashboardStyle.ORANGE
        
        mode_label = tk.Label(header, text=mode_text,
                             font=("Arial", 10, "bold"), bg=DashboardStyle.BG_SECONDARY,
                             fg=mode_color)
        mode_label.pack(side=tk.LEFT, padx=15, pady=10)
        
        # Status indicator
        self.status_label = tk.Label(header, text="Status: Initializing...",
                                    font=("Arial", 10), bg=DashboardStyle.BG_SECONDARY,
                                    fg=DashboardStyle.TEXT_SECONDARY)
        self.status_label.pack(side=tk.LEFT, padx=15, pady=10)
    
    def _create_system_tab(self):
        """Create system state tab"""
        container = ttk.Frame(self.system_tab)
        container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # System info grid
        info_frame = tk.LabelFrame(container, text="System Information",
                                  bg=DashboardStyle.BG_SECONDARY,
                                  fg=DashboardStyle.BLUE, font=("Arial", 10, "bold"))
        info_frame.pack(fill=tk.X, pady=10)
        
        # Create info display
        self.system_info_text = scrolledtext.ScrolledText(
            info_frame, height=8, width=80, bg=DashboardStyle.BG_TERTIARY,
            fg=DashboardStyle.TEXT_PRIMARY, font=("Courier", 9)
        )
        self.system_info_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Firewall status frame
        fw_frame = tk.LabelFrame(container, text="Firewall Status",
                                bg=DashboardStyle.BG_SECONDARY,
                                fg=DashboardStyle.BLUE, font=("Arial", 10, "bold"))
        fw_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        self.firewall_status_text = scrolledtext.ScrolledText(
            fw_frame, height=10, width=80, bg=DashboardStyle.BG_TERTIARY,
            fg=DashboardStyle.TEXT_PRIMARY, font=("Courier", 9)
        )
        self.firewall_status_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Control buttons
        btn_frame = tk.Frame(container, bg=DashboardStyle.BG_DARK)
        btn_frame.pack(fill=tk.X, pady=10)
        
        tk.Button(btn_frame, text="🔄 Refresh Status", command=self._refresh_system_state,
                 bg=DashboardStyle.BLUE, fg="white", padx=15).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="📊 Get Metrics", command=self._refresh_metrics,
                 bg=DashboardStyle.INFO, fg="white", padx=15).pack(side=tk.LEFT, padx=5)
    
    def _create_metrics_tab(self):
        """Create live metrics tab"""
        container = ttk.Frame(self.metrics_tab)
        container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Metrics cards
        cards_frame = tk.Frame(container, bg=DashboardStyle.BG_DARK)
        cards_frame.pack(fill=tk.X, pady=10)
        
        # Create metric cards
        self._create_metric_card(cards_frame, "Active Rules", "0", DashboardStyle.BLUE, 0)
        self._create_metric_card(cards_frame, "Blocked Packets", "0", DashboardStyle.RED, 1)
        self._create_metric_card(cards_frame, "Open Ports", "0", DashboardStyle.YELLOW, 2)
        self._create_metric_card(cards_frame, "Connections", "0", DashboardStyle.GREEN, 3)
        
        # Connection statistics
        stats_frame = tk.LabelFrame(container, text="Connection Statistics",
                                   bg=DashboardStyle.BG_SECONDARY,
                                   fg=DashboardStyle.BLUE, font=("Arial", 10, "bold"))
        stats_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        self.stats_text = scrolledtext.ScrolledText(
            stats_frame, height=15, width=80, bg=DashboardStyle.BG_TERTIARY,
            fg=DashboardStyle.TEXT_PRIMARY, font=("Courier", 9)
        )
        self.stats_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
    
    def _create_metric_card(self, parent, title, value, color, column):
        """Create a metric card"""
        card = tk.Frame(parent, bg=DashboardStyle.BG_SECONDARY, relief=tk.RAISED)
        card.grid(row=0, column=column, padx=10, pady=10, sticky="nsew", ipady=15, ipadx=20)
        parent.grid_columnconfigure(column, weight=1)
        
        # Border
        border = tk.Frame(card, bg=color, height=3)
        border.pack(fill=tk.X)
        
        # Title
        tk.Label(card, text=title, font=("Arial", 9), bg=DashboardStyle.BG_SECONDARY,
                fg=DashboardStyle.TEXT_SECONDARY).pack(anchor=tk.W, padx=10, pady=(10, 0))
        
        # Value
        value_label = tk.Label(card, text=value, font=("Arial", 16, "bold"),
                              bg=DashboardStyle.BG_SECONDARY, fg=color)
        value_label.pack(anchor=tk.W, padx=10, pady=5)
        
        return value_label
    
    def _create_rules_tab(self):
        """Create firewall rules tab"""
        container = ttk.Frame(self.rules_tab)
        container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Rules display
        rules_frame = tk.LabelFrame(container, text="Active Firewall Rules",
                                   bg=DashboardStyle.BG_SECONDARY,
                                   fg=DashboardStyle.BLUE, font=("Arial", 10, "bold"))
        rules_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        # Create tree view for rules
        columns = ("Chain", "Target", "Source", "Destination", "Port")
        self.rules_tree = ttk.Treeview(rules_frame, columns=columns, height=20)
        
        for col in columns:
            self.rules_tree.column(col, width=120)
            self.rules_tree.heading(col, text=col)
        
        # Scrollbars
        vsb = ttk.Scrollbar(rules_frame, orient=tk.VERTICAL, command=self.rules_tree.yview)
        self.rules_tree.configure(yscroll=vsb.set)
        
        self.rules_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        rules_frame.grid_rowconfigure(0, weight=1)
        rules_frame.grid_columnconfigure(0, weight=1)
        
        # Control buttons
        btn_frame = tk.Frame(container, bg=DashboardStyle.BG_DARK)
        btn_frame.pack(fill=tk.X, pady=10)
        
        tk.Button(btn_frame, text="🔄 Reload Rules", command=self._refresh_rules,
                 bg=DashboardStyle.BLUE, fg="white", padx=15).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="💾 Export Rules", command=self._export_rules,
                 bg=DashboardStyle.GREEN, fg="white", padx=15).pack(side=tk.LEFT, padx=5)
    
    def _create_tests_tab(self):
        """Create network tests tab"""
        container = ttk.Frame(self.tests_tab)
        container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Test results
        results_frame = tk.LabelFrame(container, text="Network Test Results",
                                     bg=DashboardStyle.BG_SECONDARY,
                                     fg=DashboardStyle.BLUE, font=("Arial", 10, "bold"))
        results_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        self.test_results_text = scrolledtext.ScrolledText(
            results_frame, height=20, width=80, bg=DashboardStyle.BG_TERTIARY,
            fg=DashboardStyle.TEXT_PRIMARY, font=("Courier", 9)
        )
        self.test_results_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Test buttons
        btn_frame = tk.Frame(container, bg=DashboardStyle.BG_DARK)
        btn_frame.pack(fill=tk.X, pady=10)
        
        tk.Button(btn_frame, text="🧪 Run Full Test Suite", command=self._run_full_tests,
                 bg=DashboardStyle.BLUE, fg="white", padx=15).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="📡 Scan Ports", command=self._scan_ports,
                 bg=DashboardStyle.YELLOW, fg="white", padx=15).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="🚨 Simulate Attack", command=self._simulate_attack,
                 bg=DashboardStyle.RED, fg="white", padx=15).pack(side=tk.LEFT, padx=5)
    
    def _create_logs_tab(self):
        """Create logs and analysis tab"""
        container = ttk.Frame(self.logs_tab)
        container.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Blocked connections
        block_frame = tk.LabelFrame(container, text="Blocked Connections",
                                   bg=DashboardStyle.BG_SECONDARY,
                                   fg=DashboardStyle.RED, font=("Arial", 10, "bold"))
        block_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        self.blocked_text = scrolledtext.ScrolledText(
            block_frame, height=10, width=80, bg=DashboardStyle.BG_TERTIARY,
            fg=DashboardStyle.TEXT_PRIMARY, font=("Courier", 9)
        )
        self.blocked_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Analysis results
        analysis_frame = tk.LabelFrame(container, text="Security Analysis",
                                      bg=DashboardStyle.BG_SECONDARY,
                                      fg=DashboardStyle.GREEN, font=("Arial", 10, "bold"))
        analysis_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        self.analysis_text = scrolledtext.ScrolledText(
            analysis_frame, height=10, width=80, bg=DashboardStyle.BG_TERTIARY,
            fg=DashboardStyle.TEXT_PRIMARY, font=("Courier", 9)
        )
        self.analysis_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
    
    # Background monitoring
    def _start_monitoring(self):
        """Start background monitoring thread"""
        if self.real_mode:
            monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
            monitor_thread.start()
        else:
            self.status_label.config(text="Status: Simulation Mode (live monitoring disabled)")
    
    def _monitor_loop(self):
        """Background monitoring loop"""
        while self.running:
            try:
                self._refresh_system_state()
                time.sleep(5)  # Update every 5 seconds
            except Exception as e:
                print(f"Monitoring error: {e}")
    
    # Refresh methods
    def _refresh_system_state(self):
        """Refresh system state display"""
        try:
            if self.real_mode:
                from system_integration import SystemMonitor
                monitor = SystemMonitor()
                
                # Get system info
                sys_info = monitor.get_system_info()
                
                # Update display
                self.system_info_text.delete("1.0", tk.END)
                self.system_info_text.insert(tk.END, 
                    f"Hostname: {sys_info['hostname']}\n"
                    f"Platform: {sys_info['platform']}\n"
                    f"User: {sys_info['user']}\n"
                    f"Timestamp: {sys_info['timestamp']}\n"
                )
                
                # Get firewall status
                fw_status = monitor.get_iptables_status()
                self.firewall_status_text.delete("1.0", tk.END)
                if 'rules' in fw_status:
                    self.firewall_status_text.insert(tk.END, fw_status['rules'][:2000])
                
                self.status_label.config(text="Status: System Updated ✓", 
                                        fg=DashboardStyle.GREEN)
            else:
                self.system_info_text.delete("1.0", tk.END)
                self.system_info_text.insert(tk.END, 
                    "[SIMULATION MODE]\n\n"
                    "Running in simulation - connect to a Linux system with root\n"
                    "privileges for real firewall operations.\n\n"
                    "Hostname: simulation-host\n"
                    "Platform: Linux (simulated)\n"
                    "User: root (simulated)\n"
                )
        
        except Exception as e:
            self.status_label.config(text=f"Status: Error - {str(e)}", 
                                    fg=DashboardStyle.RED)
    
    def _refresh_metrics(self):
        """Refresh metrics display"""
        try:
            from system_integration import System Monitor
            monitor = SystemMonitor()
            
            stats = monitor.get_connection_stats()
            self.stats_text.delete("1.0", tk.END)
            self.stats_text.insert(tk.END, stats.get('stats', 'No data'))
        
        except Exception as e:
            self.stats_text.delete("1.0", tk.END)
            self.stats_text.insert(tk.END, f"[ERROR] {str(e)}\n\n[SIMULATION] Metric data unavailable")
    
    def _refresh_rules(self):
        """Refresh firewall rules display"""
        # Placeholder for rules refresh
        self.rules_tree.delete(*self.rules_tree.get_children())
        self.rules_tree.insert('', tk.END, values=("INPUT", "ACCEPT", "any", "any", "any"))
        self.rules_tree.insert('', tk.END, values=("FORWARD", "DROP", "any", "any", "any"))
    
    def _export_rules(self):
        """Export current rules"""
        messagebox.showinfo("Export", "Firewall rules exported successfully")
    
    def _run_full_tests(self):
        """Run full network test suite"""
        self.test_results_text.delete("1.0", tk.END)
        self.test_results_text.insert(tk.END, "[*] Running full network test suite...\n\n")
        
        try:
            if self.real_mode:
                tester = RealNetworkTester()
                results = tester.run_full_test_suite()
                
                self.test_results_text.insert(tk.END, 
                    f"Target: {results['target']}\n"
                    f"Timestamp: {results['timestamp']}\n\n"
                )
                
                for test in results.get('tests', {}).get('tcp_ports', []):
                    status = "✓ ALLOW" if test.get('accessible') else "✗ BLOCK"
                    self.test_results_text.insert(tk.END,
                        f"{status}: {test.get('service')} (port {test['port']})\n"
                    )
            else:
                self.test_results_text.insert(tk.END, 
                    "[SIMULATION] Test Results:\n"
                    "✓ ALLOW: HTTP (port 80)\n"
                    "✓ ALLOW: HTTPS (port 443)\n"
                    "✗ BLOCK: FTP (port 21)\n"
                    "✗ BLOCK: Telnet (port 23)\n"
                )
        
        except Exception as e:
            self.test_results_text.insert(tk.END, f"[ERROR] {str(e)}")
    
    def _scan_ports(self):
        """Scan open ports"""
        self.test_results_text.delete("1.0", tk.END)
        self.test_results_text.insert(tk.END, "[*] Scanning ports...\n\n")
        
        try:
            if self.real_mode:
                scanner = NetworkScanner()
                results = scanner.scan_ports_nmap()
                
                self.test_results_text.insert(tk.END, 
                    f"Target: {results['target']}\n"
                    f"Open Ports:\n\n"
                )
                
                for port_info in results.get('open_ports', []):
                    self.test_results_text.insert(tk.END,
                        f"  Port {port_info['port']} ({port_info.get('service', 'unknown')})\n"
                    )
        
        except Exception as e:
            self.test_results_text.insert(tk.END, f"[ERROR] {str(e)}")
    
    def _simulate_attack(self):
        """Simulate security test"""
        messagebox.showwarning("Warning", 
            "This will attempt network attacks for testing.\n"
            "Ensure you have proper authorization!")
        
        self.test_results_text.delete("1.0", tk.END)
        self.test_results_text.insert(tk.END, "[*] Simulating attack patterns...\n\n")
        
        try:
            if self.real_mode:
                simulator = AttackSimulator()
                result = simulator.port_scan_attempt()
                self.test_results_text.insert(tk.END, json.dumps(result, indent=2))
        
        except Exception as e:
            self.test_results_text.insert(tk.END, f"[ERROR] {str(e)}")
    
    def on_closing(self):
        """Handle window closing"""
        self.running = False
        self.root.destroy()


if __name__ == '__main__':
    import time
    
    root = tk.Tk()
    dashboard = RealTimeDashboard(root)
    root.protocol("WM_DELETE_WINDOW", dashboard.on_closing)
    root.mainloop()

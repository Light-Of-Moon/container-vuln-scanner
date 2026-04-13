import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext, simpledialog
import os
from datetime import datetime
import subprocess
import json
import ipaddress
from parser import PolicyParser
from compiler import FirewallCompiler
from network_config import NetworkConfigGenerator
from auditor import RuleAuditor
from test_harness import TestHarness
from rollback import FirewallManager
import yaml
import threading

try:
    from system_integration import IptablesManager
except Exception:
    IptablesManager = None


class ModernStyle:
    """Modern color scheme inspired by Fortigate and professional networking tools"""
    # Dark professional theme
    BG_PRIMARY = "#1e1e1e"      # Dark background
    BG_SECONDARY = "#2d2d2d"    # Lighter dark
    BG_TERTIARY = "#3d3d3d"     # Even lighter
    
    FG_PRIMARY = "#ffffff"      # White text
    FG_SECONDARY = "#b0b0b0"    # Gray text
    
    # Accent colors
    ACCENT_BLUE = "#0078d4"     # Microsoft blue
    ACCENT_GREEN = "#107c10"    # Success green
    ACCENT_RED = "#d13438"      # Error red
    ACCENT_ORANGE = "#ff8c00"   # Warning orange
    ACCENT_CYAN = "#00bcd4"     # Cyan accent
    
    # Borders
    BORDER_COLOR = "#404040"
    
    @staticmethod
    def configure_ttk_style():
        """Configure ttk theme"""
        style = ttk.Style()
        style.theme_use('clam')
        
        style.configure("TFrame", background=ModernStyle.BG_PRIMARY)
        style.configure("TLabel", background=ModernStyle.BG_PRIMARY, foreground=ModernStyle.FG_PRIMARY)
        style.configure("TButton", background=ModernStyle.BG_SECONDARY, foreground=ModernStyle.FG_PRIMARY)
        style.configure("TNotebook", background=ModernStyle.BG_PRIMARY)
        style.configure("TNotebook.Tab", padding=[20, 10])
        
        # Treeview
        style.configure("Treeview", background=ModernStyle.BG_SECONDARY, foreground=ModernStyle.FG_PRIMARY,
                       fieldbackground=ModernStyle.BG_SECONDARY, borderwidth=1)
        style.configure("Treeview.Heading", background=ModernStyle.BG_TERTIARY, foreground=ModernStyle.FG_PRIMARY)
        style.map("Treeview", background=[('selected', ModernStyle.ACCENT_BLUE)])


class FirewallPolicyGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Firewall Policy Compiler - Advanced Management")
        self.root.geometry("1400x900")
        
        # Configure style
        ModernStyle.configure_ttk_style()
        self.root.configure(bg=ModernStyle.BG_PRIMARY)
        
        # Initialize data
        self.current_policy_file = None
        self.parsed_rules = []
        self.audit_results = []
        self.compiled_iptables = ""
        self.compiled_nftables = ""
        self.test_results = ""
        self.default_policy_path = os.path.join(os.path.dirname(__file__), "basic_policy.yaml")
        
        # Build GUI
        self.create_menu()
        self.create_top_bar()
        self.create_main_layout()
        self.ensure_basic_policy_loaded()
        
    def create_menu(self):
        """Create menu bar"""
        menubar = tk.Menu(self.root, bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.FG_PRIMARY,
                         activebackground=ModernStyle.ACCENT_BLUE, activeforeground=ModernStyle.FG_PRIMARY)
        
        # File menu
        file_menu = tk.Menu(menubar, bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.FG_PRIMARY,
                           activebackground=ModernStyle.ACCENT_BLUE)
        file_menu.add_command(label="Open Policy File", command=self.open_policy_file)
        file_menu.add_command(label="New Policy", command=self.new_policy)
        file_menu.add_command(label="Save Policy", command=self.save_policy)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.root.quit)
        menubar.add_cascade(label="File", menu=file_menu)
        
        # Operations menu
        ops_menu = tk.Menu(menubar, bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.FG_PRIMARY,
                          activebackground=ModernStyle.ACCENT_BLUE)
        ops_menu.add_command(label="Parse Policy", command=self.parse_policy)
        ops_menu.add_command(label="Audit Rules", command=self.audit_policy)
        ops_menu.add_command(label="Compile to iptables", command=self.compile_iptables)
        ops_menu.add_command(label="Compile to nftables", command=self.compile_nftables)
        ops_menu.add_separator()
        ops_menu.add_command(label="Clean Firewall", command=self.clean_firewall_state)
        ops_menu.add_command(label="Apply on Device", command=self.apply_rules_to_device)
        ops_menu.add_command(label="Safe Apply + Verify", command=self.safe_apply_and_test)
        ops_menu.add_command(label="Run Test Suite", command=self.run_tests)
        ops_menu.add_command(label="Export Full Verification Report", command=self.generate_full_report)
        menubar.add_cascade(label="Operations", menu=ops_menu)
        
        # View menu
        view_menu = tk.Menu(menubar, bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.FG_PRIMARY,
                           activebackground=ModernStyle.ACCENT_BLUE)
        view_menu.add_command(label="Dashboard", command=lambda: self.notebook.select(0))
        view_menu.add_command(label="Rules Manager", command=lambda: self.notebook.select(1))
        view_menu.add_command(label="Audit Results", command=lambda: self.notebook.select(2))
        view_menu.add_command(label="Compilation", command=lambda: self.notebook.select(3))
        view_menu.add_command(label="Network Config", command=lambda: self.notebook.select(4))
        menubar.add_cascade(label="View", menu=view_menu)
        
        self.root.config(menu=menubar)
    
    def create_top_bar(self):
        """Create status/top bar"""
        top_frame = tk.Frame(self.root, bg=ModernStyle.BG_SECONDARY, height=50)
        top_frame.pack(fill=tk.X, padx=2, pady=2)
        top_frame.pack_propagate(False)
        
        # Title
        title_label = tk.Label(top_frame, text="🔥 FIREWALL POLICY COMPILER", font=("Arial", 14, "bold"),
                              bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.ACCENT_CYAN)
        title_label.pack(side=tk.LEFT, padx=20, pady=10)
        
        # Status
        self.status_label = tk.Label(top_frame, text="Status: Ready", font=("Arial", 10),
                                    bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.ACCENT_GREEN)
        self.status_label.pack(side=tk.LEFT, padx=20, pady=10)
        
        # File info
        self.file_label = tk.Label(top_frame, text="No policy loaded", font=("Arial", 9),
                                  bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.FG_SECONDARY)
        self.file_label.pack(side=tk.LEFT, padx=20, pady=10)
    
    def create_main_layout(self):
        """Create main notebook layout"""
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        # Dashboard tab
        self.create_dashboard_tab()
        
        # Rules Manager tab
        self.create_rules_tab()
        
        # Audit tab
        self.create_audit_tab()
        
        # Compilation tab
        self.create_compilation_tab()
        
        # Network Config tab
        self.create_network_config_tab()
    
    def create_dashboard_tab(self):
        """Create dashboard with key metrics"""
        dashboard = ttk.Frame(self.notebook)
        self.notebook.add(dashboard, text="📊 Dashboard")
        
        # Grid layout for cards
        dashboard.configure(style="TFrame")
        
        # Row 1 - Key metrics
        metrics_frame = tk.Frame(dashboard, bg=ModernStyle.BG_PRIMARY)
        metrics_frame.pack(fill=tk.X, padx=15, pady=15)
        
        self.create_metric_card(metrics_frame, "Rules Loaded", "0", ModernStyle.ACCENT_BLUE, 0)
        self.create_metric_card(metrics_frame, "Audit Issues", "0", ModernStyle.ACCENT_RED, 1)
        self.create_metric_card(metrics_frame, "Safe Rules", "0", ModernStyle.ACCENT_GREEN, 2)
        self.create_metric_card(metrics_frame, "Compilation Status", "Not Compiled", ModernStyle.ACCENT_ORANGE, 3)
        
        # Store references
        self.metric_labels = {}
        
        # Row 2 - Quick actions
        actions_frame = tk.LabelFrame(dashboard, text="Quick Actions", font=("Arial", 11, "bold"),
                                     bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.ACCENT_CYAN,
                                     labelanchor="nw", padx=15, pady=10)
        actions_frame.pack(fill=tk.X, padx=15, pady=10)
        
        btn_frame = tk.Frame(actions_frame, bg=ModernStyle.BG_SECONDARY)
        btn_frame.pack(fill=tk.X, pady=5)
        
        self.create_action_button(btn_frame, "📂 Open Policy", self.open_policy_file, 0)
        self.create_action_button(btn_frame, "🔍 Parse", self.parse_policy, 1)
        self.create_action_button(btn_frame, "🛡️ Audit", self.audit_policy, 2)
        self.create_action_button(btn_frame, "⚙️ Compile", self.compile_iptables, 3)
        self.create_action_button(btn_frame, "🧪 Test", self.run_tests, 4)
        self.create_action_button(btn_frame, "✅ Safe Apply", self.safe_apply_and_test, 5)
        
        # Row 3 - System info
        info_frame = tk.LabelFrame(dashboard, text="System Information", font=("Arial", 11, "bold"),
                                  bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.ACCENT_CYAN,
                                  labelanchor="nw", padx=15, pady=10)
        info_frame.pack(fill=tk.BOTH, expand=True, padx=15, pady=10)
        
        self.info_text = scrolledtext.ScrolledText(info_frame, height=10, bg=ModernStyle.BG_TERTIARY,
                                                   fg=ModernStyle.FG_PRIMARY, font=("Courier", 9),
                                                   wrap=tk.WORD, borderwidth=1, relief=tk.SOLID)
        self.info_text.pack(fill=tk.BOTH, expand=True, pady=5)
        
        self.info_text.insert(tk.END, "System Status: Initialized\n")
        self.info_text.insert(tk.END, f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        self.info_text.insert(tk.END, "\nWaiting for policy file...\n")
    
    def create_metric_card(self, parent, title, value, color, column):
        """Create a metric card"""
        card = tk.Frame(parent, bg=ModernStyle.BG_SECONDARY, borderwidth=2, relief=tk.SOLID)
        card.grid(row=0, column=column, padx=10, pady=10, sticky="nsew", ipady=15, ipadx=15)
        parent.grid_columnconfigure(column, weight=1)
        
        # Border effect with colored top
        border = tk.Frame(card, bg=color, height=3)
        border.pack(fill=tk.X)
        
        # Content
        content = tk.Frame(card, bg=ModernStyle.BG_SECONDARY)
        content.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        title_lbl = tk.Label(content, text=title, font=("Arial", 9), fg=ModernStyle.FG_SECONDARY,
                            bg=ModernStyle.BG_SECONDARY)
        title_lbl.pack(anchor=tk.W)
        
        value_lbl = tk.Label(content, text=value, font=("Arial", 16, "bold"), fg=color,
                            bg=ModernStyle.BG_SECONDARY)
        value_lbl.pack(anchor=tk.W, pady=5)
        
        return value_lbl
    
    def create_action_button(self, parent, text, command, column):
        """Create an action button"""
        btn = tk.Button(parent, text=text, command=command, font=("Arial", 9, "bold"),
                       bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY,
                       activebackground=ModernStyle.ACCENT_CYAN, activeforeground=ModernStyle.BG_PRIMARY,
                       padx=15, pady=8, borderwidth=0, cursor="hand2")
        btn.grid(row=0, column=column, padx=8, pady=5, sticky="ew")
        parent.grid_columnconfigure(column, weight=1)
    
    def create_rules_tab(self):
        """Create rules manager tab"""
        rules_tab = ttk.Frame(self.notebook)
        self.notebook.add(rules_tab, text="📋 Rules Manager")
        
        # Toolbar
        toolbar = tk.Frame(rules_tab, bg=ModernStyle.BG_SECONDARY, height=50)
        toolbar.pack(fill=tk.X, padx=10, pady=10)
        toolbar.pack_propagate(False)
        
        tk.Button(toolbar, text="➕ Add Rule", command=self.add_rule_dialog, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_GREEN, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="🚫 Block Port", command=self.block_port_in_policy, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_ORANGE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="🚀 Apply on Device", command=self.apply_rules_to_device, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_CYAN, fg=ModernStyle.BG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="🧹 Clean Firewall", command=self.clean_firewall_state, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_ORANGE, fg=ModernStyle.BG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="✅ Safe Apply", command=self.safe_apply_and_test, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_GREEN, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="❌ Delete Rule", command=self.delete_rule, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_RED, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="🔄 Refresh", command=self.refresh_rules_tree, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        
        # Rules tree
        tree_frame = tk.Frame(rules_tab, bg=ModernStyle.BG_PRIMARY)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Columns
        columns = ("ID", "Source", "Destination", "Port", "Action")
        self.rules_tree = ttk.Treeview(tree_frame, columns=columns, height=20, show="tree headings")
        
        # Define column headings and widths
        self.rules_tree.column("#0", width=50, minwidth=50)
        for col in columns:
            self.rules_tree.column(col, width=220, minwidth=220)
            self.rules_tree.heading(col, text=col)
        
        # Add scrollbars
        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.rules_tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL, command=self.rules_tree.xview)
        self.rules_tree.configure(yscroll=vsb.set, xscroll=hsb.set)
        
        self.rules_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        
        # Details panel
        details_frame = tk.LabelFrame(rules_tab, text="Rule Details", font=("Arial", 10, "bold"),
                                     bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.ACCENT_CYAN,
                                     labelanchor="nw", padx=10, pady=10)
        details_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.details_text = tk.Text(details_frame, height=4, bg=ModernStyle.BG_TERTIARY,
                                   fg=ModernStyle.FG_PRIMARY, font=("Courier", 9), wrap=tk.WORD)
        self.details_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.rules_tree.bind('<<TreeviewSelect>>', self.on_rule_select)
    
    def create_audit_tab(self):
        """Create audit results tab"""
        audit_tab = ttk.Frame(self.notebook)
        self.notebook.add(audit_tab, text="🛡️ Audit Results")
        
        # Toolbar
        toolbar = tk.Frame(audit_tab, bg=ModernStyle.BG_SECONDARY, height=50)
        toolbar.pack(fill=tk.X, padx=10, pady=10)
        toolbar.pack_propagate(False)
        
        tk.Button(toolbar, text="🔍 Run Audit", command=self.audit_policy, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="📊 Generate Report", command=self.generate_audit_report, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_GREEN, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        
        # Audit results tree
        tree_frame = tk.Frame(audit_tab, bg=ModernStyle.BG_PRIMARY)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        columns = ("Severity", "Issue Type", "Description")
        self.audit_tree = ttk.Treeview(tree_frame, columns=columns, height=20, show="tree headings")
        
        self.audit_tree.column("#0", width=50)
        self.audit_tree.column("Severity", width=100)
        self.audit_tree.column("Issue Type", width=150)
        self.audit_tree.column("Description", width=900)
        
        self.audit_tree.heading("Severity", text="Severity")
        self.audit_tree.heading("Issue Type", text="Type")
        self.audit_tree.heading("Description", text="Description")
        
        vsb = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.audit_tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL, command=self.audit_tree.xview)
        self.audit_tree.configure(yscroll=vsb.set, xscroll=hsb.set)
        
        self.audit_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
    
    def create_compilation_tab(self):
        """Create compilation results tab"""
        comp_tab = ttk.Frame(self.notebook)
        self.notebook.add(comp_tab, text="⚙️ Compilation")
        
        # Toolbar
        toolbar = tk.Frame(comp_tab, bg=ModernStyle.BG_SECONDARY, height=50)
        toolbar.pack(fill=tk.X, padx=10, pady=10)
        toolbar.pack_propagate(False)
        
        tk.Button(toolbar, text="🔨 Compile iptables", command=self.compile_iptables, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="🔨 Compile nftables", command=self.compile_nftables, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(toolbar, text="💾 Export", command=self.export_compiled_rules, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_GREEN, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        
        # Tabs for iptables vs nftables
        comp_notebook = ttk.Notebook(comp_tab)
        comp_notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # iptables
        iptables_frame = tk.Frame(comp_notebook, bg=ModernStyle.BG_PRIMARY)
        comp_notebook.add(iptables_frame, text="iptables")
        
        self.iptables_text = scrolledtext.ScrolledText(iptables_frame, bg=ModernStyle.BG_TERTIARY,
                                                       fg=ModernStyle.FG_PRIMARY, font=("Courier", 9),
                                                       wrap=tk.NONE, insertbackground=ModernStyle.ACCENT_BLUE)
        self.iptables_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # nftables
        nftables_frame = tk.Frame(comp_notebook, bg=ModernStyle.BG_PRIMARY)
        comp_notebook.add(nftables_frame, text="nftables")
        
        self.nftables_text = scrolledtext.ScrolledText(nftables_frame, bg=ModernStyle.BG_TERTIARY,
                                                       fg=ModernStyle.FG_PRIMARY, font=("Courier", 9),
                                                       wrap=tk.NONE, insertbackground=ModernStyle.ACCENT_BLUE)
        self.nftables_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
    
    def create_network_config_tab(self):
        """Create network configuration tab"""
        net_tab = ttk.Frame(self.notebook)
        self.notebook.add(net_tab, text="🌐 Network Config")
        
        # Configuration editor
        config_frame = tk.LabelFrame(net_tab, text="Network Configuration (YAML)", font=("Arial", 11, "bold"),
                                    bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.ACCENT_CYAN,
                                    labelanchor="nw", padx=10, pady=10)
        config_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.net_config_text = scrolledtext.ScrolledText(config_frame, height=20, bg=ModernStyle.BG_TERTIARY,
                                                        fg=ModernStyle.FG_PRIMARY, font=("Courier", 9),
                                                        wrap=tk.NONE, insertbackground=ModernStyle.ACCENT_BLUE)
        self.net_config_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Example config
        example_config = """# Network Configuration
internal_networks:
  - 192.168.1.0/24
  - 10.0.0.0/24

dmz_publishing:
  - public_port: 80
    internal_ip: 172.16.0.10
    internal_port: 80
  - public_port: 443
    internal_ip: 172.16.0.10
    internal_port: 443

vpn:
  address: 10.8.0.1/24
  port: 51820
  private_key: SET_YOUR_PRIVATE_KEY
  peer_public_key: SET_PEER_PUBLIC_KEY
  allowed_ips: 10.8.0.2/32
"""
        self.net_config_text.insert(tk.END, example_config)
        
        # Buttons
        btn_frame = tk.Frame(net_tab, bg=ModernStyle.BG_PRIMARY)
        btn_frame.pack(fill=tk.X, padx=10, pady=10)
        
        tk.Button(btn_frame, text="🔨 Generate NAT Rules", command=self.generate_nat_rules, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="🔑 Generate VPN Config", command=self.generate_vpn_config, font=("Arial", 9, "bold"),
                 bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="🚀 Apply Firewall+NAT", command=self.apply_rules_to_device, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_GREEN, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="🚀 Apply VPN", command=self.apply_vpn_to_device, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_CYAN, fg=ModernStyle.BG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="🔍 Auto-Detect Interfaces", command=self.auto_configure_interfaces, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_BLUE, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="💾 Save Network to Policy", command=self.save_network_into_policy, font=("Arial", 9, "bold"),
             bg=ModernStyle.ACCENT_GREEN, fg=ModernStyle.FG_PRIMARY, padx=10, borderwidth=0).pack(side=tk.LEFT, padx=5)
        
        # Output
        output_frame = tk.LabelFrame(net_tab, text="Generated Output", font=("Arial", 11, "bold"),
                                    bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.ACCENT_CYAN,
                                    labelanchor="nw", padx=10, pady=10)
        output_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.net_output_text = scrolledtext.ScrolledText(output_frame, height=10, bg=ModernStyle.BG_TERTIARY,
                                                        fg=ModernStyle.FG_PRIMARY, font=("Courier", 9),
                                                        wrap=tk.NONE, insertbackground=ModernStyle.ACCENT_BLUE)
        self.net_output_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
    
    # ============== FILE OPERATIONS ==============
    
    def open_policy_file(self):
        """Open policy file"""
        file_path = filedialog.askopenfilename(filetypes=[("Policy files", "*.yaml *.yml *.json"), ("All files", "*.*")])
        if file_path:
            self.current_policy_file = file_path
            self.file_label.config(text=f"Loaded: {os.path.basename(file_path)}")
            self.update_status("Policy file loaded", ModernStyle.ACCENT_GREEN)
            self.add_info(f"✓ Loaded policy: {file_path}\n")
            self.refresh_network_editor_from_policy()
    
    def new_policy(self):
        """Create new policy"""
        dialog = tk.Toplevel(self.root)
        dialog.title("New Policy")
        dialog.geometry("600x400")
        dialog.configure(bg=ModernStyle.BG_PRIMARY)
        
        tk.Label(dialog, text="Policy Name:", bg=ModernStyle.BG_PRIMARY, fg=ModernStyle.FG_PRIMARY).pack(anchor=tk.W, padx=10, pady=5)
        name_entry = tk.Entry(dialog, bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.FG_PRIMARY)
        name_entry.pack(fill=tk.X, padx=10, pady=5)
        
        tk.Label(dialog, text="Policy Content (YAML):", bg=ModernStyle.BG_PRIMARY, fg=ModernStyle.FG_PRIMARY).pack(anchor=tk.W, padx=10, pady=5)
        content_text = scrolledtext.ScrolledText(dialog, height=15, bg=ModernStyle.BG_SECONDARY, fg=ModernStyle.FG_PRIMARY)
        content_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        example = """groups:
  guests: 192.168.1.0/24
  admins: 10.0.0.0/24
  dmz: 172.16.0.0/24
rules:
  - "Guests may access HTTP only"
  - "Admins may SSH to DMZ"
blocked_ports:
    - port: 21
        protocol: tcp
        source: any
        destination: any
        action: DROP
"""
        content_text.insert(tk.END, example)
        
        def save_new():
            name = name_entry.get()
            if not name:
                messagebox.showerror("Error", "Please enter a policy name")
                return
            
            filename = f"{name}.yaml"
            with open(filename, 'w') as f:
                f.write(content_text.get("1.0", tk.END))
            
            self.current_policy_file = filename
            self.file_label.config(text=f"Loaded: {filename}")
            self.update_status("New policy created", ModernStyle.ACCENT_GREEN)
            dialog.destroy()
        
        tk.Button(dialog, text="Save", command=save_new, bg=ModernStyle.ACCENT_GREEN,
                 fg=ModernStyle.FG_PRIMARY, padx=20, borderwidth=0).pack(pady=10)
    
    def save_policy(self):
        """Save current policy"""
        if not self.current_policy_file:
            messagebox.showwarning("Warning", "No policy file loaded")
            return
        messagebox.showinfo("Info", f"Policy saved: {self.current_policy_file}")
    
    # ============== CORE OPERATIONS ==============
    
    def parse_policy(self):
        """Parse policy file"""
        if not self.current_policy_file:
            messagebox.showwarning("Warning", "Please load a policy file first")
            return
        
        try:
            self.update_status("Parsing policy...", ModernStyle.ACCENT_ORANGE)
            parser = PolicyParser(self.current_policy_file)
            self.parsed_rules = parser.parse()
            self.refresh_rules_tree()
            self.refresh_network_editor_from_policy()
            self.update_status(f"Parsed {len(self.parsed_rules)} rules", ModernStyle.ACCENT_GREEN)
            self.add_info(f"✓ Successfully parsed {len(self.parsed_rules)} rules\n")
        except Exception as e:
            self.update_status(f"Parse error: {str(e)}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Parse error: {str(e)}")
    
    def audit_policy(self):
        """Run audit"""
        if not self.parsed_rules:
            messagebox.showwarning("Warning", "Please parse policy first")
            return
        
        try:
            self.update_status("Auditing...", ModernStyle.ACCENT_ORANGE)
            auditor = RuleAuditor(self.parsed_rules)
            self.audit_results = auditor.audit()
            self.refresh_audit_tree()
            self.update_status(f"Audit complete: {len(self.audit_results)} issues found", ModernStyle.ACCENT_GREEN)
            self.add_info(f"✓ Audit complete: Found {len(self.audit_results)} issues\n")
        except Exception as e:
            self.update_status(f"Audit error: {str(e)}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Audit error: {str(e)}")
    
    def compile_iptables(self):
        """Compile to iptables"""
        if not self.parsed_rules:
            messagebox.showwarning("Warning", "Please parse policy first")
            return
        
        try:
            self.update_status("Compiling to iptables...", ModernStyle.ACCENT_ORANGE)
            compiler = FirewallCompiler(self.parsed_rules)
            self.compiled_iptables = compiler.compile_iptables()
            self.iptables_text.delete("1.0", tk.END)
            self.iptables_text.insert(tk.END, self.compiled_iptables)
            self.update_status("Compiled to iptables", ModernStyle.ACCENT_GREEN)
            self.add_info("✓ Successfully compiled to iptables\n")
        except Exception as e:
            self.update_status(f"Compilation error: {str(e)}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Compilation error: {str(e)}")
    
    def compile_nftables(self):
        """Compile to nftables"""
        if not self.parsed_rules:
            messagebox.showwarning("Warning", "Please parse policy first")
            return
        
        try:
            self.update_status("Compiling to nftables...", ModernStyle.ACCENT_ORANGE)
            compiler = FirewallCompiler(self.parsed_rules)
            self.compiled_nftables = compiler.compile_nftables()
            self.nftables_text.delete("1.0", tk.END)
            self.nftables_text.insert(tk.END, self.compiled_nftables)
            self.update_status("Compiled to nftables", ModernStyle.ACCENT_GREEN)
            self.add_info("✓ Successfully compiled to nftables\n")
        except Exception as e:
            self.update_status(f"Compilation error: {str(e)}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Compilation error: {str(e)}")
    
    def run_tests(self):
        """Run test suite"""
        try:
            self.update_status("Running tests...", ModernStyle.ACCENT_ORANGE)

            if hasattr(os, 'geteuid') and os.geteuid() == 0:
                if messagebox.askyesno("Pre-Test Apply", "Clean existing rules and re-apply current policy before testing?"):
                    self.apply_rules_to_device()

            harness = TestHarness(network_config=self.get_network_config())
            self.test_results = harness.run_full_test_suite()
            self.add_info("✓ Test suite completed\n")
            self.add_info(self.test_results + "\n")
            self.update_status("Tests complete", ModernStyle.ACCENT_GREEN)
        except Exception as e:
            self.update_status(f"Test error: {str(e)}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Test error: {str(e)}")

    def clean_firewall_state(self):
        """Clean all existing firewall rules before apply/test workflows."""
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            messagebox.showerror("Permission Required", "Run the GUI as root to clean firewall state")
            return

        try:
            script_path = os.path.join(os.path.dirname(__file__), 'clean_firewall.sh')
            if os.path.exists(script_path):
                result = subprocess.run([script_path], capture_output=True, text=True)
                if result.returncode != 0:
                    raise RuntimeError(result.stderr.strip() or result.stdout.strip())
            elif IptablesManager is not None:
                mgr = IptablesManager()
                if not mgr.clean_before_apply():
                    raise RuntimeError("Failed to clean firewall via system integration")
            else:
                raise RuntimeError("No cleanup backend available")

            self.update_status("Firewall state cleaned", ModernStyle.ACCENT_GREEN)
            self.add_info("✓ Firewall clean completed before apply/test\n")
        except Exception as exc:
            self.update_status(f"Clean error: {exc}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Failed to clean firewall state: {exc}")
    
    # ============== TREE MANAGEMENT ==============
    
    def refresh_rules_tree(self):
        """Refresh rules tree view"""
        for item in self.rules_tree.get_children():
            self.rules_tree.delete(item)
        
        for i, rule in enumerate(self.parsed_rules):
            self.rules_tree.insert('', tk.END, values=(
                str(i+1),
                rule.get('source', 'any'),
                rule.get('destination', 'any'),
                str(rule.get('port', '-')),
                rule.get('action', 'N/A')
            ))
    
    def refresh_audit_tree(self):
        """Refresh audit tree view"""
        for item in self.audit_tree.get_children():
            self.audit_tree.delete(item)
        
        for result in self.audit_results:
            severity = "HIGH" if "UNSAFE" in result else "MEDIUM" if "SHADOWING" in result else "LOW"
            issue_type = "UNSAFE" if "UNSAFE" in result else "SHADOWING" if "SHADOWING" in result else "REDUNDANCY"
            self.audit_tree.insert('', tk.END, values=(severity, issue_type, result))
    
    def on_rule_select(self, event):
        """Handle rule selection"""
        selection = self.rules_tree.selection()
        if selection:
            item = selection[0]
            index = int(self.rules_tree.item(item)['values'][0]) - 1
            if 0 <= index < len(self.parsed_rules):
                rule = self.parsed_rules[index]
                self.details_text.delete("1.0", tk.END)
                self.details_text.insert(tk.END, f"Original: {rule.get('original', 'N/A')}\n")
                self.details_text.insert(tk.END, f"Source: {rule.get('source', 'any')}\n")
                self.details_text.insert(tk.END, f"Destination: {rule.get('destination', 'any')}\n")
                self.details_text.insert(tk.END, f"Port: {rule.get('port', 'any')}\n")
                self.details_text.insert(tk.END, f"Action: {rule.get('action', 'N/A')}\n")
    
    def add_rule_dialog(self):
        """Add rule dialog"""
        messagebox.showinfo("Info", "Rule adding feature - Edit policy file directly in the YAML editor")
    
    def delete_rule(self):
        """Delete rule"""
        selection = self.rules_tree.selection()
        if selection:
            index = int(self.rules_tree.item(selection[0])['values'][0]) - 1
            if 0 <= index < len(self.parsed_rules):
                rule = self.parsed_rules[index]
                try:
                    if not self.current_policy_file:
                        raise ValueError("No policy file loaded")

                    policy = self.load_policy_data()
                    if self._remove_rule_from_policy(policy, rule):
                        self.save_policy_data(policy)

                    del self.parsed_rules[index]
                    self.refresh_rules_tree()
                    self.add_info(f"Deleted rule {index + 1} from policy YAML\n")

                except Exception as exc:
                    messagebox.showerror("Error", f"Failed to delete rule from YAML: {exc}")

    def _normalize_rule_text(self, value):
        return str(value or "").strip().lower()

    def _remove_rule_from_policy(self, policy, rule):
        """Remove a parsed rule from the backing YAML structure."""
        removed = False

        blocked_ports = policy.get('blocked_ports', []) or []
        if rule.get('chain', '').upper() == 'INPUT' or rule.get('action', '').upper() == 'DROP':
            for i, item in enumerate(list(blocked_ports)):
                if not isinstance(item, dict):
                    continue
                same_port = int(item.get('port', -1)) == int(rule.get('port', -1))
                same_proto = self._normalize_rule_text(item.get('protocol', 'tcp')) == self._normalize_rule_text(rule.get('protocol', 'tcp'))
                same_action = self._normalize_rule_text(item.get('action', 'DROP')) == self._normalize_rule_text(rule.get('action', 'DROP'))
                if same_port and same_proto and same_action:
                    blocked_ports.pop(i)
                    removed = True
                    break
            policy['blocked_ports'] = blocked_ports

        if not removed:
            policy_rules = policy.get('policy_rules', []) or []
            for i, item in enumerate(list(policy_rules)):
                if not isinstance(item, dict):
                    continue
                rule_name = self._normalize_rule_text(item.get('name', ''))
                parsed_name = self._normalize_rule_text(rule.get('original', ''))
                same_port = item.get('port') == rule.get('port')
                same_service = self._normalize_rule_text(item.get('service', '')) == self._normalize_rule_text(rule.get('service', ''))
                same_source = self._normalize_rule_text(item.get('source', item.get('source_role', 'any'))) == self._normalize_rule_text(rule.get('source', 'any'))
                same_dest = self._normalize_rule_text(item.get('destination', 'any')) == self._normalize_rule_text(rule.get('destination', 'any'))
                same_action = self._normalize_rule_text(item.get('action', 'ACCEPT')) == self._normalize_rule_text(rule.get('action', 'ACCEPT'))
                if rule_name == parsed_name or (same_port and same_service and same_source and same_dest and same_action):
                    policy_rules.pop(i)
                    removed = True
                    break
            policy['policy_rules'] = policy_rules

        if not removed:
            rules = policy.get('rules', []) or []
            for i, item in enumerate(list(rules)):
                if self._normalize_rule_text(item) == self._normalize_rule_text(rule.get('original', '')):
                    rules.pop(i)
                    removed = True
                    break
            policy['rules'] = rules

        return removed
    
    # ============== UTILITY FUNCTIONS ==============
    
    def generate_nat_rules(self):
        """Generate NAT rules"""
        try:
            config_text = self.net_config_text.get("1.0", tk.END)
            config = yaml.safe_load(config_text)
            
            gen = NetworkConfigGenerator(config)
            nat_rules = gen.generate_nat_rules()
            
            self.net_output_text.delete("1.0", tk.END)
            self.net_output_text.insert(tk.END, nat_rules)
            self.update_status("NAT rules generated", ModernStyle.ACCENT_GREEN)
        except Exception as e:
            messagebox.showerror("Error", f"Error generating NAT rules: {str(e)}")
    
    def generate_vpn_config(self):
        """Generate VPN config"""
        try:
            config_text = self.net_config_text.get("1.0", tk.END)
            config = yaml.safe_load(config_text)
            
            gen = NetworkConfigGenerator(config)
            vpn_config = gen.generate_vpn_config()
            
            self.net_output_text.delete("1.0", tk.END)
            self.net_output_text.insert(tk.END, vpn_config)
            self.update_status("VPN config generated", ModernStyle.ACCENT_GREEN)
        except Exception as e:
            messagebox.showerror("Error", f"Error generating VPN config: {str(e)}")
    
    def export_compiled_rules(self):
        """Export compiled rules"""
        if not self.compiled_iptables:
            messagebox.showwarning("Warning", "No compiled rules available")
            return
        
        file_path = filedialog.asksaveasfilename(defaultextension=".rules", 
                                                filetypes=[("Rules files", "*.rules"), ("Text files", "*.txt")])
        if file_path:
            with open(file_path, 'w') as f:
                f.write("=== IPTABLES RULES ===\n")
                f.write(self.compiled_iptables)
                f.write("\n\n=== NFTABLES RULES ===\n")
                f.write(self.compiled_nftables)
            messagebox.showinfo("Success", f"Rules exported to {file_path}")
    
    def generate_audit_report(self):
        """Generate audit report"""
        if not self.audit_results:
            messagebox.showwarning("Warning", "No audit results available")
            return
        
        file_path = filedialog.asksaveasfilename(defaultextension=".txt", 
                                                filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if file_path:
            with open(file_path, 'w') as f:
                f.write("=== FIREWALL POLICY AUDIT REPORT ===\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Policy: {self.current_policy_file}\n\n")
                f.write("AUDIT RESULTS:\n")
                f.write("-" * 80 + "\n")
                for result in self.audit_results:
                    f.write(f"{result}\n")
            messagebox.showinfo("Success", f"Report exported to {file_path}")
    
    def update_status(self, message, color):
        """Update status label"""
        self.status_label.config(text=f"Status: {message}", fg=color)
        self.root.update_idletasks()
    
    def add_info(self, message):
        """Add info to system info panel"""
        self.info_text.insert(tk.END, message)
        self.info_text.see(tk.END)
        self.root.update_idletasks()

    def ensure_basic_policy_loaded(self):
        """Load default policy file if available so workflows are ready immediately."""
        if self.current_policy_file:
            return

        if os.path.exists(self.default_policy_path):
            self.current_policy_file = self.default_policy_path
            self.file_label.config(text=f"Loaded: {os.path.basename(self.default_policy_path)}")
            self.refresh_network_editor_from_policy()
            self.add_info(f"✓ Default policy loaded: {self.default_policy_path}\n")

    def load_policy_data(self):
        """Read current policy YAML from disk."""
        if not self.current_policy_file:
            raise ValueError("No policy file loaded")
        with open(self.current_policy_file, 'r') as f:
            data = yaml.safe_load(f) or {}
        return data

    def save_policy_data(self, data):
        """Persist updated policy YAML to disk."""
        if not self.current_policy_file:
            raise ValueError("No policy file loaded")
        with open(self.current_policy_file, 'w') as f:
            yaml.safe_dump(data, f, sort_keys=False)

    def refresh_network_editor_from_policy(self):
        """Sync network tab editor from the loaded policy's network section."""
        if not self.current_policy_file:
            return

        try:
            data = self.load_policy_data()
            network = data.get('network')
            if network:
                self.net_config_text.delete("1.0", tk.END)
                self.net_config_text.insert(tk.END, yaml.safe_dump(network, sort_keys=False))
        except Exception as exc:
            self.add_info(f"! Could not sync network config from policy: {exc}\n")

    def get_network_config(self):
        """Load network configuration from editor content."""
        cfg_text = self.net_config_text.get("1.0", tk.END)
        cfg = yaml.safe_load(cfg_text) or {}
        if not isinstance(cfg, dict):
            raise ValueError("Network configuration must be a YAML object")
        return cfg

    def block_port_in_policy(self):
        """Prompt for a blocked port, update policy YAML, and optionally apply immediately."""
        self.ensure_basic_policy_loaded()
        if not self.current_policy_file:
            messagebox.showwarning("Warning", "No policy file loaded")
            return

        port = simpledialog.askinteger("Block Port", "Enter port to block (1-65535):", parent=self.root, minvalue=1, maxvalue=65535)
        if port is None:
            return

        protocol = simpledialog.askstring("Protocol", "Protocol (tcp/udp):", parent=self.root)
        if not protocol:
            protocol = 'tcp'
        protocol = protocol.lower().strip()
        if protocol not in {'tcp', 'udp'}:
            messagebox.showerror("Error", "Protocol must be tcp or udp")
            return

        try:
            policy = self.load_policy_data()
            blocked_ports = policy.setdefault('blocked_ports', [])

            exists = any(
                isinstance(item, dict) and int(item.get('port', -1)) == port and item.get('protocol', 'tcp').lower() == protocol
                for item in blocked_ports
            )
            if not exists:
                blocked_ports.append({
                    'port': port,
                    'protocol': protocol,
                    'source': 'any',
                    'destination': 'any',
                    'action': 'DROP',
                    'chain': 'INPUT'
                })
                self.save_policy_data(policy)
                self.add_info(f"✓ Updated YAML: blocked {protocol.upper()} port {port}\n")
            else:
                self.add_info(f"i YAML already contains blocked {protocol.upper()} port {port}\n")

            self.parse_policy()
            self.compile_iptables()

            if messagebox.askyesno("Apply Now", f"Apply block for {protocol.upper()} port {port} to this device now?"):
                self.apply_rules_to_device()

        except Exception as exc:
            messagebox.showerror("Error", f"Failed to update policy YAML: {exc}")

    def apply_rules_to_device(self):
        """Compile and apply filter + NAT rules to the real host firewall."""
        if IptablesManager is None:
            messagebox.showerror("Error", "system_integration.py is unavailable")
            return

        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            messagebox.showerror("Permission Required", "Run the GUI as root to apply rules on the real device")
            return

        try:
            if not self.current_policy_file:
                self.ensure_basic_policy_loaded()

            self.save_network_into_policy()

            parser = PolicyParser(self.current_policy_file)
            self.parsed_rules = parser.parse()

            compiler = FirewallCompiler(self.parsed_rules)
            filter_rules = compiler.compile_iptables()

            network_config = self.get_network_config()
            nat_rules = NetworkConfigGenerator(network_config).generate_nat_rules()

            combined_rules = filter_rules + "\n\n" + nat_rules + "\n"

            manager = IptablesManager()
            if not manager.clean_before_apply():
                raise RuntimeError("Unable to clean existing firewall rules before apply")
            ok = manager.apply_rules(combined_rules)
            if ok:
                self.update_status("Applied firewall/NAT rules to device", ModernStyle.ACCENT_GREEN)
                self.add_info("✓ Real device firewall rules applied successfully\n")
            else:
                self.update_status("Failed applying rules to device", ModernStyle.ACCENT_RED)
                self.add_info("✗ Failed to apply rules to device\n")

        except Exception as exc:
            self.update_status(f"Apply error: {exc}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Failed to apply rules: {exc}")

    def safe_apply_and_test(self):
        """Apply rules, run verification tests, and auto-rollback on failure."""
        if IptablesManager is None:
            messagebox.showerror("Error", "system_integration.py is unavailable")
            return
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            messagebox.showerror("Permission Required", "Run the GUI as root for safe apply")
            return

        manager = IptablesManager()
        self.update_status("Safe apply started...", ModernStyle.ACCENT_ORANGE)

        try:
            if not manager.backup_current_state():
                raise RuntimeError("Could not create rollback backup")

            self.apply_rules_to_device()

            harness = TestHarness(network_config=self.get_network_config())
            test_output = harness.run_full_test_suite()
            self.test_results = test_output
            self.add_info("✓ Safe-apply test run complete\n")
            self.add_info(test_output + "\n")

            policy = self.load_policy_data()
            blocked_ports = policy.get('blocked_ports', [])
            failed_ports = []
            for blocked in blocked_ports:
                if not isinstance(blocked, dict):
                    continue
                bport = blocked.get('port')
                if bport is None:
                    continue
                if f"port {bport}) is REACHABLE" in test_output:
                    failed_ports.append(str(bport))

            if failed_ports:
                self.add_info(f"✗ Safe apply failed; reachable blocked ports: {', '.join(failed_ports)}\n")
                manager.rollback()
                self.update_status("Safe apply failed, rollback executed", ModernStyle.ACCENT_RED)
                messagebox.showerror("Safe Apply Failed", f"Blocked ports still reachable: {', '.join(failed_ports)}\nRollback completed.")
                return

            self.update_status("Safe apply succeeded", ModernStyle.ACCENT_GREEN)
            messagebox.showinfo("Success", "Safe apply succeeded and verification checks passed")
        except Exception as exc:
            manager.rollback()
            self.update_status(f"Safe apply error: {exc}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Safe apply failed and rollback executed: {exc}")

    def apply_vpn_to_device(self):
        """Generate and apply WireGuard config on the real host interface."""
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            messagebox.showerror("Permission Required", "Run the GUI as root to apply VPN config")
            return

        try:
            network_config = self.get_network_config()
            vpn_config = NetworkConfigGenerator(network_config).generate_vpn_config()
            vpn = network_config.get('vpn', {})
            interface_name = vpn.get('interface', 'wg0')
            private_key = str(vpn.get('private_key', '')).strip()
            if not private_key or private_key in {'SET_SERVER_PRIVATE_KEY', '<PRIVATE_KEY>'}:
                messagebox.showerror(
                    "VPN Key Required",
                    "Set a real WireGuard private key in Network Config before applying VPN."
                )
                return
            config_path = f"/etc/wireguard/{interface_name}.conf"

            with open(config_path, 'w') as cfg_file:
                cfg_file.write(vpn_config + "\n")
            os.chmod(config_path, 0o600)

            subprocess.run(['wg-quick', 'down', interface_name], capture_output=True, text=True)
            up_result = subprocess.run(['wg-quick', 'up', interface_name], capture_output=True, text=True)

            if up_result.returncode != 0:
                raise RuntimeError(up_result.stderr.strip() or "wg-quick failed")

            self.net_output_text.delete("1.0", tk.END)
            self.net_output_text.insert(tk.END, vpn_config)
            self.update_status(f"VPN {interface_name} applied on device", ModernStyle.ACCENT_GREEN)
            self.add_info(f"✓ Applied VPN config to {config_path}\n")

        except FileNotFoundError:
            messagebox.showerror("Error", "wg-quick is not installed. Install wireguard-tools first")
        except Exception as exc:
            self.update_status(f"VPN apply error: {exc}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Failed to apply VPN configuration: {exc}")

    def auto_configure_interfaces(self):
        """Auto-detect interfaces from the host and inject sensible defaults."""
        try:
            result = subprocess.run(['ip', '-o', '-4', 'addr', 'show'], capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(result.stderr.strip() or "ip command failed")

            interfaces = {}
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) < 4:
                    continue
                ifname = parts[1]
                cidr = parts[3]
                interfaces[ifname] = cidr

            network_cfg = self.get_network_config()
            iface_cfg = network_cfg.setdefault('interfaces', {})

            if 'ens33' in interfaces:
                iface_cfg['external'] = 'ens33'
            elif interfaces:
                iface_cfg['external'] = next(iter(interfaces.keys()))

            if 'br-d6efefc1a095' in interfaces:
                iface_cfg['internal'] = 'br-d6efefc1a095'
            elif 'docker0' in interfaces:
                iface_cfg['internal'] = 'docker0'

            if 'br-d7625cc77133' in interfaces:
                iface_cfg['dmz'] = 'br-d7625cc77133'

            if 'internal_networks' not in network_cfg:
                network_cfg['internal_networks'] = []

            existing_nets = []
            seen = set()
            for raw in network_cfg.get('internal_networks', []):
                try:
                    normalized = str(ipaddress.ip_network(str(raw), strict=False))
                except Exception:
                    normalized = str(raw)
                if normalized in seen:
                    continue
                seen.add(normalized)
                existing_nets.append(normalized)

            for if_name in ('br-d6efefc1a095', 'docker0', 'br-d7625cc77133'):
                if if_name in interfaces:
                    try:
                        net_cidr = str(ipaddress.ip_network(interfaces[if_name], strict=False))
                    except Exception:
                        net_cidr = interfaces[if_name]
                    if net_cidr not in seen:
                        seen.add(net_cidr)
                        existing_nets.append(net_cidr)

            network_cfg['internal_networks'] = existing_nets

            self.net_config_text.delete("1.0", tk.END)
            self.net_config_text.insert(tk.END, yaml.safe_dump(network_cfg, sort_keys=False))
            self.update_status("Interfaces auto-detected from host", ModernStyle.ACCENT_GREEN)
            self.add_info("✓ Auto-configured interfaces from current system\n")
        except Exception as exc:
            self.update_status(f"Interface detection error: {exc}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Failed to auto-detect interfaces: {exc}")

    def save_network_into_policy(self):
        """Persist the Network Config tab YAML back into policy.network."""
        self.ensure_basic_policy_loaded()
        if not self.current_policy_file:
            return

        policy = self.load_policy_data()
        policy['network'] = self.get_network_config()
        self.save_policy_data(policy)
        self.add_info("✓ Saved network configuration into active policy file\n")

    def generate_full_report(self):
        """Export verification report including policy, active rules, and latest tests."""
        try:
            report_path = filedialog.asksaveasfilename(
                defaultextension='.md',
                filetypes=[('Markdown files', '*.md'), ('Text files', '*.txt')]
            )
            if not report_path:
                return

            policy_dump = ""
            if self.current_policy_file and os.path.exists(self.current_policy_file):
                with open(self.current_policy_file, 'r') as f:
                    policy_dump = f.read()

            active_rules = ""
            if IptablesManager is not None and hasattr(os, 'geteuid') and os.geteuid() == 0:
                active_rules = IptablesManager().dump_active_rules()

            with open(report_path, 'w') as f:
                f.write("# Firewall Verification Report\n\n")
                f.write(f"Generated: {datetime.now().isoformat()}\n\n")
                f.write("## Policy\n\n```yaml\n")
                f.write(policy_dump)
                f.write("\n```\n\n")
                f.write("## Active iptables Rules\n\n```\n")
                f.write(active_rules or "Unavailable (run as root to capture active rules)")
                f.write("\n```\n\n")
                f.write("## Latest Test Output\n\n```\n")
                f.write(self.test_results or "No tests run yet")
                f.write("\n```\n")

            self.update_status("Full report exported", ModernStyle.ACCENT_GREEN)
            self.add_info(f"✓ Full report exported: {report_path}\n")
        except Exception as exc:
            self.update_status(f"Report error: {exc}", ModernStyle.ACCENT_RED)
            messagebox.showerror("Error", f"Failed to export full report: {exc}")


def main():
    root = tk.Tk()
    app = FirewallPolicyGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()

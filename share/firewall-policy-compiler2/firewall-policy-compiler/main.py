#!/usr/bin/env python3
"""
Firewall Policy Compiler - Main Entry Point
Production system for real firewall management
"""

import sys


def run_gui():
    """Launch the production GUI"""
    from gui import FirewallPolicyGUI
    import tkinter as tk
    
    root = tk.Tk()
    app = FirewallPolicyGUI(root)
    root.mainloop()


if __name__ == "__main__":
    run_gui()

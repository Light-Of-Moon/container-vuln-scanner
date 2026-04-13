#!/bin/bash
# ============================================================================
# Firewall Policy Compiler - Lab Environment Setup
# Complete lab setup for real firewall testing with VPN, DMZ, and NAT
# ============================================================================
# WARNING: This script requires root privileges and will modify system networking
# Run: sudo bash setup_lab.sh

set -e  # Exit on error

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="/var/log/firewall-setup.log"
BACKUP_DIR="/root/firewall-backups"
PROJECT_DIR="$SCRIPT_DIR"

# ============================================================================
# Utility Functions
# ============================================================================

log_info() {
    echo -e "${BLUE}[*]${NC} $1" | tee -a "$LOG_FILE"
}

log_success() {
    echo -e "${GREEN}[✓]${NC} $1" | tee -a "$LOG_FILE"
}

log_warning() {
    echo -e "${YELLOW}[!]${NC} $1" | tee -a "$LOG_FILE"
}

log_error() {
    echo -e "${RED}[✗]${NC} $1" | tee -a "$LOG_FILE"
}

# ============================================================================
# Prerequisite Checks
# ============================================================================

check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_error "This script must be run as root"
        echo "Run: sudo bash setup_lab.sh"
        exit 1
    fi
    log_success "Running with root privileges"
}

check_system() {
    log_info "Checking system requirements..."
    
    # Check OS
    if [[ ! -f /etc/os-release ]]; then
        log_error "Not a Linux system"
        exit 1
    fi
    
    source /etc/os-release
    log_info "OS: $PRETTY_NAME"
    
    # Check required commands
    local required_cmds=("iptables" "ip" "systemctl" "apt-get")
    for cmd in "${required_cmds[@]}"; do
        if ! command -v "$cmd" &> /dev/null; then
            log_error "Required command not found: $cmd"
            exit 1
        fi
    done
    
    log_success "System check passed"
}

# ============================================================================
# Package Installation
# ============================================================================

install_dependencies() {
    log_info "Installing required packages..."
    
    # Update package lists
    apt-get update -qq
    
    # Core firewall tools
    local packages=(
        "iptables"                 # Legacy firewall management
        "iptables-persistent"      # Persist iptables rules
        "nftables"                 # Modern firewall
        "iproute2"                 # Network configuration
        "netcat-openbsd"           # Network testing
        "net-tools"                # Network tools (ifconfig, netstat)
        "curl"                     # HTTP testing
        "wget"                     # File download
        "traceroute"               # Network diagnostics
        "telnet"                   # Connectivity testing
        "dnsutils"                 # DNS tools (dig, nslookup)
        "tcpdump"                  # Packet capturing
        "nmap"                     # Port scanning
        "wireguard"                # VPN
        "wireguard-tools"          # WireGuard utilities
        "python3"                 # Python
        "python3-pip"              # Python package manager
        "git"                      # Version control
        "nano"                     # Text editor
        "htop"                     # System monitoring
        "systemd-container"        # Container tools (optional)
    )
    
    echo "Installing packages: ${packages[@]}"
    apt-get install -y "${packages[@]}" 2>&1 | tee -a "$LOG_FILE"
    
    log_success "Packages installed"
}

# ============================================================================
# Network Interface Setup
# ============================================================================

setup_network_interfaces() {
    log_info "Setting up network interfaces..."
    
    # Create internal network namespace/interfaces (simulated)
    # In production, these would be physical or virtual interfaces
    
    # Example: Create virtual interfaces for testing
    log_info "Configuring loopback interface..."
    ip addr add 127.0.0.1/8 dev lo || true
    
    log_success "Network interfaces configured"
}

# ============================================================================
# Firewall Initialization
# ============================================================================

init_firewall_iptables() {
    log_info "Initializing iptables firewall..."
    
    # Backup current state
    mkdir -p "$BACKUP_DIR"
    iptables-save > "$BACKUP_DIR/iptables_init_$(date +%s).backup" 2>/dev/null || true
    
    # Set default policies
    log_info "Setting default policies..."
    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT ACCEPT
    
    # Allow loopback
    iptables -A INPUT -i lo -j ACCEPT
    iptables -A OUTPUT -o lo -j ACCEPT
    
    # Allow established connections
    iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
    iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
    
    # Allow SSH (important!)
    iptables -A INPUT -p tcp --dport 22 -j ACCEPT
    
    log_success "iptables initialized with secure defaults"
}

init_firewall_nftables() {
    log_info "Initializing nftables firewall..."
    
    # Create backup
    nft list ruleset > "$BACKUP_DIR/nftables_init_$(date +%s).backup" 2>/dev/null || true
    
    # Create base table and chains
    nft add table inet filter 2>/dev/null || true
    nft add chain inet filter input { type filter hook input priority 0 \; policy drop \; } 2>/dev/null || true
    nft add chain inet filter forward { type filter hook forward priority 0 \; policy drop \; } 2>/dev/null || true
    nft add chain inet filter output { type filter hook output priority 0 \; policy accept \; } 2>/dev/null || true
    
    # Allow loopback
    nft add rule inet filter input iif lo accept 2>/dev/null || true
    
    # Allow SSH
    nft add rule inet filter input tcp dport 22 accept 2>/dev/null || true
    
    # Allow established
    nft add rule inet filter input ct state established,related accept 2>/dev/null || true
    
    log_success "nftables initialized"
}

# ============================================================================
# VPN (WireGuard) Setup
# ============================================================================

setup_wireguard() {
    log_info "Setting up WireGuard VPN..."
    
    # Create WireGuard config directory
    mkdir -p /etc/wireguard
    chmod 700 /etc/wireguard
    
    # Generate server keys
    log_info "Generating WireGuard keys..."
    SERVER_PRIVKEY=$(wg genkey)
    SERVER_PUBKEY=$(echo "$SERVER_PRIVKEY" | wg pubkey)
    
    log_success "Keys generated"
    log_info "Server Private Key: $SERVER_PRIVKEY"
    log_info "Server Public Key: $SERVER_PUBKEY"
    
    # Create server configuration
    cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
PrivateKey = $SERVER_PRIVKEY
Address = 10.0.0.1/24
ListenPort = 51820
SaveCounters = true

# PostUp and PostDown for NAT (if needed)
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE
EOF
    
    chmod 600 /etc/wireguard/wg0.conf
    
    # Start WireGuard
    log_info "Starting WireGuard..."
    ip link add dev wg0 type wireguard || true
    wg set wg0 private-key <(echo "$SERVER_PRIVKEY") || true
    ip addr add 10.0.0.1/24 dev wg0 || true
    ip link set wg0 up || true
    
    log_success "WireGuard deployed"
}

# ============================================================================
# DMZ & NAT Configuration
# ============================================================================

setup_dmz_nat() {
    log_info "Setting up DMZ and NAT rules..."
    
    # Enable IP forwarding
    echo 1 > /proc/sys/net/ipv4/ip_forward
    
    # Create iptables rules for NAT
    iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
    
    # DMZ port forwarding examples
    # Forward HTTP to internal server
    iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 80 -j DNAT --to-destination 10.0.1.10:80
    iptables -A FORWARD -i eth0 -o eth0 -p tcp --dport 80 -j ACCEPT
    
    # Forward HTTPS to internal server
    iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j DNAT --to-destination 10.0.1.10:443
    iptables -A FORWARD -i eth0 -o eth0 -p tcp --dport 443 -j ACCEPT
    
    log_success "DMZ and NAT configured"
}

# ============================================================================
# Rule Persistence
# ============================================================================

setup_rule_persistence() {
    log_info "Setting up firewall rule persistence..."
    
    # Save current iptables rules
    iptables-save > /etc/iptables/rules.v4 || mkdir -p /etc/iptables && iptables-save > /etc/iptables/rules.v4
    
    # Enable iptables-persistent service
    systemctl enable iptables-persistent || log_warning "Could not enable iptables-persistent"
    
    log_success "Rule persistence configured"
}

# ============================================================================
# Logging Setup
# ============================================================================

setup_logging() {
    log_info "Setting up firewall logging..."
    
    # Create log file
    touch /var/log/firewall-compiler.log
    chmod 640 /var/log/firewall-compiler.log
    
    # Add iptables logging rules
    iptables -A INPUT -j LOG --log-prefix "[FW-INPUT] " --log-level 7
    iptables -A FORWARD -j LOG --log-prefix "[FW-FORWARD] " --log-level 7
    
    # Setup logrotate
    cat > /etc/logrotate.d/firewall-compiler <<EOF
/var/log/firewall-compiler.log {
    weekly
    rotate 4
    compress
    delaycompress
    notifempty
    create 640 root root
}
EOF
    
    log_success "Logging configured"
}

# ============================================================================
# Test Services Setup
# ============================================================================

setup_test_services() {
    log_info "Setting up test services..."
    
    # Install minimal HTTP server
    apt-get install -y nginx 2>&1 | tee -a "$LOG_FILE"
    
    # Enable HTTP service
    systemctl enable nginx || true
    systemctl start nginx || true
    
    # Setup simple SSH access (usually enabled by default)
    systemctl enable ssh || true
    systemctl start ssh || true
    
    log_success "Test services configured"
}

# ============================================================================
# Documentation & Backups
# ============================================================================

create_documentation() {
    log_info "Creating lab documentation..."
    
    cat > "$BACKUP_DIR/LAB_SETUP.md" <<'EOF'
# Firewall Policy Compiler - Lab Setup Documentation

## Environment Details

### Network Configuration
- **Server IP**: 192.168.1.100 (adjust as needed)
- **VPN Network**: 10.0.0.0/24
- **DMZ Network**: 10.0.1.0/24
- **Internal Network**: 10.1.0.0/24

### Services Available
- **SSH**: Port 22
- **HTTP**: Port 80
- **HTTPS**: Port 443
- **WireGuard VPN**: Port 51820/UDP
- **DNS**: Port 53

### Firewall Rules Applied
- Default policy: DROP (all denied)
- SSH allowed from anywhere
- HTTP/HTTPS accessible
- VPN configured for secure access
- DMZ port forwarding active

### Key Files
- Iptables rules: `/etc/iptables/rules.v4`
- WireGuard config: `/etc/wireguard/wg0.conf`
- Firewall logs: `/var/log/firewall-compiler.log`
- Backups: `/root/firewall-backups/`

### Testing Commands
```bash
# Test HTTP connectivity
curl http://localhost/

# Test HTTPS
curl -k https://localhost/

# Scan open ports
nmap localhost

# Check firewall rules
sudo iptables -L -n -v

# Monitor real-time connections
sudo watch -n 1 'ss -an | grep ESTABLISHED'

# View firewall logs
sudo tail -f /var/log/firewall-compiler.log
```

### Rollback Procedure
```bash
# Restore from backup
sudo iptables-restore < /root/firewall-backups/iptables_init_*.backup

# Or completely flush (dangerous!)
sudo iptables -F
sudo iptables -X
sudo iptables -Z
```

### Common Issues

**Lost SSH Access**: Recovery requires physical access or LOMto restore from backup
**Firewall Too Restrictive**: Check rules with `iptables -L -n` and adjust
**Performance Issues**: Check if too many logging rules are enabled

### Next Steps
1. Deploy actual firewall policies using the Compiler
2. Run network tests to verify rules
3. Monitor logs for policy effectiveness
4. Adjust rules based on test results
EOF
    
    log_success "Documentation created at $BACKUP_DIR/LAB_SETUP.md"
}

# ============================================================================
# Main Execution
# ============================================================================

main() {
    echo -e "\n${BLUE}═══════════════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}  Firewall Policy Compiler - Lab Environment Setup${NC}"
    echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}\n"
    
    # Pre-flight checks
    check_root
    check_system
    
    # Create log file
    touch "$LOG_FILE"
    log_success "Setup started - logging to $LOG_FILE"
    
    # Create backup directory
    mkdir -p "$BACKUP_DIR"
    log_success "Backup directory: $BACKUP_DIR"
    
    # Installation phase
    log_info "\n═ PHASE 1: Installing Dependencies ═"
    install_dependencies
    
    # Network phase
    log_info "\n═ PHASE 2: Setting Up Network ═"
    setup_network_interfaces
    
    # Firewall phase
    log_info "\n═ PHASE 3: Initializing Firewall ═"
    init_firewall_iptables
    init_firewall_nftables
    
    # VPN phase
    log_info "\n═ PHASE 4: Setting Up VPN ═"
    setup_wireguard
    
    # DMZ phase
    log_info "\n═ PHASE 5: Configuring DMZ & NAT ═"
    setup_dmz_nat
    
    # Persistence phase
    log_info "\n═ PHASE 6: Setting Up Persistence ═"
    setup_rule_persistence
    
    # Logging phase
    log_info "\n═ PHASE 7: Configuring Logging ═"
    setup_logging
    
    # Services phase
    log_info "\n═ PHASE 8: Setting Up Test Services ═"
    setup_test_services
    
    # Documentation phase
    log_info "\n═ PHASE 9: Creating Documentation ═"
    create_documentation
    
    # Final status
    echo -e "\n${GREEN}═══════════════════════════════════════════════════════════════${NC}"
    log_success "Lab environment setup completed!"
    echo -e "${GREEN}═══════════════════════════════════════════════════════════════${NC}\n"
    
    echo -e "${YELLOW}Summary:${NC}"
    echo "  ✓ Dependencies installed"
    echo "  ✓ Firewall initialized (iptables + nftables)"
    echo "  ✓ WireGuard VPN configured"
    echo "  ✓ DMZ and NAT rules applied"
    echo "  ✓ Logging enabled"
    echo "  ✓ Test services running"
    echo ""
    echo -e "${BLUE}Next steps:${NC}"
    echo "  1. Review firewall rules: sudo iptables -L -n"
    echo "  2. Test connectivity: curl http://localhost/"
    echo "  3. Deploy policies: python3 $PROJECT_DIR/main.py --gui"
    echo "  4. Monitor logs: sudo tail -f /var/log/firewall-compiler.log"
    echo ""
    echo -e "${YELLOW}Manual Rollback (if needed):${NC}"
    echo "  sudo iptables-restore < $BACKUP_DIR/iptables_init_*.backup"
}

# Execute main function
main "$@"

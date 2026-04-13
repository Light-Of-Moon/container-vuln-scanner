# Firewall Policy Compiler - Production Deployment Guide

## Executive Summary

This guide provides production-grade deployment procedures for the Firewall Policy Compiler system. It covers hardening, scaling, monitoring, and disaster recovery for enterprise environments.

---

## 1. Pre-Deployment Checklist

### 1.1 System Requirements

- **OS**: Ubuntu 20.04 LTS / 22.04 LTS (recommended)
- **Kernel**: 5.4+ (for nftables support)
- **CPU**: 4+ cores recommended
- **RAM**: 8GB minimum, 16GB+ recommended
- **Disk**: 100GB+ (for logs and backups)
- **Network**: Static IP address, stable connectivity

### 1.2 Network Planning

```
┌─────────────────────────────────────────┐
│         External Network (ISP)          │
├─────────────────────────────────────────┤
│                                         │
│    ┌──────────────────────────────┐    │
│    │   Firewall Router (This)     │    │
│    │   - iptables/nftables        │    │
│    │   - VPN Termination          │    │
│    │   - IDS/IPS Integration      │    │
│    └──────────────────────────────┘    │
│            │     │      │               │
│    ┌───────▼─┐ ┌─▼──┐ ┌─▼───────┐    │
│    │   DMZ   │ │VPN │ │Internal │    │
│    │ (10.0.1)│ │    │ │(10.1.0) │    │
│    │ - Web   │ │    │ │ - Apps  │    │
│    │ - DNS   │ │    │ │ - DB    │    │
│    └─────────┘ └────┘ └─────────┘    │
└─────────────────────────────────────────┘
```

### 1.3 Security Boundaries

- **External DMZ**: Restrict to published services only
- **VPN Network**: Encrypted communication only
- **Internal Network**: Block all inbound by default
- **Management**: SSH via VPN or bastion host only

---

## 2. Installation & Configuration

### 2.1 Automated Setup

```bash
# Step 1: Download and verify
curl -O https://your-repo.com/setup_lab.sh
sha256sum -c SHA256SUMS

# Step 2: Run setup (requires root)
sudo bash setup_lab.sh

# Step 3: Verify installation
sudo iptables -L -n
sudo nft list ruleset
sudo systemctl status firewall-compiler
```

### 2.2 Manual Configuration

For systems requiring custom network layouts:

```bash
# 1. Configure network interfaces
sudo vi /etc/network/interfaces

# 2. Setup firewall zones
sudo vi /root/firewall-zones.yaml

# 3. Deploy using compiler
sudo python3 main.py --deploy --zone-config /root/firewall-zones.yaml

# 4. Verify rules
sudo ./verify_deployment.sh
```

### 2.3 System Integration

```bash
# Install as systemd service
sudo cp firewall-compiler.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable firewall-compiler
sudo systemctl start firewall-compiler

# Verify service status
sudo systemctl status firewall-compiler
sudo journalctl -u firewall-compiler -f
```

---

## 3. Hardening Guidelines

### 3.1 Firewall Rule Hardening

```yaml
# Bad (Too Permissive)
- source: "0.0.0.0/0"
  destination: "0.0.0.0/0"
  action: "ACCEPT"  # ❌ Allow all traffic

# Good (Principle of Least Privilege)
- source: "10.0.1.0/24"
  destination: "10.1.1.10"
  protocol: "tcp"
  port: "443"
  action: "ACCEPT"  # ✓ Allow specific traffic only
```

### 3.2 Defense in Depth

1. **Layer 1 - Perimeter**: External firewall rules
2. **Layer 2 - Host-based**: iptables on each server
3. **Layer 3 - Application**: WAF/NGFW rules
4. **Layer 4 - Network Segmentation**: VLANs and zones

### 3.3 Rate Limiting & DDoS Protection

```bash
# Apply rate limiting
iptables -A INPUT -p tcp --dport 80 \
  -m limit --limit 25/minute --limit-burst 100 -j ACCEPT

# Drop excess traffic
iptables -A INPUT -p tcp --dport 80 -j DROP

# Block SYN flood attacks
iptables -N syn-flood
iptables -A syn-flood -p tcp ! --syn -j RETURN
iptables -A syn-flood -p tcp -m limit --limit 1/s --limit-burst 3 -j RETURN
iptables -A syn-flood -j LOG --log-level 7 --log-prefix "SYN Flood: "
iptables -A syn-flood -j DROP
```

### 3.4 Logging & Auditing

```bash
# Enable comprehensive logging
iptables -A INPUT -m state --state NEW -j LOG \
  --log-prefix "[NEW-CONN] " --log-level 6

# Setup log rotation
cat > /etc/logrotate.d/firewall-compiler <<EOF
/var/log/firewall-compiler.log {
    daily
    rotate 30
    compress
    delaycompress
    notifempty
    create 0640 root root
    sharedscripts
    postrotate
        systemctl reload firewall-compiler > /dev/null 2>&1 || true
    endscript
}
EOF
```

---

## 4. Scaling Considerations

### 4.1 Rule Set Scaling

**Small Network** (< 50 rules):
- Single firewall system
- iptables sufficient
- 5-second rule refresh

**Medium Network** (50-500 rules):
- High-availability pair (failover)
- nftables recommended
- 30-second rule refresh
- Redis for state sync

**Large Network** (500+ rules):
- Active-active with load balancing
- Distributed policy engine
- Real-time replication
- Dedicated monitoring cluster

### 4.2 State Synchronization

```bash
# Setup Redis for cluster state
docker run -d --name firewall-redis \
  -p 6379:6379 \
  redis:latest

# Configure cluster mode
export CLUSTER_MODE=true
export REDIS_HOST=firewall-redis
python3 main.py --cluster-mode
```

### 4.3 Performance Tuning

```bash
# Increase connection tracking
echo "net.netfilter.nf_conntrack_max=200000" >> /etc/sysctl.conf

# Tune buffer sizes
echo "net.core.rmem_max=134217728" >> /etc/sysctl.conf
echo "net.core.wmem_max=134217728" >> /etc/sysctl.conf

# Apply changes
sysctl -p
```

---

## 5. High Availability Setup

### 5.1 Active-Passive Failover

```bash
# Install keepalived
sudo apt-get install -y keepalived

# Configure virtual IP
cat > /etc/keepalived/keepalived.conf <<EOF
vrrp_script check_firewall {
    script "/usr/local/bin/check_firewall.sh"
    interval 2
    weight -20
    fall 3
    rise 2
}

vrrp_instance VI_1 {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 100
    advert_int 1
    
    authentication {
        auth_type PASS
        auth_pass swA5AK
    }
    
    virtual_ipaddress {
        192.168.1.100/24
    }
    
    track_script {
        check_firewall
    }
}
EOF

systemctl start keepalived
```

### 5.2 Backup Firewall Configuration

```bash
# On backup firewall
cat > /etc/keepalived/keepalived.conf <<EOF
vrrp_instance VI_1 {
    state BACKUP
    interface eth0
    virtual_router_id 51
    priority 90  # Lower than master
    advert_int 1
    ...rest same as master...
}
EOF
```

---

## 6. Monitoring & Alerting

### 6.1 Key Metrics to Monitor

```
Firewall Metrics:
├── Rule Count (warning if > threshold)
├── Packet Drop Rate (alert if sudden spike)
├── Connection Count (track trending)
├── CPU Usage (alert if > 80%)
├── Memory Usage (alert if > 85%)
└── Blocked Connections (analyze daily)

Network Metrics:
├── Inbound Bandwidth (track vs baseline)
├── Outbound Bandwidth (detect exfiltration)
├── Active Connections (unusual patterns)
├── DNS Queries (detect C2 beacon)
└── Connection Latency (performance degradation)
```

### 6.2 Prometheus Alert Rules

```yaml
groups:
  - name: firewall_alerts
    rules:
      # Alert on high packet drop rate
      - alert: HighPacketDropRate
        expr: rate(firewall_dropped_packets[5m]) > 1000
        for: 5m
        annotations:
          summary: "High packet drop rate detected"
          
      # Alert on high connection tracking
      - alert: HighConntrackUsage
        expr: nf_conntrack_current / nf_conntrack_max > 0.8
        for: 5m
        annotations:
          summary: "Connection tracking at 80% capacity"
          
      # Alert on rule application failure
      - alert: RuleApplyFailure
        expr: firewall_apply_failures > 0
        for: 1m
        annotations:
          summary: "Firewall rule application failed"
```

### 6.3 Dashboard Configuration

Grafana dashboard should display:
- Real-time rule counts
- Traffic heatmap by protocol
- Top blocked IPs
- Policy compliance metrics
- Historical trends

---

## 7. Disaster Recovery

### 7.1 Backup Strategy

```bash
# Daily backup (3 AM)
0 3 * * * /root/firewall-backups/backup_daily.sh

# Weekly backup (Sunday 2 AM)
0 2 * * 0 /root/firewall-backups/backup_weekly.sh

# Backup retention
find /root/firewall-backups -type f -mtime +30 -delete
```

### 7.2 Backup Script

```bash
#!/bin/bash
# backup_daily.sh

BACKUP_DIR="/root/firewall-backups"
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/iptables_${DATE}.backup"

# Backup iptables
iptables-save > "$BACKUP_FILE"
gzip "$BACKUP_FILE"

# Backup nftables
nft list ruleset > "$BACKUP_DIR/nftables_${DATE}.backup"
gzip "$BACKUP_DIR/nftables_${DATE}.backup"

# Upload to offsite location
aws s3 cp "$BACKUP_FILE.gz" s3://firewall-backups/

# Verify backup
if [ $? -eq 0 ]; then
    echo "Backup successful: $BACKUP_FILE"
else
    echo "Backup failed!" | mail -s "Firewall Backup Failed" admin@example.com
fi
```

### 7.3 Disaster Recovery Procedure

```bash
# 1. Stop all traffic to prevent damage
sudo iptables -P INPUT DROP
sudo iptables -P FORWARD DROP

# 2. Identify most recent good backup
ls -lt /root/firewall-backups/iptables_*.backup.gz | head -1

# 3. Restore from backup
sudo gunzip -c /root/firewall-backups/iptables_20240115_030000.backup.gz | \
  sudo iptables-restore

# 4. Verify rules loaded correctly
sudo iptables -L -n | head -20

# 5. Test critical services
curl http://localhost/
ssh localhost echo "SSH OK"

# 6. Re-enable services gradually
sudo systemctl start nginx
sudo systemctl start mysql

# 7. Monitor for issues
sudo journalctl -f -u firewall-compiler
```

---

## 8. Updates & Maintenance

### 8.1 Zero-Downtime Updates

```bash
#!/bin/bash
# rolling_update.sh

# 1. Create snapshot of current state
SNAPSHOT=$(date +%s)
sudo iptables-save > /tmp/firewall_snapshot_${SNAPSHOT}

# 2. Load new rules into kernel (non-atomic)
sudo python3 main.py --deploy --snapshot $SNAPSHOT

# 3. Monitor for errors (5 seconds)
sleep 5
ERROR_COUNT=$(sudo grep -c "ERROR" /var/log/firewall-compiler.log)

if [ $ERROR_COUNT -gt 0 ]; then
    echo "Errors detected, rolling back..."
    sudo iptables-restore < /tmp/firewall_snapshot_${SNAPSHOT}
    exit 1
fi

# 4. Commit changes
echo "Update successful"
rm /tmp/firewall_snapshot_${SNAPSHOT}
```

### 8.2 Policy Updates

```bash
# Schedule regular policy reviews
0 0 1 * * /root/firewall-policy-review.sh

# Automated compliance checks
*/10 * * * * python3 /root/compliance_check.py

# Generate audit reports
0 0 * * 0 python3 /root/generate_audit_report.py
```

---

## 9. Compliance & Auditing

### 9.1 Security Standards

- **PCI-DSS**: Firewall at network boundary, log retention
- **HIPAA**: Encrypted VPN access, audit logging
- **SOC 2**: Change management, incident response
- **ISO 27001**: Information security controls

### 9.2 Audit Log Requirements

```bash
# Log ALL rule changes
-rw------- root root /var/log/firewall-compiler.log

# Retention: 90 days minimum
# Encryption: AES-256
# Offsite copy: Daily to secure storage

# Sample log entry
2024-01-15 10:30:45 INFO [user=admin] Rule added: allow HTTP to 10.0.1.10
2024-01-15 10:31:12 INFO Rule deployment successful (45 rules applied)
2024-01-15 10:35:22 WARN Rule conflict detected: Duplicate rule on line 23
```

---

## 10. Troubleshooting

### 10.1 Common Issues

| Issue | Symptom | Resolution |
|-------|---------|-----------|
| No connectivity | Can't access services | Check rule order, verify ACCEPT rules exist |
| High CPU | CPU > 80% | Reduce logging verbosity, increase logging threshold |
| Memory leak | Growing memory usage | Restart service, check connection tracking limits |
| Rules not applying | Rules in config but not active | Verify syntax, check iptables-restore output |
| VPN disconnects | Periodic VPN drops | Check MTU size, increase timeout values |

### 10.2 Diagnostic Commands

```bash
# Check rule syntax
nft -f /dev/stdin < /tmp/rules.nft

# Validate rule count
iptables -L -n | grep "^Chain" -A 1000 | wc -l

# Monitor packet drops
watch -n 1 'iptables -L -n -v | grep "pkts"'

# Check connection tracking
cat /proc/net/nf_conntrack | wc -l

# Analyze logs
tail -1000 /var/log/firewall-compiler.log | grep ERROR
```

---

## 11. Long-term Operations

### 11.1 Quarterly Reviews

- [ ] License renewals
- [ ] Security updates
- [ ] Performance benchmarking
- [ ] Rule effectiveness analysis
- [ ] Capacity planning
- [ ] Backup integrity verification

### 11.2 Annual Planning

- [ ] Hardware refresh assessment
- [ ] Architecture evaluation
- [ ] Disaster recovery testing
- [ ] Team training updates
- [ ] Budget forecasting
- [ ] Security assessment

---

## 12. Support & Resources

- **Documentation**: `/root/firewall-compiler/docs/`
- **Log Files**: `/var/log/firewall-compiler.log`
- **Backups**: `/root/firewall-backups/`
- **Configuration**: `/etc/firewall-compiler/`

---

**Document Version**: 1.0  
**Last Updated**: 2024-01-15  
**Maintained By**: Security Operations Team  
**Review Cycle**: Quarterly

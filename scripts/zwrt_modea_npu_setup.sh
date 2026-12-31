#!/bin/sh
# SPDX-License-Identifier: MIT
# ZWRT (ZX279132/ZX279133 ZFP NPU + Linux 7.3) Mode A 4-VLAN Zero-CPU Tunnel Setup
#   fpga0.100 (Outbound Plaintext  : LAN -> NPU -> FPGA)
#   fpga0.102 (Outbound Ciphertext : FPGA -> NPU -> WAN)
#   fpga0.101 (Inbound  Ciphertext : WAN -> NPU -> FPGA)
#   fpga0.103 (Inbound  Plaintext  : FPGA -> NPU -> LAN)
set -e

CMD="${1:-status}"
IFACE="${FPGA_IFACE:-fpga0}"
WAN_IF="${WAN_IFACE:-pppoe-wan}"
LAN_BR="${LAN_IFACE:-br-lan}"
VPS_IP="${VPS_ADDR:-203.0.113.88}"
VPS_PORT="${VPS_UDP_PORT:-51820}"
TUN_TABLE=100

case "$CMD" in
    up)
        ip link set "$IFACE" mtu 1970 up
        for vid in 100 101 102 103; do
            ip link show "${IFACE}.${vid}" >/dev/null 2>&1 || \
                ip link add link "$IFACE" name "${IFACE}.${vid}" type vlan id "$vid"
            ip link set "${IFACE}.${vid}" up
        done
        ip link set "${IFACE}.100" mtu 1420
        ip link set "${IFACE}.103" mtu 1420
        ip addr replace 169.254.100.1/30 dev "${IFACE}.100"
        ip addr replace 169.254.102.1/30 dev "${IFACE}.102"
        ip addr replace 169.254.101.1/30 dev "${IFACE}.101"
        ip addr replace 169.254.103.1/30 dev "${IFACE}.103"
        sysctl -qw net.ipv4.ip_forward=1
        sysctl -qw "net.ipv4.conf.${IFACE}.102.rp_filter=0"
        sysctl -qw "net.ipv4.conf.${IFACE}.103.rp_filter=0"
        ip route replace default dev "${IFACE}.100" table "$TUN_TABLE"
        ip rule del fwmark 0x64 lookup "$TUN_TABLE" 2>/dev/null || true
        ip rule add fwmark 0x64 lookup "$TUN_TABLE" priority 100
        nft list table inet fpga_modea >/dev/null 2>&1 && nft delete table inet fpga_modea
        nft -f - <<EOF
table inet fpga_modea {
    flowtable ft_npu {
        hook ingress priority -10;
        devices = { $LAN_BR, $WAN_IF, ${IFACE}.100, ${IFACE}.101, ${IFACE}.102, ${IFACE}.103 };
        flags offload;
    }
    chain forward {
        type filter hook forward priority -5; policy accept;
        ct state established,related flow add @ft_npu
        iifname "${IFACE}.102" oifname "$WAN_IF" accept
        iifname "${IFACE}.103" oifname "$LAN_BR" accept
    }
    chain prerouting {
        type filter hook prerouting priority -150; policy accept;
        iifname "$WAN_IF" ip saddr $VPS_IP udp sport $VPS_PORT meta mark set 0x65
    }
}
EOF
        echo "Mode A 4-VLAN NPU offload interfaces (${IFACE}.100..103) UP (VPS ${VPS_IP}:${VPS_PORT})"
        ;;
    down)
        nft delete table inet fpga_modea 2>/dev/null || true
        ip rule del fwmark 0x64 lookup "$TUN_TABLE" 2>/dev/null || true
        ip route flush table "$TUN_TABLE" 2>/dev/null || true
        for vid in 100 101 102 103; do
            ip link del "${IFACE}.${vid}" 2>/dev/null || true
        done
        echo "Mode A 4-VLAN teardown complete"
        ;;
    *)
        ip -d -s link show "$IFACE" || true
        for vid in 100 101 102 103; do ip -s link show "${IFACE}.${vid}" 2>/dev/null || true; done
        ;;
esac

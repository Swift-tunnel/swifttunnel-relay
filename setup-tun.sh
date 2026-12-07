#!/usr/bin/env bash
# setup-tun.sh — Configure TUN device and iptables for relay TUN forwarding
#
# Run once on each relay server before enabling RELAY_TCP_ENABLED=true and/or
# RELAY_TUN_UDP=true. Safe to rerun, and rerun it after changing any of the
# TUN_TCP_LIMIT_MODE / TUN_*_PER_DST settings in section 8.
# Requires root privileges.

set -euo pipefail

TUN_SUBNET="10.200.0.0/16"
TUN_DEVICE="swifttun0"

echo "=== SwiftTunnel TUN Setup ==="

# 1. Load TUN kernel module
if ! lsmod | grep -q "^tun "; then
    echo "[+] Loading tun kernel module..."
    modprobe tun
else
    echo "[=] tun module already loaded"
fi

# Persist across reboots
if ! grep -q "^tun$" /etc/modules-load.d/*.conf 2>/dev/null; then
    echo "tun" > /etc/modules-load.d/swifttunnel-tun.conf
    echo "[+] Added tun to /etc/modules-load.d/swifttunnel-tun.conf"
fi

# 2. Enable IP forwarding
current_forward=$(sysctl -n net.ipv4.ip_forward)
if [ "$current_forward" != "1" ]; then
    echo "[+] Enabling net.ipv4.ip_forward..."
    sysctl -w net.ipv4.ip_forward=1
else
    echo "[=] IP forwarding already enabled"
fi

# Persist
if ! grep -q "net.ipv4.ip_forward=1" /etc/sysctl.d/*.conf 2>/dev/null; then
    echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-swifttunnel.conf
    echo "[+] Persisted IP forwarding to /etc/sysctl.d/99-swifttunnel.conf"
fi

# 3. Raise UDP socket buffer ceilings for relay burst handling
#
# Only raise *_max ceilings (not *_default) so the relay's explicit
# SO_RCVBUF/SO_SNDBUF setsockopt calls succeed without inflating every
# unrelated socket on the host to multi-megabyte buffers.
cat > /etc/sysctl.d/98-swifttunnel-relay-buffers.conf <<'EOF'
net.core.rmem_max=16777216
net.core.wmem_max=16777216
EOF
sysctl --system >/dev/null
echo "[+] Applied relay socket buffer max sysctls"

# 4. Detect primary outbound interface
PRIMARY_IF=$(ip route show default | awk '/default/ {print $5; exit}')
if [ -z "$PRIMARY_IF" ]; then
    echo "[!] Could not detect primary interface, defaulting to eth0"
    PRIMARY_IF="eth0"
fi
echo "[*] Primary interface: $PRIMARY_IF"

# 5. NAT masquerade for TUN subnet
if ! iptables -t nat -C POSTROUTING -o "$PRIMARY_IF" -s "$TUN_SUBNET" -j MASQUERADE 2>/dev/null; then
    echo "[+] Adding MASQUERADE rule for $TUN_SUBNET..."
    iptables -t nat -A POSTROUTING -o "$PRIMARY_IF" -s "$TUN_SUBNET" -j MASQUERADE
else
    echo "[=] MASQUERADE rule already exists"
fi

# 6. TCP MSS clamping to avoid fragmentation through the tunnel
# swifttun0 runs at MTU 1400. Use a worst-case IPv4+TCP header budget (60)
# so large TCP/API asset responses do not rely on PMTU discovery or fragments.
TCP_MSS=1340

iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -s "$TUN_SUBNET" -j TCPMSS --set-mss 1424 2>/dev/null || true

if ! iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -s "$TUN_SUBNET" -j TCPMSS --set-mss "$TCP_MSS" 2>/dev/null; then
    echo "[+] Adding TCP MSS clamping rule ($TCP_MSS)..."
    iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -s "$TUN_SUBNET" -j TCPMSS --set-mss "$TCP_MSS"
else
    echo "[=] TCP MSS clamping rule already exists"
fi

# 7. FORWARD rules — deterministic ordering (return traffic, forbidden DROPs, then outbound ACCEPT)
while iptables -D FORWARD -i "$TUN_DEVICE" -o "$PRIMARY_IF" -s "$TUN_SUBNET" -j ACCEPT 2>/dev/null; do
    :
done
while iptables -D FORWARD -i "$PRIMARY_IF" -o "$TUN_DEVICE" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do
    :
done

FORBIDDEN_FORWARD_DESTS=(
    "0.0.0.0/8"
    "10.0.0.0/8"
    "100.64.0.0/10"
    "127.0.0.0/8"
    "169.254.0.0/16"
    "172.16.0.0/12"
    "192.168.0.0/16"
    "224.0.0.0/4"
    "240.0.0.0/4"
)
for dst in "${FORBIDDEN_FORWARD_DESTS[@]}"; do
    while iptables -D FORWARD -i "$TUN_DEVICE" -d "$dst" -j DROP 2>/dev/null; do
        :
    done
done

# Insert from bottom to top at position 1 so final top-to-bottom order is:
#   1. Return traffic (PRIMARY_IF -> TUN_DEVICE, RELATED,ESTABLISHED) -> ACCEPT
#   2..10. Forbidden private/reserved/IMDS destinations from TUN_DEVICE -> DROP
#   11. Outbound TUN_DEVICE -> PRIMARY_IF -> ACCEPT
echo "[+] Installing ordered FORWARD rules for $TUN_DEVICE <-> $PRIMARY_IF..."
iptables -I FORWARD 1 -i "$TUN_DEVICE" -o "$PRIMARY_IF" -s "$TUN_SUBNET" -j ACCEPT
for dst in "${FORBIDDEN_FORWARD_DESTS[@]}"; do
    iptables -I FORWARD 1 -i "$TUN_DEVICE" -d "$dst" -j DROP
done
iptables -I FORWARD 1 -i "$PRIMARY_IF" -o "$TUN_DEVICE" -m state --state RELATED,ESTABLISHED -j ACCEPT

# 8. Per-destination TCP limits on traffic leaving the TUN
TUN_TCP_LIMIT_MODE="${TUN_TCP_LIMIT_MODE:-observe}"
TUN_SYN_PER_DST_PER_SEC="${TUN_SYN_PER_DST_PER_SEC:-50}"
TUN_SYN_PER_DST_BURST="${TUN_SYN_PER_DST_BURST:-100}"
TUN_CONN_PER_DST="${TUN_CONN_PER_DST:-1024}"

case "$TUN_TCP_LIMIT_MODE" in
    off|observe|enforce) ;;
    *)
        echo "[!] TUN_TCP_LIMIT_MODE must be off, observe or enforce (got '$TUN_TCP_LIMIT_MODE')" >&2
        exit 1
        ;;
esac
for value in "$TUN_SYN_PER_DST_PER_SEC" "$TUN_SYN_PER_DST_BURST" "$TUN_CONN_PER_DST"; do
    case "$value" in
        ''|*[!0-9]*|0)
            echo "[!] TUN_SYN_PER_DST_PER_SEC, TUN_SYN_PER_DST_BURST and TUN_CONN_PER_DST must be positive integers" >&2
            exit 1
            ;;
    esac
done

iptables -L FORWARD -n --line-numbers \
    | awk '/\/\* swifttunnel-tcp-/ {print $1}' \
    | sort -rn \
    | while read -r number; do
        iptables -D FORWARD "$number"
    done

if [ "$TUN_TCP_LIMIT_MODE" = "off" ]; then
    echo "[=] Per-destination TCP limits off"
else
    action=()
    if [ "$TUN_TCP_LIMIT_MODE" = "enforce" ]; then
        action=(-j DROP)
    fi
    echo "[+] Adding per-destination TCP limits ($TUN_TCP_LIMIT_MODE): ${TUN_SYN_PER_DST_PER_SEC} SYN/s (burst ${TUN_SYN_PER_DST_BURST}) and ${TUN_CONN_PER_DST} open connections per destination"
    iptables -I FORWARD 1 -i "$TUN_DEVICE" -s "$TUN_SUBNET" -p tcp --syn \
        -m comment --comment swifttunnel-tcp-syn-rate \
        -m hashlimit --hashlimit-name st_syn_dst --hashlimit-mode dstip \
        --hashlimit-above "${TUN_SYN_PER_DST_PER_SEC}/second" \
        --hashlimit-burst "$TUN_SYN_PER_DST_BURST" \
        ${action[@]+"${action[@]}"}
    iptables -I FORWARD 1 -i "$TUN_DEVICE" -s "$TUN_SUBNET" -p tcp --syn \
        -m comment --comment swifttunnel-tcp-conn-count \
        -m connlimit --connlimit-above "$TUN_CONN_PER_DST" --connlimit-mask 32 --connlimit-daddr \
        ${action[@]+"${action[@]}"}
fi

# 9. Persist iptables rules
if command -v netfilter-persistent &>/dev/null; then
    netfilter-persistent save
    echo "[+] Saved iptables rules via netfilter-persistent"
elif command -v iptables-save &>/dev/null; then
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || \
    iptables-save > /etc/iptables.rules 2>/dev/null || \
    echo "[!] Could not auto-persist iptables rules. Save manually."
fi

echo ""
echo "=== TUN setup complete ==="
echo "Next steps:"
echo "  1. Set RELAY_TCP_ENABLED=true and/or RELAY_TUN_UDP=true in the relay service environment"
echo "  2. Restart the relay: sudo systemctl restart v3-relay"
echo "  3. Verify the relay brought swifttun0 up with 10.200.0.1/16 assigned"
echo "  4. After a week of real traffic, read the TCP limit counters: iptables -nvL FORWARD | grep swifttunnel-tcp"

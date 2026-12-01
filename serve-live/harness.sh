#!/bin/bash
# odhcpd serve-live harness. Brings odhcpd up in a netns with ubusd + the
# fake-netifd ubus provider (so it has a servable prefix), then drives a
# SEQUENCE of DHCPv6 SOLICITs (a valid one, a battery of malformed variants,
# then a valid one again) from the client side against the one odhcpd instance,
# and reports whether it served, stayed up across the battery, and still served.
# usage: harness.sh <odhcpd> <fake-netifd> <deps-lib> <client.py> <t1,t2,...>
# prints: served_setup, first_served, survived_battery, final_served.
set -u
ODHCPD="$1"; FAKE="$2"; DEPSLIB="$3"; CLIENT="$4"
SEQ="${5:-solicit,trunc_opt,bad_optlen,empty_ia,giant_ia,solicit}"
NS="odhd_$$"; C=veth-c; S=veth-s
WORK=$(mktemp -d)
SOCKDIR=/var/run/ubus
UBUSD="${DEPSLIB%/lib}/sbin/ubusd"
CLILOG="$WORK/cli.log"; ODLOG="$WORK/odhcpd.log"

cat > "$WORK/dhcp" <<EOF
config odhcpd 'odhcpd'
	option maindhcp '0'
	option leasefile '$WORK/odhcpd.leases'
	option leasetrigger '/bin/true'

config dhcp 'lan'
	option interface 'lan'
	option dhcpv6 'server'
	option dhcpv6_pd '1'
	option ra 'server'
	option ignore '0'
EOF

nsx() { sudo ip netns exec "$NS" "$@"; }
cleanup() {
    nsx pkill -x odhcpd 2>/dev/null
    nsx pkill -x fake-netifd 2>/dev/null
    nsx pkill -x ubusd 2>/dev/null
    sudo rm -f "$SOCKDIR/ubus.sock" 2>/dev/null
    sudo ip netns del "$NS" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

sudo ip netns add "$NS"
nsx ip link add "$C" type veth peer name "$S"
nsx sysctl -q net.ipv6.conf.$C.accept_dad=0 net.ipv6.conf.$S.accept_dad=0
nsx sysctl -q net.ipv6.conf.$S.forwarding=1
nsx ip link set lo up
nsx ip link set "$C" mtu 1500 up
nsx ip link set "$S" mtu 1500 up
nsx ip -6 addr add 2001:db8:1::1/64 dev "$S" nodad
for i in $(seq 1 20); do
    [ "$(nsx ip -6 -o addr show scope link | grep -c inet6)" -ge 2 ] && break; sleep 0.3
done

# ubus daemon on the default socket (odhcpd/fake-netifd use ubus_connect(NULL))
sudo pkill -x ubusd 2>/dev/null; sudo rm -f "$SOCKDIR/ubus.sock"
sudo mkdir -p "$SOCKDIR"
nsx env LD_LIBRARY_PATH="$DEPSLIB" "$UBUSD" &
for i in $(seq 1 20); do [ -S "$SOCKDIR/ubus.sock" ] && break; sleep 0.2; done

# fake-netifd publishes network.interface (lan -> veth-s) with an ipv6-prefix
nsx env LD_LIBRARY_PATH="$DEPSLIB" "$FAKE" "$S" > "$WORK/fake.log" 2>&1 &
sleep 0.5
# odhcpd: reads uci -c, connects ubus, dumps the prefix, binds DHCPv6/RA on veth-s
nsx env LD_LIBRARY_PATH="$DEPSLIB" "$ODHCPD" -c "$WORK/dhcp" -l 7 > "$ODLOG" 2>&1 &
sleep 2.5

served_setup=$(nsx ss -ulnp 2>/dev/null | grep -c ':547')

# Drive the sequence against the one odhcpd instance.
first_served=err; final_served=no; survived=yes
IFS=',' read -ra TEMPLATES <<< "$SEQ"
n=${#TEMPLATES[@]}; i=0
for t in "${TEMPLATES[@]}"; do
    i=$((i+1))
    nsx python3 -I "$CLIENT" "$C" "$t" > "$CLILOG" 2>&1
    a=$(grep -E "^advert=" "$CLILOG" | cut -d= -f2)
    h=$(grep -E "^has_addr_or_prefix=" "$CLILOG" | cut -d= -f2)
    nsx pgrep -x odhcpd >/dev/null 2>&1 || survived=no
    [ $i -eq 1 ] && { [ "$a" = yes ] && [ "$h" = yes ] && first_served=yes || first_served=no; }
    [ $i -eq $n ] && { [ "$a" = yes ] && [ "$h" = yes ] && final_served=yes || final_served=no; }
    echo "seq[$i/$n] $t -> advert=$a has_addr=$h alive=$(nsx pgrep -x odhcpd >/dev/null 2>&1 && echo yes || echo no)"
done

echo "=== odhcpd log (tail) ==="; tail -6 "$ODLOG"
echo "=== result ==="
echo "served_setup=$served_setup"
echo "first_served=$first_served"
echo "survived_battery=$survived"
echo "final_served=$final_served"

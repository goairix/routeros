#!/bin/sh
# Linux/root integration regression: pin the old gateway MAC for both IP stacks.
# All links, routes, sysctls and nft operations stay in throwaway namespaces.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export PYTHONPATH="$here"
tag="tg$$"
c=${tag}c; r=${tag}r; s=${tag}s
for ns in "$c" "$r" "$s"; do if ip netns list | grep -q "^$ns "; then exit 2; fi; done
trap 'for ns in "$c" "$r" "$s"; do ip netns del "$ns" 2>/dev/null || :; done' EXIT
for ns in "$c" "$r" "$s"; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip -n "$r" link add ens18 type veth peer name client netns "$c"
ip -n "$r" link add ens19 type veth peer name server netns "$s"
for d in ens20 ens21 ens22; do ip -n "$r" link add "$d" type dummy; done
for d in ens18 ens19 ens20 ens21 ens22; do ip -n "$r" link set "$d" up; done
ip -n "$c" link set client up
ip -n "$s" link set server up
for row in "$c client 20 10" "$r ens18 20 2" "$r ens18 20 1" "$r ens19 21 2" "$s server 21 10"; do
    set -- $row
    ip -n "$1" addr add "198.18.$3.$4/24" dev "$2"
    ip -n "$1" -6 addr add "2001:db8:$3::$4/64" dev "$2" nodad
done
ip -n "$c" route add default via 198.18.20.1
ip -n "$c" -6 route add default via 2001:db8:20::1
ip -n "$s" route add default via 198.18.21.2
ip -n "$s" -6 route add default via 2001:db8:21::2
mac=$(ip -n "$r" -j link show ens18 | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["address"])')
ip -n "$c" neigh replace 198.18.20.1 dev client lladdr "$mac" nud permanent
ip -n "$c" -6 neigh replace 2001:db8:20::1 dev client lladdr "$mac" nud permanent
gate() { ip netns exec "$r" python3 -c "import quorum_fenced_guest as g; $1"; }
pass() {
    ip netns exec "$c" ping -c 1 -W 1 198.18.21.10 >/dev/null
    ip netns exec "$c" ping -6 -c 1 -W 1 2001:db8:21::10 >/dev/null
}
blocked() {
    if ip netns exec "$c" ping -c 1 -W 1 198.18.21.10 >/dev/null; then exit 1; fi
    if ip netns exec "$c" ping -6 -c 1 -W 1 2001:db8:21::10 >/dev/null; then exit 1; fi
}
gate 'g.nft_set(); g.kernel_switch(True)'
blocked
gate 'g.nft_set("a"*24); assert g.nft_state()=="grant-"+"a"*24'
pass
ip -n "$r" addr del 198.18.20.1/24 dev ens18
ip -n "$r" -6 addr del 2001:db8:20::1/64 dev ens18
# With cached MACs both families still get through even with the VIPs withdrawn.
pass
gate 'g.nft_set(); assert g.nft_state()=="parked"'
blocked
# Control packets addressed to the peer remain local to the guest.
ip netns exec "$c" ping -c 1 -W 1 198.18.20.2 >/dev/null
ip netns exec "$c" ping -6 -c 1 -W 1 2001:db8:20::2 >/dev/null
gate 'g.close_transit(); assert g.out("sysctl","-n",*g.SWITCHES).splitlines()==["0","0"]'
echo "cached-MAC IPv4 and IPv6 forwarding and local control traffic verified"

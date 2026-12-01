#!/bin/sh
# Run INSIDE a previously configured and parked RouterOS candidate-B lab guest.
# Requires the existing lab HA sysctl, firewall and gated keepalived units.
set -eu
umask 077
case "$(hostname -s)" in routeros-lab-a|routeros-lab-b) ;; *) echo 'unexpected guest' >&2; exit 2;; esac
test "$(id -u)" = 0
test -f /etc/sysctl.d/99-routeros-lab-ha.conf
test -f /etc/systemd/system/keepalived.service.d/routeros-lab-quorum.conf
test "$(systemctl is-enabled keepalived 2>/dev/null || true)" = disabled
test "$(systemctl show keepalived -p ActiveState --value)" = inactive
test ! -e /run/routeros-lab-quorum-grant
if systemctl is-active --quiet nftables || systemctl is-enabled --quiet nftables; then
    echo "This lab uses routeros-lab-firewall.service; a second nftables loader is active/enabled" >&2
    exit 1
fi
gate=/usr/local/sbin/routeros-lab-transit-gate
legacy=/usr/local/sbin/routeros-lab-quorum-gate
unit=routeros-lab-transit-gate.service
saved=/var/lib/routeros-lab-transit
drop=60-routeros-lab-transit.conf
sysctl=/etc/sysctl.d/zz-routeros-lab-transit.conf
mode=${1:-install}
case "$mode" in install|remove) ;; *) exit 2;; esac
stage=$(mktemp -d /usr/local/sbin/.routeros-gate.XXXXXX)
trap 'rm -rf "$stage"' EXIT
if [ "$mode" = remove ]; then
    test -f "$saved/original-gate"
    "$gate" park
    systemctl disable --now "$unit"
    for service in systemd-networkd frr keepalived routeros-lab-firewall; do
        rm -f "/etc/systemd/system/$service.service.d/$drop"
    done
    rm -f "/etc/systemd/system/$unit" "$sysctl"
    install -m 0700 "$saved/original-gate" "$stage/orig"
    mv -f "$stage/orig" "$legacy"
    systemctl daemon-reload
    # Both kernel switches stay OFF. The operator can now restore the previous
    # baseline explicitly, including its original sysctls for both families.
    nft delete table inet routeros_lab_transit
    rm -f "$gate" "$saved/original-gate"
    exit
fi
src=$(dirname "$0")/quorum_fenced_guest.py
test -f "$src"; test -f "$legacy"
install -d -m 0700 "$saved"
if [ ! -e "$saved/original-gate" ]; then install -m 0700 "$legacy" "$saved/original-gate"; fi
install -m 0700 "$src" "$stage/entry"
mv -f "$stage/entry" "$gate"
"$gate" tighten
"$gate" parked
cat >"$sysctl" <<'SYSCTL'
# Kernel defaults at cold boot; only a live grant enables both families.
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
SYSCTL
cat >"/etc/systemd/system/$unit" <<'UNIT'
[Unit]
Description=Close lab transit before network configuration
DefaultDependencies=no
After=local-fs.target systemd-sysctl.service nftables.service
Before=network-pre.target systemd-networkd.service frr.service keepalived.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/routeros-lab-transit-gate init
RemainAfterExit=yes
[Install]
WantedBy=sysinit.target
UNIT
for service in systemd-networkd frr keepalived routeros-lab-firewall; do
    dir="/etc/systemd/system/$service.service.d"
    install -d "$dir"
    cat >"$dir/$drop" <<'ORDER'
[Unit]
Requires=routeros-lab-transit-gate.service
After=routeros-lab-transit-gate.service
ORDER
done
cat >>"/etc/systemd/system/keepalived.service.d/$drop" <<'STOP'
[Service]
ExecStopPost=/usr/local/sbin/routeros-lab-transit-gate tighten
STOP
cat >"$stage/adapter" <<'ADAPTER'
#!/bin/sh
exec /usr/local/sbin/routeros-lab-transit-gate "$@"
ADAPTER
chmod 0700 "$stage/adapter"
mv -f "$stage/adapter" "$legacy"
systemctl daemon-reload
systemctl enable --now "$unit"
"$legacy" parked
"$legacy" status

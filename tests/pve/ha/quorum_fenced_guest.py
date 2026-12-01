#!/usr/bin/python3
"""PVE lab only: receipt of scoped authority gates both the VIPs and all L3 transit."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

# /run is tmpfs. A durable host allocation cannot authorize a new guest boot by itself.
TOKEN = Path("/run/routeros-lab-quorum-grant")
# This dedicated inet FORWARD hook runs before the lab's normal stateful ACL.
TABLE = "routeros_lab_transit"
CHAIN = "admission"
PRIO = -310
# The LAN and both WANs each require an IPv4 and a non-tentative IPv6 address.
VIPS = sorted(
    (str(ipaddress.ip_address(ip)), f"ens{18+n}", False)
    for n in range(3)
    for ip in (f"198.18.{20+n}.1", f"2001:db8:220:{n}::1")
)
SWITCHES = ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding")


def out(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def transaction(token=None):
    """nft applies the hook, default drop and single verdict in one netlink batch."""
    if token is not None and not re.fullmatch(r"[0-9a-f]{24}", token):
        raise ValueError("invalid grant")
    verdict, tag = ("accept", "grant-" + token) if token else ("drop", "parked")
    return (
        f"add table inet {TABLE}\n"
        f"add chain inet {TABLE} {CHAIN} {{ type filter hook forward priority {PRIO}; policy drop; }}\n"
        f"flush chain inet {TABLE} {CHAIN}\n"
        f'add rule inet {TABLE} {CHAIN} counter {verdict} comment "{tag}"\n'
    )


def nft_state():
    """Verify hook properties AND rule contents, including the current token."""
    records = json.loads(out("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
    chains = [r["chain"] for r in records if "chain" in r]
    rules = [r["rule"] for r in records if "rule" in r]
    if len(chains) != 1 or len(rules) != 1:
        return "invalid"
    c, r = chains[0], rules[0]
    if tuple(c.get(k) for k in ("name", "type", "hook", "prio", "policy")) != (
        CHAIN,
        "filter",
        "forward",
        PRIO,
        "drop",
    ):
        return "invalid"
    if r["chain"] != CHAIN or len(r["expr"]) != 2 or set(r["expr"][0]) != {"counter"}:
        return "invalid"
    tag = r.get("comment", "")
    if r["expr"][1] == {"drop": None} and tag == "parked":
        return "parked"
    if r["expr"][1] == {"accept": None} and re.fullmatch(r"grant-[0-9a-f]{24}", tag):
        return tag
    return "invalid"


def nft_set(token=None):
    subprocess.run(["nft", "-f", "-"], input=transaction(token), text=True, check=True)
    if nft_state() != ("grant-" + token if token else "parked"):
        raise RuntimeError("transit gate readback mismatch")


def kernel_switch(enabled):
    """Set both kernel forwarding switches under the protection of the nftables hook."""
    value = str(int(enabled))
    subprocess.run(
        ["sysctl", "-q", "-w", *(name + "=" + value for name in SWITCHES)], check=True
    )
    if enabled:
        # ip_forward changes router/host defaults. Preserve the lab's validated
        # multi-WAN reverse-path setting for both WANs and clients.
        subprocess.run(
            [
                "sysctl",
                "-q",
                "-w",
                *(
                    f"net.ipv4.conf.{n}.rp_filter=0"
                    for n in (
                        "all",
                        "default",
                        "ens18",
                        "ens19",
                        "ens20",
                        "ens21",
                        "ens22",
                    )
                ),
            ],
            check=True,
        )


def close_transit():
    # Close the entire forward hook first, including established conntrack flows.
    # Even if nft rejects a transaction, stop kernel forwarding before returning.
    try:
        nft_set()
    finally:
        kernel_switch(False)


def cold_init():
    """A reboot starts with no authority, even when the former VM was primary."""
    close_transit()
    if (
        TOKEN.exists()
        or nft_state() != "parked"
        or out("sysctl", "-n", *SWITCHES).splitlines() != ["0", "0"]
    ):
        raise RuntimeError("cold start must be fenced with no live grant")


def obs():
    addrs = {a for a, _, _ in VIPS}
    vips = [
        (
            v["local"],
            i["ifname"],
            bool(
                v.get("tentative")
                or v.get("dadfailed")
                or {"tentative", "dadfailed"}.intersection(v.get("flags", ()))
            ),
        )
        for i in json.loads(out("ip", "-j", "addr"))
        for v in i["addr_info"]
        if v["local"] in addrs
    ]
    return dict(
        unit=out("systemctl", "show", "-p", "ActiveState", "--value", "keepalived"),
        token=TOKEN.read_text().strip() if TOKEN.exists() else "",
        vips=sorted(vips),
        transit=nft_state(),
        forwarding=out("sysctl", "-n", *SWITCHES).splitlines(),
    )


def owner_ready(state, token):
    return (
        state["unit"] == "active" and state["token"] == token and state["vips"] == VIPS
    )


def parked():
    """Refuse a handoff if this guest still has any address, token or transit privilege."""
    state = obs()
    if state != dict(
        unit="inactive", token="", vips=[], transit="parked", forwarding=["0", "0"]
    ):
        raise RuntimeError(f"not parked: {state}")


def holding(token):
    state = obs()
    if not (
        owner_ready(state, token)
        and state["transit"] == "grant-" + token
        and state["forwarding"] == ["1", "1"]
    ):
        raise RuntimeError(f"not holding: {state}")


def park():
    """Fence cached-MAC traffic while the current token and addresses still exist."""
    close_transit()
    TOKEN.unlink(missing_ok=True)
    subprocess.run(["systemctl", "stop", "keepalived"], check=True)
    parked()


def grant(token):
    """Open the transit gate last, after the current token and every VIP have been verified."""
    """Admit a verified owner and restore the closed state on partial failure."""
    parked()
    with TOKEN.open("x") as out_token:
        out_token.write(token)
    try:
        subprocess.run(["systemctl", "start", "keepalived"], check=True)
        for _ in range(35):
            state = obs()
            if owner_ready(state, token) and state["transit"] == "parked":
                break
            time.sleep(0.025)
        else:
            raise RuntimeError("VIPs not ready")
        # Kernel switches can open separately. The nft base hook still blocks
        # both families until the last atomic transaction releases the grant.
        kernel_switch(True)
        state = obs()
        if not owner_ready(state, token) or state["transit"] != "parked":
            raise RuntimeError("grant or addresses changed")
        nft_set(token)
        holding(token)
    except BaseException:
        try:
            close_transit()
        finally:
            TOKEN.unlink(missing_ok=True)
            subprocess.run(["systemctl", "stop", "keepalived"], check=True)
        raise


def main():
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
    action = sys.argv[1]
    if action == "init":
        cold_init()
        return
    if action == "tighten":
        # Called by cold boot and by systemd ExecStopPost. Do not acquire the
        # caller's operation lock: park waits for systemd to finish stop hooks.
        close_transit()
        return
    if action == "status":
        print(json.dumps(obs()))
        return
    if action not in ("park", "parked", "grant", "holding"):
        raise ValueError(action)
    enabled = subprocess.run(
        ["systemctl", "is-enabled", "keepalived"], text=True, capture_output=True
    )
    if (
        enabled.stdout.strip() != "disabled"
        or out("findmnt", "-n", "-o", "FSTYPE", "--target", "/run") != "tmpfs"
    ):
        raise RuntimeError("unexpected boot admission configuration")
    with open("/run/routeros-lab-transit.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "park":
            park()
        elif action == "parked":
            parked()
        else:
            token = sys.argv[2]
            if not re.fullmatch(r"[0-9a-f]{24}", token):
                raise ValueError("invalid grant")
            if action == "grant":
                grant(token)
            else:
                holding(token)


if __name__ == "__main__":
    main()

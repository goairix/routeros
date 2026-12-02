"""Check OSPF and eBGP forwarding and provider-side publications during a WAN-only fault."""
import json
import time


def prepare(root, stack, c, a, b, inside, cfg, Router, run, bgp):
    user = Router(root, "user", stack)
    c.ip("link", "add", "edge", "type", "veth", "peer", "name", "host")
    c.ip("link", "set", "host", "netns", user.ns)
    user.ip("link", "set", "host", "up")
    c.ip("link", "set", "edge", "up")
    for af, stem, size in [("-4", "10.93.0.", "/24"), ("-6", "fd93::", "/64")]:
        flag = ["nodad"] if af == "-6" else []
        for r, dev, h in [(c, "edge", 1), (user, "host", 2)]:
            r.ip("addr", "add", stem + str(h) + size, "dev", dev, *flag)
        user.ip(af, "route", "add", "default", "via", stem + "1")
        inside.ip(
            af,
            "route",
            "add",
            stem + "0" + size,
            "via",
            "fd81:ca::1" if flag else "192.0.2.1",
        )
        b.ip(
            af,
            "route",
            "add",
            stem + "0" + size,
            "via",
            "fd81:2::1" if flag else "10.81.2.1",
        )
    run(
        "ip",
        "netns",
        "exec",
        c.ns,
        "sh",
        "-ec",
        'mount -t proc proc /proc; echo "0 0" > /proc/sys/net/ipv4/ping_group_range; echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding',
    )
    lines = []
    for i, carrier in ((1, a), (2, b)):
        line = {"name": f"ISP{i}"}
        for fam, stem, size in [
            ("ipv4", f"10.81.{i}.", "/24"),
            ("ipv6", f"fd81:{i}::", "/64"),
        ]:
            flag = ["nodad"] if fam == "ipv6" else []
            for h in (3, 4):
                carrier.ip("addr", "add", stem + str(h) + size, "dev", f"wan{i}", *flag)
            line[fam] = dict(
                dev=f"wan{i}",
                source=stem + "1",
                gateway=stem + "2",
                targets=[stem + str(h) for h in (2, 3, 4)],
            )
        lines.append(line)
    cfg["wan"] = {
        "format": 1,
        "policy": dict(
            mode="failover",
            preferred="ISP1",
            nodes=[dict(name="local", ingress=["edge", "lan0"], lines=lines)],
        ),
    }
    for i, (af, prefix, host) in enumerate(
        [
            ("ipv4", "203.0.113.0/24", "203.0.113.1/24"),
            ("ipv6", "2001:db8:85::/64", "2001:db8:85::1/64"),
        ]
    ):
        b.ip("addr", "add", host, "dev", "lo", *(["nodad"] if i else []))
        bgp(b, "router bgp 65022", f"address-family {af} unicast", f"network {prefix}")
        cfg["protocols"]["nodes"]["local"]["bgp"]["neighbors"].append(
            dict(
                address="fd81:2::2" if i else "10.81.2.2",
                remote_as=65022,
                **{"import": [prefix]},
            )
        )
    bgp(a, f"dump bgp updates {a.frr/'incoming.mrt'}")
    return user


def check(c, a, b, inside, prefixes, user, wait, learned, events, run):
    def health():
        return json.loads(c.cli("wan", "show").stdout)["families"]

    wait(
        lambda: all(
            all(
                line["observation"]["monitor"]["health"] == "healthy"
                for line in f["lines"]
            )
            for f in health()
        ),
        20,
    )
    # UDP uses the same classification hooks as normal Internet connections.
    for router, addr in [
        (inside, "198.51.100.1"),
        (inside, "2001:db8:81::1"),
        (b, "203.0.113.1"),
        (b, "2001:db8:85::1"),
    ]:
        router.spawn(
            "echo-" + addr,
            "python3",
            "-c",
            "import socket,sys;s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[1],8888));exec('while True:\\n d,p=s.recvfrom(128);s.sendto(d,p)')",
            addr,
        )

    def echo(addr):
        return (
            run(
                "ip",
                "netns",
                "exec",
                user.ns,
                "python3",
                "-c",
                "import socket,sys;s=socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(1);s.connect((sys.argv[1],8888));s.send(b'wan');assert s.recv(8)==b'wan'",
                addr,
                check=False,
            ).returncode
            == 0
        )

    for addr in ["198.51.100.1", "2001:db8:81::1", "203.0.113.1", "2001:db8:85::1"]:
        wait(lambda: echo(addr), 20)
    start = time.time()
    run(
        "ip",
        "netns",
        "exec",
        a.ns,
        "nft",
        "-f",
        "-",
        input="table ip probe_loss {\n chain incoming { type filter hook input priority 0; ip protocol icmp drop; }\n}\n",
    )
    wait(lambda: health()[0]["exits"] == ["ISP2"])
    assert health()[1]["exits"] == ["ISP1"]
    assert echo("198.51.100.1") and echo("2001:db8:85::1")
    for prefix, peer in zip(prefixes, ("10.81.1.1", "fd81:1::1")):
        assert learned(a, prefix, peer)
    run("ip", "netns", "exec", a.ns, "nft", "delete", "table", "ip", "probe_loss")
    wait(lambda: health()[0]["exits"] == ["ISP1"])
    assert not any(
        t >= int(start) and direction == "withdraw" and p in prefixes
        for t, _, direction, p in events(a.frr / "incoming.mrt")
    )

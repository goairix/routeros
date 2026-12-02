"""Two independent providers with identical test destinations, no physical uplinks."""
import json
import os
import subprocess
import sys


def run(*args, **options):
    return subprocess.run(args, check=True, **options)


def provider(i, *cmd, **options):
    return run("ip", "netns", "exec", f"isp{i}", *cmd, **options)


def sample(i, v6, expected):
    targets = [f"2001:db8:f::{h}" if v6 else f"198.51.100.{h}" for h in (1, 2, 3)]
    path = dict(
        dev=f"wan{i}",
        source=f"fd00:{i}::1" if v6 else f"10.9.{i}.1",
        gateway=f"fd00:{i}::2" if v6 else f"10.9.{i}.2",
        targets=targets,
    )
    run(
        sys.argv[1],
        "--ignored",
        "--exact",
        "wan_probe_binding",
        env=dict(os.environ, WAN_SAMPLE=json.dumps(path), WAN_EXPECT=expected),
    )


def dataplane():
    run("mount", "-t", "tmpfs", "tmpfs", "/tmp")
    for key in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        with open("/proc/sys/net/" + key, "w") as setting:
            setting.write("1")
    run("ip", "netns", "add", "client")
    run("ip", "link", "add", "lan", "type", "veth", "peer", "name", "edge")
    run("ip", "link", "set", "edge", "netns", "client")
    run("ip", "link", "set", "lan", "up")
    cli = ["ip", "netns", "exec", "client"]
    run(*cli, "ip", "link", "set", "edge", "up")
    for af, prefix, cidr in [("-4", "10.99.0.", "/24"), ("-6", "fd99::", "/64")]:
        flags = ["nodad"] if af == "-6" else []
        run("ip", "addr", "add", prefix + "1" + cidr, "dev", "lan", *flags)
        run(*cli, "ip", "addr", "add", prefix + "2" + cidr, "dev", "edge", *flags)
        run(
            *cli,
            "ip",
            af,
            "route",
            "add",
            "default",
            "via",
            prefix + "1",
            "dev",
            "edge",
        )
        for i in (1, 2):
            gateway = f"fd00:{i}::1" if flags else f"10.9.{i}.1"
            provider(i, "ip", af, "route", "add", prefix + "0" + cidr, "via", gateway)
    for i in (1, 2):
        run("ping", "-6", "-c", "1", "-w", "5", f"fd00:{i}::2")
    procs = []

    def worker(ns, *args):
        p = subprocess.Popen(
            ["ip", "netns", "exec", ns, "python3", "-B", "tests/wan/traffic.py", *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        procs.append(p)
        return p

    def path(i, v6):
        return dict(
            dev=f"wan{i}",
            source=f"fd00:{i}::1" if v6 else f"10.9.{i}.1",
            gateway=f"fd00:{i}::2" if v6 else f"10.9.{i}.2",
            targets=[
                f"2001:db8:f::{h}" if v6 else f"198.51.100.{h}" for h in (1, 2, 3)
            ],
        )

    node = dict(
        name="local",
        ingress=["lan"],
        lines=[
            dict(name=name, ipv4=path(i, False), ipv6=path(i, True))
            for i, name in ((1, "A"), (2, "B"))
        ],
    )

    def install(v4, v6):
        run(
            sys.argv[1],
            "--ignored",
            "--exact",
            "wan_dataplane",
            env=dict(
                os.environ, WAN_NODE=json.dumps(node), WAN_EXITS=json.dumps([v4, v6])
            ),
        )

    try:
        for i in (1, 2):
            assert worker(f"isp{i}", str(i)).stdout.readline().strip() == "ready"
        client = worker("client")

        def flow(af, proto, port, h=1):
            host = f"2001:db8:f::{h}" if af == 6 else f"198.51.100.{h}"
            client.stdin.write(json.dumps([af, proto, host, port]) + "\n")
            client.stdin.flush()
            return client.stdout.readline().strip()

        if sys.argv[2:] == ["transaction"]:
            from transaction import verify

            verify(sys.argv[1], node, flow, procs)
            return
        a, b, both = [True, False], [False, True], [True, True]
        run(
            "nft",
            "-f",
            "-",
            text=True,
            input="""table inet external {
 chain tag { type filter hook prerouting priority -160; meta mark set meta mark | 64; ct mark set ct mark | 64; }
 chain check { type filter hook forward priority 0; meta mark & 64 == 0 drop; ct mark & 64 == 0 drop; }
}""",
        )
        install(a, b)
        assert flow(4, "tcp", 41001) == "1x"
        assert flow(6, "udp", 41001) == "2x"
        provider(
            1,
            "nft",
            "-f",
            "-",
            text=True,
            input="table ip silent { chain rx { type filter hook input priority 0; udp sport 41004 drop; }\n}\n",
        )
        assert flow(4, "udp", 41004) == "unreachable"
        entries = run(
            "conntrack", "-L", "-p", "udp", capture_output=True, text=True
        ).stdout
        assert any(
            "sport=41004 " in row and "[UNREPLIED]" in row and "mark=16777280" in row
            for row in entries.splitlines()
        )
        install(b, a)
        provider(1, "nft", "delete", "table", "ip", "silent")
        assert flow(4, "udp", 41004) == "1x"
        assert flow(4, "tcp", 41001) == "1x"
        assert flow(6, "udp", 41001) == "2x"
        assert flow(4, "udp", 41002) == "2x"
        assert flow(6, "tcp", 41003) == "1x"
        install(both, both)
        for af in (4, 6):
            observed = {flow(af, "udp", p) for p in range(41010, 41042)}
            assert observed == {"1x", "2x"}, (af, observed)
        # More-specific main-table and explicit policy routes must survive WAN selection.
        run("ip", "route", "add", "198.51.100.2/32", "via", "10.9.2.2")
        run(
            "ip", "rule", "add", "pref", "100", "to", "198.51.100.3/32", "lookup", "200"
        )
        run(
            "ip",
            "route",
            "add",
            "table",
            "200",
            "default",
            "via",
            "10.9.2.2",
            "dev",
            "wan2",
        )
        install(a, a)
        got = flow(4, "udp", 41110, 2)
        assert got == "2x", got
        assert flow(4, "udp", 41111, 3) == "2x"
        run("ip", "route", "add", "blackhole", "198.51.100.1/32")
        assert (
            flow(4, "udp", 41114) == "unreachable"
        ), "WAN bypassed an explicit blackhole"
        run("ip", "route", "del", "blackhole", "198.51.100.1/32")
        install([False, False], a)
        assert flow(4, "udp", 41112) == "unreachable"
        assert flow(4, "udp", 41002) == "2x"
        assert flow(4, "udp", 41113, 2) == "2x"
        run("ip", "route", "del", "table", "18902", "default")
        assert flow(4, "udp", 41002) == "unreachable"
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=3)


def main():
    # Test owns both mount and network namespaces. Grant only its group ping sockets.
    run("mount", "-t", "proc", "proc", "/proc")
    with open("/proc/sys/net/ipv4/ping_group_range", "w") as f:
        f.write(f"{os.getgid()} {os.getgid()}")
    os.makedirs("/run/netns", exist_ok=True)
    run("mount", "-t", "tmpfs", "tmpfs", "/run/netns")
    for i in (1, 2):
        ns, dev, peer = f"isp{i}", f"wan{i}", f"provider{i}"
        run("ip", "netns", "add", ns)
        run("ip", "link", "add", dev, "type", "veth", "peer", "name", peer)
        run("ip", "link", "set", peer, "netns", ns)
        run("ip", "link", "set", dev, "up")
        provider(i, "ip", "link", "set", peer, "up")
        provider(i, "ip", "link", "set", "lo", "up")
        for ip, bits in [(f"10.9.{i}.", "/24"), (f"fd00:{i}::", "/64")]:
            flags = ["nodad"] if ":" in ip else []
            run("ip", "addr", "add", ip + "1" + bits, "dev", dev, *flags)
            provider(i, "ip", "addr", "add", ip + "2" + bits, "dev", peer, *flags)
            run(
                "ip",
                "-6" if flags else "-4",
                "route",
                "add",
                "default",
                "via",
                ip + "2",
                "dev",
                dev,
                "metric",
                str(i),
            )
        for h in (1, 2, 3):
            provider(i, "ip", "addr", "add", f"198.51.100.{h}/32", "dev", "lo")
            provider(
                i, "ip", "addr", "add", f"2001:db8:f::{h}/128", "dev", "lo", "nodad"
            )
        provider(
            i,
            "nft",
            "-f",
            "-",
            text=True,
            input="""table inet observed {
 chain incoming { type filter hook input priority 0; ip protocol icmp counter; }
}""",
        )

    if sys.argv[2:] in (["dataplane"], ["transaction"]):
        dataplane()
        return
    for i in (1, 2):
        for v6 in (False, True):
            sample(i, v6, "up")
    provider(
        1,
        "nft",
        "-f",
        "-",
        text=True,
        input="table ip one_target { chain rx { type filter hook input priority -10; ip daddr 198.51.100.1 ip protocol icmp drop; }\n}\n",
    )
    sample(1, False, "partial")
    provider(1, "nft", "delete", "table", "ip", "one_target")
    provider(
        1,
        "nft",
        "add",
        "rule",
        "inet",
        "observed",
        "incoming",
        "ip",
        "protocol",
        "icmp",
        "drop",
    )

    def packets():
        rows = json.loads(
            provider(
                2,
                "nft",
                "-j",
                "list",
                "chain",
                "inet",
                "observed",
                "incoming",
                capture_output=True,
            ).stdout
        )["nftables"]
        return sum(
            e["counter"]["packets"]
            for r in rows
            if "rule" in r
            for e in r["rule"]["expr"]
            if "counter" in e
        )

    before = packets()
    sample(1, False, "down")
    assert packets() == before, "WAN A probe escaped onto WAN B"
    sample(1, True, "up")
    sample(2, False, "up")
    run("ip", "addr", "del", "10.9.1.1/24", "dev", "wan1")
    sample(1, False, "bind-error")


if __name__ == "__main__":
    main()

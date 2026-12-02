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
    path = dict(dev=f"wan{i}", source=f"fd00:{i}::1" if v6 else f"10.9.{i}.1",
                gateway=f"fd00:{i}::2" if v6 else f"10.9.{i}.2", targets=targets)
    run(sys.argv[1], "--ignored", "--exact", "wan_probe_sample", env=dict(
        os.environ, WAN_SAMPLE=json.dumps(path), WAN_EXPECT=expected))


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
            run("ip", "-6" if flags else "-4", "route", "add", "default", "via", ip + "2",
                "dev", dev, "metric", str(i))
        for h in (1, 2, 3):
            provider(i, "ip", "addr", "add", f"198.51.100.{h}/32", "dev", "lo")
            provider(i, "ip", "addr", "add", f"2001:db8:f::{h}/128", "dev", "lo", "nodad")
        provider(i, "nft", "-f", "-", text=True, input="""table inet observed {
 chain incoming { type filter hook input priority 0; ip protocol icmp counter; }
}""")

    for i in (1, 2):
        for v6 in (False, True):
            sample(i, v6, "up")
    provider(1, "nft", "add", "rule", "inet", "observed", "incoming", "ip", "protocol", "icmp", "drop")
    def packets():
        rows=json.loads(provider(2, "nft","-j","list","chain","inet","observed","incoming",
                                 capture_output=True).stdout)["nftables"]
        return sum(e["counter"]["packets"] for r in rows if "rule" in r
                   for e in r["rule"]["expr"] if "counter" in e)
    before = packets()
    sample(1, False, "down")
    assert packets() == before, "WAN A probe escaped onto WAN B"
    sample(1, True, "up")
    sample(2, False, "up")
    run("ip", "addr", "del", "10.9.1.1/24", "dev", "wan1")
    sample(1, False, "bind-error")


if __name__ == "__main__":
    main()

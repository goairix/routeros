"""Check the existing TCP/UDP clients, SNAT tuple and WAN mark across two Linux dataplanes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def run(*cmd, **opt):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **opt)


def ns(n, *cmd):
    return ["ip", "netns", "exec", n, *cmd]


def ip(n, *cmd):
    return run("ip", "-n", n, *cmd)


def wait(fn):
    end = time.monotonic() + 10
    while not fn():
        assert time.monotonic() < end, "state did not converge"
        time.sleep(0.1)


def main():
    run("mount", "-t", "proc", "proc", "/proc")
    run("mount", "-t", "tmpfs", "tmpfs", "/tmp")
    os.makedirs("/run/netns", exist_ok=True)
    run("mount", "-t", "tmpfs", "tmpfs", "/run/netns")
    groups = {
        "a": ("lan", "w1", "w2", "sync"),
        "b": ("lan", "w1", "w2", "sync"),
        "client": ("lan",),
        "p1": ("w1",),
        "p2": ("w2",),
    }
    roles = {"a": 11, "b": 12, "client": 2, "p1": 2, "p2": 2}
    segments = {"lan": 0, "w1": 1, "w2": 2, "sync": 3}
    for net in segments:
        run("ip", "link", "add", "br" + net, "type", "bridge")
        run("ip", "link", "set", "br" + net, "up")
    for n, ports in groups.items():
        run("ip", "netns", "add", n)
        ip(n, "link", "set", "lo", "up")
        run(
            *ns(
                n,
                "sh",
                "-ec",
                'mount -t proc proc /proc; echo "0 0" > /proc/sys/net/ipv4/ping_group_range; echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/netfilter/nf_conntrack_events',
            )
        )
        for dev in ports:
            port = n + "-" + dev
            run(
                "ip",
                "link",
                "add",
                port,
                "type",
                "veth",
                "peer",
                "name",
                dev,
                "netns",
                n,
            )
            run("ip", "link", "set", port, "master", "br" + dev, "up")
            ip(n, "link", "set", dev, "up")
            ip(n, "addr", "add", f"10.77.{segments[dev]}.{roles[n]}/24", "dev", dev)
    for i in (1, 2):
        ip(f"p{i}", "addr", "add", "198.51.100.1/32", "dev", "lo")
        for h in (3, 4):
            ip(f"p{i}", "addr", "add", f"10.77.{i}.{h}/24", "dev", f"w{i}")
    ip("client", "route", "add", "default", "via", "10.77.0.99")

    def set_vips(n, op):
        for dev, idx in segments.items():
            if dev != "sync":
                ip(n, "addr", op, f"10.77.{idx}.99/32", "dev", dev)

    def pin(n):
        for peer, dev in [("client", "lan"), ("p1", "w1"), ("p2", "w2")]:
            mac = json.loads(ip(n, "-j", "link", "show", "dev", dev).stdout)[0][
                "address"
            ]
            ip(
                peer,
                "neigh",
                "replace",
                f"10.77.{segments[dev]}.99",
                "lladdr",
                mac,
                "nud",
                "permanent",
                "dev",
                dev,
            )

    procs = []

    def spawn(n, *args):
        p = subprocess.Popen(
            ns(n, *args), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        procs.append(p)
        return p

    def cli(n, *args):
        return json.loads(
            run(*ns(n, sys.argv[1], "--state-dir", "/tmp/state-" + n, *args)).stdout
        )

    def sync(n, *args):
        return run(*ns(n, "conntrackd", "-C", "/tmp/" + n + ".conf", *args)).stdout

    def entries(n):
        return run(*ns(n, "conntrack", "-L", "-o", "extended")).stdout

    try:
        run(
            *ns(
                "b",
                "sh",
                "-ec",
                "mount -t proc proc /proc; echo 0 > /proc/sys/net/ipv4/ip_forward",
            )
        )
        set_vips("a", "add")
        pin("a")
        for n, other in (("a", "b"), ("b", "a")):
            cfg = Path("/tmp/" + n + ".conf")
            cfg.write_text(
                f"""Sync {{
 Mode FTFW {{ }}
 UDP {{
 IPv4_address 10.77.3.{roles[n]}
 IPv4_Destination_Address 10.77.3.{roles[other]}
 Port 3780
 Interface sync
 }}
}}
General {{
 PollSecs 1
 LogFile /tmp/{n}.log
 LockFile /tmp/{n}.lock
 UNIX {{ Path /tmp/{n}.ctl
 Backlog 20
 }}

}}
"""
            )
            sync(n, "-d")
            state = Path("/tmp/state-" + n)
            state.mkdir(mode=0o700)
            spawn(n, sys.argv[1], "--state-dir", str(state), "serve")
            wait(lambda: (state / "control.sock").is_socket())
            lines = []
            for i in (1, 2):
                dev = f"w{i}"
                ip(
                    n,
                    "route",
                    "add",
                    "default",
                    "via",
                    f"10.77.{i}.2",
                    "dev",
                    dev,
                    "metric",
                    str(i),
                )
                lines.append(
                    dict(
                        name=dev,
                        ipv4=dict(
                            dev=dev,
                            source=f"10.77.{i}.{roles[n]}",
                            gateway=f"10.77.{i}.2",
                            targets=[f"10.77.{i}.{h}" for h in (2, 3, 4)],
                        ),
                    )
                )
            policy = {
                "wan": {
                    "format": 1,
                    "policy": dict(
                        mode="failover",
                        preferred="w2",
                        nodes=[dict(name="local", ingress=["lan"], lines=lines)],
                    ),
                }
            }
            cfg = state / "input.json"
            cfg.write_text(json.dumps(policy))
            v = cli(n, "commit", "--file", str(cfg), "--confirm-within", "30s")[
                "pending_id"
            ]
            cli(n, "confirm", str(v))
            # Isolated fixture owns SNAT. The application supplies the egress and ct mark.
            run(
                *ns(n, "nft", "-f", "-"),
                input="""table ip fixture_nat {
 chain post { type nat hook postrouting priority srcnat; policy accept;
 iifname "lan" oifname "w1" snat to 10.77.1.99
 iifname "lan" oifname "w2" snat to 10.77.2.99
 }
}""",
            )
        server = spawn(
            "p2",
            "python3",
            "-u",
            "-c",
            """
import socket,threading,sys,os
def tcp():
 s=socket.socket(); s.bind(("198.51.100.1",8888)); s.listen()
 os.write(1,b"tcp\\n")
 c,peer=s.accept()
 while c.recv(16): c.sendall(f"{peer[0]} {peer[1]}".encode())
def udp():
 s=socket.socket(type=socket.SOCK_DGRAM); s.bind(("198.51.100.1",8888))
 os.write(1,b"udp\\n")
 while True:
  _,peer=s.recvfrom(16); s.sendto(f"{peer[0]} {peer[1]}".encode(),peer)
for f in (tcp,udp): threading.Thread(target=f,daemon=True).start()
sys.stdin.read()
""",
        )
        assert {server.stdout.readline().strip(), server.stdout.readline().strip()} == {
            "tcp",
            "udp",
        }
        client = spawn(
            "client",
            "python3",
            "-u",
            "-c",
            """
import socket,sys
socks=[]
for typ,port in [(socket.SOCK_STREAM,43101),(socket.SOCK_DGRAM,43102)]:
 s=socket.socket(type=typ);s.settimeout(3);s.bind(("10.77.0.2",port));s.connect(("198.51.100.1",8888));socks.append(s)
for line in sys.stdin:
 for s in socks:
  s.sendall(b"x");print(s.recv(128).decode(),flush=True)
""",
        )

        def send():
            client.stdin.write("send\n")
            client.stdin.flush()
            return [client.stdout.readline().strip() for _ in range(2)]

        before = send()
        assert all(x.startswith("10.77.2.99 ") for x in before), before

        def mapping(text):
            return [
                row
                for row in text.splitlines()
                if "src=10.77.0.2 " in row and "dport=8888 " in row
            ]

        def received():
            rows = mapping(sync("b", "-e"))
            return len(rows) == 2 and all("mark=33554432" in row for row in rows)

        sync("a", "-R")
        wait(lambda: len(mapping(sync("a", "-i"))) == 2)
        sync("a", "-B")
        try:
            wait(received)
        except AssertionError:
            print("synced cache", sync("b", "-e"), flush=True)
            raise
        active = mapping(entries("a"))
        assert len(active) == 2 and all("mark=33554432" in row for row in active)
        # Fresh connections on B would now take w1. Only a restored ct mark can retain w2.
        cfg = Path("/tmp/state-b/input.json")
        policy = json.loads(cfg.read_text())
        policy["wan"]["policy"]["preferred"] = "w1"
        cfg.write_text(json.dumps(policy))
        version = cli("b", "commit", "--file", str(cfg), "--confirm-within", "15s")[
            "pending_id"
        ]
        cli("b", "confirm", str(version))
        assert cli("b", "wan", "show")["families"][0]["exits"] == ["w1"]
        sync("b", "-c")
        copied = mapping(entries("b"))
        assert len(copied) == 2 and all(
            "mark=33554432" in row and "dst=10.77.2.99 " in row for row in copied
        ), copied
        for dev in ("lan", "w1", "w2"):
            run("ip", "link", "set", "a-" + dev, "down")
        set_vips("a", "del")
        set_vips("b", "add")
        run(
            *ns(
                "b",
                "sh",
                "-ec",
                "mount -t proc proc /proc; echo 1 > /proc/sys/net/ipv4/ip_forward",
            )
        )
        pin("b")
        assert send() == before, before
        print(
            "Original TCP/UDP sockets, source NAT endpoints and WAN marks verified",
            before,
            flush=True,
        )
    finally:
        for n in "ab":
            subprocess.run(
                ns(n, "conntrackd", "-C", "/tmp/" + n + ".conf", "-k"),
                capture_output=True,
            )
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait(timeout=4)


if __name__ == "__main__":
    main()

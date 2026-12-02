"""Three fenced transit ports per router, two carriers, independent probe sources."""
import json
import signal
import time
from gate_lab import run
from route_lab import wait


def setup(lab):
    # Add the second carrier before bootstrap so every business veth is physically fenced.
    z = lab.names["y"] + "2"
    lab.names["z"] = z
    run("ip", "netns", "add", z)
    lab.stack.callback(run, "ip", "netns", "del", z)
    lab.ip("f", "link", "add", "br3", "type", "bridge")
    lab.ip("f", "link", "set", "br3", "up")
    for n in "abz":
        lab.ip(
            "f",
            "link",
            "add",
            n + "3",
            "type",
            "veth",
            "peer",
            "name",
            "eth3",
            "netns",
            lab.names[n],
        )
        lab.ip("f", "link", "set", n + "3", "master", "br3", "up")
        lab.ip(n, "link", "set", "eth3", "up")
    config = lab.root / "config"
    c = json.loads(config.read_text())
    for member in c["nodes"]:
        member["ports"].append(member["id"].lower() + "3")
    config.write_text(json.dumps(c))
    for n in "abyz":
        run(
            "ip",
            "netns",
            "exec",
            lab.names[n],
            "sh",
            "-ec",
            'mount -t proc proc "$1"; echo "0 0" > "$1/sys/net/ipv4/ping_group_range"',
            "sh",
            str(lab.root / "proc"),
        )
        for idx in (2, 3):
            if n in "yz" and n != "yz"[idx - 2]:
                continue
            dev = f"eth{idx}"
            host = {"a": 31, "b": 32}.get(n, 2)
            for af, stem, size in [
                ("-4", f"10.89.{idx}.", "/24"),
                ("-6", f"fd89:{idx}::", "/64"),
            ]:
                flags = ["nodad"] if af == "-6" else []
                lab.ip(n, "addr", "add", stem + str(host) + size, "dev", dev, *flags)
                if n in "ab":
                    lab.ip(
                        n,
                        af,
                        "route",
                        "add",
                        "default",
                        "via",
                        stem + "2",
                        "dev",
                        dev,
                        "metric",
                        str(idx),
                    )
                else:
                    for h in (3, 4):
                        lab.ip(
                            n, "addr", "add", stem + str(h) + size, "dev", dev, *flags
                        )


def intent():
    nodes = []
    for n, host in (("A", 31), ("B", 32)):
        lines = []
        for idx, name in ((2, "first"), (3, "second")):
            line = {"name": name}
            for family, stem in [("ipv4", f"10.89.{idx}."), ("ipv6", f"fd89:{idx}::")]:
                line[family] = dict(
                    dev=f"eth{idx}",
                    source=stem + str(host),
                    gateway=stem + "2",
                    targets=[stem + str(h) for h in (2, 3, 4)],
                )
            lines.append(line)
        nodes.append(dict(name=n, ingress=["eth1"], lines=lines))
    return {
        "wan": {
            "format": 1,
            "policy": dict(mode="balance", preferred="first", nodes=nodes),
        }
    }


def wan_gate(lab):
    c = intent()
    bad = json.loads(json.dumps(c))
    bad["wan"]["policy"]["nodes"][1]["lines"][1]["ipv4"]["source"] = "10.89.3.99"
    lab.commit(bad, "bad-binding", ok=False)
    initial = lab.status_of("a")["current_version"]
    lab.stop(lab.nodes["b"])
    lab.commit(c, "wan-peer-offline", ok=False)
    assert lab.status_of("a")["current_version"] == initial
    assert not json.loads(lab.call("a", "wan", "show").stdout)["enabled"]
    lab.start_node("b")
    v = lab.commit(c, "wan-policy", seconds=40)
    lab.confirm(v)
    for n in "ab":

        def healthy():
            view = json.loads(lab.call(n, "wan", "show").stdout)
            return len(view.get("families", [])) == 2 and all(
                len(f["exits"]) == 2 for f in view["families"]
            )

        wait(healthy)
    # An absent provider default must leave the other family and the HA gate available.
    lab.ip("a", "route", "del", "table", "18901", "default")
    wait(
        lambda: json.loads(lab.call("a", "wan", "show").stdout)["families"][0]["exits"]
        == ["second"]
    )
    time.sleep(1.5)  # Allow further gate/ownership checks while the default is absent.
    assert lab.status_of("a")["gate"] == "open"
    assert (
        len(json.loads(lab.call("a", "wan", "show").stdout)["families"][1]["exits"])
        == 2
    )
    lab.ip(
        "a",
        "route",
        "add",
        "table",
        "18901",
        "default",
        "via",
        "10.89.2.2",
        "dev",
        "eth2",
        "proto",
        "static",
        "metric",
        "21",
    )
    wait(
        lambda: len(
            json.loads(lab.call("a", "wan", "show").stdout)["families"][0]["exits"]
        )
        == 2
    )
    lab.pin(2)
    lab.probes(False)
    lab.pin(1)
    lab.probes(True)
    c["wan"]["policy"]["preferred"] = "second"
    c["wan"]["policy"]["mode"] = "failover"
    trial = lab.commit(c, "switch-pending", seconds=12)
    assert trial > v
    lab.nodes["a"].send_signal(signal.SIGSTOP)
    lab.promote("B", 2)
    lab.pin(2)
    wait(lambda: lab.status_of("b")["gate"] == "open")
    lab.nodes["a"].send_signal(signal.SIGCONT)
    lab.probes(True)
    wait(lambda: lab.status_of("b")["current_version"] == v)
    assert json.loads(lab.call("b", "wan", "show").stdout)["preferred"] == "first"
    lab.cli("ha", "rejoin", "--node", "A")
    lab.pin(1)
    lab.probes(False)

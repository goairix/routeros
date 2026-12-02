"""Exercise real configuration transactions while clients and both carriers remain online."""
import json
import subprocess
import time
from pathlib import Path


def verify(binary, node, flow, procs):
    root = Path("/tmp/wan-service")
    root.mkdir(mode=0o700)
    cmd = [binary, "--state-dir", str(root)]
    def cli(*args):
        return json.loads(subprocess.check_output([*cmd,*args]))
    def start():
        p=subprocess.Popen([*cmd,"serve"])
        procs.append(p)
        wait(lambda: (root/"control.sock").is_socket() and subprocess.run(
            [*cmd,"status"],capture_output=True).returncode==0)
        return p
    def wait(fn,timeout=12):
        deadline=time.monotonic()+timeout
        while not fn():
            assert time.monotonic()<deadline, "WAN convergence deadline"
            time.sleep(.08)
    def config(mode,preferred,seconds):
        f=root/"policy.json"
        f.write_text(json.dumps({"wan":{"format":1,"policy":dict(mode=mode,preferred=preferred,nodes=[node])}}))
        return cli("commit","--file",str(f),"--confirm-within",f"{seconds}s")["pending_id"]
    def readings():
        return cli("wan","show")["families"]
    def loss(i,drop):
        ns=["ip","netns","exec",f"isp{i}","nft"]
        if drop:
            subprocess.run([*ns,"-f","-"],input="table ip outage { chain input { type filter hook input priority -10; ip protocol icmp drop; }\n}\n",text=True,check=True)
        else:
            subprocess.run([*ns,"delete","table","ip","outage"],check=True)
    service=start()
    base=config("failover","A",20)
    cli("confirm",str(base))
    wait(lambda:all(all(x["observation"]["monitor"]["health"]=="healthy" for x in f["lines"]) for f in readings()))
    # B's remote targets remain healthy even when only its managed table has a default.
    subprocess.run(["ip","route","del","default","via","10.9.2.2","dev","wan2"],check=True)
    time.sleep(3.5)
    assert all(x["observation"]["monitor"]["health"]=="healthy" for x in readings()[0]["lines"])
    assert flow(4,"tcp",42301)=="1x"
    assert flow(6,"udp",42301)=="1x"
    loss(1,True)
    wait(lambda:readings()[0]["exits"]==["B"])
    assert flow(4,"udp",42302)=="2x"
    assert flow(4,"tcp",42301)=="1x" and flow(6,"udp",42303)=="1x"
    loss(2,True)
    wait(lambda:readings()[0]["reason"]=="all_down")
    assert flow(4,"udp",42304)=="1x"
    subprocess.run(["ip","route","del","table","18901","default"],check=True)
    wait(lambda:readings()[0]["reason"]=="no_usable_exit")
    assert cli("wan","show")["error"] is None
    assert flow(4,"udp",42310)=="unreachable" and flow(6,"udp",42310)=="1x"
    subprocess.run(["ip","route","add","table","18901","default","via","10.9.1.2","dev","wan1","proto","static","metric","21"],check=True)
    loss(1,False)
    loss(2,False)
    wait(lambda:all(x["observation"]["monitor"]["health"]=="healthy" for x in readings()[0]["lines"]))
    assert flow(4,"udp",42302)=="2x"
    edited=subprocess.check_output([*cmd,"shell"],input="configure\nset wan preferred B\ncompare\ncommit --confirm-within 5s\nexit\nexit\n",text=True)
    assert "+ set wan preferred B" in edited
    trial=cli("status")["pending_id"]
    assert flow(4,"tcp",42305)=="2x"
    service.kill()
    service.wait()
    start()
    wait(lambda:cli("status")["pending_id"] is None)
    assert cli("status")["confirmed_version"]==base and trial>base
    assert flow(4,"tcp",42305)=="2x" and flow(4,"udp",42306)=="1x"
    version=config("balance","A",20)
    cli("confirm",str(version))
    wait(lambda:len(readings()[0]["exits"])==2)
    assert {flow(4,"udp",p) for p in range(42400,42432)}=={"1x","2x"}
    # An externally modified route must survive expiry; the independent nft policy can roll back.
    alternate=config("failover","B",3)
    subprocess.run(["ip","-6","route","replace","table","18902","default","via","fd00:2::3","dev","wan2","metric","21"],check=True)
    wait(lambda:cli("status").get("route_phase")=="conflict")
    assert "external object" in cli("wan","show")["error"]
    assert "fd00:2::3" in subprocess.check_output(["ip","-6","route","show","table","18902"],text=True)
    subprocess.run(["ip","-6","route","replace","table","18902","default","via","fd00:2::2","dev","wan2","proto","static","metric","21"],check=True)
    cli("route","reconcile")
    assert cli("status")["confirmed_version"]==version and alternate>version

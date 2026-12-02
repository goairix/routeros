//! 受管邻居的本机 TCP/179 隔离。主机借用转发链中的同一个内核倒计时，备机只在拒绝出口后恢复会话。
use super::{ForwardGate, TABLE};
use crate::ha::node::SessionMode;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{Error, Result},
    net::IpAddr,
};

const CHAINS: [(&str, &str, &str); 2] =
    [("bgpin", "input", "saddr"), ("bgpout", "output", "daddr")];

/// 每包同时核对邻居地址与本地或远端 BGP 端口，保留其他本机服务。
fn filter(peer: IpAddr, addr: &str, port: &str) -> Value {
    let ip = if peer.is_ipv4() { "ip" } else { "ip6" };
    json!([{"match":{"op":"==","left":{"payload":{"protocol":ip,"field":addr}},"right":peer}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":port}},"right":179}},{"jump":{"target":"bgpauth"}}])
}
impl ForwardGate {
    /// 回读匹配表达式和顺序，防止缺失某一族或方向时误报已隔离。
    pub(in crate::ha) fn session_state(&self) -> Result<(BTreeSet<IpAddr>, SessionMode)> {
        let rows = self.validate()?;
        if !rows.iter().any(|v| v["chain"]["name"] == "bgpauth") {
            return Ok((BTreeSet::new(), SessionMode::Blocked));
        }
        let mut peers = BTreeSet::new();
        for (chain, _, addr) in CHAINS {
            let rules = Self::rules_for(&rows, chain);
            let mut entries = BTreeSet::new();
            for rule in rules {
                let expr = &rule["expr"];
                let peer: IpAddr = serde_json::from_value(expr[0]["match"]["right"].clone())?;
                let port = expr[1]["match"]["left"]["payload"]["field"]
                    .as_str()
                    .ok_or_else(|| Error::other("missing BGP TCP field"))?;
                if !matches!(port, "sport" | "dport")
                    || expr != &filter(peer, addr, port)
                    || !entries.insert((peer, port))
                {
                    return Err(Error::other("unexpected BGP filter rule"));
                }
            }
            let ips: BTreeSet<_> = entries.iter().map(|x| x.0).collect();
            if entries.len() != ips.len() * 2 || (chain == "bgpout" && ips != peers) {
                return Err(Error::other("incomplete BGP session isolation"));
            }
            peers = ips;
        }
        let rules = Self::rules_for(&rows, "bgpauth");
        let verdicts = rules.iter().map(|r| &r["expr"]).collect::<Vec<_>>();
        let mode = match verdicts.as_slice() {
            [one] if **one == json!([{"drop":null}]) => SessionMode::Blocked,
            [one] if **one == json!([{"accept":null}]) => SessionMode::Listening,
            [jump, drop]
                if **jump == json!([{"jump":{"target":"transit"}}])
                    && **drop == json!([{"drop":null}]) =>
            {
                SessionMode::Forwarding
            }
            _ => return Err(Error::other("unknown BGP session permission")),
        };
        Ok((peers, mode))
    }
    pub(in crate::ha) fn sessions(
        &self,
        peers: &BTreeSet<IpAddr>,
        mode: SessionMode,
    ) -> Result<()> {
        let (old, prior) = self.session_state()?;
        if old == *peers && (peers.is_empty() || prior == mode) {
            return Ok(());
        }
        let rows = self.validate()?;
        let mut batch = String::new();
        if !rows.iter().any(|v| v["chain"]["name"] == "bgpauth") {
            for (chain, hook, _) in CHAINS {
                batch += &format!(
                    "add chain {TABLE} {chain} {{ type filter hook {hook} priority -300; policy accept; }}\n"
                );
            }
            batch += &format!("add chain {TABLE} bgpauth\n");
        }
        for (chain, _, addr) in CHAINS {
            batch += &format!("flush chain {TABLE} {chain}\n");
            for peer in peers {
                let ip = if peer.is_ipv4() { "ip" } else { "ip6" };
                for port in ["sport", "dport"] {
                    batch += &format!(
                        "add rule {TABLE} {chain} {ip} {addr} {peer} tcp {port} 179 jump bgpauth\n"
                    );
                }
            }
        }
        batch += &format!("flush chain {TABLE} bgpauth\n");
        let action = match mode {
            SessionMode::Listening => "accept",
            SessionMode::Blocked => "drop",
            SessionMode::Forwarding => {
                batch += &format!("add rule {TABLE} bgpauth jump transit\n");
                "drop"
            }
        };
        batch += &format!("add rule {TABLE} bgpauth {action}\n");
        self.batch(&batch)?;
        if self.session_state()? != (peers.clone(), mode) {
            return Err(Error::other("BGP kernel isolation readback differs"));
        }
        Ok(())
    }
    /// 过滤已生效且持有节点写锁，此时销毁旧连接，已排队的 UPDATE 不能在重新接线后送出。
    pub(in crate::ha) fn reset_sessions(&self, peers: &BTreeSet<IpAddr>) -> Result<()> {
        for peer in peers {
            let p = if peer.is_ipv6() {
                format!("[{peer}]")
            } else {
                peer.to_string()
            };
            for port in ["sport", "dport"] {
                let args = ["-H", "-n", "-t", "dst", &p, port, "=", "179"];
                self.ns.run("ss", &[&["-K"][..], &args].concat(), None)?;
                let live = self.ns.run(
                    "ss",
                    &[
                        "-H",
                        "-n",
                        "-t",
                        "state",
                        "established",
                        "dst",
                        &p,
                        port,
                        "=",
                        "179",
                    ],
                    None,
                )?;
                if !live.is_empty() {
                    return Err(Error::other(format!(
                        "BGP session to {peer} survived reset"
                    )));
                }
            }
        }
        Ok(())
    }
}

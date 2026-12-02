//! 协调器的本机实验适配。普通管理请求串行执行，复制连接在有界超时内独立读取正文。
use super::*;
use crate::{
    ha::{bootstrap, wire::Endpoint},
    service::{self, ArbiterSocket, Reply, Request},
};
use std::{
    fs,
    os::unix::{
        fs::{FileTypeExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    thread,
};

struct Local {
    arbiter: PathBuf,
    peer: Endpoint,
    namespace: String,
}
fn decide(arb: &Path, c: Command) -> Result<Decision> {
    Ok(serde_json::from_value(service::call_socket(
        arb,
        Request::Decide(Box::new(c)),
    )?)?)
}
impl Peers for Local {
    fn decide(&mut self, c: Command) -> Result<Decision> {
        decide(&self.arbiter, c)
    }
    fn replicate(&mut self, t: &Ticket, base: &[u8], bytes: &[u8]) -> Result<Receipt> {
        self.peer
            .send(&mut UnixStream::connect(self.peer.path())?, t, base, bytes)
    }
    fn gate(&self, term: u64) -> Result<Box<dyn Gate>> {
        #[cfg(target_os = "linux")]
        {
            let gate = crate::ha::gate::ForwardGate::local(&self.namespace, false)?;
            gate.owner(term)?;
            Ok(Box::new(gate))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.namespace, term);
            Err(err("HA forwarding requires Linux"))
        }
    }
    fn standby_gate(&self) -> Result<Box<dyn Gate>> {
        local_gate(&self.namespace)
    }
}
/// 固定到本机路由空间的门禁锁也用于备机追平和回执前的整批预检。
fn local_gate(namespace: &str) -> Result<Box<dyn Gate>> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(crate::ha::gate::ForwardGate::local(
            namespace, true,
        )?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = namespace;
        Err(err("HA forwarding requires Linux"))
    }
}
#[cfg(target_os = "linux")]
impl Gate for crate::ha::gate::ForwardGate {
    fn session_state(&self) -> Result<(std::collections::BTreeSet<std::net::IpAddr>, SessionMode)> {
        self.session_state()
    }
    fn sessions(
        &self,
        peers: &std::collections::BTreeSet<std::net::IpAddr>,
        mode: SessionMode,
    ) -> Result<()> {
        self.sessions(peers, mode)
    }
    fn reset_sessions(&self, peers: &std::collections::BTreeSet<std::net::IpAddr>) -> Result<()> {
        self.reset_sessions(peers)
    }
    fn connected(&self) -> Result<bool> {
        self.connected()
    }
    fn active(&self, v: Option<u64>) -> Result<bool> {
        self.active(v)
    }
    fn close(&self) -> Result<()> {
        self.close()
    }
    fn prepare(&self, term: u64, version: u64, early: Instant) -> Result<()> {
        self.prepare(term, version, early)
    }
    fn release(&self, term: u64, pending: Option<(u64, Instant)>) -> Result<()> {
        match pending {
            Some((v, end)) => self.allow_candidate(term, v, end),
            None => self.confirmed(term),
        }
    }
}

fn registered(arb: &Path) -> Result<Ticket> {
    let d = decide(arb, Command::Tick)?;
    d.record
        .filter(|r| r.phase == Phase::Registered && r.ticket.origin == d.role)
        .map(|r| r.ticket)
        .ok_or_else(|| err("no current replication registration"))
}
/// 绑定接收端后再启动监听；一次最多读一对正文，读帧不占用本机状态锁。
fn listen_peer(endpoint: Endpoint, arb: PathBuf, namespace: String, replica: Shared) -> Result<()> {
    let path = endpoint.path();
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => fs::remove_file(path)?,
        Ok(_) => return Err(err("non-socket replication endpoint")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    thread::Builder::new()
        .name("ha-replication".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let result = (|| {
                    let t = registered(&arb)?;
                    endpoint.receive(&mut stream, &t, |ticket, base, candidate| {
                        let baseline = ConfigImage::decode(base)?;
                        let candidate_image = ConfigImage::decode(candidate)?;
                        candidate_image.validate_members(&endpoint.node, &endpoint.peer)?;
                        // 健康备机也会短暂持锁读取会话门禁。等待该只读轮次结束后再预检同一注册。
                        let until = Instant::now() + Duration::from_millis(600);
                        let gate = loop {
                            match local_gate(&namespace) {
                                Err(e)
                                    if e.kind() == std::io::ErrorKind::AddrInUse
                                        && Instant::now() < until =>
                                {
                                    std::thread::sleep(Duration::from_millis(10))
                                }
                                result => break result?,
                            }
                        };
                        if registered(&arb)? != *ticket {
                            return Err(err("replication registration changed"));
                        }
                        gate.close()?;
                        let mut local = lock(&replica)?;
                        let journal = local.store().read_ha::<Journal>(HaSnapshot::Node)?;
                        if journal.applied != Some(ticket.base) || journal.applying.is_some() {
                            return Err(err("standby has not applied the confirmed baseline"));
                        }
                        routes::preflight(
                            journal
                                .routes
                                .as_ref()
                                .ok_or_else(|| err("missing route journal"))?,
                            &baseline.managed,
                            &candidate_image.managed,
                        )?;
                        if let Some(a) = &candidate_image.addresses {
                            a.validate(&endpoint.node, Some(&endpoint.peer))?;
                        }
                        let r = journal
                            .routes
                            .as_ref()
                            .ok_or_else(|| err("missing local ownership journal"))?;
                        wan::preflight(r, &candidate_image, &endpoint.node)?;
                        protocols::preflight(r, &baseline, &candidate_image, &endpoint.node)?;
                        routes::verify_addresses(
                            r,
                            ticket.base.version,
                            &baseline.local_addresses(&endpoint.node, false),
                        )?;
                        routes::preflight_addresses(
                            r,
                            &candidate_image.local_addresses(&endpoint.node, true),
                            &candidate_image.managed,
                        )?;
                        if let Some(old) = local.staged().filter(|old| *old != ticket).cloned() {
                            let d = decide(&arb, Command::Probe { id: old.request })?;
                            let r = d.record.ok_or_else(|| err("previous stage unresolved"))?;
                            let discard = if r.phase == Phase::Confirmed {
                                r.ticket.base
                            } else {
                                r.ticket.candidate
                            };
                            if journal.applying.is_some() || journal.applied == Some(discard) {
                                return Err(err("local recovery incomplete"));
                            }
                            local.finish(&r)?;
                        }
                        if registered(&arb)? != *ticket {
                            return Err(err("replication registration changed"));
                        }
                        local.stage(ticket, base, candidate)
                    })
                })();
                if let Err(e) = result {
                    eprintln!("HA replication: {e}")
                }
            }
        })?;
    Ok(())
}
pub(crate) fn serve(dir: &Path) -> Result<()> {
    let setup = bootstrap::open_node(dir)?;
    #[cfg(target_os = "linux")]
    crate::ha::gate::ForwardGate::enter_router(&setup.namespace)?;
    // 节点线程及复制接收线程共享这个命名空间的唯一路由写锁。
    let _writer = linux::writer_lock()?;
    // 重启时先撤下原许可，即使本机的路由证据随后无法打开也须保持关闭。
    local_gate(&setup.namespace)?.close()?;
    let replica = Arc::new(Mutex::new(setup.replica));
    let io = Local {
        arbiter: setup.arbiter.clone(),
        peer: setup.remote,
        namespace: setup.namespace,
    };
    let mut node = Node::new(setup.name, io, replica.clone(), setup.journal);
    if node.log.route_state_ready != node.log.routes.is_some() {
        return Err(err("incomplete HA route ownership journal"));
    }
    if !node.log.route_state_ready {
        let records = match setup.seed_routes {
            Some(r) => r,
            None => Records {
                wan: None,
                bgp: None,
                ospf: None,
                addresses: None,
                format: 1,
                context: linux::context()?,
                owned: vec![],
                restore_queue: vec![],
                journal: None,
            },
        };
        node.save(|s| {
            s.routes = Some(records);
            s.route_state_ready = true
        })?;
    }
    let _ = node.tick();
    listen_peer(
        setup.local,
        setup.arbiter,
        node.io.namespace.clone(),
        replica.clone(),
    )?;
    let members = (node.name.clone(), lock(&replica)?.peer().to_owned());
    let cli = ArbiterSocket::bind(dir, lock(&replica)?.store())?;
    let mut next = Instant::now();
    loop {
        if Instant::now() >= next {
            let _ = node.tick();
            next = Instant::now() + Duration::from_millis(150);
        }
        cli.poll_node(next.saturating_duration_since(Instant::now()), |r| {
            if let Request::AddressCheck { config } = r {
                return Ok(Reply::AddressPlan(
                    config,
                    members.0.clone(),
                    Some(members.1.clone()),
                    node.log.routes.clone().map(Box::new),
                ));
            }
            if let Request::BgpShow { peer, destination } = r {
                let d = node.sample()?;
                let id = node
                    .log
                    .applied
                    .ok_or_else(|| err("BGP image not applied"))?;
                let mut permitted = false;
                if d.role.owner.as_ref() == Some(&node.name)
                    && node.open.is_some_and(|(term, target, end)| {
                        term == d.role.term
                            && target == id
                            && end.is_none_or(|e| Instant::now() < e)
                    })
                {
                    let gate = node.io.gate(d.role.term)?;
                    permitted = gate.active(Node::<Local>::pending(&d).map(|_| id.version))?
                        && gate.connected()?
                        && node.bgp_ready(id, true, &*gate).is_ok();
                }
                return Ok(Reply::BgpView(
                    peer,
                    destination,
                    node.log
                        .routes
                        .as_ref()
                        .and_then(|r| r.bgp.clone())
                        .map(Box::new),
                    id.version,
                    Some((d.role, permitted)),
                ));
            }
            if let Request::OspfShow {
                family,
                destination,
            } = r
            {
                return Ok(Reply::OspfView(
                    family,
                    destination,
                    node.log
                        .routes
                        .as_ref()
                        .and_then(|r| r.ospf.clone())
                        .map(Box::new),
                    node.log.applied.map_or(0, |id| id.version),
                ));
            }
            match r {
                Request::Status => node.status(None),
                Request::EditRoutes => node.edit_routes(false, false, false, false),
                Request::EditConfig => node.edit_routes(true, false, false, false),
                Request::EditAll => node.edit_routes(true, true, false, false),
                Request::WanShow => {
                    let mut v = node
                        .wan_runtime
                        .view(node.log.routes.as_ref().and_then(|r| r.wan.as_ref()));
                    v["error"] = json!(node.fault.as_ref().or(node.last_error.as_ref()));
                    v["version"] = json!(node.log.applied.map(|id| id.version));
                    Ok(v)
                }
                Request::EditWan => node.edit_routes(true, true, true, true),
                Request::EditProtocols => node.edit_routes(true, true, true, false),
                Request::BgpShow { .. } => unreachable!(),
                Request::CommitRoutes {
                    draft,
                    seconds,
                    request,
                } => node.commit(
                    &request.ok_or_else(|| err("HA draft requires a request ID"))?,
                    Proposal::Routes(draft),
                    seconds,
                ),
                Request::Lookup { request } => node.status(Some(&request)),
                Request::HaCommit {
                    request,
                    config,
                    seconds,
                } => node.commit(&request, Proposal::File(config), seconds),
                Request::HaConfirm { request, id } => node.confirm(&request, id),
                Request::RouteShow => Ok(Value::Array(routes::inventory(
                    node.log
                        .routes
                        .as_ref()
                        .ok_or_else(|| err("missing route journal"))?,
                )?)),
                Request::Reconcile => {
                    if let Err(e) = node.recover(false) {
                        let status = node.view();
                        return Err(Error::other(format!(
                            "node {}: {e}; route conflicts: {}",
                            node.name, status["route_conflicts"]
                        )));
                    }
                    node.status(None)
                }
                _ => Err(err(
                    "HA node requires an identified configuration operation",
                )),
            }
            .map(Reply::Ok)
        })?;
    }
}

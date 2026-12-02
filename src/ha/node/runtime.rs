//! 协调器的本机实验适配。普通管理请求串行执行，复制连接在有界超时内独立读取正文。
use super::*;
use crate::{
    ha::{bootstrap, wire::Endpoint},
    service::{self, ArbiterSocket, Request},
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
            let gate = crate::ha::gate::ForwardGate::acquire(&self.namespace)?;
            gate.owner(term)?;
            Ok(Box::new(gate))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&self.namespace, term);
            Err(err("HA forwarding requires Linux"))
        }
    }
}
#[cfg(target_os = "linux")]
impl Gate for crate::ha::gate::ForwardGate {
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
fn listen_peer(endpoint: Endpoint, arb: PathBuf, replica: Shared) -> Result<()> {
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
                        Node::<Local>::usable(base)?;
                        Node::<Local>::usable(candidate)?;
                        let mut local = lock(&replica)?;
                        if let Some(old) = local.staged().filter(|old| *old != ticket).cloned() {
                            let d = decide(&arb, Command::Probe { id: old.request })?;
                            let r = d.record.ok_or_else(|| err("previous stage unresolved"))?;
                            let journal = local.store().read_ha::<Journal>(HaSnapshot::Node)?;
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
    let replica = Arc::new(Mutex::new(setup.replica));
    let io = Local {
        arbiter: setup.arbiter.clone(),
        peer: setup.remote,
        namespace: setup.namespace,
    };
    let mut node = Node::new(setup.name, io, replica.clone(), setup.journal);
    // 在首次读取仲裁之前撤下旧进程留下的许可；没有初始化门禁的备机由外侧端口隔离。
    #[cfg(target_os = "linux")]
    if let Ok(g) = crate::ha::gate::ForwardGate::acquire(&node.io.namespace) {
        g.close()?
    }
    let _ = node.tick();
    listen_peer(setup.local, setup.arbiter, replica.clone())?;
    let cli = ArbiterSocket::bind(dir, lock(&replica)?.store())?;
    let mut next = Instant::now();
    loop {
        if Instant::now() >= next {
            let _ = node.tick();
            next = Instant::now() + Duration::from_millis(150);
        }
        cli.poll(
            next.saturating_duration_since(Instant::now()),
            |r| match r {
                Request::Status => node.status(None),
                Request::Lookup { request } => node.status(Some(&request)),
                Request::HaCommit {
                    request,
                    config,
                    seconds,
                } => node.commit(&request, config, seconds),
                Request::HaConfirm { request, id } => node.confirm(&request, id),
                Request::RouteShow | Request::Reconcile => Err(err("HA route executor not ready")),
                _ => Err(err(
                    "HA node requires an identified configuration operation",
                )),
            },
        )?;
    }
}

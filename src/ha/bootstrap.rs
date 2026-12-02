//! 在三份私有目录锁内完成显式引导。完成标志最后写入，整个阶段保持无主。
use super::{
    ConfigImage,
    authority::{Authority, Checkpoint, ImageRef},
    digest,
    replica::Replica,
};
use crate::{
    routes::{Route, linux, recovery},
    store::{HaSnapshot as Kind, SaveError, Store, private_dir},
    transaction::State,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::{Error, ErrorKind, Result},
    path::{Path, PathBuf},
};

/// ports 是隔离控制器所在命名空间的业务对端，netns 是节点所在的可选 Linux 命名空间。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Node {
    id: String,
    dir: PathBuf,
    ports: Vec<String>,
    #[serde(default)]
    netns: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    cluster: String,
    arbiter_dir: PathBuf,
    /// 第四项实验的 veth 对端必须属于独立的命名空间。省略时只提供状态。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fence_netns: Option<String>,
    nodes: [Node; 2],
}

pub(super) fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
}
/// 只解析父目录；最终组件若是符号链接则拒绝，防止把两个角色指向同一现场。
fn location(p: &Path) -> Result<PathBuf> {
    let parent = p
        .parent()
        .ok_or_else(|| Error::other("expected state directory path"))?;
    let name = p
        .file_name()
        .ok_or_else(|| Error::other("expected state directory name"))?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let out = fs::canonicalize(parent)?.join(name);
    match fs::symlink_metadata(&out) {
        Ok(_) => private_dir(&out)?,
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    Ok(out)
}
impl Config {
    fn validate(&mut self, dir: &Path) -> Result<()> {
        if !label(&self.cluster) || self.nodes[0].id == self.nodes[1].id {
            return Err(Error::other("invalid cluster or duplicate node identity"));
        }
        // 配置会随引导记录持久绑定，写盘前先拒绝无法分辨两台路由器与隔离端的配置。
        if let Some(fence) = self.fence_netns.as_deref() {
            let [a, b] = self.nodes.each_ref().map(|n| n.netns.as_deref());
            if !label(fence)
                || a.is_none()
                || b.is_none()
                || a == b
                || [a, b].contains(&Some(fence))
            {
                return Err(Error::other(
                    "fencing requires three distinct named namespaces",
                ));
            }
        }
        self.arbiter_dir = location(&self.arbiter_dir)?;
        if self.arbiter_dir != location(dir)? {
            return Err(Error::other(
                "state directory must identify the configured arbiter",
            ));
        }
        let mut dirs = vec![self.arbiter_dir.clone()];
        let mut ports = HashSet::new();
        for n in &mut self.nodes {
            n.dir = location(&n.dir)?;
            if !label(&n.id)
                || n.netns.as_deref().is_some_and(|v| !label(v))
                || n.ports.is_empty()
                || n.ports
                    .iter()
                    .any(|p| !label(p) || p.len() > 15 || !ports.insert(p.clone()))
                || dirs
                    .iter()
                    .any(|d| d.starts_with(&n.dir) || n.dir.starts_with(d))
            {
                return Err(Error::other(
                    "invalid node, overlapping directory or isolation port",
                ));
            }
            dirs.push(n.dir.clone());
        }
        Ok(())
    }
    fn ids(&self) -> [String; 2] {
        self.nodes.clone().map(|n| n.id)
    }
}

/// 子目录中保存的头部另持仲裁初始指纹。原单机状态保留在本节点的备份内。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    ha_format: u32,
    cluster: String,
    node: String,
    peer: String,
    config_digest: [u8; 32],
    checkpoint: Checkpoint,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Backup {
    binding: Binding,
    #[serde(deserialize_with = "Option::deserialize")]
    original: Option<String>,
}
/// 原始快照只以摘要出现在仲裁目录，Linux 接口身份和原件留在节点。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    config: Config,
    sources: [Option<[u8; 32]>; 2],
    base: ImageRef,
    high_water: u64,
    checkpoint: Checkpoint,
    complete: bool,
}
impl Manifest {
    fn binding(&self, i: usize) -> Result<Binding> {
        Ok(Binding {
            ha_format: 1,
            cluster: self.config.cluster.clone(),
            node: self.config.nodes[i].id.clone(),
            peer: self.config.nodes[1 - i].id.clone(),
            config_digest: digest(&serde_json::to_vec(&self.config)?),
            checkpoint: self.checkpoint,
        })
    }
}

struct History {
    original: Option<String>,
    version: u64,
    high_water: u64,
    bytes: Vec<u8>,
    pristine: bool,
}
impl History {
    fn hash(&self) -> Option<[u8; 32]> {
        self.original.as_ref().map(|s| digest(s.as_bytes()))
    }
    /// 备份存在时只接受原件本身或同一绑定头，禁止覆盖中断后被外部改写的状态。
    fn read(
        store: &Store,
        node: &Node,
        expected: Option<&Binding>,
        complete: bool,
    ) -> Result<Self> {
        let current = store.original()?;
        let original = if store.contains(Kind::Backup)? {
            let b: Backup = store.read_ha(Kind::Backup)?;
            let bound = current
                .as_deref()
                .and_then(|s| serde_json::from_str::<Binding>(s).ok())
                .as_ref()
                == Some(&b.binding);
            if expected != Some(&b.binding) || (!bound && (complete || current != b.original)) {
                return Err(Error::other(
                    "node binding or original snapshot differs from bootstrap",
                ));
            }
            b.original
        } else {
            if complete || store.contains(Kind::Replica)? {
                return Err(Error::other("missing node backup"));
            }
            current
        };
        let state: State = match &original {
            Some(raw) => serde_json::from_str(raw)?,
            None => State::default(),
        };
        state.validate()?;
        if state.pending.is_some()
            || state
                .routes
                .as_ref()
                .is_some_and(|r| r.journal.is_some() || !r.restore_queue.is_empty())
        {
            return Err(Error::other(
                "pending configuration or route recovery must finish before bootstrap",
            ));
        }
        if state
            .routes
            .as_ref()
            .and_then(|r| r.ospf.as_ref())
            .is_some_and(|p| !p.owned.is_empty() || p.journal.is_some() || p.replaying())
        {
            return Err(Error::other(
                "withdraw standalone OSPF before bootstrap, then configure cluster node IDs",
            ));
        }
        if state
            .routes
            .as_ref()
            .and_then(|r| r.wan.as_ref())
            .is_some_and(|w| {
                w.target().is_some() || w.writing.is_some() || w.installed.node.is_some()
            })
        {
            return Err(Error::other(
                "withdraw and drain standalone WAN before HA bootstrap",
            ));
        }
        if state.routes.as_ref().is_some_and(|r| r.bgp.is_some()) {
            return Err(Error::other("withdraw standalone BGP before HA bootstrap"));
        }
        let managed = verified_routes(node, &state)?;
        let addresses = state
            .routes
            .as_ref()
            .and_then(|r| r.addresses.as_ref())
            .map(|a| {
                let mut intent = crate::interfaces::address::Intent::default();
                intent.nodes.insert(
                    node.id.clone(),
                    a.owned.iter().map(|i| i.address.clone()).collect(),
                );
                intent
            });
        let mut config = state.confirmed.config.clone();
        if let Some(a) = &addresses {
            config.insert(
                crate::interfaces::address::KEY.into(),
                serde_json::value::to_raw_value(a)?,
            );
        }
        let bytes = ConfigImage::encode_with_addresses(&config, &managed, addresses)?;
        if bytes.len() > super::wire::IMAGE_LIMIT {
            return Err(Error::other("baseline exceeds replication image limit"));
        }
        Ok(Self {
            original,
            pristine: state.last_id == 0 && state.confirmed.config.is_empty() && managed.is_empty(),
            version: state.confirmed.id,
            high_water: state.last_id,
            bytes,
        })
    }
}
/// 有所有权记录时，在节点真实命名空间只读回查每个键和接口身份。
fn verified_routes(node: &Node, state: &State) -> Result<Vec<Route>> {
    let Some(r) = &state.routes else {
        return Ok(vec![]);
    };
    if r.owned.is_empty() && r.addresses.as_ref().is_none_or(|a| a.owned.is_empty()) {
        return Ok(vec![]);
    }
    std::thread::scope(|s| {
        s.spawn(|| {
            if let Some(ns) = &node.netns {
                enter_namespace(ns)?;
            }
            if linux::context()? != r.context {
                return Err(Error::other("route ownership namespace or boot mismatch"));
            }
            if let Some(a) = &r.addresses {
                crate::interfaces::recovery::verify(&a.owned)?;
            }
            for item in &r.owned {
                recovery::check(&linux::Linux, &item.route, Some(item))?;
            }
            Ok(r.owned.iter().map(|v| v.route.clone()).collect())
        })
        .join()
        .map_err(|_| Error::other("route verification thread stopped"))?
    })
}
#[cfg(target_os = "linux")]
fn enter_namespace(ns: &str) -> Result<()> {
    use std::os::fd::AsRawFd;
    let file = fs::File::open(Path::new("/var/run/netns").join(ns))?;
    // 仅切换短时核验线程；线程退出即释放 namespace 引用。
    if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn enter_namespace(_: &str) -> Result<()> {
    Err(Error::other(
        "network namespace verification requires Linux",
    ))
}

/// 有持久状态的目录只允许取得原锁，不补造丢失的锁文件。
fn lock_init(dir: &Path) -> Result<Store> {
    match fs::read_dir(dir) {
        Ok(mut entries) => {
            if entries.next().transpose()?.is_some() {
                Store::open_existing(dir)
            } else {
                Store::open(dir)
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Store::open(dir),
        Err(e) => Err(e),
    }
}

/// CLI 指定仲裁目录，所有目录均由当前账户持有。写任何绑定前先核对两份历史。
pub fn init(dir: &Path, file: &Path) -> Result<()> {
    let mut cfg: Config = serde_json::from_reader(fs::File::open(file)?)?;
    cfg.validate(dir)?;
    let mut coordinator = lock_init(&cfg.arbiter_dir)?;
    if coordinator.original()?.is_some()
        || coordinator.contains(Kind::Backup)?
        || coordinator.contains(Kind::Replica)?
    {
        return Err(Error::other("arbiter directory already has node state"));
    }
    let prior: Option<Manifest> = if coordinator.contains(Kind::Bootstrap)? {
        Some(coordinator.read_ha(Kind::Bootstrap)?)
    } else {
        None
    };
    if prior.as_ref().is_some_and(|p| p.config != cfg) {
        return Err(Error::other("bootstrap configuration differs"));
    }
    let complete = prior.as_ref().is_some_and(|p| p.complete);
    if prior.is_none() && coordinator.contains(Kind::Authority)? {
        return Err(Error::other("missing arbiter bootstrap record"));
    }
    // 引导记录只可能在已取得三把锁后出现。恢复路径不创建丢失的目录或锁。
    let lock_node = |n: &Node| {
        if prior.is_some() {
            Store::open_existing(&n.dir)
        } else {
            lock_init(&n.dir)
        }
    };
    let stores = [lock_node(&cfg.nodes[0])?, lock_node(&cfg.nodes[1])?];
    let has_database = coordinator.contains(Kind::Authority)?;
    if !has_database
        && (complete || stores[0].contains(Kind::Backup)? || stores[1].contains(Kind::Backup)?)
    {
        return Err(Error::new(
            ErrorKind::NotFound,
            "HA authority database missing after node binding",
        ));
    }
    let mut histories = Vec::new();
    for (i, store) in stores.iter().enumerate() {
        if store.contains(Kind::Bootstrap)? || store.contains(Kind::Authority)? {
            return Err(Error::other("node directory contains arbiter state"));
        }
        let binding = prior.as_ref().map(|m| m.binding(i)).transpose()?;
        histories.push(History::read(
            store,
            &cfg.nodes[i],
            binding.as_ref(),
            complete,
        )?);
    }
    let a = &histories[0];
    let b = &histories[1];
    let source = if a.pristine { b } else { a };
    if !a.pristine && !b.pristine && (a.version != b.version || a.bytes != b.bytes) {
        return Err(Error::other("node baseline versions or images differ"));
    }
    let base = ImageRef {
        version: source.version,
        digest: digest(&source.bytes),
    };
    let high_water = a.high_water.max(b.high_water);
    let checkpoint = Authority::seed_checkpoint(cfg.cluster.clone(), cfg.ids(), base, high_water)?;
    let mut manifest = Manifest {
        config: cfg.clone(),
        sources: [a.hash(), b.hash()],
        base,
        high_water,
        checkpoint,
        complete,
    };
    if let Some(old) = prior {
        if manifest != old {
            return Err(Error::other(
                "bootstrap history changed; inspect original snapshots",
            ));
        }
        coordinator.sync_directory()?;
    } else {
        coordinator
            .create_ha(Kind::Bootstrap, &manifest)
            .map_err(SaveError::into_io)?;
    }
    // 无主仲裁库先于任何节点备份或绑定持久化。有节点证据后，缺库一律保留现场。
    let mut authority = if has_database {
        Authority::open(coordinator, &checkpoint)?
    } else {
        Authority::create(
            coordinator,
            cfg.cluster.clone(),
            cfg.ids(),
            base,
            high_water,
        )?
    };
    let mut replicas = Vec::new(); // 两把节点写锁均持有至 complete 落盘。
    for (i, mut store) in stores.into_iter().enumerate() {
        let h = &histories[i];
        let n = &cfg.nodes[i];
        let peer = &cfg.nodes[1 - i].id;
        let binding = manifest.binding(i)?;
        if !store.contains(Kind::Backup)? {
            store
                .create_ha(
                    Kind::Backup,
                    &Backup {
                        binding: binding.clone(),
                        original: h.original.clone(),
                    },
                )
                .map_err(SaveError::into_io)?;
        }
        store.sync_directory()?;
        if !complete {
            store.bind_node(&binding)?;
        }
        let mut replica = if complete || store.contains(Kind::Replica)? {
            Replica::open(store, &cfg.cluster, &n.id, peer)?
        } else {
            Replica::create(
                store,
                &cfg.cluster,
                &n.id,
                peer,
                base,
                &source.bytes,
                high_water,
            )?
        };
        if replica.base() != base
            || replica.high_water() != high_water
            || replica.image(base)? != source.bytes
        {
            return Err(Error::other("replica differs from bootstrap baseline"));
        }
        replica.bind_coordinator(&cfg.arbiter_dir)?;
        replicas.push(replica);
    }
    if !complete {
        manifest.complete = true;
        authority
            .store_mut()
            .save_ha(Kind::Bootstrap, &manifest)
            .map_err(SaveError::into_io)?;
    }
    Ok(())
}

/// 从节点私有目录读取绑定。无头或不完整的节点不提供复制端点。
pub fn replication_endpoint(dir: &Path) -> Result<super::wire::Endpoint> {
    let dir = location(dir)?;
    let header = read_binding(&dir)?;
    for name in ["ha-backup.json", "ha-replica.json"] {
        if !fs::symlink_metadata(dir.join(name))?.is_file() {
            return Err(Error::other("incomplete HA node"));
        }
    }
    Ok(super::wire::Endpoint {
        path: dir.join("peer.sock"),
        cluster: header.cluster,
        node: header.node,
        peer: header.peer,
    })
}

fn read_binding(dir: &Path) -> Result<Binding> {
    private_dir(dir)?;
    let path = dir.join("state.json");
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(Error::other("invalid node binding file"));
    }
    let h: Binding = serde_json::from_reader(fs::File::open(path)?)?;
    if h.ha_format != 1
        || !label(&h.cluster)
        || !label(&h.node)
        || !label(&h.peer)
        || h.node == h.peer
    {
        return Err(Error::other("invalid node binding"));
    }
    Ok(h)
}

/// 单机状态不经 HA 打开。已绑定节点在取得目录锁后核实完整引导记录和配置摘要。
pub fn candidate_node(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir.join("ha-backup.json")) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
pub(super) struct NodeSetup {
    pub name: String,
    pub namespace: String,
    pub arbiter: PathBuf,
    pub local: super::wire::Endpoint,
    pub remote: super::wire::Endpoint,
    pub replica: Replica,
    pub journal: super::node::Journal,
    pub seed_routes: Option<crate::routes::recovery::Records>,
}
pub(super) fn open_node(dir: &Path) -> Result<NodeSetup> {
    let dir = location(dir)?;
    let store = Store::open_existing(&dir)?;
    let binding =
        read_binding(&dir).map_err(|e| Error::other(format!("invalid HA node binding: {e}")))?;
    let backup: Backup = store.read_ha(Kind::Backup)?;
    if binding != backup.binding {
        return Err(Error::other("HA backup binding differs"));
    }
    let journal: super::node::Journal = store.read_ha(Kind::Node).map_err(|e| {
        Error::other(format!(
            "HA node journal unavailable (start arbiter to migrate legacy nodes): {e}"
        ))
    })?;
    let arbiter = journal.arbiter().to_owned();
    let m: Manifest = Store::read_at(&arbiter, Kind::Bootstrap)?;
    let i = m
        .config
        .nodes
        .iter()
        .position(|n| n.dir == dir)
        .ok_or_else(|| Error::other("HA node directory mismatch"))?;
    if !m.complete
        || m.config.arbiter_dir != arbiter
        || m.binding(i)? != binding
        || m.config.fence_netns.is_none()
    {
        return Err(Error::other(
            "HA node requires completed bootstrap and a configured fencer",
        ));
    }
    let local = replication_endpoint(&dir)?;
    let remote = super::wire::Endpoint {
        path: m.config.nodes[1 - i].dir.join("peer.sock"),
        cluster: binding.cluster.clone(),
        node: binding.peer.clone(),
        peer: binding.node.clone(),
    };
    // 初次接线只导入本节点的原始所有权证据，不能用复制的逻辑正文认领现场条目。
    if m.sources[i] != backup.original.as_ref().map(|s| digest(s.as_bytes())) {
        return Err(Error::other(
            "node backup differs from bootstrap source digest",
        ));
    }
    let seed_routes = backup
        .original
        .as_deref()
        .map(serde_json::from_str::<State>)
        .transpose()?
        .and_then(|state| state.routes);
    Ok(NodeSetup {
        name: binding.node.clone(),
        namespace: m.config.nodes[i]
            .netns
            .clone()
            .ok_or_else(|| Error::other("missing router namespace"))?,
        arbiter: arbiter.join(format!("node-{i}.sock")),
        local,
        remote,
        replica: Replica::open(store, &binding.cluster, &binding.node, &binding.peer)?,
        journal,
        seed_routes,
    })
}

/// 按节点独立证据重开仲裁器；配置隔离命名空间后允许显式换任。
pub fn serve(dir: &Path) -> Result<()> {
    let store = Store::open_existing(dir)?;
    let m: Manifest = store.read_ha(Kind::Bootstrap)?;
    let mut cfg = m.config.clone();
    cfg.validate(dir)?;
    if !m.complete || cfg != m.config {
        return Err(Error::other(
            "HA bootstrap incomplete or directory mismatch",
        ));
    }
    let seed = Authority::seed_checkpoint(cfg.cluster.clone(), cfg.ids(), m.base, m.high_water)?;
    if m.checkpoint != seed {
        return Err(Error::other("bootstrap checkpoint mismatch"));
    }
    for (i, n) in cfg.nodes.iter().enumerate() {
        let header = read_binding(&n.dir)?;
        if header != m.binding(i)? {
            return Err(Error::other("node evidence differs from arbiter seed"));
        }
    }
    // 旧引导没有端点定位信息。只在已核实的集群中升级，已有协调标记的副本会拒绝补建日志。
    for (i, n) in cfg.nodes.iter().enumerate() {
        if !n.dir.join("ha-node.json").try_exists()? {
            let mut replica = Replica::open(
                Store::open_existing(&n.dir)?,
                &cfg.cluster,
                &n.id,
                &cfg.nodes[1 - i].id,
            )?;
            replica.bind_coordinator(dir.canonicalize()?.as_path())?;
        }
    }
    #[cfg(target_os = "linux")]
    if cfg.fence_netns.is_some() {
        return control::serve(dir, cfg, store, seed);
    }
    let mut a = Authority::open(store, &seed)?;
    let socket = crate::service::ArbiterSocket::bind(dir, a.store_mut())?;
    socket.serve(|req| match req {
        crate::service::Request::Status => status(&a),
        _ => Err(Error::other(
            "role changes require isolated Linux fence_netns and node namespaces",
        )),
    })
}

fn status(a: &Authority) -> Result<serde_json::Value> {
    let d = a.status()?;
    Ok(
        serde_json::json!({"role":d.role,"confirmed_version":d.confirmed.version,"high_water":d.high_water}),
    )
}

#[cfg(target_os = "linux")]
mod control;

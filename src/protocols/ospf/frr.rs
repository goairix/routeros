//! FRR 本机管理套接字与默认实例的受管配置投影。
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ospf_frr_real_running_and_external_config() {
        let raw = "frr version 8.4.4\nfrr defaults traditional\n!\ninterface transit0\n ipv6 ospf6 area 0.0.0.0\n ipv6 ospf6 passive\nexit\n!\nrouter ospf6\n ospf6 router-id 192.0.2.1\nexit\n!\n";
        let parsed = Running::parse(Family::V3, raw).unwrap();
        assert_eq!(parsed.facts.len(), 4);
        assert!(
            Running::parse(
                Family::V3,
                &raw.replace(" ospf6 router-id", " redistribute static\n ospf6 router-id")
            )
            .is_err()
        );
        assert!(Running::parse(Family::V3, "").is_err());
    }
}
use super::{Family, Instance};
use crate::interfaces::address::validate_device;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    io::{Error, Read, Result, Write},
    net::Ipv4Addr,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

impl Family {
    pub fn daemon(self) -> &'static str {
        match self {
            Self::V2 => "ospfd",
            Self::V3 => "ospf6d",
        }
    }
    fn router(self) -> &'static str {
        match self {
            Self::V2 => "ospf",
            Self::V3 => "ospf6",
        }
    }
    fn interface(self) -> &'static str {
        match self {
            Self::V2 => "ip ospf",
            Self::V3 => "ipv6 ospf6",
        }
    }
    fn show(self) -> &'static str {
        match self {
            Self::V2 => "ip ospf",
            Self::V3 => "ipv6 ospf6",
        }
    }
}

/// 默认实例中独立回读的配置事实；排序保证先建实例后启接口，撤销时反序。
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Fact {
    Router,
    Id(Ipv4Addr),
    Area(String),
    Passive(String),
}

/// 完整默认实例快照。未知协议命令会使读取报错，保护无法重建的外部配置。
#[derive(Clone, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Running {
    pub facts: BTreeSet<Fact>,
}
impl Running {
    pub fn target(instance: Option<&Instance>) -> Self {
        let mut s = Self::default();
        if let Some(i) = instance {
            s.facts.extend([Fact::Router, Fact::Id(i.router_id)]);
            for a in &i.interfaces {
                s.facts.insert(Fact::Area(a.dev.clone()));
                if a.passive {
                    s.facts.insert(Fact::Passive(a.dev.clone()));
                }
            }
        }
        s
    }
    fn parse(f: Family, text: &str) -> Result<Self> {
        if !text.starts_with("frr version ") || !text.ends_with('\n') {
            return Err(Error::other("incomplete FRR running configuration"));
        }
        let router = format!("router {}", f.router());
        let id = format!("{} router-id ", f.router());
        let mut section = "";
        let mut facts = BTreeSet::new();
        for line in text.lines() {
            if line.trim().is_empty() || line == "!" {
                continue;
            }
            if !line.starts_with(' ') {
                section = line;
                if section == router {
                    facts.insert(Fact::Router);
                }
                continue;
            }
            let cmd = line.trim();
            let fact = if section == router {
                let address = cmd
                    .strip_prefix(&id)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Error::other(format!("unmanaged FRR {section}: {cmd}")))?;
                Fact::Id(address)
            } else if let Some(dev) = section.strip_prefix("interface ") {
                let Some(rest) = cmd
                    .strip_prefix(f.interface())
                    .and_then(|s| s.strip_prefix(' '))
                else {
                    continue;
                };
                validate_device(dev)?;
                match rest {
                    "area 0" | "area 0.0.0.0" => Fact::Area(dev.into()),
                    "passive" => Fact::Passive(dev.into()),
                    _ => return Err(Error::other(format!("unmanaged FRR {section}: {cmd}"))),
                }
            } else {
                continue;
            };
            if !facts.insert(fact) {
                return Err(Error::other("duplicate FRR configuration entry"));
            }
        }
        Ok(Self { facts })
    }
    /// 逐项生成变更。旧 ID 先撤下，未知协议配置已在读回时被拒绝。
    pub fn delta(&self, target: &Self) -> Vec<(Fact, bool)> {
        self.facts
            .iter()
            .rev()
            .filter(|x| !target.facts.contains(x))
            .cloned()
            .map(|x| (x, false))
            .chain(
                target
                    .facts
                    .difference(&self.facts)
                    .cloned()
                    .map(|x| (x, true)),
            )
            .collect()
    }
}

/// 绑定的 FRR 运行目录。仅连接指定目录下对应守护进程的 Unix socket。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    dir: PathBuf,
    device: u64,
    inode: u64,
}
impl Binding {
    pub fn open(path: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        if !path.is_absolute() {
            return Err(Error::other("OSPF management directory must be absolute"));
        }
        let dir = path.canonicalize()?;
        let m = dir.metadata()?;
        if !m.is_dir() {
            return Err(Error::other("invalid OSPF management directory"));
        }
        Ok(Self {
            dir,
            device: m.dev(),
            inode: m.ino(),
        })
    }
    fn session(&self, f: Family) -> Result<Session> {
        if Self::open(&self.dir)? != *self {
            return Err(Error::other("OSPF management directory identity changed"));
        }
        let p = self.dir.join(format!("{}.vty", f.daemon()));
        if p.symlink_metadata()?.file_type().is_symlink() {
            return Err(Error::other("unexpected FRR socket symlink"));
        }
        let mut s = Session::connect(&p)
            .map_err(|e| Error::other(format!("{} management socket: {e}", f.daemon())))?;
        #[cfg(target_os = "linux")]
        {
            // 文件系统 socket 跨网络命名空间可连接；本机 UNIX 监听表才能证明绑定的端点在本节点可见。
            // 读取线程自己的网络表，无需读取其他 UID 的 /proc/<pid>/ns 或授予 ptrace 能力。
            let table = std::fs::read("/proc/thread-self/net/unix")?;
            let listening = table.split(|b| *b == b'\n').any(|line| {
                let Some(header) = line
                    .strip_suffix(p.as_os_str().as_encoded_bytes())
                    .and_then(|h| h.strip_suffix(b" "))
                else {
                    return false;
                };
                let mut fields = header
                    .split(|b| b.is_ascii_whitespace())
                    .filter(|s| !s.is_empty());
                fields.nth(3) == Some(b"00010000")
                    && fields.next() == Some(b"0001")
                    && fields.next() == Some(b"01")
                    && fields.count() == 1
            });
            if !listening {
                return Err(Error::other(format!(
                    "{} is not listening in the local network namespace",
                    f.daemon()
                )));
            }
        }
        s.cmd("enable")?;
        Ok(s)
    }
    pub fn read_running(&self, f: Family) -> Result<Running> {
        Running::parse(f, &self.session(f)?.cmd("write terminal")?)
    }
    pub fn operational(&self, f: Family, field: &str) -> Result<Value> {
        if !matches!(field, "neighbor" | "route" | "interface") {
            return Err(Error::other("unknown OSPF status query"));
        }
        let text = self
            .session(f)?
            .cmd(&format!("show {} {field} json", f.show()))?;
        serde_json::from_str(&text).map_err(Error::other)
    }
    /// 同一管理会话先进入配置模式并重新比较基线，只允许执行一项已校验的变更。
    pub fn change(&self, f: Family, before: &Running, fact: &Fact, add: bool) -> Result<()> {
        let mut s = self.session(f)?;
        s.cmd("configure terminal")?;
        let actual = Running::parse(f, &s.cmd("do write terminal")?)?;
        if actual != *before {
            return Err(Error::other(format!(
                "{} running configuration changed",
                f.daemon()
            )));
        }
        let no = if add { "" } else { "no " };
        let router = format!("router {}", f.router());
        match fact {
            Fact::Router => {
                s.cmd(&format!("{no}{router}"))?;
            }
            Fact::Id(id) => {
                s.cmd(&router)?;
                s.cmd(&format!("{no}{} router-id {id}", f.router()))?;
            }
            Fact::Area(dev) | Fact::Passive(dev) => {
                validate_device(dev)?;
                s.cmd(&format!("interface {dev}"))?;
                let suffix = if matches!(fact, Fact::Area(_)) {
                    "area 0.0.0.0"
                } else {
                    "passive"
                };
                s.cmd(&format!("{no}{} {suffix}", f.interface()))?;
            }
        }
        Ok(())
    }
}

/// FRR VTY 帧由命令后的 NUL 和回复末尾的三个 NUL 加状态字节定界。
struct Session(UnixStream);
impl Session {
    #[cfg(not(target_os = "linux"))]
    fn connect(path: &Path) -> Result<Self> {
        UnixStream::connect(path).map(Self)
    }

    /// Linux 的 Unix 流监听队列满时阻塞 connect；非阻塞建连让协调器及时处理截止时间。
    #[cfg(target_os = "linux")]
    fn connect(path: &Path) -> Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let bytes = path.as_os_str().as_encoded_bytes();
        // sockaddr_un 的剩余部分置零，内核接收的长度包括路径后的 NUL。
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if bytes.len() >= addr.sun_path.len() {
            return Err(Error::other("FRR socket path too long"));
        }
        addr.sun_family = libc::AF_UNIX as _;
        for (dst, &src) in addr.sun_path.iter_mut().zip(bytes) {
            *dst = src as _;
        }
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // 从本行起由 UnixStream 负责关闭这个新描述符，包括连接失败的分支。
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
        if unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast(),
                len as _,
            )
        } != 0
        {
            return Err(Error::last_os_error());
        }
        stream.set_nonblocking(false)?;
        Ok(Self(stream))
    }
    #[cfg(target_os = "linux")]
    fn peer_pid(&self) -> Result<libc::pid_t> {
        use std::os::fd::AsRawFd;
        let mut peer = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
        // 内核为已连接的 Unix socket 返回固定大小的 peer credentials。
        if unsafe {
            libc::getsockopt(
                self.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(Error::last_os_error());
        }
        Ok(peer.pid)
    }
    fn cmd(&mut self, command: &str) -> Result<String> {
        if command.contains(['\0', '\r', '\n']) {
            return Err(Error::other("invalid FRR command argument"));
        }
        let budget = Duration::from_secs(2);
        self.0.set_write_timeout(Some(budget))?;
        let start = Instant::now();
        let mut bytes = command.as_bytes().to_vec();
        bytes.push(0);
        self.0.write_all(&bytes)?;
        let mut reply = Vec::new();
        let mut buf = [0; 8192];
        loop {
            self.0.set_read_timeout(Some(
                budget
                    .checked_sub(start.elapsed())
                    .filter(|t| !t.is_zero())
                    .ok_or_else(|| Error::other("FRR response timed out"))?,
            ))?;
            let n = self.0.read(&mut buf)?;
            if n == 0 {
                return Err(Error::other("truncated FRR response"));
            }
            reply.extend_from_slice(&buf[..n]);
            if reply.len() > crate::service::FRAME_LIMIT {
                return Err(Error::other("FRR response exceeds limit"));
            }
            if reply.len() >= 4 && reply[reply.len() - 4..reply.len() - 1] == [0; 3] {
                let status = reply.pop().unwrap();
                reply.truncate(reply.len() - 3);
                let out = String::from_utf8(reply).map_err(Error::other)?;
                if status != 0 || out.lines().any(|l| l.starts_with('%')) {
                    return Err(Error::other(format!(
                        "FRR command failed ({status}): {}",
                        out.trim()
                    )));
                }
                return Ok(out);
            }
        }
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use std::thread;
    #[test]
    fn ospf_frr_rejects_truncated_or_failed_frames() {
        for response in [&b"partial config"[..], b"% Unknown command\n\0\0\0\x01"] {
            let (client, mut server) = UnixStream::pair().unwrap();
            let sender = thread::spawn(move || {
                let mut request = [0; 7];
                server.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"enable\0");
                server.write_all(response).unwrap();
            });
            assert!(Session(client).cmd("enable").is_err());
            sender.join().unwrap();
        }
    }
    #[test]
    fn ospf_frr_does_not_fall_back_or_merge_foreign_instances() {
        assert!(Binding::open(Path::new(".")).is_err());
        let a = Binding::open(&std::env::temp_dir()).unwrap();
        assert!(a.read_running(Family::V2).is_err());
        let raw = "frr version 8.4.4\nfrr defaults traditional\nrouter ospf vrf blue\n redistribute static\nexit\nrouter ospf\n ospf router-id 192.0.2.1\nexit\n!\n";
        assert_eq!(Running::parse(Family::V2, raw).unwrap().facts.len(), 2);
    }
}

impl Binding {
    /// 从已连接套接字核实对端进程，启动周期、PID 与启动时刻共同标识一次 FRR 运行。
    #[cfg(target_os = "linux")]
    pub fn generation(&self, f: Family) -> Result<String> {
        let session = self.session(f)?;
        let pid = session.peer_pid()?;
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let ticks = stat
            .rsplit_once(')')
            .and_then(|(_, s)| s.split_whitespace().nth(19))
            .ok_or_else(|| Error::other("missing FRR process start time"))?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        Ok(format!("{}:{pid}:{ticks}", boot.trim()))
    }
    #[cfg(not(target_os = "linux"))]
    pub fn generation(&self, _: Family) -> Result<String> {
        Err(Error::other("OSPF process identity requires Linux"))
    }
}

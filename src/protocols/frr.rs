//! 绑定当前节点的 FRR 管理目录，核验进程代次并在有界 VTY 帧中执行命令。
use serde::{Deserialize, Serialize};
use std::{
    io::{Error, Read, Result, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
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
            return Err(Error::other("FRR management directory must be absolute"));
        }
        let dir = path.canonicalize()?;
        let m = dir.metadata()?;
        if !m.is_dir() {
            return Err(Error::other("invalid FRR management directory"));
        }
        Ok(Self {
            dir,
            device: m.dev(),
            inode: m.ino(),
        })
    }
    pub(crate) fn session(&self, daemon: &'static str) -> Result<Session> {
        if Self::open(&self.dir)? != *self {
            return Err(Error::other("FRR management directory identity changed"));
        }
        let p = self.dir.join(format!("{}.vty", daemon));
        if p.symlink_metadata()?.file_type().is_symlink() {
            return Err(Error::other("unexpected FRR socket symlink"));
        }
        let mut s = Session::connect(&p)
            .map_err(|e| Error::other(format!("{} management socket: {e}", daemon)))?;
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
                    daemon
                )));
            }
        }
        s.cmd("enable")?;
        Ok(s)
    }
}
/// FRR VTY 帧由命令后的 NUL 和回复末尾的三个 NUL 加状态字节定界。
pub(crate) struct Session(UnixStream);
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
    pub(crate) fn cmd(&mut self, command: &str) -> Result<String> {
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

impl Binding {
    /// 从已连接套接字核实对端进程，启动周期、PID 与启动时刻共同标识一次 FRR 运行。
    #[cfg(target_os = "linux")]
    pub(crate) fn daemon_generation(&self, daemon: &'static str) -> Result<String> {
        let session = self.session(daemon)?;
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
    pub(crate) fn daemon_generation(&self, _: &'static str) -> Result<String> {
        Err(Error::other("FRR process identity requires Linux"))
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
}

//! Linux ICMP datagram 定向探测。调用方在节点命名空间创建一轮，非阻塞轮询；丢弃该轮即关闭全部 socket。
use super::Path;
use std::{
    ffi::CString,
    io::{self, Error, Result},
    mem,
    net::{IpAddr, SocketAddr, UdpSocket},
    os::fd::FromRawFd,
    time::{Duration, Instant},
};

/// 单调时钟截止时间，迟到的数据不计入本轮。
pub const DEADLINE: Duration = Duration::from_millis(800);

/// Linux ping socket 的端口是内核分配的 ICMP 标识。每个目标使用独立的已连接 socket。
struct Echo {
    socket: UdpSocket,
    token: [u8; 16],
    family_v4: bool,
    seq: [u8; 2],
    ident: [u8; 2],
}

fn checked(code: libc::c_int) -> Result<()> {
    if code < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 远端目标不可达只影响该槽位；本机 socket、设备和源地址错误仍使整轮失败。
fn target_unreachable(e: &Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENETUNREACH)
    )
}

impl Echo {
    fn open(
        path: &Path,
        target: IpAddr,
        token: [u8; 16],
        seq: [u8; 2],
        mark: u32,
    ) -> Result<Option<Self>> {
        let dev = CString::new(path.dev.as_str())?;
        let v4 = target.is_ipv4();
        let af = if v4 { libc::AF_INET } else { libc::AF_INET6 };
        let proto = if v4 {
            libc::IPPROTO_ICMP
        } else {
            libc::IPPROTO_ICMPV6
        };
        // 创建即设置 CLOEXEC/NONBLOCK，后续任一失败都由 RAII 回收描述符。
        let fd = unsafe {
            libc::socket(
                af,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                proto,
            )
        };
        checked(fd)?;
        let socket = unsafe { UdpSocket::from_raw_fd(fd) };
        checked(unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                dev.as_ptr().cast(),
                dev.as_bytes_with_nul().len() as _,
            )
        })?;
        // 线路可能只有自己的策略表有默认路由。设备绑定仍约束更高优先级的外部规则。
        checked(unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                mem::size_of_val(&mark) as _,
            )
        })?;
        let idx = unsafe { libc::if_nametoindex(dev.as_ptr()) };
        if idx == 0 {
            return Err(Error::last_os_error());
        }
        match path.source {
            IpAddr::V4(ip) => {
                let a = libc::sockaddr_in {
                    sin_family: af as _,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    sin_zero: [0; 8],
                };
                checked(unsafe {
                    libc::bind(
                        fd,
                        (&a as *const libc::sockaddr_in).cast(),
                        mem::size_of_val(&a) as _,
                    )
                })?;
            }
            IpAddr::V6(ip) => {
                let a = libc::sockaddr_in6 {
                    sin6_family: af as _,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    sin6_scope_id: idx,
                };
                checked(unsafe {
                    libc::bind(
                        fd,
                        (&a as *const libc::sockaddr_in6).cast(),
                        mem::size_of_val(&a) as _,
                    )
                })?;
            }
        }
        let mut dest = SocketAddr::new(target, 0);
        if let SocketAddr::V6(addr) = &mut dest {
            addr.set_scope_id(idx)
        }
        if let Err(e) = socket.connect(dest) {
            return if target_unreachable(&e) {
                Ok(None)
            } else {
                Err(e)
            };
        }
        let ident = socket.local_addr()?.port().to_be_bytes();
        let mut request = [0u8; 24];
        request[0] = if v4 { 8 } else { 128 };
        request[4..6].copy_from_slice(&ident);
        request[6..8].copy_from_slice(&seq);
        request[8..].copy_from_slice(&token);
        if let Err(e) = socket.send(&request) {
            return if target_unreachable(&e) {
                Ok(None)
            } else {
                Err(e)
            };
        }
        Ok(Some(Self {
            socket,
            token,
            family_v4: v4,
            seq,
            ident,
        }))
    }

    fn answered(&self) -> Result<bool> {
        let mut buf = [0; 64];
        // 对端噪音不能无限占用服务线程。
        for _ in 0..8 {
            match self.socket.recv(&mut buf) {
                Ok(24)
                    if buf[0] == if self.family_v4 { 0 } else { 129 }
                        && buf[1] == 0
                        && buf[4..6] == self.ident
                        && buf[6..8] == self.seq
                        && buf[8..24] == self.token =>
                {
                    return Ok(true);
                }
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if target_unreachable(&e) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
}

/// 轮次唯一标识随请求回显，避免同一五元组复用后接受前一轮的数据。
pub struct Round {
    pub(crate) number: u64,
    sockets: Vec<Option<Echo>>,
    replies: [bool; 3],
    deadline: Instant,
}
impl Round {
    pub fn start(
        path: &Path,
        slot: usize,
        generation: u64,
        round: u64,
        now: Instant,
    ) -> Result<Self> {
        path.validate(path.source.is_ipv4())?;
        let mark = super::linux::line_mark(slot)?;
        let mut token = [0; 16];
        token[..8].copy_from_slice(&generation.to_be_bytes());
        token[8..].copy_from_slice(&round.to_be_bytes());
        let sockets = path
            .targets
            .iter()
            .map(|t| Echo::open(path, *t, token, (round as u16).to_be_bytes(), mark))
            .collect::<Result<_>>()
            .map_err(|e| {
                Error::other(format!("WAN probe {} via {}: {e}", path.source, path.dev))
            })?;
        Ok(Self {
            number: round,
            sockets,
            replies: [false; 3],
            deadline: now + DEADLINE,
        })
    }

    /// 到期后不读取队列，以免迟到的数据抵消本轮失败。
    pub fn poll(&mut self, now: Instant) -> Result<Option<[bool; 3]>> {
        if now < self.deadline {
            for (socket, reply) in self.sockets.iter().zip(&mut self.replies) {
                if !*reply && let Some(socket) = socket {
                    *reply = socket.answered()?;
                }
            }
            if self.replies.contains(&false) {
                return Ok(None);
            }
        }
        Ok(Some(self.replies))
    }
}

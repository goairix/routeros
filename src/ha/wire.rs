//! 本机绑定 Unix 端点上的单次复制。帧头和两份原始正文分别限长。
use super::{
    authority::{Receipt, Ticket},
    digest,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    io::{Error, ErrorKind, Read, Result, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

/// 留出规范化路由清单空间；基线和候选各自享有完整配额。
pub const IMAGE_LIMIT: usize = 8 * crate::service::FRAME_LIMIT;
const HEADER_LIMIT: usize = 64 * 1024;
/// 包括请求和回执的整次 I/O 预算，慢速分段收发不续期。
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

fn left(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or_else(|| ErrorKind::TimedOut.into())
}
fn read(stream: &mut UnixStream, mut dst: &mut [u8], end: Instant) -> Result<()> {
    while !dst.is_empty() {
        let timeout = left(end)?;
        if let Err(e) = stream.set_read_timeout(Some(timeout)) {
            // Darwin 有时在已关闭但仍有排队数据的 socket 上拒绝设置超时。
            if cfg!(target_os = "macos") && e.kind() == ErrorKind::InvalidInput {
                stream.set_nonblocking(true)?
            } else {
                return Err(e);
            }
        }
        match stream.read(dst) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => dst = &mut dst[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => (),
            Err(e) => return Err(e),
        }
    }
    left(end)?;
    Ok(())
}
fn write(stream: &mut UnixStream, mut src: &[u8], end: Instant) -> Result<()> {
    while !src.is_empty() {
        stream.set_write_timeout(Some(left(end)?))?;
        match stream.write(src) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => src = &src[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => (),
            Err(e) => return Err(e),
        }
    }
    left(end)?;
    Ok(())
}
fn read_blob(s: &mut UnixStream, max: usize, end: Instant) -> Result<Vec<u8>> {
    let mut prefix = [0; 4];
    read(s, &mut prefix, end)?;
    let n = u32::from_be_bytes(prefix) as usize;
    if n == 0 || n > max {
        return Err(Error::other("invalid replication frame length"));
    }
    let mut bytes = vec![0; n];
    read(s, &mut bytes, end)?;
    Ok(bytes)
}
fn write_blob(s: &mut UnixStream, bytes: &[u8], max: usize, end: Instant) -> Result<()> {
    if bytes.is_empty() || bytes.len() > max {
        return Err(Error::other("invalid replication frame length"));
    }
    write(s, &(bytes.len() as u32).to_be_bytes(), end)?;
    write(s, bytes, end)
}
fn header<T: DeserializeOwned>(s: &mut UnixStream, end: Instant) -> Result<T> {
    Ok(serde_json::from_slice(&read_blob(s, HEADER_LIMIT, end)?)?)
}
fn write_header(s: &mut UnixStream, h: &impl Serialize, end: Instant) -> Result<()> {
    write_blob(s, &serde_json::to_vec(h)?, HEADER_LIMIT, end)
}

/// 单个备机的私有接收端点。集群、接收者与唯一发送者均取自节点引导绑定。
/// 本机实验信任同一账户；连接线程只在整帧核验后把工作交给串行写入者。
pub struct Endpoint {
    pub(super) path: std::path::PathBuf,
    pub(super) cluster: String,
    pub(super) node: String,
    pub(super) peer: String,
}
impl Endpoint {
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn check(&self, address: std::os::unix::net::SocketAddr, t: &Ticket) -> Result<()> {
        if address.as_pathname() != Some(self.path())
            || t.origin.cluster != self.cluster
            || t.standby != self.node
            || t.origin.owner.as_ref() != Some(&self.peer)
        {
            return Err(Error::other("replication endpoint identity mismatch"));
        }
        Ok(())
    }
    /// 在连接线程中运行。发送前核对已经连接的 Unix 端点，回执须匹配整张票据。
    pub fn send(
        &self,
        s: &mut UnixStream,
        t: &Ticket,
        base: &[u8],
        candidate: &[u8],
    ) -> Result<Receipt> {
        self.check(s.peer_addr()?, t)?;
        send_stage(s, t, base, candidate)
    }
    /// expected 来自仲裁决定。persist 应重新检查该决定仍适用，再暂存并返回持久回执。
    pub fn receive(
        &self,
        s: &mut UnixStream,
        expected: &Ticket,
        persist: impl FnOnce(&Ticket, &[u8], &[u8]) -> Result<Receipt>,
    ) -> Result<()> {
        let end = Instant::now() + IO_TIMEOUT;
        self.check(s.local_addr()?, expected)?;
        let (ticket, base, candidate) = read_stage(s, &self.peer, expected, end)?;
        let receipt = match persist(&ticket, &base, &candidate) {
            Ok(receipt) => receipt,
            Err(e) => {
                // 已核验的请求可收到备机拒绝原因；成功回执沿用原有帧格式。
                let reason: String = e.to_string().chars().take(2048).collect();
                write_header(s, &serde_json::json!({"error":reason}), end)?;
                return Err(e);
            }
        };
        if receipt.ticket != ticket || receipt.node != self.node {
            return Err(Error::other("invalid local stage receipt"));
        }
        write_receipt(s, &receipt, end)
    }
}

/// 在已连接的绑定备机端点完成一次复制，回执必须匹配接收者和票据全文。
fn send_stage(s: &mut UnixStream, t: &Ticket, base: &[u8], candidate: &[u8]) -> Result<Receipt> {
    let end = Instant::now() + IO_TIMEOUT;
    write_header(s, t, end)?;
    write_blob(s, base, IMAGE_LIMIT, end)?;
    write_blob(s, candidate, IMAGE_LIMIT, end)?;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StageReply {
        Receipt(Receipt),
        Rejected { error: String },
    }
    let receipt = match header(s, end)? {
        StageReply::Receipt(r) => r,
        StageReply::Rejected { error } => {
            return Err(Error::other(format!("standby {}: {error}", t.standby)));
        }
    };
    if receipt.node != t.standby || receipt.ticket != *t {
        return Err(Error::other("invalid replication receipt"));
    }
    Ok(receipt)
}
/// 连接线程在取得写入者之前读取并核验两份正文。peer 取自预先绑定的发送端。
fn read_stage(
    s: &mut UnixStream,
    peer: &str,
    expected: &Ticket,
    end: Instant,
) -> Result<(Ticket, Vec<u8>, Vec<u8>)> {
    let t: Ticket = header(s, end)?;
    if t != *expected || t.origin.owner.as_deref() != Some(peer) {
        return Err(Error::other("unexpected replication ticket or peer"));
    }
    let base = read_blob(s, IMAGE_LIMIT, end)?;
    if digest(&base) != t.base.digest {
        return Err(Error::other("baseline digest mismatch"));
    }
    let candidate = read_blob(s, IMAGE_LIMIT, end)?;
    if digest(&candidate) != t.candidate.digest {
        return Err(Error::other("candidate digest mismatch"));
    }
    left(end)?;
    Ok((t, base, candidate))
}
/// 仅传递 Replica::stage 成功返回的持久回执，沿用接收连接的原截止时间。
fn write_receipt(s: &mut UnixStream, receipt: &Receipt, end: Instant) -> Result<()> {
    write_header(s, receipt, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::{
        ConfigImage,
        authority::{ImageRef, Role},
    };
    use std::thread;
    #[test]
    fn round_trip_bytes() {
        let json = format!(
            "{{\"n\":[18446744073709551617000,\n\"{}\"]}}",
            "x".repeat(crate::service::FRAME_LIMIT - 100)
        );
        let base = ConfigImage::encode(&serde_json::from_str(&json).unwrap(), &[]).unwrap();
        let next = ConfigImage::encode(
            &serde_json::from_str(&json.replace("17000", "17001")).unwrap(),
            &[],
        )
        .unwrap();
        let t = Ticket {
            origin: Role {
                cluster: "lab".into(),
                owner: Some("A".into()),
                term: 1,
            },
            standby: "B".into(),
            request: "id".into(),
            base: ImageRef {
                version: 1,
                digest: digest(&base),
            },
            candidate: ImageRef {
                version: 2,
                digest: digest(&next),
            },
            seconds: 10,
            deadline_ms: 12345,
        };
        let dir = std::env::temp_dir().join(format!("rw{}", std::process::id()));
        let mut replica = crate::ha::replica::Replica::create(
            crate::store::Store::open(&dir).unwrap(),
            "lab",
            "B",
            "A",
            t.base,
            &base,
            1,
        )
        .unwrap();
        let endpoint = Endpoint {
            path: dir.join("peer.sock"),
            cluster: "lab".into(),
            node: "B".into(),
            peer: "A".into(),
        };
        let listener = std::os::unix::net::UnixListener::bind(endpoint.path()).unwrap();
        for damaged in [true, false] {
            let mut client = UnixStream::connect(endpoint.path()).unwrap();
            thread::scope(|s| {
                let worker = s.spawn(|| {
                    let (mut stream, _) = listener.accept().unwrap();
                    let result = endpoint
                        .receive(&mut stream, &t, |ticket, b, c| replica.stage(ticket, b, c));
                    assert_eq!(result.is_err(), damaged);
                });
                let payload = if damaged {
                    base.as_slice()
                } else {
                    next.as_slice()
                };
                let result = endpoint.send(&mut client, &t, &base, payload);
                if damaged {
                    assert!(result.is_err())
                } else {
                    assert_eq!(result.unwrap().ticket, t)
                }
                worker.join().unwrap();
            });
            assert_eq!(replica.image(t.candidate).is_err(), damaged);
        }
        drop(replica);
        let reopened = crate::ha::replica::Replica::open(
            crate::store::Store::open_existing(&dir).unwrap(),
            "lab",
            "B",
            "A",
        )
        .unwrap();
        assert_eq!(reopened.image(t.candidate).unwrap(), next);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_incomplete_or_expired_frame_fails() {
        for (len, payload) in [
            (0u32, &[][..]),
            (IMAGE_LIMIT as u32 + 1, &[][..]),
            (4, &b"xy"[..]),
        ] {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            a.write_all(&len.to_be_bytes()).unwrap();
            a.write_all(payload).unwrap();
            a.shutdown(std::net::Shutdown::Write).unwrap();
            assert!(read_blob(&mut b, IMAGE_LIMIT, Instant::now() + IO_TIMEOUT).is_err());
        }
        let (_a, mut b) = UnixStream::pair().unwrap();
        let end = Instant::now() + Duration::from_millis(25);
        assert!(read_blob(&mut b, HEADER_LIMIT, end).is_err());
    }
}

//! 本机绑定 Unix 端点上的单次复制。帧头和两份原始正文分别限长。
use super::{
    authority::{Receipt, Ticket},
    digest,
};
use serde::{Serialize, de::DeserializeOwned};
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

/// 在已连接的绑定备机端点完成一次复制，回执必须匹配接收者和票据全文。
pub fn send_stage(
    s: &mut UnixStream,
    t: &Ticket,
    base: &[u8],
    candidate: &[u8],
) -> Result<Receipt> {
    let end = Instant::now() + IO_TIMEOUT;
    write_header(s, t, end)?;
    write_blob(s, base, IMAGE_LIMIT, end)?;
    write_blob(s, candidate, IMAGE_LIMIT, end)?;
    let receipt: Receipt = header(s, end)?;
    if receipt.node != t.standby || receipt.ticket != *t {
        return Err(Error::other("invalid replication receipt"));
    }
    Ok(receipt)
}
/// 连接线程在取得写入者之前读取并核验两份正文。peer 取自预先绑定的发送端。
pub fn read_stage(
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
pub fn write_receipt(s: &mut UnixStream, receipt: &Receipt, end: Instant) -> Result<()> {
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
        let (mut client, mut server) = UnixStream::pair().unwrap();
        thread::scope(|s| {
            let worker = s.spawn(|| {
                let end = Instant::now() + IO_TIMEOUT;
                let (ticket, b, c) = read_stage(&mut server, "A", &t, end).unwrap();
                assert_eq!((b, c), (base.clone(), next.clone()));
                write_receipt(
                    &mut server,
                    &Receipt {
                        ticket,
                        node: "B".into(),
                    },
                    end,
                )
                .unwrap();
            });
            assert_eq!(send_stage(&mut client, &t, &base, &next).unwrap().ticket, t);
            worker.join().unwrap();
        });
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

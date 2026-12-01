use crate::{
    store::{SaveError, Store, private_dir},
    transaction::{Config, State},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Error, ErrorKind, Read, Result, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Arc,
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// 单条 JSON 消息的字节上限，不含结尾换行符。
pub const FRAME_LIMIT: usize = 1024 * 1024;
/// 限制读取整帧的总用时，也用于限制阻塞写操作。
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// 同时占用连接处理线程的客户端数量上限。
const MAX_CLIENTS: usize = 32;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
/// 每次本地连接处理一个管理请求。
pub enum Request {
    /// 查询版本、待确认编号和确认期限。
    Status,
    /// 仅确认与 id 匹配的变更。
    Confirm { id: u64 },
    /// 临时应用配置，seconds 指定确认窗口的秒数。
    Commit { config: Config, seconds: u64 },
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Ok(Value),
    Err(String),
}

/// 在同一个截止时间内读完一帧，慢客户端分段发送也不会延长等待。
fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>> {
    let end = Instant::now() + IO_TIMEOUT;
    let mut frame = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let timeout = end
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| Error::new(ErrorKind::TimedOut, "incomplete frame"))?;
        stream.set_read_timeout(Some(timeout))?;
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(Error::new(ErrorKind::UnexpectedEof, "incomplete frame"));
        }
        let newline = buf[..n].iter().position(|&b| b == b'\n');
        let count = newline.unwrap_or(n);
        if count + frame.len() > FRAME_LIMIT {
            return Err(Error::other("frame exceeds 1 MiB"));
        }
        frame.extend_from_slice(&buf[..count]);
        if newline.is_some() {
            return Ok(frame);
        }
    }
}

fn send_frame(stream: &mut UnixStream, msg: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(msg)?;
    if bytes.len() > FRAME_LIMIT {
        return Err(Error::other("frame exceeds 1 MiB"));
    }
    // Raw JSON values retain whitespace; remove literal line breaks between tokens.
    // A valid JSON string can contain only escaped line breaks.
    bytes.retain(|b| *b != b'\n');
    bytes.push(b'\n');
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&bytes)
}

/// 发送一次 CLI 请求；若变更响应丢失，调用方可查询状态核对结果。
pub fn call(dir: &Path, req: Request) -> Result<Value> {
    private_dir(dir)?;
    let mut stream = UnixStream::connect(dir.join("control.sock"))?;
    send_frame(&mut stream, &req)?;
    match serde_json::from_slice(&read_frame(&mut stream)?)? {
        Reply::Ok(v) => Ok(v),
        Reply::Err(msg) => Err(Error::other(msg)),
    }
}

type Job = (Request, Sender<Reply>);
/// 将套接字读写交给连接线程，状态变更统一送往串行处理循环。
fn accept_clients(listener: UnixListener, jobs: Sender<Job>) -> Result<()> {
    let clients = Arc::new(());
    for conn in listener.incoming() {
        let mut stream = match conn {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            r => r?,
        };
        // 监听线程保留一个引用，每个仍在处理的连接另持一个。
        if Arc::strong_count(&clients) > MAX_CLIENTS {
            continue;
        }
        let slot = clients.clone();
        let jobs = jobs.clone();
        thread::Builder::new().spawn(move || {
            let _slot = slot;
            let reply = (|| -> Result<Reply> {
                let req = serde_json::from_slice(&read_frame(&mut stream)?)?;
                let (tx, rx) = mpsc::channel();
                jobs.send((req, tx)).map_err(Error::other)?;
                rx.recv().map_err(Error::other)
            })()
            .unwrap_or_else(|e| Reply::Err(e.to_string()));
            let _ = send_frame(&mut stream, &reply);
        })?;
    }
    Ok(())
}

fn wall_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(Error::other)?
        .as_millis()
        .try_into()
        .map_err(Error::other)
}

fn status(s: &State) -> Value {
    json!({"current_version":s.active().id,"confirmed_version":s.confirmed.id,
        "pending_id":s.pending.as_ref().map(|p|p.version.id),
        "deadline_ms":s.pending.as_ref().map(|p|p.deadline_ms)})
}

/// 串行协调事务状态、到期检查和快照提交。
struct Manager {
    store: Store,
    state: State,
    // Keep the original monotonic budget even when the wall clock goes backwards.
    budget: Option<(Instant, Duration)>,
}
impl Manager {
    /// 对外监听前先处理停机期间过期的版本。
    fn open(dir: &Path) -> Result<Self> {
        let store = Store::open(dir)?;
        let state = store.load()?;
        let now = wall_ms()?;
        let budget = state.pending.as_ref().map(|p| {
            (
                Instant::now(),
                Duration::from_millis(p.deadline_ms.saturating_sub(now)),
            )
        });
        let mut manager = Self {
            state,
            store,
            budget,
        };
        manager.expire(now)?;
        Ok(manager)
    }

    /// 比较持久化的绝对期限与本次运行的单调计时，任一到期即回滚。
    fn expire(&mut self, now: u64) -> Result<()> {
        let due = self
            .budget
            .is_some_and(|(start, total)| start.elapsed() >= total);
        if self.state.expire(now, due) {
            self.store.save(&self.state).map_err(SaveError::into_io)?;
            self.budget = None;
        }
        Ok(())
    }

    /// 先处理到期，再执行命令；候选状态落盘后才向调用方公布。
    fn handle(&mut self, req: Request) -> Result<Reply> {
        let now = wall_ms()?;
        self.expire(now)?;
        if matches!(req, Request::Status) {
            return Ok(Reply::Ok(status(&self.state)));
        }
        let start = Instant::now();
        let mut candidate = self.state.clone();
        let update = match req {
            Request::Status => unreachable!(),
            Request::Commit { config, seconds } => candidate.commit(config, seconds, now),
            Request::Confirm { id } => candidate.confirm(id),
        };
        if let Err(e) = update {
            return Ok(Reply::Err(e.to_string()));
        }
        match self.store.save(&candidate) {
            Ok(()) => (),
            Err(SaveError::Before(e)) => return Ok(Reply::Err(e.to_string())),
            Err(e @ SaveError::After(_)) => return Err(e.into_io()),
        }
        self.budget = candidate
            .pending
            .as_ref()
            .map(|p| (start, Duration::from_millis(p.deadline_ms - now)));
        self.state = candidate;
        Ok(Reply::Ok(status(&self.state)))
    }
}

/// 运行唯一写入者，即使所有 CLI 均已退出，也会唤醒并检查待确认版本。
pub fn serve(dir: &Path) -> Result<()> {
    let mut manager = Manager::open(dir)?;
    manager.store.remove_stale_socket()?;
    let path = dir.join("control.sock");
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let (tx, rx) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        if let Err(e) = accept_clients(listener, tx) {
            eprintln!("socket listener failed: {e}")
        }
    })?;
    loop {
        manager.expire(wall_ms()?)?;
        let job = match manager.budget {
            Some((start, total)) => {
                // 周期性复查墙钟，以便系统时间向前调整时及时处理绝对截止时间。
                let wait = total
                    .saturating_sub(start.elapsed())
                    .min(Duration::from_millis(250));
                match rx.recv_timeout(wait) {
                    Ok(job) => job,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => {
                        return Err(Error::other("listener stopped"));
                    }
                }
            }
            None => rx.recv().map_err(Error::other)?,
        };
        let (req, response) = job;
        let reply = manager.handle(req)?;
        let _ = response.send(reply);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn monotonic_timer_survives_clock_rewind_and_uncertain_save_stops_processing() {
        let dir = std::env::temp_dir().join(format!("routeros-manager-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut manager = Manager::open(&dir).unwrap();
        let old_wall = wall_ms().unwrap();
        let commit = || Request::Commit {
            config: Config::new(),
            seconds: 1,
        };
        assert!(matches!(manager.handle(commit()).unwrap(), Reply::Ok(_)));
        thread::sleep(Duration::from_millis(1010));
        manager.expire(old_wall - 10_000).unwrap();
        assert!(manager.store.load().unwrap().pending.is_none());

        // handle returns a fatal I/O error to the serving loop, not a recoverable CLI reply.
        manager.store.fail_directory_sync = true;
        assert!(manager.handle(commit()).is_err());
        assert_eq!(manager.state.active().id, 0);
        drop(manager);
        let recovered = Manager::open(&dir).unwrap();
        assert_eq!(recovered.state.active().id, 2);
        drop(recovered);
        fs::remove_dir_all(dir).unwrap();
    }
}

use crate::transaction::State;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{BufReader, Error, ErrorKind, Result, Write},
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

// geteuid takes no arguments and has no failure mode on the supported Unix platforms.
unsafe extern "C" {
    fn geteuid() -> u32;
}

/// 服务端和 CLI 均检查目录归属及访问权限，再使用其中的文件或套接字。
pub fn private_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != unsafe { geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(Error::other(
            "state directory must be owned by this user and private (0700)",
        ));
    }
    Ok(())
}

/// 相对单组件路径的 parent 是空路径，打开目录时须使用当前目录。
fn snapshot_parent(dir: &Path) -> &Path {
    match dir.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        parent => parent.unwrap_or(dir),
    }
}

/// 持有状态目录的独占锁，负责加载和原子替换快照。
pub struct Store {
    dir: PathBuf,
    // 使用独立锁文件，使 state.json 被原子替换后仍由同一写入者持锁。
    _lock: File,
    #[cfg(test)]
    pub fail_directory_sync: bool,
}

/// 节点和仲裁器的快照有独立文件名，头部再次绑定角色，防止互换文件。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaSnapshot {
    Authority,
    Replica,
}

impl HaSnapshot {
    fn name(self) -> &'static str {
        match self {
            Self::Authority => "ha-authority.json",
            Self::Replica => "ha-replica.json",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot<T> {
    role: HaSnapshot,
    format: u32,
    state: T,
}

#[derive(Debug)]
pub enum SaveError {
    /// 替换前失败，原快照仍有效，服务可继续处理请求。
    Before(Error),
    /// 替换后目录同步失败，持久化结果不确定，服务须停止变更。
    After(Error),
}

impl SaveError {
    pub fn into_io(self) -> Error {
        match self {
            Self::Before(e) => e,
            Self::After(e) => {
                Error::other(format!("snapshot replaced, directory sync failed: {e}"))
            }
        }
    }
}

impl Store {
    /// 取得锁后才清理上次中断遗留的临时文件。
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with_parent_sync(dir, |parent| File::open(parent)?.sync_all())
    }

    fn open_with_parent_sync(
        dir: &Path,
        sync_parent: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            result => result?,
        }
        // 首个锁文件只在父目录同步后创建。上次同步失败留下的空目录也会重试。
        match Self::open_existing(dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            result => return result,
        }
        sync_parent(snapshot_parent(dir))?;
        Self::lock(dir, true)
    }

    /// 仅打开已初始化的目录及其原锁，缺失时不重建。
    pub fn open_existing(dir: &Path) -> Result<Self> {
        Self::lock(dir, false)
    }

    fn lock(dir: &Path, create: bool) -> Result<Self> {
        private_dir(dir)?;
        let lock = OpenOptions::new()
            .create(create)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(dir.join("state.lock"))?;
        lock.try_lock()
            .map_err(|e| Error::other(format!("cannot lock state directory: {e}")))?;
        let store = Self {
            dir: dir.into(),
            _lock: lock,
            #[cfg(test)]
            fail_directory_sync: false,
        };
        store.remove_stale("state.tmp")?;
        Ok(store)
    }

    /// 仅清理遗留的套接字，保留同名的其他目录项供排查。
    pub fn remove_stale_socket(&self) -> Result<()> {
        let path = self.dir.join("control.sock");
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path),
            Ok(_) => Err(Error::other("control.sock exists and is not a socket")),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn remove_stale(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.dir.join(name)) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }

    /// 快照路径不存在时初始化；已有但不可读的快照须原样保留。
    pub fn load(&self) -> Result<State> {
        let path = self.dir.join("state.json");
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => (),
            Ok(_) => return Err(Error::other("snapshot must be a regular file")),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let state = State::default();
                self.save(&state).map_err(SaveError::into_io)?;
                return Ok(state);
            }
            Err(e) => return Err(e),
        }
        let state: State = serde_json::from_reader(File::open(path)?)?;
        state.validate()?;
        Ok(state)
    }

    /// 必读且校验 HA 头部。旧单机快照或空目录不能替代缺失的 HA 决定。
    pub fn read_ha<T: DeserializeOwned>(&self, kind: HaSnapshot) -> Result<T> {
        let path = self.dir.join(kind.name());
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(Error::other("HA snapshot must be a regular file"));
        }
        let snapshot: Snapshot<T> = serde_json::from_reader(BufReader::new(File::open(path)?))?;
        if snapshot.role != kind || snapshot.format != 1 {
            return Err(Error::other("unexpected HA snapshot role or format"));
        }
        Ok(snapshot.state)
    }

    /// 仅引导时调用；已存在的任何目录项都属于需保留的现场。
    pub fn create_ha<T: Serialize>(
        &mut self,
        kind: HaSnapshot,
        state: &T,
    ) -> std::result::Result<(), SaveError> {
        match fs::symlink_metadata(self.dir.join(kind.name())) {
            Err(e) if e.kind() == ErrorKind::NotFound => self.write_ha(kind, state),
            Err(e) => Err(SaveError::Before(e)),
            Ok(_) => Err(SaveError::Before(ErrorKind::AlreadyExists.into())),
        }
    }

    /// 已持锁的写入者更新先前验证过的快照；缺库时拒绝重新初始化。
    pub fn save_ha<T: Serialize>(
        &mut self,
        kind: HaSnapshot,
        state: &T,
    ) -> std::result::Result<(), SaveError> {
        if !fs::symlink_metadata(self.dir.join(kind.name()))
            .map_err(SaveError::Before)?
            .is_file()
        {
            return Err(SaveError::Before(Error::other(
                "HA snapshot must be a regular file",
            )));
        }
        self.write_ha(kind, state)
    }

    fn write_ha<T: Serialize>(
        &self,
        role: HaSnapshot,
        state: &T,
    ) -> std::result::Result<(), SaveError> {
        self.replace(
            role.name(),
            &Snapshot {
                role,
                format: 1,
                state,
            },
        )
    }

    /// 目录同步成功后，才可将已验证的现有快照视为持久决定。
    pub fn sync_directory(&self) -> Result<()> {
        #[cfg(test)]
        if self.fail_directory_sync {
            return Err(Error::other("injected directory sync failure"));
        }
        File::open(&self.dir)?.sync_all()
    }

    pub fn save(&self, state: &State) -> std::result::Result<(), SaveError> {
        self.replace("state.json", state)
    }

    /// 单目录独占写入者共用临时文件；rename 之后的错误不能报告为替换失败。
    fn replace<T: Serialize>(
        &self,
        name: &str,
        snapshot: &T,
    ) -> std::result::Result<(), SaveError> {
        let temp = self.dir.join("state.tmp");
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)
            .map_err(SaveError::Before)?;
        let mut replace = || -> Result<()> {
            f.write_all(&serde_json::to_vec(snapshot)?)?;
            f.sync_all()?;
            fs::rename(&temp, self.dir.join(name))
        };
        if let Err(e) = replace() {
            let _ = fs::remove_file(temp);
            return Err(SaveError::Before(e));
        }
        self.sync_directory().map_err(SaveError::After)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn first_lock_requires_durable_directory_even_on_retry() {
        // 单组件相对路径的父目录必须解析为当前目录。
        assert_eq!(snapshot_parent(Path::new("state")), Path::new("."));
        let tmp = std::env::temp_dir();
        let dir = tmp.join(format!("routeros-parent-sync-{}", std::process::id()));
        let fail = |parent: &Path| {
            assert_eq!(parent, tmp);
            Err(Error::other("injected parent sync failure"))
        };
        let first = Store::open_with_parent_sync(&dir, fail);
        assert!(
            first.is_err(),
            "directory sync failure must prevent lock creation"
        );
        assert!(dir.is_dir());
        assert!(!dir.join("state.lock").exists());
        assert!(Store::open_existing(&dir).is_err());
        assert!(Store::open_with_parent_sync(&dir, fail).is_err());
        assert!(!dir.join("state.lock").exists());
        drop(Store::open(&dir).unwrap());
        drop(
            Store::open_with_parent_sync(&dir, |_| panic!("existing lock needs no parent sync"))
                .unwrap(),
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_recovers_and_distinguishes_save_failures() {
        let dir = std::env::temp_dir().join(format!("routeros-store-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let mut store = Store::open(&dir).unwrap();
        let mut s = store.load().unwrap();
        s.commit(serde_json::from_value(json!({"n":1})).unwrap(), 10, 1000)
            .unwrap();
        fs::create_dir(dir.join("state.tmp")).unwrap();
        assert!(matches!(store.save(&s), Err(SaveError::Before(_))));
        assert_eq!(store.load().unwrap().active().id, 0);
        fs::remove_dir(dir.join("state.tmp")).unwrap();
        store.fail_directory_sync = true;
        let result = store.save(&s);
        assert!(matches!(result, Err(SaveError::After(_))));
        drop(store);
        let store = Store::open(&dir).unwrap();
        assert_eq!(store.load().unwrap().active().id, 1);
        fs::write(dir.join("state.json"), b"broken").unwrap();
        assert!(store.load().is_err());
        assert_eq!(fs::read(dir.join("state.json")).unwrap(), b"broken");
        fs::remove_dir_all(dir).unwrap();
    }
}

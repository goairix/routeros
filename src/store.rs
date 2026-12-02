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
    /// 仲裁目录记录跨目录引导是否已经完成。
    Bootstrap,
    /// 节点保留其原单机快照的原始字节和绑定身份。
    Backup,
    /// 隔离控制器在节点目录独立保存的最新角色证据。
    Fence,
    /// 节点协调器的绑定配置、发送意图与本机应用记录。
    Node,
}

impl HaSnapshot {
    fn name(self) -> &'static str {
        match self {
            Self::Authority => "ha-authority.json",
            Self::Replica => "ha-replica.json",
            Self::Bootstrap => "ha-bootstrap.json",
            Self::Backup => "ha-backup.json",
            Self::Fence => "ha-fence.json",
            Self::Node => "ha-node.json",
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

impl Drop for Store {
    fn drop(&mut self) {
        // 并发 fork 到 exec 之间，子进程可短暂持有相同的打开文件描述。持有者退出时显式释放锁。
        let _ = self._lock.unlock();
    }
}

impl Store {
    /// 取得锁后才清理上次中断遗留的临时文件。
    pub fn open(dir: &Path) -> Result<Self> {
        match DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            result => result?,
        }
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
        self.remove_socket("control.sock")
    }
    pub(crate) fn remove_socket(&self, name: &str) -> Result<()> {
        let path = self.dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => fs::remove_file(path),
            Ok(_) => Err(Error::other(format!("{name} exists and is not a socket"))),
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

    pub(crate) fn contains(&self, kind: HaSnapshot) -> Result<bool> {
        match fs::symlink_metadata(self.dir.join(kind.name())) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// 引导预检只读原字节，空目录不创建默认历史。
    pub(crate) fn original(&self) -> Result<Option<String>> {
        let path = self.dir.join("state.json");
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => Ok(Some(fs::read_to_string(path)?)),
            Ok(_) => Err(Error::other("snapshot must be a regular file")),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// 只有调用者已保存并同步原件后，才能原子写入节点的 HA 模式头。
    pub(crate) fn bind_node(&self, header: &impl Serialize) -> Result<()> {
        self.replace("state.json", header)
            .map_err(SaveError::into_io)
    }

    /// 快照路径不存在时初始化；已有但不可读的快照须原样保留。
    pub fn load(&self) -> Result<State> {
        for kind in [
            HaSnapshot::Node,
            HaSnapshot::Fence,
            HaSnapshot::Backup,
            HaSnapshot::Replica,
            HaSnapshot::Bootstrap,
            HaSnapshot::Authority,
        ] {
            if self.contains(kind)? {
                return Err(Error::other(
                    "HA binding or bootstrap present; standalone recovery disabled",
                ));
            }
        }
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
        Self::read_at(&self.dir, kind)
    }
    /// 原子替换的只读快照。读取者须另以绑定证据核对其身份，不凭该视图修改仲裁状态。
    pub(crate) fn read_at<T: DeserializeOwned>(dir: &Path, kind: HaSnapshot) -> Result<T> {
        let path = dir.join(kind.name());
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
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // 单机锁可早于 HA 引导存在；每次创建 HA 快照都须先保证目录项持久。
                // 让文件系统解析实际父目录，也支持单组件相对路径及结尾的 ..。
                self.sync_directory_at(&self.dir.join(".."))
                    .map_err(SaveError::Before)?;
                self.write_ha(kind, state)
            }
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
        self.sync_directory_at(&self.dir)
    }

    fn sync_directory_at(&self, dir: &Path) -> Result<()> {
        #[cfg(test)]
        if self.fail_directory_sync {
            return Err(Error::other("injected directory sync failure"));
        }
        File::open(dir)?.sync_all()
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
    fn single_node_opens_with_write_and_search_permission_on_parent() {
        use std::os::unix::fs::PermissionsExt;
        let parent = std::env::temp_dir().join(format!("routeros-wx-{}", std::process::id()));
        DirBuilder::new().mode(0o300).create(&parent).unwrap();
        let dir = parent.join("state");
        // 在恢复测试目录权限之前，普通入口须能建目录、建锁及保存初始状态。
        let lacks_read = File::open(&parent).is_err(); // root 常可绕过目录权限。
        let opened = Store::open(&dir).and_then(|mut s| {
            s.load()?;
            let authority = s.create_ha(HaSnapshot::Authority, &41);
            drop(s);
            fs::create_dir(dir.join("child"))?;
            let mut alias = Store::open_existing(&dir.join("child/.."))?;
            Ok([authority, alias.create_ha(HaSnapshot::Replica, &41)])
        });
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(&parent).unwrap();
        let ha_results = opened.expect("standalone init in a wx parent");
        if lacks_read {
            for result in ha_results {
                assert!(
                    matches!(result, Err(SaveError::Before(e)) if e.kind() == ErrorKind::PermissionDenied)
                );
            }
        }
    }

    #[test]
    fn ha_init_requires_parent_sync_even_with_existing_lock() {
        let dir = std::env::temp_dir().join(format!("routeros-parent-sync-{}", std::process::id()));
        let mut store = Store::open(&dir).unwrap();
        let kind = HaSnapshot::Authority;
        // 单机已有锁也不能证明父目录已同步。失败期间不得创建 HA 快照。
        for _ in 0..2 {
            store.fail_directory_sync = true;
            let created = store.create_ha(kind, &41);
            assert!(matches!(created, Err(SaveError::Before(_))), "{created:?}");
            assert_eq!(
                store.read_ha::<u64>(kind).unwrap_err().kind(),
                ErrorKind::NotFound
            );
            drop(store);
            store = Store::open_existing(&dir).unwrap();
        }
        store.create_ha(kind, &41).unwrap();
        assert_eq!(store.read_ha::<u64>(kind).unwrap(), 41);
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

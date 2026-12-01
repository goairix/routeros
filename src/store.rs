use crate::transaction::State;
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Error, ErrorKind, Result, Write},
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
        match DirBuilder::new().mode(0o700).create(dir) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            result => result?,
        }
        private_dir(dir)?;
        let lock = OpenOptions::new()
            .create(true)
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

    /// 同步临时文件、原子替换快照并同步目录，三步完成后才报告成功。
    pub fn save(&self, state: &State) -> std::result::Result<(), SaveError> {
        self.save_with(state, |dir| {
            #[cfg(test)]
            if self.fail_directory_sync {
                return Err(Error::other("injected directory sync failure"));
            }
            File::open(dir)?.sync_all()
        })
    }

    fn save_with(
        &self,
        state: &State,
        sync_dir: impl FnOnce(&Path) -> Result<()>,
    ) -> std::result::Result<(), SaveError> {
        let temp = self.dir.join("state.tmp");
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)
            .map_err(SaveError::Before)?;
        let mut replace = || -> Result<()> {
            f.write_all(&serde_json::to_vec(state)?)?;
            f.sync_all()?;
            fs::rename(&temp, self.dir.join("state.json"))
        };
        if let Err(e) = replace() {
            let _ = fs::remove_file(temp);
            return Err(SaveError::Before(e));
        }
        sync_dir(&self.dir).map_err(SaveError::After)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn store_recovers_and_distinguishes_save_failures() {
        let dir = std::env::temp_dir().join(format!("routeros-store-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let store = Store::open(&dir).unwrap();
        let mut s = store.load().unwrap();
        s.commit(serde_json::from_value(json!({"n":1})).unwrap(), 10, 1000)
            .unwrap();
        fs::create_dir(dir.join("state.tmp")).unwrap();
        assert!(matches!(store.save(&s), Err(SaveError::Before(_))));
        assert_eq!(store.load().unwrap().active().id, 0);
        fs::remove_dir(dir.join("state.tmp")).unwrap();
        let result = store.save_with(&s, |_| Err(Error::other("directory sync failed")));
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

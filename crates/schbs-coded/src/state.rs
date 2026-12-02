//! SQLite durable digest authorization. Trusted local filesystem; no snapshot rollback defense.
use schbs_core::{Hash, Result};
use std::{
    ffi::{CString, c_char, c_int, c_void},
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    ptr,
};
#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(
        name: *const c_char,
        db: *mut *mut c_void,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_exec(
        db: *mut c_void,
        sql: *const c_char,
        cb: Option<
            unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
        >,
        arg: *mut c_void,
        err: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_changes(db: *mut c_void) -> c_int;
    fn sqlite3_busy_timeout(db: *mut c_void, ms: c_int) -> c_int;
}
struct Db(*mut c_void);
impl Drop for Db {
    fn drop(&mut self) {
        unsafe {
            sqlite3_close(self.0);
        }
    }
}
impl Db {
    fn open(path: &Path) -> Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let s = CString::new(path.as_os_str().as_bytes()).map_err(|_| "state path")?;
        let mut p = ptr::null_mut();
        let rc = unsafe { sqlite3_open_v2(s.as_ptr(), &mut p, 2, ptr::null()) };
        let db = Self(p);
        if rc != 0 {
            return Err("state open");
        };
        if unsafe { sqlite3_busy_timeout(p, 5000) } != 0 {
            return Err("state timeout");
        };
        db.exec("PRAGMA synchronous=EXTRA; PRAGMA trusted_schema=OFF;")?;
        Ok(db)
    }
    fn exec(&self, s: &str) -> Result<()> {
        let s = CString::new(s).map_err(|_| "SQL")?;
        if unsafe { sqlite3_exec(self.0, s.as_ptr(), None, ptr::null_mut(), ptr::null_mut()) } == 0
        {
            Ok(())
        } else {
            Err("state SQL")
        }
    }
}
fn hex(x: &Hash) -> String {
    x.iter().map(|b| format!("{b:02x}")).collect()
}
/// Create exactly once in a trusted, private provisioning directory. Never call to recover a missing DB.
pub fn initialize(path: &Path, pin: &Hash, i: u32) -> Result<()> {
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "state already exists or unavailable")?;
    f.sync_all().map_err(|_| "state sync")?;
    let lock = path.with_extension("lock");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(lock)
        .map_err(|_| "state lock init")?
        .sync_all()
        .map_err(|_| "state sync")?;
    let db = Db::open(path)?;
    db.exec(&format!("PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE; CREATE TABLE counters (id INTEGER PRIMARY KEY CHECK(id=1), pin TEXT NOT NULL, trustee INTEGER NOT NULL, leaf INTEGER NOT NULL, digest TEXT NOT NULL); INSERT INTO counters VALUES(1,'{}',{},-1,''); COMMIT;",hex(pin),i))?;
    File::open(path.parent().ok_or("state parent")?)
        .and_then(|f| f.sync_all())
        .map_err(|_| "state directory sync")?;
    Ok(())
}
/// Keep exclusive process lock until after response generation; commit precedes all release.
pub(crate) struct ReleaseGuard {
    _file: File,
}
pub(crate) fn consume(
    path: &Path,
    pin: &Hash,
    i: u32,
    q: u32,
    digest: &Hash,
) -> Result<ReleaseGuard> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path.with_extension("lock"))
        .map_err(|_| "missing state lock")?;
    f.lock().map_err(|_| "state lock")?;
    let db = Db::open(path)?;
    db.exec("BEGIN IMMEDIATE;")?;
    let d = hex(digest);
    db.exec(&format!("UPDATE counters SET leaf={q}, digest='{d}' WHERE id=1 AND pin='{}' AND trustee={i} AND (leaf<{q} OR (leaf={q} AND digest='{d}'));",hex(pin)))?;
    if unsafe { sqlite3_changes(db.0) } != 1 {
        db.exec("ROLLBACK;")?;
        return Err("state identity or conflicting digest");
    }
    db.exec("COMMIT;")?;
    Ok(ReleaseGuard { _file: f })
}
#[cfg(test)]
mod crash_tests {
    use super::*;
    use std::{fs, process::Command};
    const PIN: Hash = [0x35; 32];
    #[test]
    fn crash_child() {
        let Some(p) = std::env::var_os("SCHBS_CODED_CRASH_DB") else {
            return;
        };
        let path = Path::new(&p);
        if std::env::var("SCHBS_CODED_CRASH_MODE").unwrap() == "after" {
            let _guard = consume(path, &PIN, 1, 7, &[1; 32]).unwrap();
            std::process::exit(74)
        } else {
            let db = Db::open(path).unwrap();
            db.exec("BEGIN IMMEDIATE; UPDATE counters SET leaf=8 WHERE id=1;")
                .unwrap();
            std::process::exit(75)
        }
    }
    #[test]
    fn process_death_before_and_after_commit() {
        let dir = std::env::temp_dir().join(format!("schbs-coded-crash-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("state.db");
        initialize(&path, &PIN, 1).unwrap();
        let run = |mode: &str| {
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "state::crash_tests::crash_child", "--nocapture"])
                .env("SCHBS_CODED_CRASH_DB", &path)
                .env("SCHBS_CODED_CRASH_MODE", mode)
                .status()
                .unwrap()
                .code()
        };
        assert_eq!(run("before"), Some(75));
        assert_eq!(run("after"), Some(74));
        assert!(consume(&path, &PIN, 1, 7, &[2; 32]).is_err());
        assert!(consume(&path, &PIN, 1, 7, &[1; 32]).is_ok());
        assert!(consume(&path, &PIN, 1, 8, &[2; 32]).is_ok());
        assert!(consume(&path, &PIN, 1, 7, &[1; 32]).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}

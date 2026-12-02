//! Benchmark-only durable per-leaf consumption, with a single live Haystack context.
//! Trusted local filesystem; no malicious rollback protection.
use schbs_core::{Hash, Result};
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    ptr,
};
#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(
        n: *const c_char,
        db: *mut *mut c_void,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_exec(
        db: *mut c_void,
        s: *const c_char,
        cb: Option<
            unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
        >,
        arg: *mut c_void,
        err: *mut *mut c_char,
    ) -> c_int;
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
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err("hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "hex"))
        .collect()
}
impl Db {
    fn open(p: &Path) -> Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        let s = CString::new(p.as_os_str().as_bytes()).map_err(|_| "path")?;
        let mut d = ptr::null_mut();
        let rc = unsafe { sqlite3_open_v2(s.as_ptr(), &mut d, 2, ptr::null()) };
        let db = Self(d);
        if rc != 0 {
            return Err("db open");
        }
        if unsafe { sqlite3_busy_timeout(d, 5000) } != 0 {
            return Err("db timeout");
        }
        db.exec("PRAGMA synchronous=EXTRA; PRAGMA trusted_schema=OFF;")?;
        Ok(db)
    }
    fn exec(&self, s: &str) -> Result<()> {
        let s = CString::new(s).map_err(|_| "sql")?;
        if unsafe { sqlite3_exec(self.0, s.as_ptr(), None, ptr::null_mut(), ptr::null_mut()) } == 0
        {
            Ok(())
        } else {
            Err("db rejected")
        }
    }
    fn one(&self, s: &str) -> Result<String> {
        unsafe extern "C" fn callback(
            arg: *mut c_void,
            n: c_int,
            vals: *mut *mut c_char,
            _: *mut *mut c_char,
        ) -> c_int {
            if n != 1 || unsafe { (*vals).is_null() } {
                return 1;
            }
            let dest = unsafe { &mut *arg.cast::<Vec<String>>() };
            let v = unsafe { CStr::from_ptr(*vals) };
            match v.to_str() {
                Ok(s) => dest.push(s.to_string()),
                Err(_) => return 1,
            };
            0
        }
        let mut v = Vec::<String>::new();
        let s = CString::new(s).map_err(|_| "sql")?;
        if unsafe {
            sqlite3_exec(
                self.0,
                s.as_ptr(),
                Some(callback),
                (&mut v as *mut Vec<String>).cast(),
                ptr::null_mut(),
            )
        } != 0
            || v.len() != 1
        {
            return Err("missing/invalid context");
        }
        Ok(v.pop().unwrap())
    }
}
pub(super) fn init(dir: &Path, pin: &Hash, i: usize) -> Result<()> {
    for f in ["role.db", "role.lock"] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(f))
            .and_then(|f| f.sync_all())
            .map_err(|_| "init state")?;
    }
    let db = Db::open(&dir.join("role.db"))?;
    db.exec(&format!("PRAGMA journal_mode=DELETE; BEGIN IMMEDIATE; CREATE TABLE identity(pin TEXT NOT NULL, trustee INTEGER NOT NULL); INSERT INTO identity VALUES('{}',{}); CREATE TABLE consumed(q INTEGER PRIMARY KEY); CREATE TABLE pending(id INTEGER PRIMARY KEY CHECK(id=1),q INTEGER NOT NULL,m BLOB NOT NULL); COMMIT;",hex(pin),i))?;
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|_| "sync state")
}
pub(super) struct Guard {
    _lock: File,
}
pub(super) fn consume(
    dir: &Path,
    pin: &Hash,
    i: usize,
    q: usize,
    phase: u8,
    pending: Option<&[u8]>,
) -> Result<(Guard, Vec<u8>)> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("role.lock"))
        .map_err(|_| "missing lock")?;
    lock.lock().map_err(|_| "lock")?;
    let db = Db::open(&dir.join("role.db"))?;
    db.exec("BEGIN IMMEDIATE;")?;
    if db.one(&format!(
        "SELECT count(*) FROM identity WHERE pin='{}' AND trustee={i}",
        hex(pin)
    ))? != "1"
    {
        return Err("state identity");
    }
    let mut m = vec![];
    if phase == 1 {
        db.exec(&format!("INSERT INTO consumed VALUES({q});"))?;
        if let Some(msg) = pending {
            db.exec(&format!(
                "DELETE FROM pending; INSERT INTO pending VALUES(1,{q},X'{}');",
                hex(msg)
            ))?;
        }
    } else if phase == 2 {
        m = unhex(&db.one(&format!("SELECT hex(m) FROM pending WHERE id=1 AND q={q}"))?)?;
        if m.len() > 1 << 20 {
            return Err("message limit");
        }
        db.exec("DELETE FROM pending;")?;
    } else {
        return Err("phase");
    };
    db.exec("COMMIT;")?;
    Ok((Guard { _lock: lock }, m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, process::Command};
    #[test]
    fn crash_child() {
        let Some(p) = std::env::var_os("MATCH_TEST_DB") else {
            return;
        };
        let d = Path::new(&p);
        if std::env::var("MATCH_TEST_MODE").unwrap() == "before" {
            let db = Db::open(&d.join("role.db")).unwrap();
            db.exec("BEGIN IMMEDIATE; INSERT INTO consumed VALUES(7);")
                .unwrap();
            std::process::exit(75)
        } else {
            let _ = consume(d, &[3; 32], 0, 8, 1, Some(b"message")).unwrap();
            std::process::exit(74)
        }
    }
    #[test]
    fn before_after_commit_and_restart() {
        let d = std::env::temp_dir().join(format!("match-crash-{}", std::process::id()));
        fs::create_dir(&d).unwrap();
        init(&d, &[3; 32], 0).unwrap();
        let run = |mode| {
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "disk_state::tests::crash_child", "--nocapture"])
                .env("MATCH_TEST_DB", &d)
                .env("MATCH_TEST_MODE", mode)
                .status()
                .unwrap()
                .code()
        };
        assert_eq!(run("before"), Some(75));
        assert!(consume(&d, &[3; 32], 0, 7, 1, None).is_ok());
        assert_eq!(run("after"), Some(74));
        assert!(consume(&d, &[3; 32], 0, 8, 1, None).is_err());
        assert!(consume(&d, &[4; 32], 0, 8, 2, None).is_err());
        assert_eq!(consume(&d, &[3; 32], 0, 8, 2, None).unwrap().1, b"message");
        assert!(consume(&d, &[3; 32], 0, 8, 2, None).is_err());
        fs::remove_dir_all(d).unwrap();
    }
}

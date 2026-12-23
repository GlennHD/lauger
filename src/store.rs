//! The database, for everything the team writes or sets: templates and settings now,
//! and more later. It is one SQLite file, `lauger.db`, in the results folder. What was
//! searched and found stays in the results files.
//!
//! To add tables, write a function like `templates::make_table` in your own module
//! and add it to the end of `STEPS`. Never change or reorder a step that has been
//! released: add another one that changes the table.
//!
//! ```text
//! store.read(|db| ...)    // a rusqlite Connection
//! store.write(|db| ...)   // a Transaction: an error undoes all of it
//! ```

use crate::time::Time;
use crate::{
    admin, checklists, common_values, expiry, given, history, investigations, links, lists, metrics, names, notify,
    preferences, profiles, reminders, repeats, steps, team_links, templates, timeline,
};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs::{File, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

pub const DATABASE: &str = "lauger.db";
pub const LOCK: &str = "lauger.lock";
/// There while a backup is being restored
pub const RESTORING: &str = "restore-not-finished";

/// How many connections to keep for reading. More are made when needed.
const MOST_READERS: usize = 8;

/// Changes the database. The folder is for older files to take over.
type Change = fn(&Transaction, &Path) -> Result<()>;

/// Every change since the first version, in order. The version of a database is
/// how many of these it has had.
const STEPS: &[(&str, Change)] = &[
    ("settings", make_settings),
    ("templates", templates::make_table),
    ("history", history::make_table),
    ("admin notices", admin::make_table),
    ("owner links", links::make_table),
    ("history lists", history::add_lists),
    ("investigations", investigations::make_tables),
    ("unconfirmed data", history::add_unconfirmed),
    ("notifications", notify::make_table),
    ("repeated requests", repeats::make_table),
    ("common values", common_values::make_table),
    ("expiry", expiry::make_tables),
    ("domains with a dot", history::read_again),
    ("template versions", templates::add_versions),
    ("search names", names::make_table),
    ("history of what was left out", history::add_left_out),
    ("many ignored fields", history::read_again),
    ("team links", team_links::make_table),
    ("people", profiles::make_table),
    ("templates for one type", templates::split),
    ("preferences", preferences::make_table),
    ("reminders", reminders::make_table),
    ("next steps", steps::make_table),
    ("profiles", profiles::add_details),
    ("IOC lists", lists::make_table),
    ("checklists", checklists::make_table),
    ("time range of new searches", preferences::add_days),
    ("timelines", timeline::make_table),
    ("given to someone", given::make_table),
];

pub struct Store {
    /// For changes, one at a time
    db: Mutex<Connection>,
    path: PathBuf,
    /// Connections that nobody is reading with now
    readers: Mutex<Vec<Connection>>,
    /// Kept open, because closing it lets another server use the folder
    _lock: File,
}

impl Store {
    /// Open the database, after making or upgrading it if needed.
    pub fn open(dir: &Path) -> Result<Self> {
        Self::open_with(dir, STEPS)
    }

    fn open_with(dir: &Path, steps: &[(&str, Change)]) -> Result<Self> {
        let lock = lock(dir)?;
        ensure!(
            !dir.join(RESTORING).exists(),
            "a backup was not completely restored to {}: empty the folder and restore it again",
            dir.display()
        );
        let path = dir.join(DATABASE);
        if !path.exists() {
            make_private(dir)?;
            create_new(&path).with_context(|| format!("could not create {}", path.display()))?;
        }
        let db = (|| {
            let mut db = Connection::open(&path)?;
            db.busy_timeout(Duration::from_secs(10))?;
            // Others can read while lauger writes, which a backup needs. FULL waits
            // for the disk, so a change that was confirmed survives a power cut.
            db.pragma_update(None, "journal_mode", "wal")?;
            db.pragma_update(None, "synchronous", "full")?;
            db.pragma_update(None, "foreign_keys", true)?;
            upgrade(&mut db, dir, steps)?;
            Ok::<_, anyhow::Error>(db)
        })()
        .with_context(|| format!("could not use {}", path.display()))?;
        warn_about_old_files(&db, dir)?;
        Ok(Self { db: Mutex::new(db), path, readers: Mutex::default(), _lock: lock })
    }

    /// Reads all of it as of one moment. Neither waits for changes nor holds them up, so
    /// that a page with years of searches doesn't stop everyone else.
    pub fn read<T, E: From<rusqlite::Error>>(&self, read: impl FnOnce(&Connection) -> Result<T, E>) -> Result<T, E> {
        let readers = || self.readers.lock().unwrap_or_else(PoisonError::into_inner);
        let free = readers().pop();
        let mut db = free.map_or_else(|| open_to_read(&self.path), Ok)?;
        let found = read(&*db.transaction()?)?;
        let mut readers = readers();
        if readers.len() < MOST_READERS {
            readers.push(db);
        }
        Ok(found)
    }

    /// All of the changes are saved, or none if there is an error.
    pub fn write<T, E: From<rusqlite::Error>>(
        &self,
        change: impl FnOnce(&Transaction) -> Result<T, E>,
    ) -> Result<T, E> {
        // A panic undoes its transaction, so the database is still sound
        let mut db = self.db.lock().unwrap_or_else(PoisonError::into_inner);
        let transaction = db.transaction()?;
        let done = change(&transaction)?;
        transaction.commit()?;
        Ok(done)
    }

    /// A setting for the whole team, or its default if nobody has changed it
    pub fn setting<T: DeserializeOwned + Default>(&self, name: &str) -> Result<T> {
        let text: Option<String> = self.read(|db| {
            db.query_row("SELECT value FROM setting WHERE name = ?1", [name], |row| row.get(0)).optional()
        })?;
        text.map_or(Ok(T::default()), |text| {
            serde_json::from_str(&text).with_context(|| format!("the setting {name:?} is damaged"))
        })
    }

    pub fn change_setting(&self, name: &str, value: &impl Serialize) -> Result<()> {
        self.write(|db| save_setting(db, name, value))
    }
}

/// As part of a larger change
pub fn save_setting(db: &Transaction, name: &str, value: &impl Serialize) -> Result<()> {
    db.execute("INSERT OR REPLACE INTO setting (name, value) VALUES (?1, ?2)", (name, serde_json::to_string(value)?))?;
    Ok(())
}

/// The first step. Before the database, `metrics.json` had the only setting.
fn make_settings(db: &Transaction, dir: &Path) -> Result<()> {
    db.execute_batch("CREATE TABLE setting (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT")?;
    if let Some(old) = read_old::<metrics::Setting>(&dir.join("metrics.json"))? {
        save_setting(db, metrics::SETTING, &old)?;
    }
    Ok(())
}

/// Read a JSON file from before the database, if there is one. A damaged one is an
/// error, so that nothing is left behind unnoticed.
pub fn read_old<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(text) => Ok(Some(serde_json::from_slice(&text).with_context(|| format!("{} is damaged", path.display()))?)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("could not read {}", path.display())),
    }
}

/// An older lauger still writes these files, and nothing would show that its
/// changes are missing here.
fn warn_about_old_files(db: &Connection, dir: &Path) -> Result<()> {
    let upgraded: i64 = db.query_row("SELECT unixepoch(time) FROM step WHERE number = 1", [], |row| row.get(0))?;
    for name in ["templates.json", "metrics.json"] {
        let Ok(changed) = dir.join(name).metadata().and_then(|file| file.modified()) else {
            continue;
        };
        let changed = changed.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
        if changed as i64 > upgraded {
            eprintln!(
                "WARNING: {name} is newer than its copy in {DATABASE}. If an older lauger changed it, those changes are not used."
            );
        }
    }
    Ok(())
}

/// The steps a database has had, oldest first
fn steps_done(db: &Connection) -> rusqlite::Result<Vec<String>> {
    if !db.table_exists(None, "step")? {
        return Ok(Vec::new());
    }
    db.prepare("SELECT name FROM step ORDER BY number")?.query_map([], |row| row.get(0))?.collect()
}

/// Refuse a database that this version of lauger doesn't know. Returns how many of
/// the steps it has had.
fn check_steps(db: &Connection, steps: &[(&str, Change)]) -> Result<usize> {
    let done = steps_done(db)?;
    ensure!(
        done.len() <= steps.len(),
        "it is from a newer version of lauger (database version {}, and this one knows up to {}): use that version, or restore a backup from before the upgrade",
        done.len(),
        steps.len()
    );
    for (done, (name, _)) in done.iter().zip(steps) {
        ensure!(done == name, "it is from a different version of lauger: it has {done:?} where this one has {name:?}");
    }
    Ok(done.len())
}

/// Is this a sound database that this version can use? For backups.
pub fn check(path: &Path) -> Result<()> {
    let db = open_to_read(path)?;
    let result: String = db.query_row("PRAGMA integrity_check(1)", [], |row| row.get(0))?;
    ensure!(result == "ok", "the database is damaged: {result}");
    check_steps(&db, STEPS)?;
    Ok(())
}

/// Read the database in a server's folder, from another program. The server can be running.
pub fn open_folder(dir: &Path) -> Result<Connection> {
    let path = dir.join(DATABASE);
    ensure!(path.exists(), "there is no {DATABASE} in {}: choose the server's folder with --dir", dir.display());
    (|| {
        let db = open_to_read(&path)?;
        let done = check_steps(&db, STEPS)?;
        ensure!(done == STEPS.len(), "it is from an older version of lauger: start the server once to update it");
        Ok(db)
    })()
    .with_context(|| format!("could not read {}", path.display()))
}

/// Copy a database, which can be in use. The copy is as of one moment.
pub fn copy(from: &Path, to: &Path) -> Result<()> {
    copy_from(&open_to_read(from)?, to)
}

fn open_to_read(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::from_secs(10))?;
    Ok(db)
}

fn copy_from(db: &Connection, to: &Path) -> Result<()> {
    let to_text = to.to_str().context("the folder's name is not valid text")?;
    // SQLite accepts an empty file, and this one is private
    let file = create_new(to).with_context(|| format!("could not create {}", to.display()))?;
    db.execute("VACUUM INTO ?1", [to_text])?;
    file.sync_all()?;
    Ok(())
}

/// Do the missing steps, all or none of them. An earlier version is copied first.
fn upgrade(db: &mut Connection, dir: &Path, steps: &[(&str, Change)]) -> Result<()> {
    let version = check_steps(db, steps)?;
    if version == steps.len() {
        return Ok(());
    }
    if version > 0 {
        let copy = dir.join(format!("{DATABASE}.version-{version}"));
        // One from an upgrade that failed. Nothing has changed since the last try but
        // what was written with the old version, so a new copy is better.
        if copy.exists() {
            std::fs::remove_file(&copy)?;
        }
        copy_from(db, &copy).context("could not copy the database before upgrading it")?;
        println!("Upgrading the database. The earlier version is kept in {}", copy.display());
    }
    let transaction = db.transaction()?;
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS step
         (number INTEGER PRIMARY KEY, name TEXT NOT NULL, time TEXT NOT NULL, lauger TEXT NOT NULL) STRICT",
    )?;
    for (number, (name, change)) in steps.iter().enumerate().skip(version) {
        change(&transaction, dir).with_context(|| format!("could not upgrade the database ({name})"))?;
        let time = Time::now().format("%Y-%m-%dT%H:%M:%SZ");
        transaction.execute(
            "INSERT INTO step (number, name, time, lauger) VALUES (?1, ?2, ?3, ?4)",
            (number as i64 + 1, name, time, crate::VERSION),
        )?;
    }
    transaction.commit()?;
    Ok(())
}

// Files and folders

/// Make sure the folder is there, and that nobody else is using it.
pub fn lock(dir: &Path) -> Result<File> {
    create_dir(dir)?;
    let path = dir.join(LOCK);
    let mut options = private();
    let file = options.create(true).open(&path).with_context(|| format!("could not open {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            bail!(
                "another lauger server is using {}: stop it first, or choose another folder with --dir",
                dir.display()
            )
        }
        Err(TryLockError::Error(error)) => Err(error).with_context(|| format!("could not lock {}", dir.display())),
    }
}

/// Files and folders that lauger makes hold log data, so only its own account may
/// read them. On Windows they get the access rights of the folder they are in.
pub fn private() -> std::fs::OpenOptions {
    let mut options = File::options();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Create a file that only this account can read. It must not exist yet.
pub fn create_new(path: &Path) -> std::io::Result<File> {
    private().create_new(true).open(path)
}

/// Create a folder that only this account can open, unless it is there already.
pub fn create_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).with_context(|| format!("could not create {}", dir.display()))
}

/// Older versions let every account on the computer read the files they made. This
/// runs once, so that access given on purpose afterwards stays.
#[cfg(unix)]
fn make_private(dir: &Path) -> Result<()> {
    use std::fs::{Permissions, set_permissions};
    use std::os::unix::fs::PermissionsExt;
    let mut only_ours = true;
    for file in std::fs::read_dir(dir)? {
        let path = file?.path();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if name.ends_with(".ndjson") || ["templates.json", "metrics.json", LOCK].contains(&&*name) {
            if let Err(error) = set_permissions(&path, Permissions::from_mode(0o600)) {
                eprintln!("WARNING: other accounts may be able to read {}: {error}", path.display());
            }
        } else {
            only_ours = false;
        }
    }
    // The folder can be one that others need, such as a home folder
    let closed = only_ours && set_permissions(dir, Permissions::from_mode(0o700)).is_ok();
    if !closed && dir.metadata()?.permissions().mode() & 0o077 != 0 {
        eprintln!("WARNING: other accounts can list the files in {}, but not read lauger's", dir.display());
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_private(_: &Path) -> Result<()> {
    Ok(())
}

/// A folder for one test, removed afterwards
#[cfg(test)]
pub struct TestDir(pub PathBuf);

#[cfg(test)]
impl TestDir {
    pub fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("lauger-store-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fields::Rules;
    use crate::metrics::Setting;

    fn error<T>(result: Result<T>) -> String {
        format!("{:#}", result.err().expect("this should have failed"))
    }

    fn add_notes(db: &Transaction, _: &Path) -> Result<()> {
        db.execute_batch("CREATE TABLE note (text TEXT) STRICT; INSERT INTO note VALUES ('one')")?;
        Ok(())
    }

    fn break_halfway(db: &Transaction, dir: &Path) -> Result<()> {
        add_notes(db, dir)?;
        db.execute_batch("DROP TABLE template; nonsense")?;
        Ok(())
    }

    #[test]
    fn reads_and_changes_do_not_wait_for_each_other() {
        let dir = TestDir::new("readers");
        let store = Store::open(&dir.0).unwrap();
        let days = || store.setting::<Option<u32>>("days").unwrap();
        store.change_setting("days", &1).unwrap();
        let change = |days: u32| store.write(|db| save_setting(db, "days", &days)).unwrap();
        store
            .read(|db| {
                let read = || db.query_row("SELECT value FROM setting WHERE name = 'days'", [], |row| row.get(0));
                let before: String = read().unwrap();
                change(2);
                assert_eq!(days(), Some(2), "a new read sees what was saved");
                assert_eq!((before, read().unwrap()), ("1".to_string(), "1".to_string()), "one read is of one moment");
                anyhow::Ok(())
            })
            .unwrap();
        store
            .write(|db| {
                save_setting(db, "days", &3)?;
                assert_eq!(days(), Some(2), "not saved yet");
                anyhow::Ok(())
            })
            .unwrap();
        assert_eq!(days(), Some(3));
        assert!(store.read(|db| db.execute("DELETE FROM setting", [])).is_err());
    }

    #[test]
    fn files_from_before_the_database_are_taken_over() {
        let dir = TestDir::new("old");
        // The first is from before templates had fields
        let templates = r#"[{"id":3,"name":"Web","target":"logs-web-*","owner":"native1/bob"},
            {"id":7,"name":"DNS","target":"logs-dns","fields":{"ip":{"add":["client"],"leave_out":[]}},"owner":null}]"#;
        std::fs::write(dir.0.join("templates.json"), templates).unwrap();
        std::fs::write(dir.0.join("metrics.json"), r#"{"minutes_per_query":9,"set_by":"bob"}"#).unwrap();
        for _ in 0..2 {
            let store = Store::open(&dir.0).unwrap();
            let now = templates::all(&store).unwrap();
            assert_eq!((now[0].id, now[0].version, now[0].owner.as_deref()), (3, 2, Some("native1/bob")));
            // Each became one for IPs, one for domains and one for hashes
            assert_eq!((now.len(), now[1].id, now[1].content.name.as_str()), (6, 7, "DNS"));
            assert_eq!(now[1].content.fields.ip.add, ["client"]);
            assert_eq!(now[0].content.fields, Rules::default());
            let setting: Setting = store.setting(metrics::SETTING).unwrap();
            assert_eq!((setting.minutes_per_query, setting.set_by.as_deref()), (9, Some("bob")));
        }
        assert_eq!(std::fs::read_to_string(dir.0.join("templates.json")).unwrap(), templates);
    }

    #[test]
    fn damaged_old_files_stop_the_upgrade_until_they_are_repaired() {
        let dir = TestDir::new("damaged");
        let old = dir.0.join("templates.json");
        std::fs::write(&old, "[{").unwrap();
        assert!(error(Store::open(&dir.0)).contains("templates.json is damaged"));
        std::fs::write(&old, r#"[{"id":1,"name":"Web","target":"logs","owner":null}]"#).unwrap();
        assert_eq!(templates::all(&Store::open(&dir.0).unwrap()).unwrap().len(), 3);
    }

    #[test]
    fn only_one_server_can_use_a_folder() {
        let dir = TestDir::new("lock");
        let first = Store::open(&dir.0).unwrap();
        assert!(error(Store::open(&dir.0)).contains("another lauger server"));
        drop(first);
        Store::open(&dir.0).unwrap();
    }

    #[test]
    fn every_older_version_can_be_upgraded() {
        for version in 0..STEPS.len() {
            let dir = TestDir::new(&format!("version-{version}"));
            if version > 0 {
                let store = Store::open_with(&dir.0, &STEPS[..version]).unwrap();
                store.change_setting(metrics::SETTING, &Setting { minutes_per_query: 5, set_by: None }).unwrap();
            }
            let store = Store::open(&dir.0).unwrap();
            assert_eq!(store.read(steps_done).unwrap().len(), STEPS.len());
            let kept = if version > 0 { 5 } else { Setting::default().minutes_per_query };
            assert_eq!(store.setting::<Setting>(metrics::SETTING).unwrap().minutes_per_query, kept);
            assert_eq!(dir.0.join(format!("{DATABASE}.version-{version}")).exists(), version > 0);
        }
    }

    #[test]
    fn a_failed_upgrade_changes_nothing() {
        let dir = TestDir::new("failed");
        let content = templates::Content {
            name: "Web".into(),
            class: Some(crate::fields::Class::Ip),
            description: String::new(),
            target: "logs".into(),
            fields: Default::default(),
        };
        let editor = templates::Editor { owner: &None, is_admin: false, links: &Default::default() };
        let save = |store: &Store| {
            let new = |db: &Transaction| templates::save(db, None, None, content.clone(), &editor);
            store.write(new).unwrap()
        };
        save(&Store::open(&dir.0).unwrap());
        let broken = [STEPS, &[("notes", break_halfway as Change)]].concat();
        for _ in 0..2 {
            assert!(error(Store::open_with(&dir.0, &broken)).contains("notes"));
        }
        assert_eq!(templates::all(&Store::open(&dir.0).unwrap()).unwrap().len(), 1);

        // Once it works, the copy is still what the older version can open
        let fixed = [STEPS, &[("notes", add_notes as Change)]].concat();
        Store::open_with(&dir.0, &fixed).unwrap();
        let refused = error(Store::open(&dir.0));
        assert!(refused.contains("newer version of lauger"), "{refused}");
        std::fs::remove_file(dir.0.join(DATABASE)).unwrap();
        std::fs::rename(dir.0.join(format!("{DATABASE}.version-{}", STEPS.len())), dir.0.join(DATABASE)).unwrap();
        assert_eq!(templates::all(&Store::open(&dir.0).unwrap()).unwrap().len(), 1);
    }

    #[test]
    fn databases_with_other_steps_are_refused() {
        let dir = TestDir::new("other");
        Store::open_with(&dir.0, &[STEPS[0], ("notes", add_notes)]).unwrap();
        assert!(error(Store::open(&dir.0)).contains("different version"));
        std::fs::remove_file(dir.0.join(DATABASE)).unwrap();
        std::fs::write(dir.0.join(DATABASE), "this is not a database, but is long enough to be read as one".repeat(20))
            .unwrap();
        assert!(error(Store::open(&dir.0)).contains("not a database"));
    }

    #[test]
    fn errors_and_panics_undo_all_of_a_change() {
        let dir = TestDir::new("undo");
        let store = Store::open(&dir.0).unwrap();
        let add = |db: &Transaction| db.execute("INSERT INTO setting VALUES ('x', '1')", []);
        let failed: Result<()> = store.write(|db| {
            add(db)?;
            bail!("no")
        });
        assert!(failed.is_err());
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.write(|db| -> rusqlite::Result<()> {
                add(db)?;
                panic!("on purpose")
            })
        }));
        assert!(panicked.is_err());
        assert_eq!(store.setting::<u32>("x").unwrap(), 0);
        store.write(|db| add(db)).unwrap();
        assert_eq!(store.setting::<u32>("x").unwrap(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn other_accounts_cannot_read_anything() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        let open = |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        let dir = TestDir::new("modes");
        let old = dir.0.join("20260101T000000000Z.ndjson");
        std::fs::write(&old, "").unwrap();
        open(&old, 0o644);
        open(&dir.0, 0o755);
        let store = Store::open(&dir.0).unwrap();
        store.change_setting("x", &1).unwrap();
        assert_eq!(mode(&dir.0), 0o700);
        let files: Vec<PathBuf> = std::fs::read_dir(&dir.0).unwrap().map(|file| file.unwrap().path()).collect();
        assert!(files.len() >= 4, "{files:?}"); // with SQLite's own files
        assert!(files.iter().all(|file| mode(file) == 0o600), "{files:?}");

        // Access given on purpose later stays
        drop(store);
        open(&old, 0o640);
        Store::open(&dir.0).unwrap();
        assert_eq!(mode(&old), 0o640);

        // A folder with other things in it is not closed to everyone
        let shared = TestDir::new("shared");
        std::fs::write(shared.0.join("notes.txt"), "").unwrap();
        open(&shared.0, 0o755);
        Store::open(&shared.0).unwrap();
        assert_eq!((mode(&shared.0), mode(&shared.0.join(DATABASE))), (0o755, 0o600));
    }
}

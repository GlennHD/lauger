//! `lauger backup` copies a results folder, even while a server is using it, and
//! `lauger restore` puts a copy back after checking it.
//!
//! The list of files, with a checksum of each, is written last. So a backup that was
//! cut off has none, and can't be mistaken for a complete one.

use crate::store::{self, DATABASE, LOCK, RESTORING};
use anyhow::{Context, Result, bail, ensure};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path};
use std::time::{Duration, SystemTime};

const LIST: &str = "backup.json";
const VERSION: u32 = 1;
/// How often to copy a file again that changed meanwhile
const TRIES: u32 = 5;
const CHUNK: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Backup {
    version: u32,
    made: String,
    lauger: String,
    files: Vec<Copied>,
}

#[derive(Serialize, Deserialize)]
struct Copied {
    /// Inside the folder, with "/" between the parts
    name: String,
    bytes: u64,
    sha256: String,
    /// Seconds since 1970
    modified: u64,
}

/// Copy everything in a results folder to a new folder.
pub fn backup(dir: &Path, to: &Path) -> Result<()> {
    let list =
        copy_all(dir, to).with_context(|| format!("BACKUP INCOMPLETE: do not rely on what is in {}", to.display()))?;
    println!("{} are saved in {}", describe(&list), to.display());
    Ok(())
}

fn copy_all(dir: &Path, to: &Path) -> Result<Backup> {
    let from = dir.canonicalize().with_context(|| format!("could not open {}", dir.display()))?;
    ensure!(!from.join(RESTORING).exists(), "a backup was not completely restored to {}", dir.display());
    let is_new = !to.exists();
    store::create_dir(to)?;
    let to = &to.canonicalize()?;
    if to.starts_with(&from) {
        if is_new {
            std::fs::remove_dir(to)?;
        }
        bail!("a backup can't be inside the folder that it copies");
    }
    check_empty(to)?;

    let made = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let mut files = Vec::new();
    // The database goes first. It can then only be older than the results files, as
    // if the server had stopped between the two.
    if from.join(DATABASE).exists() {
        let copy = to.join(DATABASE);
        store::copy(&from.join(DATABASE), &copy).context("could not copy the database")?;
        store::check(&copy)?;
        let mut copy = File::open(copy)?;
        let bytes = copy.metadata()?.len();
        let sha256 = checksum(&mut copy, bytes, None)?;
        files.push(Copied { name: DATABASE.into(), bytes, sha256, modified: seconds(SystemTime::now()) });
    }
    let mut names = Vec::new();
    list_files(&from, "", &mut names)?;
    for name in names {
        files.push(copy_file(&from, to, name, || {})?);
    }
    let backup = Backup { version: VERSION, made, lauger: env!("CARGO_PKG_VERSION").into(), files };
    let mut list = store::create_new(&to.join(LIST))?;
    list.write_all(&serde_json::to_vec_pretty(&backup)?)?;
    list.sync_all()?;
    Ok(backup)
}

/// Every file in a folder and those below it, except for the database, which is
/// copied in its own way, and what a running server only needs for itself.
fn list_files(dir: &Path, prefix: &str, names: &mut Vec<String>) -> Result<()> {
    for entry in std::fs::read_dir(dir.join(prefix))? {
        let entry = entry?;
        let name = entry.file_name().into_string().ok().context("a file's name is not valid text")?;
        if prefix.is_empty() && (name.starts_with(DATABASE) || name == LOCK || is_from_disk(&name))
            || name.ends_with(".tmp")
        {
            continue;
        }
        let name = format!("{prefix}{name}");
        let kind = entry.file_type()?;
        if kind.is_dir() {
            list_files(dir, &format!("{name}/"), names)?;
        } else if kind.is_file() {
            names.push(name);
        } else {
            bail!("{name} is neither a file nor a folder");
        }
    }
    Ok(())
}

/// Linux puts this in the main folder of a disk.
fn is_from_disk(name: &str) -> bool {
    name == "lost+found"
}

fn check_empty(dir: &Path) -> Result<()> {
    for file in std::fs::read_dir(dir)? {
        let name = file?.file_name();
        ensure!(
            name == LOCK || is_from_disk(&name.to_string_lossy()),
            "{} is not empty: choose a new folder, or move its files away first",
            dir.display()
        );
    }
    Ok(())
}

/// Copy a file that may be growing. A search that carries on first cuts off the end
/// of its file, which could mix old and new parts. So compare them afterwards. Tests
/// change the file in between, with `meanwhile`.
fn copy_file(from: &Path, to: &Path, name: String, mut meanwhile: impl FnMut()) -> Result<Copied> {
    let path = to.join(&name);
    let mut source = File::open(from.join(&name)).with_context(|| format!("could not open {name}"))?;
    let mut copy = create(&path)?;
    for _ in 0..TRIES {
        let modified = source.metadata()?.modified()?;
        let bytes = if name.ends_with(".ndjson") { whole_lines(&mut source)? } else { source.metadata()?.len() };
        copy.set_len(0)?;
        copy.rewind()?;
        let sha256 = checksum(&mut source, bytes, Some(&mut copy)).with_context(|| format!("could not copy {name}"))?;
        meanwhile();
        if checksum(&mut source, bytes, None).is_ok_and(|now| now == sha256) {
            copy.set_modified(modified)?;
            copy.sync_all()?;
            return Ok(Copied { name, bytes, sha256, modified: seconds(modified) });
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    bail!("{name} kept changing while it was copied: try again")
}

fn create(path: &Path) -> Result<File> {
    store::create_dir(path.parent().context("not in a folder")?)?;
    store::create_new(path).with_context(|| format!("could not create {}", path.display()))
}

/// Read this many bytes from the start of a file, and copy them if asked to.
/// Returns their checksum, or an error if the file is shorter.
fn checksum(file: &mut File, bytes: u64, mut copy: Option<&mut File>) -> Result<String> {
    file.rewind()?;
    let mut hash = Sha256::new();
    let mut chunk = vec![0; CHUNK];
    let mut left = bytes;
    while left > 0 {
        let wanted = left.min(CHUNK as u64) as usize;
        let read = file.read(&mut chunk[..wanted])?;
        ensure!(read > 0, "the file is too short");
        hash.update(&chunk[..read]);
        if let Some(copy) = &mut copy {
            copy.write_all(&chunk[..read])?;
        }
        left -= read as u64;
    }
    Ok(hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The length of a file without a last line that is still being written
fn whole_lines(file: &mut File) -> Result<u64> {
    let mut end = file.metadata()?.len();
    let mut chunk = vec![0; CHUNK];
    while end > 0 {
        let start = end.saturating_sub(CHUNK as u64);
        let part = &mut chunk[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        match file.read_exact(part) {
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => return whole_lines(file), // just cut shorter
            read => read?,
        }
        if let Some(place) = part.iter().rposition(|&byte| byte == b'\n') {
            return Ok(start + place as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Put a backup in a new results folder.
pub fn restore(from: &Path, dir: &Path) -> Result<()> {
    let backup = check(from).with_context(|| format!("{} can't be restored", from.display()))?;
    let _lock = store::lock(dir)?;
    ensure!(
        !dir.join(RESTORING).exists(),
        "an earlier restore to {} was not finished: empty the folder and try again",
        dir.display()
    );
    check_empty(dir)?;
    // A server refuses to start until this is gone
    let marker = dir.join(RESTORING);
    store::create_new(&marker)?.sync_all()?;
    copy_back(&backup, from, dir)
        .with_context(|| format!("RESTORE INCOMPLETE: empty {} and try again", dir.display()))?;
    std::fs::remove_file(marker)?;
    println!("{} are restored to {}, as of {}", describe(&backup), dir.display(), backup.made);
    Ok(())
}

fn copy_back(backup: &Backup, from: &Path, dir: &Path) -> Result<()> {
    for file in &backup.files {
        let mut copy = create(&dir.join(&file.name))?;
        let sha256 = checksum(&mut File::open(from.join(&file.name))?, file.bytes, Some(&mut copy))?;
        ensure!(sha256 == file.sha256, "{} is damaged", file.name);
        copy.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(file.modified))?;
        copy.sync_all()?;
    }
    Ok(())
}

/// Read a whole backup, and make sure that nothing is missing or damaged.
fn check(from: &Path) -> Result<Backup> {
    let list =
        std::fs::read(from.join(LIST)).with_context(|| format!("it has no {LIST}, so it is not a complete backup"))?;
    let backup: Backup = serde_json::from_slice(&list).with_context(|| format!("{LIST} is damaged"))?;
    ensure!(backup.version == VERSION, "it was made by a different version of lauger ({})", backup.lauger);
    for Copied { name, bytes, sha256, .. } in &backup.files {
        let is_inside = Path::new(name).components().all(|part| matches!(part, Component::Normal(_)));
        ensure!(is_inside, "{name:?} is outside of the folder");
        let mut file = File::open(from.join(name)).with_context(|| format!("could not open {name}"))?;
        let is_same = file.metadata()?.len() == *bytes && checksum(&mut file, *bytes, None)? == *sha256;
        ensure!(is_same, "{name} is damaged");
    }
    if backup.files.iter().any(|file| file.name == DATABASE) {
        store::check(&from.join(DATABASE))?;
    }
    Ok(backup)
}

fn describe(backup: &Backup) -> String {
    let searches =
        backup.files.iter().filter(|file| file.name.ends_with(".ndjson") && !file.name.contains('/')).count();
    let bytes = backup.files.iter().map(|file| file.bytes).sum();
    format!("{searches} searches and {} other files ({})", backup.files.len() - searches, crate::plan::show_size(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Store, TestDir};

    fn error<T>(result: Result<T>) -> String {
        format!("{:#}", result.err().expect("this should have failed"))
    }

    /// A results folder in use, and an empty folder for backups
    fn folders(name: &str) -> (Store, TestDir, TestDir) {
        let dir = TestDir::new(&format!("{name}-from"));
        let store = Store::open(&dir.0).unwrap();
        store.change_setting("x", &7).unwrap();
        std::fs::write(dir.0.join("a.ndjson"), "{\"n\":1}\n{\"n\":2}\n{\"n\":").unwrap();
        std::fs::create_dir(dir.0.join("audit")).unwrap();
        std::fs::write(dir.0.join("audit/2026-12.ndjson"), "{}\n").unwrap();
        std::fs::write(dir.0.join("ready.tmp"), "x").unwrap();
        (store, dir, TestDir::new(&format!("{name}-to")))
    }

    #[test]
    fn a_backup_of_a_running_server_can_be_restored() {
        let (store, dir, to) = folders("round");
        let (saved, new) = (to.0.join("saved"), to.0.join("new"));
        backup(&dir.0, &saved).unwrap();
        store.change_setting("x", &8).unwrap();
        restore(&saved, &new).unwrap();
        let restored = Store::open(&new).unwrap();
        assert_eq!(restored.setting::<u32>("x").unwrap(), 7);
        // The line that was still being written is left out
        assert_eq!(std::fs::read_to_string(new.join("a.ndjson")).unwrap(), "{\"n\":1}\n{\"n\":2}\n");
        assert_eq!(std::fs::read_to_string(new.join("audit/2026-12.ndjson")).unwrap(), "{}\n");
        assert!(!new.join("ready.tmp").exists() && !new.join(RESTORING).exists() && !new.join(LIST).exists());

        // Nothing is ever overwritten, and a folder in use is left alone
        assert!(error(backup(&dir.0, &saved)).contains("not empty"));
        assert!(error(restore(&saved, &new)).contains("another lauger server"));
        drop(restored);
        assert!(error(restore(&saved, &new)).contains("not empty"));
        assert!(error(backup(&dir.0, &dir.0.join("inside"))).contains("inside"));
        assert!(!dir.0.join("inside").exists());
        assert!(backup(&dir.0.join("nothing"), &to.0.join("other")).is_err());
    }

    #[test]
    fn damaged_and_incomplete_backups_are_refused() {
        let (_store, dir, to) = folders("damaged");
        type Damage = (&'static str, fn(&Path));
        let damage: [Damage; 5] = [
            ("a.ndjson is damaged", |saved| std::fs::write(saved.join("a.ndjson"), "{\"n\":1}\n{\"n\":3}\n").unwrap()),
            ("a.ndjson is damaged", |saved| std::fs::write(saved.join("a.ndjson"), "{\"n\":1}\n").unwrap()),
            ("could not open audit", |saved| std::fs::remove_file(saved.join("audit/2026-12.ndjson")).unwrap()),
            ("not a complete backup", |saved| std::fs::remove_file(saved.join(LIST)).unwrap()),
            ("outside", |saved| {
                let list = std::fs::read_to_string(saved.join(LIST)).unwrap();
                std::fs::write(saved.join(LIST), list.replace("a.ndjson", "../a.ndjson")).unwrap();
            }),
        ];
        for (n, (reason, damage)) in damage.into_iter().enumerate() {
            let saved = to.0.join(n.to_string());
            backup(&dir.0, &saved).unwrap();
            damage(&saved);
            let refused = error(restore(&saved, &to.0.join("new")));
            assert!(refused.contains(reason), "{refused}");
            assert!(!to.0.join("new").exists());
        }
    }

    #[test]
    fn a_restore_that_was_cut_off_is_noticed() {
        let (store, dir, to) = folders("cut");
        drop(store);
        std::fs::write(dir.0.join(RESTORING), "").unwrap();
        assert!(error(Store::open(&dir.0)).contains("not completely restored"));
        assert!(error(backup(&dir.0, &to.0.join("saved"))).contains("not completely restored"));
        assert!(!to.0.join("saved").exists());
    }

    #[test]
    fn files_that_change_meanwhile_are_copied_again() {
        let (_store, dir, to) = folders("busy");
        let path = dir.0.join("a.ndjson");
        let copy = |to: &Path, meanwhile: &mut dyn FnMut()| copy_file(&dir.0, to, "a.ndjson".into(), meanwhile);

        // A search that carries on cuts off the end of its file and writes on
        let mut changes = ["{\"n\":1}\n{\"n\":3}\n", "{\"n\":1}\n", "{\"n\":4}\n{\"n\":5}\n"].into_iter();
        let mut last = "";
        copy(&to.0, &mut || {
            if let Some(text) = changes.next() {
                std::fs::write(&path, text).unwrap();
                last = text;
            }
        })
        .unwrap();
        assert_eq!((std::fs::read_to_string(to.0.join("a.ndjson")).unwrap(), changes.next()), (last.to_string(), None));

        // One that only grows is fine, without what came later
        let grow = || File::options().append(true).open(&path).unwrap().write_all(b"{\"n\":6}\n").unwrap();
        copy(&to.0.join("grows"), &mut || grow()).unwrap();
        assert_eq!(std::fs::read_to_string(to.0.join("grows/a.ndjson")).unwrap(), last);

        let mut n = 0;
        let never_still = copy(&to.0.join("never"), &mut || {
            n += 1;
            std::fs::write(&path, format!("{{\"n\":{n}}}\n")).unwrap();
        });
        assert!(error(never_still).contains("kept changing"));
    }
}

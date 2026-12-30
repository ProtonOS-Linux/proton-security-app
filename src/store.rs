// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Proton OS contributors

//! Safe file handling: private files, saved lists shared by the window and the tray, and moving
//! or deleting a file without ever going through a link.

use serde::{Serialize, de::DeserializeOwned};
use std::ffi::OsString;
use std::io::{Error, ErrorKind, Result, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

// ------------------------------------------------------------------ private files

/// A name next to `path` that no other thread or process uses.
fn temp_name(path: &Path) -> PathBuf {
    /// Makes names different within this process; the process id does it between processes.
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let mut name = OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(
        ".{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    path.with_file_name(name)
}

/// Write a file only the user can read (mode 600). It is written under a temporary name and then
/// renamed, so readers never see half a file, and the permissions of a file that was there before
/// don't matter (writing *into* an existing file would keep them).
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = temp_name(path);
    // A leftover from a crash that happened to have the same process id.
    let _ = std::fs::remove_file(&tmp);
    let done = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(data)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Create a folder (and its parents) that only the user can open.
pub fn private_folder(d: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(d);
    let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
}

// ------------------------------------------------------------------ shared lists (JSON)

/// Read a saved list. A missing or damaged file gives the default (empty) value.
pub fn read_json<T: DeserializeOwned + Default>(path: &Path) -> T {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Change a saved list: read it, let `f` change it, write it. A lock file held for the whole step
/// makes the window, the tray and their threads take turns, so no change is lost.
///
/// Don't call this again for the same file from inside `f`: it would wait for itself.
/// A damaged file is kept as `<name>.damaged` instead of being overwritten.
pub fn update_json<T, R>(path: &Path, f: impl FnOnce(&mut T) -> R) -> Result<R>
where
    T: Serialize + DeserializeOwned + Default,
{
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path.with_extension("lock"))?;
    lock.lock()?; // released when `lock` is dropped
    let mut value: T = match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|_| {
            let _ = std::fs::rename(path, path.with_extension("json.damaged"));
            T::default()
        }),
        Err(e) if e.kind() == ErrorKind::NotFound => T::default(),
        // Unreadable for another reason: don't replace what may be a good list.
        Err(e) => return Err(e),
    };
    let result = f(&mut value);
    write_private(path, &serde_json::to_vec_pretty(&value)?)?;
    Ok(result)
}

// ------------------------------------------------------------------ acting on one exact file

/// A file name inside a folder that is held open.
///
/// Checking a path and then using it leaves a gap: another account that controls a folder on the
/// way (for example `/tmp/x/a`) can swap that folder for a link to someone else's Documents. Here
/// every folder is opened one by one, refusing links, and later steps use the open folder, so
/// swapping names afterwards changes nothing.
pub struct Located {
    /// The folder, held open.
    dir: std::fs::File,
    /// The file's name in it.
    name: OsString,
}

impl Located {
    /// Find `path` without following a link in any folder. The file itself need not exist.
    pub fn find(path: &Path) -> Result<Self> {
        let invalid = |why: &str| Error::new(ErrorKind::InvalidInput, why.to_string());
        let name = path
            .file_name()
            .ok_or_else(|| invalid("not a file name"))?
            .to_os_string();
        let parent = path.parent().ok_or_else(|| invalid("no folder"))?;
        let mut parts = parent.components();
        if parts.next() != Some(Component::RootDir) {
            return Err(invalid("not a complete path"));
        }
        let mut dir = open_folder(Path::new("/"))?;
        for part in parts {
            let Component::Normal(n) = part else {
                return Err(invalid("not a plain path"));
            };
            dir = open_folder(&inside(&dir).join(n))?;
        }
        Ok(Located { dir, name })
    }

    /// The file, reached through the open folder. Valid while `self` exists.
    pub fn path(&self) -> PathBuf {
        inside(&self.dir).join(&self.name)
    }

    /// True for a regular file (not a link, folder, pipe or device).
    pub fn is_file(&self) -> Result<bool> {
        Ok(std::fs::symlink_metadata(self.path())?.is_file())
    }

    /// Delete the file. Never deletes what a link points to.
    pub fn delete(&self) -> Result<()> {
        std::fs::remove_file(self.path())
    }

    /// Move the file to `to`, also across drives. Fails, and changes nothing, when something is
    /// already there.
    pub fn move_to(&self, to: &Located) -> Result<()> {
        let (from, dest) = (self.path(), to.path());
        // Same drive: a second name for the file, then remove the first. Unlike a rename this
        // never replaces an existing file.
        match std::fs::hard_link(&from, &dest) {
            Ok(()) => return finish_move(&from, &dest),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(e),
            Err(_) => {}
        }
        // Another drive, or one without hard links (FAT): copy, then delete.
        let mut source = open_no_link(&from)?;
        let mut copy = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dest)?;
        if let Err(e) = std::io::copy(&mut source, &mut copy).and_then(|_| copy.sync_all()) {
            let _ = std::fs::remove_file(&dest);
            return Err(e);
        }
        finish_move(&from, &dest)
    }
}

/// Second half of a move: remove the original. When that fails (it belongs to another account),
/// the new copy is removed again, so a dangerous file never ends up in two places.
fn finish_move(from: &Path, to: &Path) -> Result<()> {
    std::fs::remove_file(from).inspect_err(|_| {
        let _ = std::fs::remove_file(to);
    })
}

/// Path of an open folder: Linux offers every open file of this process under `/proc/self/fd`.
fn inside(dir: &std::fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

/// Open a folder only to look things up in it, refusing a link.
fn open_folder(p: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(p)
}

/// Open `p` for reading only if it is a regular file: a link is refused, and the file that was
/// really opened is checked, not its name again. Opening a pipe never blocks.
pub fn open_no_link(p: &Path) -> Result<std::fs::File> {
    // The flag values differ between processor types, so they come from `libc`.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    if f.metadata()?.is_file() {
        Ok(f)
    } else {
        Err(Error::new(ErrorKind::InvalidInput, "not a regular file"))
    }
}

/// The path without links in its folders; the last part is kept as it is. Only for places other
/// accounts can't change (the user's own folders), and before scanning, never at the moment of
/// deleting: following links then is exactly what [`Located`] prevents.
pub fn real_location(p: &Path) -> PathBuf {
    match (
        p.parent().and_then(|d| d.canonicalize().ok()),
        p.file_name(),
    ) {
        (Some(d), Some(n)) => d.join(n),
        _ => p.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A fresh folder for one test, without links in its path.
    fn folder(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ps-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    #[test]
    fn private_even_over_an_existing_file() {
        let d = folder("mode");
        let f = d.join("key.txt");
        std::fs::write(&f, "old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&f, b"secret").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"secret");
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn no_change_is_lost_when_many_write_together() {
        let d = folder("lock");
        let f = d.join("list.json");
        std::thread::scope(|s| {
            for t in 0..8 {
                let f = &f;
                s.spawn(move || {
                    for i in 0..10 {
                        update_json(f, |v: &mut Vec<u32>| v.push(t * 10 + i)).unwrap();
                    }
                });
            }
        });
        let mut v: Vec<u32> = read_json(&f);
        v.sort();
        assert_eq!(v, (0..80).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_damaged_list_is_kept_aside() {
        let d = folder("damaged");
        let f = d.join("list.json");
        std::fs::write(&f, "[1, 2").unwrap();
        update_json(&f, |v: &mut Vec<u32>| v.push(3)).unwrap();
        assert_eq!(read_json::<Vec<u32>>(&f), [3]);
        assert_eq!(
            std::fs::read(d.join("list.json.damaged")).unwrap(),
            b"[1, 2"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn links_in_the_path_are_refused() {
        let d = folder("links");
        std::fs::create_dir_all(d.join("docs")).unwrap();
        std::fs::write(d.join("docs/thesis.odt"), "mine").unwrap();
        symlink(d.join("docs"), d.join("a")).unwrap();
        assert!(Located::find(&d.join("a/thesis.odt")).is_err());
        assert!(Located::find(&d.join("docs/../docs/thesis.odt")).is_err());
        assert!(Located::find(Path::new("thesis.odt")).is_err());
        let ok = Located::find(&d.join("docs/thesis.odt")).unwrap();
        assert!(ok.is_file().unwrap());
        // The folder is swapped after it was found: we still act on the one we opened.
        std::fs::create_dir_all(d.join("other")).unwrap();
        std::fs::write(d.join("other/thesis.odt"), "victim").unwrap();
        std::fs::rename(d.join("docs"), d.join("moved")).unwrap();
        symlink(d.join("other"), d.join("docs")).unwrap();
        ok.delete().unwrap();
        assert!(d.join("other/thesis.odt").exists());
        assert!(!d.join("moved/thesis.odt").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn moving_never_replaces_a_file() {
        let d = folder("move");
        std::fs::write(d.join("a"), "a").unwrap();
        std::fs::write(d.join("b"), "b").unwrap();
        let (a, b) = (
            Located::find(&d.join("a")).unwrap(),
            Located::find(&d.join("b")).unwrap(),
        );
        assert!(a.move_to(&b).is_err());
        assert_eq!(std::fs::read(d.join("b")).unwrap(), b"b");
        a.move_to(&Located::find(&d.join("c")).unwrap()).unwrap();
        assert!(!d.join("a").exists());
        assert_eq!(std::fs::read(d.join("c")).unwrap(), b"a");
        // To another drive, when this computer has one mounted here.
        let shm = Path::new("/dev/shm").join(format!("ps-store-{}", std::process::id()));
        if let Ok(to) = Located::find(&shm)
            && Located::find(&d.join("c")).unwrap().move_to(&to).is_ok()
        {
            assert_eq!(std::fs::read(&shm).unwrap(), b"a");
            assert!(!d.join("c").exists());
            let _ = std::fs::remove_file(&shm);
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

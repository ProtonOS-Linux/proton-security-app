// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Proton OS contributors

//! ClamAV integration: definitions info, scans, scan history and quarantine.

use crate::store::{self, Located};
use crate::sys::{self, Shared, shared};
use chrono::{Local, NaiveDateTime, TimeZone};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------- info

/// ClamAV's state: installed version, virus definitions and services.
#[derive(Clone, Default, Debug)]
pub struct ClamInfo {
    /// `clamscan` is installed.
    pub installed: bool,
    /// ClamAV engine version ("1.4.3").
    pub engine_version: Option<String>,
    /// Version number of the virus definitions (daily database).
    pub db_version: Option<String>,
    /// When the virus definitions were published (or the files last changed).
    pub db_date: Option<SystemTime>,
    /// The definition updater service (`clamav-freshclam`) is running.
    pub freshclam_active: bool,
    /// The definition updater starts at boot.
    pub freshclam_enabled: bool,
    /// The ClamAV daemon (`clamd`) is running; background checks use it because it is much
    /// faster than starting `clamscan`.
    pub daemon_active: bool,
}

impl ClamInfo {
    /// True when virus definitions update automatically (freshclam is running and enabled).
    pub fn auto_update(&self) -> bool {
        self.freshclam_active && self.freshclam_enabled
    }
}

/// Read ClamAV's state. `clamscan --version` prints the engine, definition version and date in
/// one line; the definition files' dates are used when that fails.
pub fn clam_info() -> ClamInfo {
    let mut i = ClamInfo {
        installed: sys::which("clamscan").is_some(),
        ..Default::default()
    };
    if !i.installed {
        return i;
    }
    // "ClamAV 1.4.3/27801/Mon Oct 26 08:34:02 2026"
    if let Some(v) = sys::run_out("clamscan", &["--version"]) {
        let v = v.trim();
        let mut parts = v.splitn(3, '/');
        i.engine_version = parts
            .next()
            .map(|s| s.trim_start_matches("ClamAV").trim().to_string());
        i.db_version = parts.next().map(|s| s.trim().to_string());
        if let Some(d) = parts.next() {
            let d = d.split_whitespace().collect::<Vec<_>>().join(" ");
            if let Ok(nd) = NaiveDateTime::parse_from_str(&d, "%a %b %d %H:%M:%S %Y")
                && let Some(t) = Local.from_local_datetime(&nd).single()
            {
                i.db_date = Some(t.into());
            }
        }
    }
    if i.db_date.is_none() {
        i.db_date = ["daily.cld", "daily.cvd"]
            .iter()
            .filter_map(|f| sys::mtime(Path::new("/var/lib/clamav").join(f)))
            .max();
    }
    i.freshclam_active = sys::systemctl_active("clamav-freshclam.service");
    i.freshclam_enabled = sys::systemctl_enabled("clamav-freshclam.service");
    i.daemon_active = sys::systemctl_active("clamav-daemon.service");
    i
}

// ---------------------------------------------------------------- history

/// A file ClamAV found dangerous.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Threat {
    /// Full path of the file, as text. For a file with an unusual name (see [`unusual_name`])
    /// this is only for display, and [`Threat::raw_path`] holds the exact name.
    pub path: String,
    /// ClamAV's name for what it found, for example "Win.Trojan.Agent-12345".
    pub signature: String,
    /// None = action needed; otherwise "Quarantined", "Deleted", "Allowed", "Restored".
    #[serde(default)]
    pub action: Option<String>,
    /// Exact bytes of the path when it isn't plain text (control characters such as a line
    /// break, or not valid UTF-8). Quarantine and Delete use this, never the display text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_path: Option<Vec<u8>>,
}

impl Threat {
    /// A threat in the file at `p`. Unusual names keep their exact bytes in `raw_path`.
    pub fn new(p: &Path, signature: impl Into<String>) -> Self {
        use std::os::unix::ffi::OsStrExt;
        Threat {
            path: display_path(p),
            signature: signature.into(),
            action: None,
            raw_path: unusual_name(p).then(|| p.as_os_str().as_bytes().to_vec()),
        }
    }
    /// The real location of the file on disk.
    pub fn fs_path(&self) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        match &self.raw_path {
            Some(b) => PathBuf::from(std::ffi::OsStr::from_bytes(b)),
            None => PathBuf::from(&self.path),
        }
    }
}

/// One entry of the protection history (any scan: manual, daily, download check, USB drive).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ScanRecord {
    /// "Quick scan", "Full scan", "Download check", "USB drive scan"…
    pub kind: String,
    /// Start time (Unix seconds). Also identifies the record when a threat's action is saved.
    pub started: i64,
    /// End time (Unix seconds).
    pub finished: i64,
    /// Files checked.
    pub files: u64,
    /// Files that couldn't be checked, or only in part (no access, too big…).
    pub errors: u64,
    /// The user stopped the scan.
    pub cancelled: bool,
    /// Folders or files that were scanned.
    pub targets: Vec<String>,
    /// Threats found.
    pub threats: Vec<Threat>,
    /// Why the scan didn't run or didn't finish (missing virus definitions, ClamAV was stopped
    /// by the system…). A scan with a problem doesn't count as a recent scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl ScanRecord {
    /// End time as a `SystemTime`.
    pub fn finished_time(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.finished.max(0) as u64)
    }
    /// "1m 20s" style duration.
    pub fn duration_text(&self) -> String {
        let s = (self.finished - self.started).max(0);
        if s >= 3600 {
            format!("{}h {}m", s / 3600, (s % 3600) / 60)
        } else if s >= 60 {
            format!("{}m {}s", s / 60, s % 60)
        } else {
            format!("{s}s")
        }
    }
    /// A quick or full scan. Checks of one download, a USB drive, a startup item or a folder the
    /// user picked say nothing about the rest of the computer, so they never count as "the last
    /// scan".
    pub fn covers_computer(&self) -> bool {
        [ScanKind::Quick, ScanKind::Scheduled, ScanKind::Full]
            .iter()
            .any(|k| k.label() == self.kind)
    }
    /// Threats nobody has decided about yet.
    pub fn open_threats(&self) -> usize {
        self.threats.iter().filter(|t| t.action.is_none()).count()
    }
}

/// `~/.local/share/proton-security/scan-history.json`. Written by the window and by the tray.
fn history_path() -> PathBuf {
    sys::data_dir().join("scan-history.json")
}

/// Protection history keeps 30 days. Scans with threats you haven't handled
/// yet are kept until you choose what to do with them.
pub const HISTORY_DAYS: i64 = 30;
/// Never keep more records than this, even within 30 days.
const HISTORY_MAX: usize = 200;

/// Drop records older than [`HISTORY_DAYS`] (unless they still have open threats) and keep at
/// most [`HISTORY_MAX`].
fn prune(h: &mut Vec<ScanRecord>) {
    let cutoff = now_unix() - HISTORY_DAYS * 86400;
    h.retain(|r| r.finished >= cutoff || r.open_threats() > 0);
    if h.len() > HISTORY_MAX {
        let extra = h.len() - HISTORY_MAX;
        h.drain(..extra);
    }
}

/// Read the protection history (oldest first), without records that are too old.
pub fn load_history() -> Vec<ScanRecord> {
    let mut h: Vec<ScanRecord> = store::read_json(&history_path());
    prune(&mut h);
    h
}

/// Change the protection history. The window, the tray and their threads take turns (see
/// [`store::update_json`]), so checks that finish together are all kept.
fn update_history(f: impl FnOnce(&mut Vec<ScanRecord>)) {
    let done = store::update_json(&history_path(), |h: &mut Vec<ScanRecord>| {
        f(h);
        prune(h);
    });
    if let Err(e) = done {
        eprintln!("Could not save the protection history: {e}");
    }
}

/// Add a finished scan to the protection history.
pub fn add_record(r: ScanRecord) {
    update_history(|h| h.push(r));
}

/// Most recent quick or full scan (see [`ScanRecord::covers_computer`]) that ran to the end.
pub fn last_completed_scan(h: &[ScanRecord]) -> Option<&ScanRecord> {
    h.iter()
        .rev()
        .find(|r| r.covers_computer() && !r.cancelled && r.problem.is_none())
}

/// Current Unix time in seconds.
fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------- quarantine

/// A file moved to quarantine.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QuarantineItem {
    /// File name inside the quarantine folder.
    pub id: String,
    /// Where the file was, for "Restore".
    pub original_path: String,
    /// What ClamAV found in it.
    pub signature: String,
    /// When it was quarantined (Unix seconds).
    pub quarantined_at: i64,
    /// Exact bytes of `original_path` for unusual names (see [`Threat::raw_path`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_raw: Option<Vec<u8>>,
}

impl QuarantineItem {
    /// Where the file was, exactly.
    pub fn original_fs_path(&self) -> PathBuf {
        use std::os::unix::ffi::OsStrExt;
        match &self.original_raw {
            Some(b) => PathBuf::from(std::ffi::OsStr::from_bytes(b)),
            None => PathBuf::from(&self.original_path),
        }
    }
}

/// `~/.local/share/proton-security/quarantine`, readable only by the user (mode 700).
fn quarantine_dir() -> PathBuf {
    let d = sys::data_dir().join("quarantine");
    store::private_folder(&d);
    // Without links, as `Located` requires (the home folder may be a link to another drive).
    d.canonicalize().unwrap_or(d)
}

/// List of quarantined files (JSON) inside the quarantine folder.
fn quarantine_index() -> PathBuf {
    quarantine_dir().join("index.json")
}

/// When the scan history and the quarantine list last changed. The tray
/// writes them too (download and USB checks, the daily scan), so the window
/// watches these to stay up to date.
pub fn files_stamp() -> (Option<std::time::SystemTime>, Option<std::time::SystemTime>) {
    (
        sys::mtime(history_path()),
        sys::mtime(sys::data_dir().join("quarantine/index.json")),
    )
}

/// Quarantined files.
pub fn load_quarantine() -> Vec<QuarantineItem> {
    store::read_json(&quarantine_index())
}

/// Change the list of quarantined files (one change at a time, see [`store::update_json`]).
fn update_quarantine(f: impl FnOnce(&mut Vec<QuarantineItem>)) -> Result<(), String> {
    store::update_json(&quarantine_index(), f)
        .map_err(|e| format!("Could not save the quarantine list: {e}"))
}

/// Explain a failed quarantine / delete in words.
fn explain_io(what: &str, e: std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "This file belongs to another account, so you can't {what} it. Ask an administrator to remove it."
        )
    } else {
        format!("Could not {what} the file: {e}")
    }
}

/// Find the file to act on, refusing anything that isn't a complete path to an existing regular
/// file. Scan results only ever contain absolute paths; anything else would be resolved against
/// the app's working folder (the home folder), which is exactly what a crafted file name tries to
/// make happen.
///
/// No folder on the way may be a link. Scans record locations without links, so a link means the
/// folder was swapped after the scan, for example by another account in `/tmp` to make this app
/// delete one of the user's own files. The result keeps the folder open: a later swap has no
/// effect either (see [`Located`]).
fn find_target(p: &Path) -> Result<Located, String> {
    if !p.is_absolute() {
        return Err(
            "This file location is incomplete, so Proton Security won't touch it. Run a new scan."
                .into(),
        );
    }
    let found = Located::find(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "The file no longer exists.".to_string()
        } else {
            "A folder on the way to this file is a link or was changed, so the file was left alone. Run a new scan."
                .to_string()
        }
    })?;
    match found.is_file() {
        Ok(true) => Ok(found),
        Ok(false) => Err("This is not a regular file anymore, so it was left alone.".into()),
        Err(_) => Err("The file no longer exists.".into()),
    }
}

/// Move a dangerous file into quarantine and remove all its permissions (mode 000), so it can't
/// be run or opened by accident.
pub fn quarantine(t: &Threat) -> Result<(), String> {
    let source = find_target(&t.fs_path())?;
    let id = format!("{}-{}", now_unix(), std::process::id() ^ rand_suffix());
    let dst = quarantine_dir().join(&id);
    Located::find(&dst)
        .and_then(|to| source.move_to(&to))
        .map_err(|e| explain_io("quarantine", e))?;
    set_mode(&dst, 0o000);
    update_quarantine(|items| {
        items.push(QuarantineItem {
            id,
            original_path: t.path.clone(),
            signature: t.signature.clone(),
            quarantined_at: now_unix(),
            original_raw: t.raw_path.clone(),
        })
    })
}

/// Change the permissions of a file in the quarantine folder.
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
}

/// A few changing bits to make quarantine file names unique.
fn rand_suffix() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
}

/// Put a quarantined file back where it was. Never overwrites a file that is there now, and
/// never writes through a link (see [`find_target`]).
pub fn restore_quarantined(id: &str) -> Result<(), String> {
    let Some(item) = load_quarantine().into_iter().find(|i| i.id == id) else {
        return Err("Item not found.".into());
    };
    let dst = item.original_fs_path();
    if !dst.is_absolute() {
        return Err("The original location is incomplete; delete this file instead.".into());
    }
    if let Some(parent) = dst.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let to = Located::find(&dst).map_err(|_| {
        "The original folder is gone or was replaced by a link, so the file stays in quarantine."
            .to_string()
    })?;
    let src = quarantine_dir().join(&item.id);
    let from =
        Located::find(&src).map_err(|e| format!("Could not open the quarantine folder: {e}"))?;
    set_mode(&src, 0o600);
    if let Err(e) = from.move_to(&to) {
        set_mode(&src, 0o000); // still in quarantine: lock it again
        return Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
            "A file already exists at the original location.".into()
        } else {
            format!("Could not restore the file: {e}")
        });
    }
    update_quarantine(|items| items.retain(|i| i.id != id))
}

/// Delete a quarantined file for good.
pub fn delete_quarantined(id: &str) -> Result<(), String> {
    let Some(item) = load_quarantine().into_iter().find(|i| i.id == id) else {
        return Err("Item not found.".into());
    };
    match std::fs::remove_file(quarantine_dir().join(&item.id)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("Could not delete: {e}"));
        }
        _ => {}
    }
    update_quarantine(|items| items.retain(|i| i.id != id))
}

/// Delete a dangerous file in place (only a complete path to a regular file, see
/// [`find_target`]).
pub fn delete_file(t: &Threat) -> Result<(), String> {
    find_target(&t.fs_path())?
        .delete()
        .map_err(|e| explain_io("delete", e))
}

// ---------------------------------------------------------------- scanning

/// The scans the user can start.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ScanKind {
    /// Places where malware usually lands (see [`quick_targets`]).
    Quick,
    /// Daily automatic quick scan started by the tray.
    Scheduled,
    /// The whole computer, except virtual filesystems and snapshots.
    Full,
    /// A folder the user picks.
    Custom,
}

impl ScanKind {
    /// Name shown in the history.
    pub fn label(self) -> &'static str {
        match self {
            ScanKind::Quick => "Quick scan",
            ScanKind::Full => "Full scan",
            ScanKind::Custom => "Custom scan",
            ScanKind::Scheduled => "Scheduled quick scan",
        }
    }
}

/// Directories never descended into by a full scan.
const FULL_EXCLUDES: [&str; 7] = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/.snapshots",
    "/var/lib/docker",
    "/var/lib/containers",
];

/// Folders a quick scan checks: Downloads, Desktop, Documents, `~/.local/bin`, autostart
/// entries and the temporary folders.
pub fn quick_targets() -> Vec<PathBuf> {
    let h = sys::home();
    let mut v: Vec<PathBuf> = [
        h.join("Downloads"),
        h.join("Desktop"),
        h.join("Documents"),
        h.join(".local/bin"),
        h.join(".config/autostart"),
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
    ]
    .into_iter()
    .filter(|p| p.exists())
    .collect();
    if v.is_empty() {
        v.push(h);
    }
    v
}

/// Stages of a scan, for the progress display.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Phase {
    /// Counting files, to estimate progress.
    Counting,
    /// ClamAV is loading its virus definitions (takes 10–30 seconds).
    Loading,
    /// Checking files.
    Scanning,
    /// Finished (or cancelled); `result` is set.
    Done,
}

/// Live progress of a running scan, shared with the window.
#[derive(Clone, Debug)]
pub struct ScanProgress {
    /// Current stage.
    pub phase: Phase,
    /// Number of files expected.
    pub estimate: u64,
    /// Files checked so far.
    pub scanned: u64,
    /// Files that couldn't be checked so far, or only in part.
    pub errors: u64,
    /// File being checked now.
    pub current: String,
    /// Threats found so far.
    pub threats: Vec<Threat>,
    /// Start time (Unix seconds).
    pub started: i64,
    /// The history record, once finished.
    pub result: Option<ScanRecord>,
    /// Why the scan could not run or finish, if so (see [`explain_failure`]).
    pub problem: Option<String>,
}

/// A running scan.
pub struct ScanJob {
    /// Type of scan.
    pub kind: ScanKind,
    /// Progress, updated by the scanning thread.
    pub progress: Shared<ScanProgress>,
    /// Set to stop the scan.
    cancel: Arc<AtomicBool>,
}

impl ScanJob {
    /// Stop the scan (ClamAV is killed within 200 ms).
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
    /// A copy of the current progress.
    pub fn snapshot(&self) -> ScanProgress {
        self.progress.lock().unwrap().clone()
    }
}

/// True when `p` is one of the excluded folders.
fn excluded(p: &Path, excludes: &[&str]) -> bool {
    excludes.iter().any(|e| p == Path::new(e))
}

// ---------------------------------------------------------------- safe scanning
//
// ClamAV reports one line per file: "<path>: <result>". Linux allows almost any byte in a file
// name, including a line break, and ClamAV prints names as they are. A crafted name such as
// "holiday⏎important.odt" would then produce a line "important.odt: <virus> FOUND" and make the
// app blame a different file. To rule that out:
//   1. We never let ClamAV search folders itself. We walk them, and give ClamAV an exact list
//      of files (`--file-list`) containing only "plain" names: valid UTF-8, no control
//      characters. Their result lines can't be ambiguous.
//   2. Files with unusual names are scanned one at a time through ClamAV's standard input, so
//      their name never appears in the output; we keep the exact path ourselves.
//   3. A result line is only accepted for an absolute, plain path (and, where we have it, one
//      of the files we sent). Everything else is ignored.

/// True for file names ClamAV can't report unambiguously: names with control characters (such as
/// a line break) or that aren't valid UTF-8. Such files are scanned through standard input.
pub fn unusual_name(p: &Path) -> bool {
    match p.to_str() {
        Some(s) => s.chars().any(char::is_control),
        None => true,
    }
}

/// A path for showing to people: a line break shows as "⏎", other control characters and
/// invalid bytes as "�".
pub fn display_path(p: &Path) -> String {
    p.to_string_lossy()
        .chars()
        .map(|c| match c {
            '\n' => '⏎',
            c if c.is_control() => '\u{FFFD}',
            c => c,
        })
        .collect()
}

/// Most files with unusual names checked one by one in a single scan. More than this is itself
/// suspicious (and each one takes a moment), so the rest are counted as "couldn't be checked".
pub const MAX_UNUSUAL: usize = 50;

/// Private folder for temporary scan lists: `~/.cache/proton-security` (mode 700). Lists can be
/// large for a full scan, so they go to disk, never to the shared `/tmp`.
pub fn private_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| sys::home().join(".cache"));
    let d = base.join("proton-security");
    store::private_folder(&d);
    d
}

/// A list of files for `clamscan --file-list`, written to a new private file (mode 600) that is
/// deleted when the list is dropped.
pub struct FileList {
    /// Where the list is written.
    pub path: PathBuf,
    /// The open list file, written one path per line.
    out: std::io::BufWriter<std::fs::File>,
    /// Number of files in the list.
    pub len: u64,
}

impl FileList {
    /// Create an empty list in [`private_dir`].
    pub fn create() -> std::io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = private_dir().join(format!(
            "scan-list-{}-{}.txt",
            std::process::id(),
            rand_suffix()
        ));
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(FileList {
            path,
            out: std::io::BufWriter::new(f),
            len: 0,
        })
    }
    /// Add a file. Only plain names belong here (see [`unusual_name`]).
    pub fn push(&mut self, p: &Path) -> std::io::Result<()> {
        use std::io::Write;
        debug_assert!(!unusual_name(p));
        self.out.write_all(p.as_os_str().as_encoded_bytes())?;
        self.out.write_all(b"\n")?;
        self.len += 1;
        Ok(())
    }
    /// Write everything to disk so ClamAV can read it.
    pub fn flush(&mut self) -> std::io::Result<()> {
        use std::io::Write;
        self.out.flush()
    }
}

impl Drop for FileList {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// One result line of `clamscan --stdout` / `clamdscan --stdout`.
#[derive(Debug, PartialEq)]
pub enum ClamLine {
    /// The file is clean.
    Clean(PathBuf),
    /// ClamAV found something: (file, signature).
    Found(PathBuf, String),
    /// ClamAV stopped before checking the whole file, because the file (or what is packed inside
    /// it) is bigger than ClamAV's limits.
    Partial(PathBuf),
}

/// Limits for `clamscan`. By default it answers "OK" for files over 100 MB **without looking at
/// them**. Files up to 2 GB (the most ClamAV can do) are checked instead, and `clamscan` must say
/// so when it hits a limit (see [`LIMIT_SIGNATURE`]), so a skipped file never looks clean.
pub const SCAN_LIMITS: [&str; 3] = [
    "--max-filesize=2000M",
    "--max-scansize=2000M",
    "--alert-exceeds-max=yes",
];

/// What ClamAV reports instead of a virus name when it stopped at one of its limits.
const LIMIT_SIGNATURE: &str = "Heuristics.Limits.Exceeded";

/// Files over 20 MB always go to `clamscan`. The ClamAV daemon has its own limits (25 MB with
/// Debian's settings) and silently answers "OK" for anything bigger.
pub const DAEMON_MAX: u64 = 20_000_000;

/// True when this file is small enough for the ClamAV daemon to really check it.
pub fn fits_daemon(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.len() <= DAEMON_MAX)
}

/// Parse one result line. Only lines about an absolute path with a plain name are accepted: we
/// only ever send ClamAV such paths, so any other line was made up by a crafted file name (or is
/// a warning or an error) and is ignored. Files that get no result line are counted as not checked.
pub fn parse_clam_line(line: &str) -> Option<ClamLine> {
    let plain = |p: &str| -> Option<PathBuf> {
        let p = Path::new(p);
        (p.is_absolute() && !unusual_name(p)).then(|| p.to_path_buf())
    };
    if let Some(rest) = line.strip_suffix(" FOUND") {
        // Signature names never contain ": ", so the last ": " separates path and signature.
        let (path, sig) = rest.rsplit_once(": ")?;
        return Some(if sig.starts_with(LIMIT_SIGNATURE) {
            ClamLine::Partial(plain(path)?)
        } else {
            ClamLine::Found(plain(path)?, sig.to_string())
        });
    }
    if let Some(path) = line
        .strip_suffix(": OK")
        .or_else(|| line.strip_suffix(": Empty file"))
    {
        return Some(ClamLine::Clean(plain(path)?));
    }
    None
}

/// Result of checking one file.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Checked completely, nothing found.
    Clean,
    /// ClamAV found this signature.
    Found(String),
    /// Too big to check completely (see [`ClamLine::Partial`]).
    Partial,
}

/// Scan one file through ClamAV's standard input, so its name never appears in ClamAV's output.
/// Used for files with unusual names.
pub fn scan_via_stdin(p: &Path, use_daemon: bool) -> Result<Verdict, String> {
    let file = open_regular_file(p)?;
    let small = file.metadata().is_ok_and(|m| m.len() <= DAEMON_MAX);
    let cmd = if use_daemon && small {
        "clamdscan"
    } else {
        "clamscan"
    };
    let exe = sys::which(cmd).ok_or_else(|| format!("{cmd} is not installed"))?;
    let mut c = Command::new(exe);
    c.args(["--no-summary", "--stdout"]);
    if cmd == "clamscan" {
        c.args(SCAN_LIMITS);
    }
    let out = c
        .arg("-")
        .env("LC_ALL", "C")
        .stdin(Stdio::from(file))
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut partial = false;
    for l in text.lines() {
        // clamscan calls it "stdin", clamdscan "stream" in some versions.
        if let Some(sig) = l
            .strip_prefix("stdin: ")
            .or_else(|| l.strip_prefix("stream: "))
            .and_then(|r| r.strip_suffix(" FOUND"))
        {
            if !sig.starts_with(LIMIT_SIGNATURE) {
                return Ok(Verdict::Found(sig.to_string()));
            }
            partial = true;
        }
    }
    match out.status.code() {
        _ if partial => Ok(Verdict::Partial),
        Some(0) => Ok(Verdict::Clean),
        _ => Err(explain_failure(&String::from_utf8_lossy(&out.stderr))),
    }
}

/// Open `p` for reading only if it is a regular file (see [`store::open_no_link`]): a file
/// swapped for a link, a pipe or a device after the folder walk is refused.
pub fn open_regular_file(p: &Path) -> Result<std::fs::File, String> {
    store::open_no_link(p).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            "not a regular file (a link)".to_string() // the name is a symbolic link
        } else {
            e.to_string()
        }
    })
}

/// Turn ClamAV's error output into a sentence for the user (a notification or the scan
/// result).
pub fn explain_failure(stderr: &str) -> String {
    let s = stderr.to_lowercase();
    if s.contains("no supported database") || s.contains("cli_loaddb") || s.contains("database") {
        "The virus definitions are missing. Open Proton Security → Virus & threat protection and click \"Check for updates\".".into()
    } else if let Some(l) = stderr.lines().find(|l| !l.trim().is_empty()) {
        let l: String = l.trim().chars().take(200).collect();
        format!("ClamAV reported: {l}")
    } else {
        "ClamAV could not run.".into()
    }
}

/// Start a scan on a background thread. `ctx` is repainted on progress when a
/// window is showing it (None for the headless scheduled scan).
///
/// 1. Find the real location of the targets (Downloads may be a link to another drive), so the
///    results hold paths without links (see [`find_target`]). Walk them (skipping [`FULL_EXCLUDES`] for a full scan, never following symlinks),
///    writing plain names to a private [`FileList`] and keeping unusual names aside.
/// 2. Run `clamscan --file-list` and read one result line per file (see [`parse_clam_line`]).
///    Files without an answer are counted, and a scan that stopped early is marked as such.
/// 3. Scan the unusual names one by one through standard input ([`scan_via_stdin`]).
/// 4. Save the result to the protection history.
pub fn start_scan(kind: ScanKind, targets: Vec<PathBuf>, ctx: Option<&egui::Context>) -> ScanJob {
    let started = now_unix();
    let progress = shared(ScanProgress {
        phase: Phase::Counting,
        estimate: 0,
        scanned: 0,
        errors: 0,
        current: String::new(),
        threats: vec![],
        started,
        result: None,
        problem: None,
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let (p, c) = (progress.clone(), cancel.clone());
    let ctx_opt = ctx.cloned();
    let ctx = Repaint(ctx_opt);

    std::thread::spawn(move || {
        let excludes: Vec<&str> = if kind == ScanKind::Full {
            FULL_EXCLUDES.to_vec()
        } else {
            vec![]
        };
        let targets: Vec<PathBuf> = targets
            .iter()
            .map(|t| t.canonicalize().unwrap_or_else(|_| t.clone()))
            .collect();

        // 1. Walk the folders: build the list of files and count them for the progress bar.
        let mut list = FileList::create();
        let mut unusual: Vec<PathBuf> = vec![];
        // Unusual names over the limit, and files that couldn't be added to the list.
        let mut left_out = 0u64;
        let mut count = 0u64;
        'outer: for t in &targets {
            let walker = walkdir::WalkDir::new(t)
                .follow_links(false)
                .same_file_system(false)
                .into_iter()
                .filter_entry(|e| !excluded(e.path(), &excludes));
            for e in walker.flatten() {
                if !e.file_type().is_file() {
                    continue;
                }
                count += 1;
                if unusual_name(e.path()) {
                    if unusual.len() < MAX_UNUSUAL {
                        unusual.push(e.into_path());
                    } else {
                        left_out += 1;
                    }
                } else if let Ok(l) = list.as_mut()
                    && l.push(e.path()).is_err()
                {
                    left_out += 1;
                }
                if count.is_multiple_of(2000) {
                    p.lock().unwrap().estimate = count;
                    ctx.request_repaint();
                    if c.load(Ordering::SeqCst) {
                        break 'outer;
                    }
                }
            }
        }
        {
            let mut g = p.lock().unwrap();
            g.estimate = count;
            g.errors += left_out;
            g.phase = Phase::Loading;
        }
        ctx.request_repaint();

        // 2. Run clamscan on the list, reading one result line per file.
        let mut cancelled = c.load(Ordering::SeqCst);
        match list.as_mut() {
            Err(e) => {
                p.lock().unwrap().problem = Some(format!("The scan could not be prepared: {e}"));
            }
            Ok(l) if !cancelled && l.len > 0 => {
                if let Err(e) = l.flush() {
                    // Usually a full disk. A cut-off list would leave files out silently.
                    p.lock().unwrap().problem =
                        Some(format!("The list of files could not be written: {e}"));
                } else {
                    run_clamscan_listing(&sys::tool("clamscan"), l, &p, &c, &ctx);
                }
            }
            Ok(_) => {}
        }
        cancelled = c.load(Ordering::SeqCst);

        // 3. Files with unusual names, one by one through standard input.
        if !cancelled && !unusual.is_empty() {
            let daemon =
                sys::systemctl_active("clamav-daemon.service") && sys::which("clamdscan").is_some();
            for f in &unusual {
                if c.load(Ordering::SeqCst) {
                    cancelled = true;
                    break;
                }
                p.lock().unwrap().current = display_path(f);
                ctx.request_repaint();
                let r = scan_via_stdin(f, daemon);
                let mut g = p.lock().unwrap();
                g.phase = Phase::Scanning;
                match r {
                    Ok(Verdict::Found(sig)) => {
                        g.threats.push(Threat::new(f, sig));
                        g.scanned += 1;
                    }
                    Ok(Verdict::Clean) => g.scanned += 1,
                    Ok(Verdict::Partial) | Err(_) => g.errors += 1,
                }
            }
        }
        drop(list); // deletes the list file

        // 4. Record the result.
        let rec = {
            let g = p.lock().unwrap();
            ScanRecord {
                kind: kind.label().to_string(),
                started,
                finished: now_unix(),
                files: g.scanned,
                errors: g.errors,
                cancelled,
                problem: g.problem.clone(),
                targets: targets
                    .iter()
                    .map(|t| t.to_string_lossy().into_owned())
                    .collect(),
                threats: g.threats.clone(),
            }
        };
        add_record(rec.clone());
        {
            let mut g = p.lock().unwrap();
            g.phase = Phase::Done;
            g.result = Some(rec);
        }
        ctx.request_repaint();
    });

    ScanJob {
        kind,
        progress,
        cancel,
    }
}

/// Read all of ClamAV's error output but keep only the first 8 KB, enough to explain a failure.
/// It must be read to the end: closing it early would stop ClamAV at its next message, in the
/// middle of the scan.
fn read_errors(mut from: impl std::io::Read) -> String {
    let mut kept = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = from.read(&mut buf) {
        if n == 0 {
            break;
        }
        let room = 8192usize.saturating_sub(kept.len());
        kept.extend_from_slice(&buf[..n.min(room)]);
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// A short stand-in for a path (8 bytes), so a full scan can remember a million files without
/// using much memory.
fn path_hash(p: &[u8]) -> u64 {
    crate::risk::fnv1a(p)
}

/// The files of `list` that got no answer (their [`path_hash`] is in `waiting`) although they
/// still exist: (how many, whether ClamAV could have read at least one of them).
fn unanswered(list: &Path, waiting: &HashSet<u64>) -> (u64, bool) {
    use std::os::unix::ffi::OsStrExt;
    let (mut count, mut readable) = (0, false);
    let Ok(f) = std::fs::File::open(list) else {
        return (waiting.len() as u64, true);
    };
    for line in BufReader::new(f).split(b'\n').map_while(Result::ok) {
        if !waiting.contains(&path_hash(&line)) {
            continue;
        }
        let p = Path::new(std::ffi::OsStr::from_bytes(&line));
        // Files deleted during the scan (temporary files) need no answer.
        if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()) {
            count += 1;
            readable = readable || store::open_no_link(p).is_ok();
        }
    }
    (count, readable)
}

/// Run clamscan (`exe`) on `list` and turn its output into progress: files checked, threats found, files
/// without an answer. Sets `problem` when ClamAV couldn't run or stopped early. Stops ClamAV
/// within 200 ms when the scan is cancelled.
fn run_clamscan_listing(
    exe: &Path,
    list: &FileList,
    p: &Shared<ScanProgress>,
    c: &Arc<AtomicBool>,
    ctx: &Repaint,
) {
    use std::os::unix::ffi::OsStrExt;
    // Every file we send; answered ones are removed.
    let mut waiting: HashSet<u64> = match std::fs::File::open(&list.path) {
        Ok(f) => BufReader::new(f)
            .split(b'\n')
            .map_while(Result::ok)
            .map(|l| path_hash(&l))
            .collect(),
        Err(e) => {
            p.lock().unwrap().problem = Some(format!("The list of files could not be read: {e}"));
            return;
        }
    };
    let child = Command::new(exe)
        .args(["--stdout", "--no-summary", "--follow-file-symlinks=0"])
        .args(SCAN_LIMITS)
        .arg(format!("--file-list={}", list.path.to_string_lossy()))
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Err(e) => {
            p.lock().unwrap().problem = Some(format!("ClamAV could not be started: {e}"));
            return;
        }
        Ok(c) => c,
    };
    let out = child.stdout.take().unwrap();
    // ClamAV's error messages explain a scan that could not run.
    let err_reader = child
        .stderr
        .take()
        .map(|e| std::thread::spawn(move || read_errors(e)));
    // Watch for cancel in a side thread so a slow file does not block it.
    let pid = child.id();
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (c, d2) = (c.clone(), done.clone());
        std::thread::spawn(move || {
            while !d2.load(Ordering::SeqCst) {
                if c.load(Ordering::SeqCst) {
                    let _ = Command::new(sys::tool("kill"))
                        .arg(pid.to_string())
                        .status();
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        })
    };
    let mut last_paint = std::time::Instant::now();
    for line in BufReader::new(out).lines().map_while(Result::ok) {
        let mut g = p.lock().unwrap();
        g.phase = Phase::Scanning;
        // A result counts once, and only for a file we sent.
        let answer = parse_clam_line(&line).filter(|a| {
            let (ClamLine::Found(path, _) | ClamLine::Clean(path) | ClamLine::Partial(path)) = a;
            waiting.remove(&path_hash(path.as_os_str().as_bytes()))
        });
        match answer {
            Some(ClamLine::Found(path, sig)) => {
                g.threats.push(Threat::new(&path, sig));
                g.scanned += 1;
            }
            Some(ClamLine::Clean(path)) => {
                g.scanned += 1;
                g.current = path.to_string_lossy().into_owned();
            }
            Some(ClamLine::Partial(_)) => g.errors += 1,
            None => {}
        }
        drop(g);
        if last_paint.elapsed() > Duration::from_millis(100) {
            ctx.request_repaint();
            last_paint = std::time::Instant::now();
        }
    }
    let status = child.wait();
    done.store(true, Ordering::SeqCst);
    let _ = watcher.join();
    let stderr = err_reader.and_then(|t| t.join().ok()).unwrap_or_default();
    if c.load(Ordering::SeqCst) {
        return; // cancelled: the record says so
    }
    let (left, readable) = unanswered(&list.path, &waiting);
    let mut g = p.lock().unwrap();
    g.errors += left;
    // Exit codes: 0 nothing found, 1 virus found, 2 some error (often just an unreadable file).
    // No code means ClamAV was killed, for example because the computer ran out of memory.
    g.problem = match status.ok().and_then(|s| s.code()) {
        Some(0 | 1) => None,
        // Only files it isn't allowed to read are left.
        Some(2) if !readable => None,
        // It could not start (no definitions…), or gave up halfway.
        Some(2) if g.scanned == 0 => Some(explain_failure(&stderr)),
        _ => Some(format!(
            "ClamAV stopped before the scan was finished ({left} files were not checked). The computer may have run out of memory."
        )),
    };
}

/// Update the stored action of a threat in the scan history.
pub fn set_threat_action(started: i64, path: &str, action: &str) {
    update_history(|h| {
        for r in h.iter_mut().filter(|r| r.started == started) {
            for t in r.threats.iter_mut().filter(|t| t.path == path) {
                t.action = Some(action.to_string());
            }
        }
    });
}

/// Asks the window to redraw when progress changes; does nothing for headless scans.
struct Repaint(Option<egui::Context>);

impl Repaint {
    /// Redraw the window, if there is one.
    fn request_repaint(&self) {
        if let Some(c) = &self.0 {
            c.request_repaint();
        }
    }
}

/// Run a scheduled quick scan to completion (used by `--scheduled-scan`).
/// Returns the finished record.
pub fn run_scheduled_scan_blocking() -> Option<ScanRecord> {
    let job = start_scan(ScanKind::Scheduled, quick_targets(), None);
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let p = job.snapshot();
        if p.phase == Phase::Done {
            return p.result;
        }
    }
}

/// When the last quick or full scan finished.
pub fn last_scan_time() -> Option<SystemTime> {
    last_completed_scan(&load_history()).map(|r| r.finished_time())
}

#[cfg(test)]
mod history_tests {
    use super::*;

    fn rec(days_ago: i64, open_threat: bool) -> ScanRecord {
        let t = now_unix() - days_ago * 86400;
        ScanRecord {
            kind: "Quick scan".into(),
            started: t - 10,
            finished: t,
            files: 1,
            errors: 0,
            cancelled: false,
            targets: vec![],
            threats: if open_threat {
                vec![Threat::new(Path::new("/x"), "S")]
            } else {
                vec![]
            },
            problem: None,
        }
    }

    /// One checked download says nothing about the rest of the computer (review 2026-12-30, S2).
    #[test]
    fn only_quick_and_full_scans_count_as_last_scan() {
        let quick = rec(3, false);
        let mut h = vec![quick.clone()];
        for kind in [
            "Download check",
            "USB drive scan",
            "Startup check",
            "Custom scan",
        ] {
            h.push(ScanRecord {
                kind: kind.into(),
                ..rec(0, false)
            });
        }
        assert_eq!(last_completed_scan(&h).unwrap().finished, quick.finished);
        assert!(last_completed_scan(&h[1..]).is_none());
        // A daily scan that stopped early doesn't count either.
        h.push(ScanRecord {
            kind: ScanKind::Scheduled.label().into(),
            problem: Some("stopped".into()),
            ..rec(0, false)
        });
        assert_eq!(last_completed_scan(&h).unwrap().finished, quick.finished);
    }

    #[test]
    fn keeps_30_days_and_open_threats() {
        let mut h = vec![
            rec(90, false),
            rec(45, true),
            rec(31, false),
            rec(29, false),
            rec(1, false),
        ];
        prune(&mut h);
        let ages: Vec<i64> = h
            .iter()
            .map(|r| (now_unix() - r.finished) / 86400)
            .collect();
        assert_eq!(ages, vec![45, 29, 1]);
    }
}

/// Held by tests that create scan lists: one of them checks that no list is left behind.
#[cfg(test)]
pub static LIST_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Regression tests for the crafted-file-name attack (audit 2026-10-29, findings 1 and 2).
#[cfg(test)]
mod safe_scan_tests {
    use super::*;

    #[test]
    fn opens_only_regular_files() {
        let d = std::env::temp_dir().join(format!("ps-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("a.txt");
        std::fs::write(&file, b"x").unwrap();
        assert!(open_regular_file(&file).is_ok());
        // A link (even to a regular file) is refused: it may have replaced the file.
        let link = d.join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(open_regular_file(&link).is_err());
        // A folder, and a pipe (opening it must not hang).
        assert!(open_regular_file(&d).is_err());
        let fifo = d.join("fifo");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(open_regular_file(&fifo).is_err());
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn clamav_errors_become_sentences() {
        assert!(
            explain_failure("LibClamAV Error: cli_loaddb(): No supported database files found")
                .contains("definitions are missing")
        );
        assert_eq!(
            explain_failure("\nERROR: Can't allocate memory\n"),
            "ClamAV reported: ERROR: Can't allocate memory"
        );
        assert_eq!(explain_failure(""), "ClamAV could not run.");
    }

    #[test]
    fn only_absolute_plain_paths_are_accepted() {
        assert_eq!(
            parse_clam_line("/home/ana/x.exe: Win.Trojan.Agent FOUND"),
            Some(ClamLine::Found(
                "/home/ana/x.exe".into(),
                "Win.Trojan.Agent".into()
            ))
        );
        // A path containing ": " is still split at the last ": ".
        assert_eq!(
            parse_clam_line("/tmp/a: b.exe: Eicar FOUND"),
            Some(ClamLine::Found("/tmp/a: b.exe".into(), "Eicar".into()))
        );
        assert_eq!(
            parse_clam_line("/tmp/ok.txt: OK"),
            Some(ClamLine::Clean("/tmp/ok.txt".into()))
        );
        // The second half of a name split by a line break: relative, ignored.
        assert_eq!(parse_clam_line("important.odt: Eicar FOUND"), None);
        assert_eq!(parse_clam_line(".bashrc: OK"), None);
        // Control characters in what claims to be a path: ignored.
        assert_eq!(parse_clam_line("/tmp/a\rb: Eicar FOUND"), None);
        assert_eq!(parse_clam_line("WARNING: something"), None);
        // Stopped at a size limit: neither clean nor a threat.
        assert_eq!(
            parse_clam_line("/tmp/big.iso: Heuristics.Limits.Exceeded.MaxFileSize FOUND"),
            Some(ClamLine::Partial("/tmp/big.iso".into()))
        );
    }

    /// Run the listing code on `count` files with a script in place of clamscan.
    fn listing(tag: &str, count: usize, script: &str) -> ScanProgress {
        use std::os::unix::fs::PermissionsExt;
        let _turn = LIST_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        let d = std::env::temp_dir().join(format!("ps-list-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("clamscan");
        let text = format!(
            "#!/bin/sh\nfor a in \"$@\"; do case $a in --file-list=*) list=${{a#*=}};; esac; done\n{script}\n"
        );
        std::fs::write(&exe, text).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut list = FileList::create().unwrap();
        for i in 0..count {
            let f = d.join(format!("f{i}"));
            std::fs::write(&f, "x").unwrap();
            list.push(&f).unwrap();
        }
        list.flush().unwrap();
        let p = shared(ScanProgress {
            phase: Phase::Loading,
            estimate: count as u64,
            scanned: 0,
            errors: 0,
            current: String::new(),
            threats: vec![],
            started: 0,
            result: None,
            problem: None,
        });
        let cancel = Arc::new(AtomicBool::new(false));
        run_clamscan_listing(&exe, &list, &p, &cancel, &Repaint(None));
        let _ = std::fs::remove_dir_all(&d);
        Arc::into_inner(p).unwrap().into_inner().unwrap()
    }

    /// Lots of ClamAV warnings must not end the scan early (review 2026-12-30, S6).
    #[test]
    fn many_warnings_do_not_stop_a_scan() {
        let p = listing(
            "warn",
            50,
            r#"while read -r f; do
                 printf '%01000d\n' 0 >&2
                 case $f in */f49) echo "$f: Bad.Virus FOUND";; *) echo "$f: OK";; esac
               done < "$list"; exit 1"#,
        );
        assert_eq!((p.scanned, p.errors, p.threats.len()), (50, 0, 1));
        assert!(p.problem.is_none());
    }

    #[test]
    fn a_scan_that_stops_early_says_so() {
        let some = r#"head -n 4 "$list" | while read -r f; do echo "$f: OK"; done"#;
        // Killed, or gave up with an error: not a finished scan.
        for (tag, end) in [("kill", "kill -9 $$"), ("err", "exit 2")] {
            let p = listing(tag, 10, &format!("{some}; {end}"));
            assert_eq!((p.scanned, p.errors), (4, 6));
            assert!(p.problem.is_some(), "{tag}");
        }
        // A made-up result about a file that wasn't sent is ignored.
        let p = listing(
            "extra",
            1,
            r#"echo "/etc/passwd: Bad.Virus FOUND"; echo "$(cat "$list"): OK"; exit 1"#,
        );
        assert!(p.threats.is_empty() && p.scanned == 1);
    }

    /// Another account swaps a folder for a link to the user's files after the scan (review
    /// 2026-12-30, S3).
    #[test]
    fn swapped_folder_cannot_redirect_delete_or_quarantine() {
        let d = std::env::temp_dir().join(format!("ps-swap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("shared/a")).unwrap();
        std::fs::create_dir_all(d.join("Documents")).unwrap();
        let d = d.canonicalize().unwrap();
        std::fs::write(d.join("shared/a/thesis.odt"), "bad").unwrap();
        std::fs::write(d.join("Documents/thesis.odt"), "my thesis").unwrap();
        let t = Threat::new(&d.join("shared/a/thesis.odt"), "S");
        std::fs::remove_dir_all(d.join("shared/a")).unwrap();
        std::os::unix::fs::symlink(d.join("Documents"), d.join("shared/a")).unwrap();
        assert!(delete_file(&t).is_err());
        assert!(quarantine(&t).is_err());
        assert_eq!(
            std::fs::read(d.join("Documents/thesis.odt")).unwrap(),
            b"my thesis"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unusual_names_and_display() {
        assert!(unusual_name(Path::new("/tmp/holiday\nimportant.odt")));
        assert!(!unusual_name(Path::new("/tmp/Résumé 2026.pdf")));
        {
            use std::os::unix::ffi::OsStrExt;
            let bad = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/caf\xe9.txt"));
            assert!(unusual_name(bad));
            let t = Threat::new(bad, "S");
            assert_eq!(
                t.fs_path(),
                bad,
                "exact bytes are kept for quarantine / delete"
            );
        }
        assert_eq!(display_path(Path::new("/tmp/a\nb")), "/tmp/a⏎b");
    }

    #[test]
    fn quarantine_and_delete_refuse_relative_paths() {
        let t = Threat {
            path: "important.odt".into(),
            signature: "Eicar".into(),
            action: None,
            raw_path: None,
        };
        assert!(quarantine(&t).is_err());
        assert!(delete_file(&t).is_err());
    }

    /// The proof of concept from the audit, run against the real scan code and ClamAV. Skipped
    /// when ClamAV (or a signature that detects the EICAR test file) isn't available, as in CI.
    #[test]
    fn crafted_file_name_cannot_redirect_a_threat() {
        let _turn = LIST_TESTS.lock().unwrap_or_else(|e| e.into_inner());
        const EICAR: &[u8] =
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let Some(clamscan) = sys::which("clamscan") else {
            eprintln!("skipped: clamscan not installed");
            return;
        };
        let root = std::env::temp_dir().join(format!("ps-poc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (home, scan) = (root.join("home"), root.join("scan"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&scan).unwrap();
        // Probe: does this ClamAV detect EICAR at all?
        std::fs::write(scan.join("probe.com"), EICAR).unwrap();
        let probe = Command::new(&clamscan)
            .args(["--no-summary", "--stdout"])
            .arg(scan.join("probe.com"))
            .output()
            .unwrap();
        std::fs::remove_file(scan.join("probe.com")).unwrap();
        if !String::from_utf8_lossy(&probe.stdout).contains("FOUND") {
            eprintln!("skipped: no signature for the EICAR test file");
            return;
        }
        // The victim's document, and the attacker's crafted file.
        std::fs::write(home.join("important.odt"), b"my thesis").unwrap();
        let crafted = scan.join("holiday\nimportant.odt");
        std::fs::write(&crafted, EICAR).unwrap();
        // SAFETY: the only test that changes the environment and working folder.
        unsafe {
            std::env::set_var("XDG_DATA_HOME", root.join("data"));
            std::env::set_var("XDG_CACHE_HOME", root.join("cache"));
        }
        std::env::set_current_dir(&home).unwrap();

        // Manual scan (finding 1).
        let job = start_scan(ScanKind::Custom, vec![scan.clone()], None);
        let rec = loop {
            std::thread::sleep(Duration::from_millis(200));
            let p = job.snapshot();
            if p.phase == Phase::Done {
                break p.result.unwrap();
            }
        };
        assert_eq!(rec.threats.len(), 1, "exactly the crafted file is reported");
        assert_eq!(rec.threats[0].fs_path(), crafted);
        quarantine(&rec.threats[0]).unwrap();
        assert!(
            home.join("important.odt").exists(),
            "the innocent file is untouched"
        );
        assert!(!crafted.exists(), "the real threat was quarantined");

        // Background scan (finding 2): the crafted file is checked, not skipped.
        std::fs::write(&crafted, EICAR).unwrap();
        let out = crate::watchers::scan_files(std::slice::from_ref(&crafted));
        assert_eq!(
            out.threats.len(),
            1,
            "background scan found the crafted file"
        );
        assert_eq!(out.threats[0].fs_path(), crafted);
        // No scan list may be left behind.
        let leftovers = std::fs::read_dir(root.join("cache/proton-security"))
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(leftovers, 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}

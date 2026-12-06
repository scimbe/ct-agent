//! The swap of the installed binary, and the way back.
//!
//! An update never deletes the binary it replaces: it stays beside the new one as
//! `<exe>.previous` (with the version it was, in `<exe>.previous.version`), and
//! `ct-agent update --rollback` puts it back. Nothing here runs on its own -- neither the
//! update nor the rollback happens without the operator's command.
//!
//! Every step is a rename or a hard link within one directory, so at every instant the path of
//! the executable names one complete binary: the old one or the new one, never a partial file
//! and never nothing. A rollback keeps the binary it replaces as the new `<exe>.previous`, so
//! it can itself be undone by a second rollback.
//!
//! **Unix**: a running process keeps its inode; the renames only change what the next `exec`
//! finds. **Windows**: a running executable cannot be overwritten or deleted, but it can be
//! renamed, so it is moved aside first; if the second rename fails the first is undone.

use std::path::{Path, PathBuf};

/// `<exe>.previous`: the binary the last update (or rollback) replaced.
pub(crate) fn previous_path(exe: &Path) -> PathBuf {
    sibling(exe, ".previous")
}

/// `<exe>.previous.version`: one line, the version `<exe>.previous` is.
pub(crate) fn previous_version_path(exe: &Path) -> PathBuf {
    sibling(exe, ".previous.version")
}

fn sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(suffix);
    exe.with_file_name(name)
}

fn hidden_sibling(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(exe.file_name().unwrap_or_default());
    name.push(suffix);
    exe.with_file_name(name)
}

/// Install `bytes` (already verified) at `exe`, keeping what was there as `<exe>.previous`.
/// `new` is the temporary file the bytes are written to first (in the directory of `exe`);
/// `replaced_version` is the version of the binary being replaced.
pub(crate) fn install(exe: &Path, new: &Path, bytes: &[u8], replaced_version: &str) -> Result<(), String> {
    match std::fs::remove_file(new) {
        Ok(()) => eprintln!("ct-agent: removed stale {new:?} left behind by an earlier interrupted update"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("removing stale {new:?}: {e}")),
    }
    // Synced before any rename: a power loss must not leave a zero-length binary at the exe
    // path, which a supervisor would then crash-loop on with no remote recovery.
    crate::secret_file::write_durable(new, bytes).map_err(|e| format!("writing {new:?}: {e}"))?;
    make_executable(new)?;
    let installed = exchange(exe, new, replaced_version);
    if installed.is_err() {
        let _ = std::fs::remove_file(new);
    }
    installed
}

/// What a rollback did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RolledBack {
    /// The version now installed, if the update recorded it.
    pub(crate) now: Option<String>,
    /// Where the binary that was installed until now went.
    pub(crate) kept_at: PathBuf,
}

/// Put `<exe>.previous` back at `exe`. The binary that was at `exe` becomes the new
/// `<exe>.previous`. `current_version` is the version of the binary at `exe` now.
pub(crate) fn rollback(exe: &Path, current_version: &str) -> Result<RolledBack, String> {
    let previous = previous_path(exe);
    let meta = std::fs::symlink_metadata(&previous).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!(
            "nothing to roll back to: {previous:?} does not exist (an update keeps the binary it \
             replaces there; this installation has not been updated by `ct-agent update`)"
        ),
        _ => format!("{previous:?}: {e}"),
    })?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return Err(format!("{previous:?} is not a binary (an empty file or not a regular file) -- refusing to install it"));
    }
    let now = std::fs::read_to_string(previous_version_path(exe)).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    // The exchange consumes its source, so it works on a copy of the previous binary: until
    // the exchange has happened, `<exe>.previous` is still there.
    let staged = hidden_sibling(exe, ".rollback");
    let _ = std::fs::remove_file(&staged);
    link_or_copy(&previous, &staged)?;
    make_executable(&staged)?;
    let exchanged = exchange(exe, &staged, current_version);
    if exchanged.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    exchanged?;
    Ok(RolledBack { now, kept_at: previous })
}

/// `source` takes the place of `exe`; what was at `exe` becomes `<exe>.previous`, recorded as
/// `replaced_version`. `source` is in the directory of `exe`.
fn exchange(exe: &Path, source: &Path, replaced_version: &str) -> Result<(), String> {
    let previous = previous_path(exe);
    let version_file = previous_version_path(exe);
    #[cfg(unix)]
    {
        // 1. A second name for the binary in place (same inode), under a temporary name.
        let keep = hidden_sibling(exe, ".keep");
        let _ = std::fs::remove_file(&keep);
        link_or_copy(exe, &keep)?;
        // 2. The new binary takes the path: the one atomic step that changes what runs next.
        if let Err(e) = std::fs::rename(source, exe) {
            let _ = std::fs::remove_file(&keep);
            return Err(format!("replacing {exe:?}: {e}"));
        }
        // 3. The kept name becomes <exe>.previous. From step 2 on the swap has happened; a
        //    failure here costs the way back, not the installation, so it is reported as such.
        let kept = std::fs::rename(&keep, &previous)
            .and_then(|()| crate::secret_file::write_durable(&version_file, format!("{replaced_version}\n").as_bytes()));
        crate::secret_file::sync_parent_dir(exe).map_err(|e| format!("syncing the directory of {exe:?}: {e}"))?;
        if let Err(e) = kept {
            eprintln!("ct-agent: WARNING: {exe:?} was replaced, but the binary it replaced could not be kept at {previous:?}: {e} -- `update --rollback` will not work for this step");
        }
    }
    #[cfg(windows)]
    {
        // The previous `.previous` may be the image of a process still running (an agent that
        // was not restarted since the last update): it cannot be deleted then, only renamed.
        if previous.exists() && std::fs::remove_file(&previous).is_err() {
            let stale = hidden_sibling(exe, &format!(".stale-{}", std::process::id()));
            std::fs::rename(&previous, &stale).map_err(|e| format!("moving the older {previous:?} out of the way: {e}"))?;
        }
        std::fs::rename(exe, &previous).map_err(|e| format!("renaming the running exe aside ({exe:?} -> {previous:?}): {e}"))?;
        // ct-agent#362: if this second rename fails (antivirus lock, sharing violation), nothing
        // is at `exe` -- the process keeps running, but the next start finds no binary. Undo the
        // first rename before reporting, and say whether that worked.
        if let Err(e) = std::fs::rename(source, exe) {
            return Err(match std::fs::rename(&previous, exe) {
                Ok(()) => format!("installing the new exe at {exe:?}: {e} (rolled back: the old exe is back in place)"),
                Err(undo) => format!(
                    "installing the new exe at {exe:?}: {e} (rollback ALSO failed: {undo} -- the old exe is at \
                     {previous:?}, nothing is at {exe:?}; move it back manually)"
                ),
            });
        }
        if let Err(e) = std::fs::write(&version_file, format!("{replaced_version}\n")) {
            eprintln!("ct-agent: WARNING: could not record the replaced version in {version_file:?}: {e}");
        }
        // Leftovers of earlier swaps whose process has ended since.
        if let Some(dir) = exe.parent() {
            let prefix = format!(".{}.stale-", exe.file_name().unwrap_or_default().to_string_lossy());
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_name().to_string_lossy().starts_with(&prefix) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
    Ok(())
}

/// A second name for `from` at `to`: a hard link where the filesystem has them, a copy
/// (synced) where it does not.
fn link_or_copy(from: &Path, to: &Path) -> Result<(), String> {
    if std::fs::hard_link(from, to).is_ok() {
        return Ok(());
    }
    let bytes = std::fs::read(from).map_err(|e| format!("reading {from:?}: {e}"))?;
    crate::secret_file::write_durable(to, &bytes).map_err(|e| format!("writing {to:?}: {e}"))?;
    make_executable(to)
}

fn make_executable(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("chmod {path:?}: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installation(content: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join(if cfg!(windows) { "ct-agent.exe" } else { "ct-agent" });
        std::fs::write(&exe, content).unwrap();
        (dir, exe)
    }

    fn put(exe: &Path, bytes: &[u8], replaced: &str) -> Result<(), String> {
        install(exe, &hidden_sibling(exe, ".new"), bytes, replaced)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    #[test]
    fn an_update_keeps_the_binary_it_replaces_and_a_rollback_puts_it_back() {
        let (dir, exe) = installation(b"binary 0.8.1");
        put(&exe, b"binary 0.9.0", "0.8.1").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"binary 0.9.0");
        assert_eq!(std::fs::read(previous_path(&exe)).unwrap(), b"binary 0.8.1", "the replaced binary stays");
        assert_eq!(std::fs::read_to_string(previous_version_path(&exe)).unwrap(), "0.8.1\n");
        let exe_name = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(names(dir.path()), vec![exe_name.clone(), format!("{exe_name}.previous"), format!("{exe_name}.previous.version")], "no temporary file is left");

        let back = rollback(&exe, "0.9.0").unwrap();
        assert_eq!(back.now.as_deref(), Some("0.8.1"));
        assert_eq!(std::fs::read(&exe).unwrap(), b"binary 0.8.1", "the previous binary is installed again");
        assert_eq!(std::fs::read(previous_path(&exe)).unwrap(), b"binary 0.9.0", "what was rolled back is kept");
        assert_eq!(std::fs::read_to_string(previous_version_path(&exe)).unwrap(), "0.9.0\n");
        assert_eq!(names(dir.path()).len(), 3, "no temporary file is left: {:?}", names(dir.path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o111, 0o111, "executable after the rollback");
        }

        // A rollback is undone by a rollback.
        assert_eq!(rollback(&exe, "0.8.1").unwrap().now.as_deref(), Some("0.9.0"));
        assert_eq!(std::fs::read(&exe).unwrap(), b"binary 0.9.0");
        assert_eq!(std::fs::read(previous_path(&exe)).unwrap(), b"binary 0.8.1");
    }

    #[test]
    fn a_second_update_keeps_only_the_binary_it_replaced() {
        let (_dir, exe) = installation(b"one");
        put(&exe, b"two", "1.0.0").unwrap();
        put(&exe, b"three", "2.0.0").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"three");
        assert_eq!(std::fs::read(previous_path(&exe)).unwrap(), b"two");
        assert_eq!(std::fs::read_to_string(previous_version_path(&exe)).unwrap().trim(), "2.0.0");
    }

    #[test]
    fn a_rollback_without_a_previous_binary_changes_nothing() {
        let (dir, exe) = installation(b"only");
        let err = rollback(&exe, "0.9.0").unwrap_err();
        assert!(err.contains("nothing to roll back to"), "{err}");
        assert_eq!(std::fs::read(&exe).unwrap(), b"only");
        assert_eq!(names(dir.path()).len(), 1);

        // An empty file is not a binary.
        std::fs::write(previous_path(&exe), b"").unwrap();
        let err = rollback(&exe, "0.9.0").unwrap_err();
        assert!(err.contains("not a binary"), "{err}");
        assert_eq!(std::fs::read(&exe).unwrap(), b"only");
    }

    #[test]
    fn a_stale_new_file_of_an_interrupted_update_is_replaced() {
        let (_dir, exe) = installation(b"old");
        std::fs::write(hidden_sibling(&exe, ".new"), b"half-written junk").unwrap();
        put(&exe, b"new", "0.0.1").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        assert!(!hidden_sibling(&exe, ".new").exists());
    }
}

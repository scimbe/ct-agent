//! The one way this agent writes a secret to disk (#36).
//!
//! There were two rules for the same job and they had already drifted apart.
//! [`write_private`] (from #31, for the ACME account/cert keys) opens the file with the
//! restrictive mode so it is never on disk wider than `0600`, then corrects a
//! pre-existing file's mode explicitly. `Identity::save_secret_to` did the opposite: a
//! plain `fs::write` under the umask, narrowed only *afterwards* — so the 32 secret
//! ed25519 bytes sat at whatever the umask allowed (commonly `0644`) until the second
//! call landed, and a crash in between left the agent's identity key world-readable for
//! good. Local disclosure of that key is full agent-identity takeover.
//!
//! Neither copy was wrong when written; the second one simply never learned what the
//! first one had. Hence one function, in one place, that both call.

use std::path::Path;

/// Write `bytes` to `path` so the content is never on disk at a wider mode than `0600`.
///
/// Deliberately **not** `create_new(true)`: re-provisioning legitimately overwrites an
/// existing key (`Onboarded::persist` re-runs, an operator restores a state dir). Refusing
/// a pre-existing file would turn a routine path into a hard failure. What matters is that
/// the fresh secret is never *readable* by anyone else:
///
/// * `mode(0o600)` applies at CREATE time, so the common case (no file yet) has no window
///   at all — this is the part `fs::write` + `set_permissions` could not give.
/// * `set_permissions` afterwards additionally CORRECTS a file that already existed at a
///   wider mode (an older agent's key, a restored backup, an operator's `touch`), which is
///   the case #31 was filed about.
///
/// `sync_all` before returning: a key that the caller believes is persisted, but which a
/// power loss drops, costs a re-enrolment with a single-use token that is already spent.
/// `O_NOFOLLOW` (security-hardening pass, cloudflared-class-defense audit
/// finding B.1): without it, a pre-planted symlink at `path` -- possible only
/// if an attacker already has write access to the containing directory --
/// would be followed and truncated-then-narrowed-to-`0600` by this call
/// instead of refused. Low real-world exploitability here (no default path
/// this crate writes to is world-writable like `/tmp`), but the guard is
/// cheap and closes the class outright rather than relying on that being
/// true forever.
#[cfg(unix)]
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // A symlink at `path` is refused outright (the O_NOFOLLOW contract). A link planted
    // after this check is harmless: `rename` replaces the link itself, never its target.
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
    }
    replace_atomically(path, bytes, 0o600)
}

/// Non-Unix fallback: there is no mode to set, so this is a plain atomic replace. Kept as a
/// separate `cfg` rather than a runtime branch so the Unix path carries no dead code.
///
/// **On Windows this sets no ACL**: the file gets the permissions its directory hands down, so
/// the "never readable by others" guarantee above holds only if the state directory is private
/// to the user (a profile folder is by default). Setting a protected DACL would need either the
/// Win32 security APIs (a new dependency) or shelling out to `icacls`, and neither can be tested
/// on the platforms CI runs, so it is documented here and in `docs/channel.md` instead.
#[cfg(not(unix))]
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    replace_atomically(path, bytes, 0o600)
}

/// Create `path` holding `bytes` at `0600` -- and only if nothing at all is at `path`.
///
/// [`write_private`] replaces a file by design (re-provisioning). A key that must never be
/// replaced silently (the signing keys of a topology: a second one is a different identity)
/// needs the opposite, and "check, then write" is a race. This writes a temp sibling in full
/// (exclusive, `0600`, `O_NOFOLLOW`, `fsync`), then `link(2)`s it to `path`: the name appears
/// complete or not at all, and `link` fails with `AlreadyExists` for any entry already there --
/// a file of any size, a damaged one, a symlink, a dangling symlink. The temp name is removed
/// either way. Needs hard links on the file system; where there are none the call fails with
/// the file system's own error and writes nothing.
pub fn write_private_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = temp_sibling(path);
    let linked = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::hard_link(&tmp, path)
    })();
    let _ = std::fs::remove_file(&tmp);
    linked?;
    sync_parent_dir(path)
}

/// [`write_private`]'s crash safety for a file that is not a secret (a certificate chain a
/// web server under another user must read, an id file): created at `0644` minus the umask.
pub fn write_durable(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    replace_atomically(path, bytes, 0o644)
}

/// Write a temp sibling (created exclusively, `mode`, `O_NOFOLLOW`), `fsync` it, rename it
/// over `path`, then `fsync` the directory. Writing `path` in place with `truncate` left an
/// empty or half-written file behind on a crash -- for a rotated OIDC refresh token or the
/// local-auth credential that is a manual re-login on an unattended host.
/// `create_dir_all`, except that every directory it CREATES is `0700` (Unix): the state dir holds
/// secrets, and whichever writer runs first must not leave it listable at the umask. Existing
/// directories are left exactly as they are.
pub fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

fn replace_atomically(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    // ct-agent#380: `temp_sibling` now returns a name unique to this call, so
    // there is no longer a pre-existing temp of OURS to clean up here -- and
    // critically, no longer a chance that what WAS there belonged to a
    // concurrent writer racing the same `path`. `create_new` below still
    // refuses outright if the name somehow collides (a vanishingly unlikely
    // stale leftover from a crashed process reusing both this pid and this
    // call's counter value), rather than silently deleting and stepping on it.
    let tmp = temp_sibling(path);
    let written = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        sync_parent_dir(path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Process-wide, so two concurrent writers in the same process (different
/// threads, e.g. two async tasks) never get the same counter value. ct-agent#380.
static TEMP_SIBLING_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `.<name>.<pid>-<n>.tmp` next to `path` -- unique to this call, not a fixed
/// name. ct-agent#380: two writers racing the same `path` (e.g. two CLI
/// invocations both rotating the same stored secret) used to delete and
/// recreate the identical temp name, so the second writer's unlink-then-create
/// could step on the first writer's still-in-progress file, defeating the
/// atomic-replace guarantee under concurrency. A unique `(pid, counter)` pair
/// per call removes the collision instead of racing it: different processes
/// never share a pid, and two calls within one process never share a counter
/// value, regardless of which thread makes them.
fn temp_sibling(path: &Path) -> std::path::PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let n = TEMP_SIBLING_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    path.with_file_name(format!(".{name}.{}-{n}.tmp", std::process::id()))
}

/// `fsync` the directory holding `path`, so a completed `rename` into it survives a power
/// loss. A no-op where directories cannot be opened for syncing.
pub fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn created_state_dirs_are_private_and_existing_ones_untouched() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("a").join("b");
        create_private_dir_all(&nested).unwrap();
        for d in [root.path().join("a"), nested.clone()] {
            assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700, "{d:?}");
        }
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir_all(root.path()).unwrap();
        assert_eq!(std::fs::metadata(root.path()).unwrap().permissions().mode() & 0o777, 0o755);
    }

    use super::*;

    /// Same idiom as the #31 test this file absorbed: a per-process scratch dir, so no
    /// dev-dependency is added just to hold two files. The `what` suffix keeps the two
    /// tests in this module from sharing a directory when they run concurrently.
    fn scratch(what: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ct-secret-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// #31: an already-existing, world-readable file must come out narrowed.
    #[cfg(unix)]
    #[test]
    fn write_private_hardens_a_file_that_already_exists_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("hardens");
        let path = dir.join("key");
        std::fs::write(&path, b"stale").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_private(&path, b"fresh-private-key-material").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a pre-existing wider file must be corrected, not inherited");
        assert_eq!(std::fs::read(&path).unwrap(), b"fresh-private-key-material");
    }

    /// Security-hardening pass, B.1: a pre-planted symlink at the target path
    /// must be REFUSED, not followed. Fails against the pre-`O_NOFOLLOW` code:
    /// without the flag this call would silently truncate+write through the
    /// symlink into whatever it points at.
    #[cfg(unix)]
    #[test]
    fn write_private_refuses_to_follow_a_pre_planted_symlink() {
        let dir = scratch("symlink");
        let real_target = dir.join("outside-file");
        std::fs::write(&real_target, b"pre-existing, must not be touched").unwrap();
        let link_path = dir.join("key");
        std::os::unix::fs::symlink(&real_target, &link_path).unwrap();

        let err = write_private(&link_path, b"attacker-controlled").unwrap_err();
        // ELOOP (40 on Linux) is what O_NOFOLLOW produces when the target IS a
        // symlink; ErrorKind::FilesystemLoop is still unstable on this
        // toolchain, so match the raw errno instead.
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "must refuse via O_NOFOLLOW (ELOOP), not follow: {err}");
        assert_eq!(
            std::fs::read(&real_target).unwrap(),
            b"pre-existing, must not be touched",
            "the symlink target must be untouched"
        );
    }

    /// #36: the CREATE path ends at `0600`.
    ///
    /// **What this does NOT prove, stated plainly:** the old
    /// `fs::write` + `set_permissions` shape would pass it too, because it also ends at
    /// `0600` — the defect was the *window* between the two calls, and a final-state
    /// assertion cannot see a window. Observing it would mean racing a reader against the
    /// two syscalls, which fails in the useless direction: green by luck.
    ///
    /// The window is therefore closed by CONSTRUCTION, not by this test — `mode()` on the
    /// `OpenOptions` applies when the file is created, so there is no moment at which the
    /// bytes exist at a wider mode. What this test does earn: it fails if someone later
    /// swaps the helper back to a plain `fs::write` with no narrowing at all, and it pins
    /// the post-condition both callers depend on.
    #[cfg(unix)]
    #[test]
    fn a_freshly_created_secret_is_never_group_or_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("create");
        let path = dir.join("new-key");
        assert!(!path.exists(), "this test is about the CREATE path");

        write_private(&path, b"secret").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "created at 0600, not narrowed to it afterwards");
    }

    #[test]
    fn write_private_replaces_atomically_and_leaves_no_temp_file() {
        let dir = scratch("atomic");
        let path = dir.join("token.json");
        write_private(&path, b"first").unwrap();
        write_private(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        // ct-agent#380: the temp sibling's name is now unique per call (pid +
        // an in-process counter), not fixed -- so "no leftover" is checked by
        // directory scan for anything matching the pattern, rather than for
        // one exact, no-longer-used filename.
        let leftover = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(".token.json.") && n.ends_with(".tmp")
            });
        assert!(!leftover, "no temp file left behind");
    }

    #[test]
    fn concurrent_writers_to_the_same_path_never_pick_the_same_temp_name() {
        // ct-agent#380: the actual regression this issue describes -- two
        // "writers" (simulated here by direct calls, since the real bug was in
        // the name itself, not in scheduling) computing the temp sibling for
        // the SAME path must never collide.
        let dir = scratch("concurrent-temp-names");
        let path = dir.join("token.json");
        let a = temp_sibling(&path);
        let b = temp_sibling(&path);
        assert_ne!(a, b, "two calls for the same path must get different temp names");
    }

    /// `write_private_new` is the create-only twin of `write_private`: whatever is at the path
    /// stays exactly as it was, and nothing is left behind.
    #[test]
    fn write_private_new_never_replaces_what_is_there() {
        let dir = scratch("new-exists");
        let path = dir.join("key");
        write_private_new(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        let err = write_private_new(&path, b"second").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"first", "the first content is untouched");
        // A damaged (here: empty) file counts as existing as well.
        let empty = dir.join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(write_private_new(&empty, b"x").unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&empty).unwrap(), b"");
        let leftover = std::fs::read_dir(&dir).unwrap().filter_map(Result::ok).any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftover, "no temp file left behind, on success or on refusal");
    }

    #[cfg(unix)]
    #[test]
    fn write_private_new_refuses_a_symlink_even_a_dangling_one_and_creates_at_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("new-symlink");
        let link = dir.join("key");
        std::os::unix::fs::symlink(dir.join("nowhere"), &link).unwrap();
        assert_eq!(write_private_new(&link, b"x").unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!dir.join("nowhere").exists(), "nothing was written through the link");
        let fresh = dir.join("fresh");
        write_private_new(&fresh, b"secret").unwrap();
        assert_eq!(std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777, 0o600);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_durable_is_readable_by_others_but_still_atomic() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("durable");
        let path = dir.join("fullchain.pem");
        write_durable(&path, b"cert").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644 & !process_umask(), "0644 minus the umask, not forced to 0600");
        assert_eq!(std::fs::read(&path).unwrap(), b"cert");
    }

    /// The umask from /proc, read without changing it (it is process-wide, and the
    /// other tests run concurrently).
    #[cfg(target_os = "linux")]
    fn process_umask() -> u32 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|l| l.starts_with("Umask:")).unwrap();
        u32::from_str_radix(line.trim_start_matches("Umask:").trim(), 8).unwrap()
    }
}

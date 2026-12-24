//! Tests of the key store. Each security check has a test of its own whose name says what it
//! guards; removing the check makes exactly that test fail (shown in the AP-14 mutation run).

use super::*;
use std::time::Duration;

fn store() -> (tempfile::TempDir, Store) {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path().join("topology")).with_lock_wait(Duration::from_millis(150));
    (tmp, store)
}

const SCOPE: &str = "t0";

fn key_path(store: &Store, role: Role) -> PathBuf {
    store.path(SCOPE, role).unwrap()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- creation and loading ---------------------------------------------------------------

#[test]
fn create_then_load_gives_the_same_key_for_every_role() {
    let (_tmp, store) = store();
    let a = store.create::<64>(SCOPE, Role::Owner).unwrap();
    let b = store.create::<64>(SCOPE, Role::Issuer).unwrap();
    let c = store.create::<64>(SCOPE, Role::Lease).unwrap();
    let d = store.create::<32>(SCOPE, Role::Grant).unwrap();
    assert_eq!(store.load::<64>(SCOPE, Role::Owner).unwrap().expose(), a.expose());
    assert_eq!(store.load::<64>(SCOPE, Role::Issuer).unwrap().expose(), b.expose());
    assert_eq!(store.load::<64>(SCOPE, Role::Lease).unwrap().expose(), c.expose());
    assert_eq!(store.load::<32>(SCOPE, Role::Grant).unwrap().expose(), d.expose());
    assert_ne!(a.expose(), b.expose(), "two keys are two random keys");
}

#[test]
fn a_node_bundle_is_one_file_and_splits_into_its_three_keys() {
    let (_tmp, store) = store();
    let made = store.create_node(SCOPE).unwrap();
    let files: Vec<_> = std::fs::read_dir(store.root().join(SCOPE)).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(files, vec![std::ffi::OsString::from("node.key")], "one file, nothing else (no temp, no part)");
    let loaded = store.load_node(SCOPE).unwrap();
    assert_eq!(loaded.ed25519.expose(), made.ed25519.expose());
    assert_eq!(loaded.x25519.expose(), made.x25519.expose());
    assert_eq!(loaded.mlkem.expose(), made.mlkem.expose());
    let whole = store.load::<128>(SCOPE, Role::Node).unwrap();
    assert_eq!(&whole.expose()[..32], loaded.ed25519.expose());
    assert_eq!(&whole.expose()[32..64], loaded.x25519.expose());
    assert_eq!(&whole.expose()[64..], loaded.mlkem.expose());
}

#[cfg(unix)]
#[test]
fn the_files_are_0600_and_the_directories_0700() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    assert_eq!(mode(&key_path(&store, Role::Owner)), 0o600);
    assert_eq!(mode(&store.root().join(SCOPE)), 0o700);
    assert_eq!(mode(store.root()), 0o700);
    assert_eq!(mode(&store.root().join("lock")), 0o600);
}

#[test]
fn load_never_creates_anything() {
    let (tmp, store) = store();
    let err = store.load::<64>(SCOPE, Role::Owner).unwrap_err();
    assert!(matches!(err, KeyError::Missing { .. }), "{err}");
    assert!(!store.root().exists(), "a failed load left a directory behind");
    // The same with the store directory there and the scope missing, and with the scope there.
    std::fs::create_dir(store.root()).unwrap();
    chmod_private(store.root());
    assert!(matches!(store.load::<64>(SCOPE, Role::Owner).unwrap_err(), KeyError::Missing { .. }));
    assert!(std::fs::read_dir(store.root()).unwrap().next().is_none());
    std::fs::create_dir(store.root().join(SCOPE)).unwrap();
    chmod_private(&store.root().join(SCOPE));
    assert!(matches!(store.load::<64>(SCOPE, Role::Owner).unwrap_err(), KeyError::Missing { .. }));
    assert!(std::fs::read_dir(store.root().join(SCOPE)).unwrap().next().is_none());
    drop(tmp);
}

/// Make a file or directory made by the test itself pass the permission check (the test writes
/// with `std::fs`, i.e. under the umask).
fn chmod_private(_path: &Path) {
    #[cfg(unix)]
    chmod(_path, if _path.is_dir() { 0o700 } else { 0o600 });
}

#[test]
fn a_role_is_loaded_at_its_own_size_only() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    assert!(matches!(store.load::<32>(SCOPE, Role::Owner), Err(KeyError::WrongSize { .. })));
    assert!(matches!(store.create::<32>(SCOPE, Role::Issuer), Err(KeyError::WrongSize { .. })));
    assert!(!store.exists(SCOPE, Role::Issuer).unwrap(), "a refused create made no file");
}

#[test]
fn scope_names_cannot_leave_the_store() {
    let (_tmp, store) = store();
    for bad in ["", "..", "../x", "a/b", "a\\b", "A", "a b", "a.b", &"a".repeat(65), "x\0y"] {
        assert!(matches!(store.path(bad, Role::Owner), Err(KeyError::BadScope)), "{bad:?}");
        assert!(matches!(store.create::<64>(bad, Role::Owner), Err(KeyError::BadScope)), "{bad:?}");
        assert!(matches!(store.load::<64>(bad, Role::Owner), Err(KeyError::BadScope)), "{bad:?}");
    }
    assert!(!store.root().exists());
    assert!(store.path(&"a".repeat(64), Role::Owner).is_ok());
    assert!(store.path(&"0123456789abcdef".repeat(4), Role::Owner).is_ok(), "a topology id in hex fits");
}

// ---- never silently a new key -----------------------------------------------------------

#[test]
fn create_never_replaces_a_good_key() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    let before = std::fs::read(key_path(&store, Role::Owner)).unwrap();
    let err = store.create::<64>(SCOPE, Role::Owner).unwrap_err();
    assert!(matches!(err, KeyError::Exists { .. }), "{err}");
    assert_eq!(std::fs::read(key_path(&store, Role::Owner)).unwrap(), before);
}

#[test]
fn create_never_replaces_a_damaged_file_or_regenerates_over_it() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    let path = key_path(&store, Role::Owner);
    for damaged in [&b""[..], &b"junk"[..], &[0u8; 77][..]] {
        std::fs::write(&path, damaged).unwrap();
        chmod_private(&path);
        let err = store.create::<64>(SCOPE, Role::Owner).unwrap_err();
        assert!(matches!(err, KeyError::Exists { .. }), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), damaged, "the damaged file was replaced");
        assert!(matches!(store.load::<64>(SCOPE, Role::Owner), Err(KeyError::Damaged { .. })));
    }
}

#[cfg(unix)]
#[test]
fn create_treats_any_entry_as_existing_a_link_even_a_dangling_one() {
    let (tmp, store) = store();
    store.create::<64>(SCOPE, Role::Issuer).unwrap();
    let path = key_path(&store, Role::Owner);
    let target = tmp.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let err = store.create::<64>(SCOPE, Role::Owner).unwrap_err();
    assert!(matches!(err, KeyError::Exists { .. }), "{err}");
    assert!(!target.exists(), "a key was written through the link");
    assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_symlink(), "the link was replaced");
}

#[test]
fn of_several_creators_exactly_one_wins_and_its_key_is_the_one_on_disk() {
    let (_tmp, store) = store();
    let store = std::sync::Arc::new(store.with_lock_wait(Duration::from_secs(10)));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let s = store.clone();
            std::thread::spawn(move || s.create::<64>(SCOPE, Role::Owner))
        })
        .collect();
    let mut won = Vec::new();
    let mut lost = 0;
    for h in handles {
        match h.join().unwrap() {
            Ok(secret) => won.push(secret),
            Err(KeyError::Exists { .. }) => lost += 1,
            Err(other) => panic!("{other}"),
        }
    }
    assert_eq!((won.len(), lost), (1, 7));
    assert_eq!(store.load::<64>(SCOPE, Role::Owner).unwrap().expose(), won[0].expose());
}

#[test]
fn a_held_lock_stops_a_creator_with_busy_and_a_released_one_lets_it_in() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    let guard = take_lock(store.root(), Duration::from_millis(100)).unwrap();
    let err = store.create::<64>(SCOPE, Role::Issuer).unwrap_err();
    assert!(matches!(err, KeyError::Busy { .. }), "{err}");
    assert!(!store.exists(SCOPE, Role::Issuer).unwrap(), "a creator that did not get the lock wrote anyway");
    drop(guard);
    store.create::<64>(SCOPE, Role::Issuer).unwrap();
}

// ---- a damaged file is an error ---------------------------------------------------------

#[test]
fn a_damaged_file_is_a_named_error_and_is_left_exactly_as_it_was() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    store.create::<64>(SCOPE, Role::Issuer).unwrap();
    let path = key_path(&store, Role::Owner);
    let good = std::fs::read(&path).unwrap();
    let issuer = std::fs::read(key_path(&store, Role::Issuer)).unwrap();

    let mut flipped = good.clone();
    flipped[20] ^= 0x01;
    let mut wrong_magic = good.clone();
    wrong_magic[0] = b'X';
    let mut trailing = good.clone();
    trailing.push(0);
    let cases: Vec<(&str, Vec<u8>, Damage)> = vec![
        ("empty", Vec::new(), Damage::Size { found: 0, expected: good.len() }),
        ("truncated", good[..good.len() - 1].to_vec(), Damage::Size { found: good.len() as u64 - 1, expected: good.len() }),
        ("trailing byte", trailing, Damage::Size { found: good.len() as u64 + 1, expected: good.len() }),
        ("wrong magic", wrong_magic, Damage::Magic),
        ("another role's file", issuer, Damage::Role),
        ("a flipped byte", flipped, Damage::Check),
    ];
    for (what, bytes, why) in cases {
        std::fs::write(&path, &bytes).unwrap();
        chmod_private(&path);
        match store.load::<64>(SCOPE, Role::Owner) {
            Err(KeyError::Damaged { why: got, path: p }) => {
                assert_eq!(got, why, "{what}");
                assert_eq!(p, path);
            }
            other => panic!("{what}: {other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{what}: the file was changed");
    }
    // The clear error says what to do and that nothing was made.
    let text = KeyError::Damaged { path: path.clone(), why: Damage::Check }.to_string();
    assert!(text.contains("damaged") && text.contains("no new key") && text.contains(&path.display().to_string()), "{text}");
}

#[test]
fn the_check_catches_a_changed_secret_byte_the_length_alone_would_not() {
    // Same length, same header: only the check can see this one.
    let (_tmp, store) = store();
    store.create::<32>(SCOPE, Role::Grant).unwrap();
    let path = key_path(&store, Role::Grant);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[HEADER_LEN + 3] ^= 0x80;
    std::fs::write(&path, &bytes).unwrap();
    chmod_private(&path);
    assert!(matches!(store.load::<32>(SCOPE, Role::Grant), Err(KeyError::Damaged { why: Damage::Check, .. })));
}

// ---- permissions, links, odd files ------------------------------------------------------

#[cfg(unix)]
#[test]
fn a_key_file_open_to_group_or_others_is_refused() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    let path = key_path(&store, Role::Owner);
    for loose in [0o644, 0o640, 0o604, 0o660, 0o602, 0o666, 0o700 | 0o010] {
        chmod(&path, loose);
        match store.load::<64>(SCOPE, Role::Owner) {
            Err(KeyError::LooseMode { mode, .. }) => assert_eq!(mode, loose),
            other => panic!("{loose:o}: {other:?}"),
        }
    }
    chmod(&path, 0o400);
    store.load::<64>(SCOPE, Role::Owner).expect("read-only for the owner is stricter, not looser");
    chmod(&path, 0o600);
    store.load::<64>(SCOPE, Role::Owner).unwrap();
}

#[cfg(unix)]
#[test]
fn a_directory_open_to_group_or_others_is_refused_for_the_store_and_for_the_scope() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    let scope_dir = store.root().join(SCOPE);
    for (dir, name) in [(scope_dir.clone(), "scope"), (store.root().to_path_buf(), "store")] {
        for loose in [0o755, 0o750, 0o705, 0o770] {
            chmod(&dir, loose);
            assert!(matches!(store.load::<64>(SCOPE, Role::Owner), Err(KeyError::LooseMode { .. })), "{name} {loose:o}");
            // And no creator writes into a directory that others can reach.
            assert!(matches!(store.create::<64>(SCOPE, Role::Issuer), Err(KeyError::LooseMode { .. })), "{name} {loose:o}");
        }
        chmod(&dir, 0o700);
    }
    assert!(!store.exists(SCOPE, Role::Issuer).unwrap());
    store.load::<64>(SCOPE, Role::Owner).unwrap();
}

#[cfg(unix)]
#[test]
fn a_symlinked_key_scope_or_store_is_refused() {
    let (tmp, store) = store();
    store.create::<64>(SCOPE, Role::Owner).unwrap();
    let path = key_path(&store, Role::Owner);
    let good = std::fs::read(&path).unwrap();

    // The key file itself.
    let real = tmp.path().join("real.key");
    std::fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    assert!(matches!(store.load::<64>(SCOPE, Role::Owner), Err(KeyError::Symlink { .. })));
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(&real, &path).unwrap();

    // The scope directory.
    let scope_dir = store.root().join(SCOPE);
    let moved = tmp.path().join("moved-scope");
    std::fs::rename(&scope_dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &scope_dir).unwrap();
    assert!(matches!(store.load::<64>(SCOPE, Role::Owner), Err(KeyError::Symlink { .. })));
    assert!(matches!(store.create::<64>(SCOPE, Role::Issuer), Err(KeyError::Symlink { .. })));
    assert!(!moved.join("issuer.key").exists(), "a key was written through the linked directory");
    std::fs::remove_file(&scope_dir).unwrap();
    std::fs::rename(&moved, &scope_dir).unwrap();

    // The store directory.
    let moved_root = tmp.path().join("moved-root");
    std::fs::rename(store.root(), &moved_root).unwrap();
    std::os::unix::fs::symlink(&moved_root, store.root()).unwrap();
    assert!(matches!(store.load::<64>(SCOPE, Role::Owner), Err(KeyError::Symlink { .. })));
    assert!(matches!(store.create::<64>(SCOPE, Role::Issuer), Err(KeyError::Symlink { .. })));
    std::fs::remove_file(store.root()).unwrap();
    std::fs::rename(&moved_root, store.root()).unwrap();

    assert_eq!(std::fs::read(&path).unwrap(), good);
    store.load::<64>(SCOPE, Role::Owner).unwrap();
}

#[cfg(unix)]
#[test]
fn a_fifo_or_a_directory_at_the_key_path_is_refused_and_never_blocks() {
    let (_tmp, store) = store();
    store.create::<64>(SCOPE, Role::Issuer).unwrap();
    let path = key_path(&store, Role::Owner);
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: `mkfifo` with a NUL-terminated path owned here.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let started = std::time::Instant::now();
    assert!(matches!(store.load::<64>(SCOPE, Role::Owner), Err(KeyError::NotRegular { .. })));
    assert!(started.elapsed() < Duration::from_secs(2), "opening a FIFO blocked");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    chmod(&path, 0o700);
    assert!(matches!(store.load::<64>(SCOPE, Role::Owner), Err(KeyError::NotRegular { .. })));
}

// ---- no secret in output, wiped in memory -----------------------------------------------

#[test]
fn a_secret_is_wiped_when_it_is_dropped() {
    let mut secret = std::mem::ManuallyDrop::new(Secret::<32>::new(Zeroizing::new([0xAB; 32])));
    let at: *const u8 = secret.expose().as_ptr();
    assert_eq!(unsafe { *at }, 0xAB);
    // SAFETY: dropped once, in place; the memory stays valid because the value lives in this
    // frame inside `ManuallyDrop`, and is only read after the drop to see what is left.
    unsafe { std::mem::ManuallyDrop::drop(&mut secret) };
    let left = unsafe { std::slice::from_raw_parts(at, 32) };
    assert!(left.iter().all(|b| *b == 0), "the secret's bytes are still in memory after the drop: {left:?}");
}

#[test]
fn the_wipe_is_part_of_the_type_so_a_plain_array_in_its_place_does_not_compile() {
    fn needs_wipe<T: ZeroizeOnDrop>() {}
    needs_wipe::<Secret<32>>();
    needs_wipe::<Secret<64>>();
    needs_wipe::<Secret<128>>();
}

#[test]
fn debug_output_and_error_texts_never_hold_secret_bytes() {
    let (tmp, store) = store();
    let bundle = store.create_node(SCOPE).unwrap();
    let owner = store.create::<64>(SCOPE, Role::Owner).unwrap();
    let mut shown = vec![format!("{bundle:?}"), format!("{owner:?}"), format!("{:?}", store.load::<32>(SCOPE, Role::Grant).err())];
    assert!(shown[0].contains("Secret<32>(..)") && shown[0].contains("Secret<64>(..)"), "{}", shown[0]);

    // A file whose content is recognisable text: every error that names it must not repeat it.
    let marker = b"TOPOLOGY-SECRET-MARKER-xyz-abcdef-ghijkl";
    let path = key_path(&store, Role::Lease);
    std::fs::write(&path, marker).unwrap();
    chmod_private(&path);
    let errors = vec![
        store.load::<64>(SCOPE, Role::Lease).unwrap_err(),
        store.create::<64>(SCOPE, Role::Lease).unwrap_err(),
        KeyError::Missing { path: path.clone() },
        KeyError::Symlink { path: path.clone() },
        KeyError::NotRegular { path: path.clone() },
        KeyError::LooseMode { path: path.clone(), mode: 0o644 },
        KeyError::NotOwner { path: path.clone() },
        KeyError::Busy { path: path.clone() },
        KeyError::Io { path: path.clone(), source: io::Error::from_raw_os_error(13) },
        KeyError::WrongSize { role: Role::Owner, wanted: 32 },
        KeyError::BadScope,
    ];
    for e in &errors {
        shown.push(e.to_string());
        shown.push(format!("{e:?}"));
    }
    let secrets: Vec<Vec<u8>> = vec![
        bundle.ed25519.expose().to_vec(),
        bundle.x25519.expose().to_vec(),
        bundle.mlkem.expose().to_vec(),
        owner.expose().to_vec(),
        marker.to_vec(),
    ];
    for text in &shown {
        for secret in &secrets {
            let needle = &secret[..16.min(secret.len())];
            assert!(!text.contains(&hex(needle)), "hex of a secret in: {text}");
            assert!(!text.contains(&format!("{needle:?}")), "the secret as a list in: {text}");
        }
        assert!(!text.contains("TOPOLOGY-SECRET"), "file content in: {text}");
    }
    drop(tmp);
}

#[test]
fn the_state_location_follows_the_agents_state_directory_rules() {
    let env = |pairs: &'static [(&'static str, &'static str)]| move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string());
    let at = |p: &str| Some(PathBuf::from(p));
    assert_eq!(default_location_from(env(&[("CT_AGENT_STATE_DIR", "/s"), ("HOME", "/h")]), false), at("/s/topology"));
    assert_eq!(default_location_from(env(&[("HOME", "/h")]), false), at("/h/.ct-agent/topology"));
    assert_eq!(default_location_from(env(&[("USERPROFILE", "u")]), true), Some(PathBuf::from("u").join(".ct-agent").join("topology")));
    assert_eq!(default_location_from(env(&[("USERPROFILE", "u"), ("HOME", "/h")]), true), at("/h/.ct-agent/topology"), "HOME wins where it is set");
    assert_eq!(default_location_from(env(&[("USERPROFILE", "/x")]), false), None, "USERPROFILE means nothing off Windows");
    assert_eq!(default_location_from(env(&[]), true), None);
    assert_eq!(default_location_from(env(&[("CT_AGENT_STATE_DIR", "  ")]), false), None, "a blank variable is not a directory");
}

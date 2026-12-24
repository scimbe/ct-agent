//! Key files of the signed-topology commands: creation, loading, locking.
//!
//! ```text
//! <state dir>/topology/            0700   (state dir: CT_AGENT_STATE_DIR, else $HOME/.ct-agent)
//!     lock                         0600   held while a key file is created
//!     <scope>/                     0700   one per topology (its id in hex), or per keeper
//!         owner.key  issuer.key  lease.key  grant.key      0600, one file per key
//!         node.key                                         0600, the whole node bundle
//! ```
//!
//! A *scope* is a name of `a-z`, `0-9` and `-` (at most 64 characters). A topology's id fits;
//! so does a keeper's own name, which matters because the owner key exists before the genesis
//! that gives the topology its id.
//!
//! **One file per key set.** The node bundle (Ed25519, X25519 and ML-KEM-768 of this machine
//! for one topology) is one file, so a crash can never leave a half of it.
//!
//! **File format.** `"CTK1"`, one role byte, the secret, then the first 8 bytes of a SHA-256
//! over everything before. The role byte keeps a file from being read as another role, and the
//! check catches a flipped byte, which the length alone would not. Nothing in the file is
//! secret-dependent but the secret itself.
//!
//! **What is refused, and never repaired.**
//! * A file or directory that is a symlink, is not what it should be, is not ours, or is
//!   readable or writable by group or others (Unix; Windows has no mode and inherits the
//!   directory's rights, see `secret_file`).
//! * A file of the wrong size or with a wrong header or check: [`KeyError::Damaged`]. The
//!   caller gets an error that names the path; the file is left alone.
//! * [`Store::create`] where *anything* exists at the path: [`KeyError::Exists`]. Whether the
//!   old entry is a good key, a damaged one or a link, a new key beside it would be a second
//!   identity, so it is the owner's decision, by hand.
//!
//! **Secrets in memory** live in [`Secret`], which wipes on drop and prints nothing. Errors
//! carry the path and a reason, never bytes.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::secret_file::{create_private_dir_all, write_private_new};

const MAGIC: [u8; 4] = *b"CTK1";
const HEADER_LEN: usize = 5;
const CHECK_LEN: usize = 8;
const CHECK_DOMAIN: &[u8] = b"ct-agent topology key file v1";
/// The longest key file there is (the node bundle), plus one byte to see that nothing follows.
const READ_BUF: usize = HEADER_LEN + 128 + CHECK_LEN + 1;
/// How long [`Store::create`] waits for another command that holds the lock.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// A secret of `N` bytes. Wiped when dropped; not `Clone`, `Display`, `Serialize` or
/// comparable, and its `Debug` shows only the size.
pub struct Secret<const N: usize>(Zeroizing<[u8; N]>);

impl<const N: usize> Secret<N> {
    /// Take ownership of `bytes`.
    pub fn new(bytes: Zeroizing<[u8; N]>) -> Self {
        Self(bytes)
    }

    /// The bytes. Whatever is done with them must not copy them into something that outlives
    /// this value without wiping it.
    pub fn expose(&self) -> &[u8; N] {
        &self.0
    }
}

// The claim is true because the only field is a `Zeroizing`; the test `a_secret_is_wiped_when_it_is_dropped`
// looks at the memory after the drop.
impl<const N: usize> ZeroizeOnDrop for Secret<N> {}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(..)")
    }
}

/// The three keys of one machine in one topology, as stored in `node.key`.
#[derive(Debug)]
pub struct NodeBundle {
    /// Ed25519 seed: signs the holder proof and the enrolment.
    pub ed25519: Secret<32>,
    /// X25519 secret: the Noise static key.
    pub x25519: Secret<32>,
    /// ML-KEM-768 seed (64 bytes): the post-quantum half of the handshake.
    pub mlkem: Secret<64>,
}

impl NodeBundle {
    /// Split the 128 bytes of a `node.key`.
    pub fn from_secret(bundle: &Secret<128>) -> Self {
        let b = bundle.expose();
        let mut ed25519 = Zeroizing::new([0u8; 32]);
        ed25519.copy_from_slice(&b[..32]);
        let mut x25519 = Zeroizing::new([0u8; 32]);
        x25519.copy_from_slice(&b[32..64]);
        let mut mlkem = Zeroizing::new([0u8; 64]);
        mlkem.copy_from_slice(&b[64..]);
        Self { ed25519: Secret::new(ed25519), x25519: Secret::new(x25519), mlkem: Secret::new(mlkem) }
    }
}

/// Which key a file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The owner's hybrid signing key (64 bytes: Ed25519 seed, ML-DSA seed).
    Owner,
    /// The issuer's hybrid signing key (64).
    Issuer,
    /// The freshness-proof signing key (64).
    Lease,
    /// The Ed25519 key that signs channel grants (32).
    Grant,
    /// A machine's [`NodeBundle`] (128).
    Node,
}

impl Role {
    /// Every role.
    pub const ALL: [Role; 5] = [Role::Owner, Role::Issuer, Role::Lease, Role::Grant, Role::Node];

    /// Length of the secret in the file.
    pub const fn secret_len(self) -> usize {
        match self {
            Role::Owner | Role::Issuer | Role::Lease => 64,
            Role::Grant => 32,
            Role::Node => 128,
        }
    }

    /// The file name inside a scope.
    pub const fn file_name(self) -> &'static str {
        match self {
            Role::Owner => "owner.key",
            Role::Issuer => "issuer.key",
            Role::Lease => "lease.key",
            Role::Grant => "grant.key",
            Role::Node => "node.key",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Role::Owner => 1,
            Role::Issuer => 2,
            Role::Lease => 3,
            Role::Grant => 4,
            Role::Node => 5,
        }
    }

    const fn file_len(self) -> usize {
        HEADER_LEN + self.secret_len() + CHECK_LEN
    }
}

/// Why a file is damaged. Describes the file, never its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// The file has `found` bytes and should have `expected`.
    Size { found: u64, expected: usize },
    /// The first bytes are not those of a topology key file.
    Magic,
    /// The file is a key of another role.
    Role,
    /// The check at its end does not match.
    Check,
}

impl fmt::Display for Damage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Damage::Size { found, expected } => write!(f, "has {found} bytes, expected {expected}"),
            Damage::Magic => write!(f, "is not a topology key file"),
            Damage::Role => write!(f, "holds a key of another role"),
            Damage::Check => write!(f, "fails its check (a byte changed)"),
        }
    }
}

/// What can go wrong with a key file. Every variant names a path and a reason; none carries
/// bytes of a key.
#[derive(Debug)]
pub enum KeyError {
    /// There is no such key (or directory).
    Missing { path: PathBuf },
    /// Something is already at the path of a key that was to be created.
    Exists { path: PathBuf },
    /// The path is a symlink; keys are never read or written through one.
    Symlink { path: PathBuf },
    /// The path is not a regular file (a key) or not a directory (its parents).
    NotRegular { path: PathBuf },
    /// Group or others can read or write it; `mode` is the permission bits.
    LooseMode { path: PathBuf, mode: u32 },
    /// It belongs to another user.
    NotOwner { path: PathBuf },
    /// The file is there but is not a good key file. It was left as it is.
    Damaged { path: PathBuf, why: Damage },
    /// The scope name is not `a-z`, `0-9`, `-` of 1 to 64 characters.
    BadScope,
    /// The caller asked for a secret of another size than the role has.
    WrongSize { role: Role, wanted: usize },
    /// Another command holds the lock and did not let go in time.
    Busy { path: PathBuf },
    /// The operating system said no.
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::Missing { path } => write!(f, "{}: there is no such key", path.display()),
            KeyError::Exists { path } => write!(
                f,
                "{}: something is already there; it was not touched. A new key would be a different identity, so remove or restore it by hand if that is what you want",
                path.display()
            ),
            KeyError::Symlink { path } => write!(f, "{}: is a symbolic link; refusing to use a key through one", path.display()),
            KeyError::NotRegular { path } => write!(f, "{}: is not the kind of file or directory a key store has", path.display()),
            KeyError::LooseMode { path, mode } => write!(
                f,
                "{}: permissions {:03o} let others in; refusing to use it. Fix with chmod (600 for a file, 700 for a directory)",
                path.display(),
                mode
            ),
            KeyError::NotOwner { path } => write!(f, "{}: belongs to another user; refusing to use it", path.display()),
            KeyError::Damaged { path, why } => write!(
                f,
                "{}: the key file is damaged: it {why}. It was left as it is and no new key was made; restore it from a backup",
                path.display()
            ),
            KeyError::BadScope => write!(f, "a key scope is 1 to 64 characters of a-z, 0-9 and '-'"),
            KeyError::WrongSize { role, wanted } => write!(f, "the {} key does not have {wanted} bytes", role.file_name()),
            KeyError::Busy { path } => write!(f, "{}: another ct-agent topology command holds the key lock", path.display()),
            KeyError::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for KeyError {}

fn io_err(path: &Path, source: io::Error) -> KeyError {
    if source.kind() == io::ErrorKind::NotFound {
        return KeyError::Missing { path: path.to_path_buf() };
    }
    #[cfg(unix)]
    if source.raw_os_error() == Some(libc::ELOOP) {
        return KeyError::Symlink { path: path.to_path_buf() };
    }
    KeyError::Io { path: path.to_path_buf(), source }
}

/// A scope name: 1 to 64 of `a-z`, `0-9`, `-`.
pub fn valid_scope(scope: &str) -> bool {
    !scope.is_empty() && scope.len() <= 64 && scope.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// ---- file format ------------------------------------------------------------------------

fn check_of(body: &[u8]) -> [u8; CHECK_LEN] {
    let mut h = Sha256::new();
    h.update(CHECK_DOMAIN);
    h.update(body);
    let digest = h.finalize();
    let mut out = [0u8; CHECK_LEN];
    out.copy_from_slice(&digest[..CHECK_LEN]);
    out
}

fn encode(role: Role, secret: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(role.file_len()));
    out.extend_from_slice(&MAGIC);
    out.push(role.tag());
    out.extend_from_slice(secret);
    let check = check_of(&out);
    out.extend_from_slice(&check);
    out
}

/// The secret inside `bytes`, which are the whole file.
fn decode<const N: usize>(role: Role, bytes: &[u8]) -> Result<Secret<N>, Damage> {
    if bytes.len() != role.file_len() {
        return Err(Damage::Size { found: bytes.len() as u64, expected: role.file_len() });
    }
    if bytes[..4] != MAGIC {
        return Err(Damage::Magic);
    }
    if bytes[4] != role.tag() {
        return Err(Damage::Role);
    }
    let (body, check) = bytes.split_at(bytes.len() - CHECK_LEN);
    if check != check_of(body) {
        return Err(Damage::Check);
    }
    let mut secret = Zeroizing::new([0u8; N]);
    secret.copy_from_slice(&body[HEADER_LEN..]);
    Ok(Secret::new(secret))
}

// ---- permission checks ------------------------------------------------------------------

#[cfg(unix)]
fn euid() -> u32 {
    // SAFETY: `geteuid` reads the process's credentials; it has no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// What a state directory of ours must look like: a real directory (not a link), ours, `0700`.
pub(crate) fn check_dir(path: &Path) -> Result<(), KeyError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| io_err(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(KeyError::Symlink { path: path.to_path_buf() });
    }
    if !meta.is_dir() {
        return Err(KeyError::NotRegular { path: path.to_path_buf() });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != euid() {
            return Err(KeyError::NotOwner { path: path.to_path_buf() });
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyError::LooseMode { path: path.to_path_buf(), mode });
        }
    }
    Ok(())
}

/// Open `path` read-only without following a link, and check the *open file*, not the name:
/// there is no gap between the check and the read for a swap to slip into.
pub(crate) fn open_key(path: &Path) -> Result<std::fs::File, KeyError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: opening a FIFO planted at the path must not hang; a regular file ignores it.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(KeyError::Symlink { path: path.to_path_buf() });
    }
    let file = opts.open(path).map_err(|e| io_err(path, e))?;
    let meta = file.metadata().map_err(|e| io_err(path, e))?;
    if !meta.is_file() {
        return Err(KeyError::NotRegular { path: path.to_path_buf() });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != euid() {
            return Err(KeyError::NotOwner { path: path.to_path_buf() });
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(KeyError::LooseMode { path: path.to_path_buf(), mode });
        }
    }
    Ok(file)
}

// ---- the lock ---------------------------------------------------------------------------

/// Held while a key file is created; released when dropped (also when the process dies).
struct Guard {
    #[allow(dead_code)]
    file: std::fs::File,
}

/// An exclusive advisory lock on `<root>/lock` (`flock` on Unix, `LockFileEx` on Windows, both
/// through `std`), waited for at most `wait`.
fn take_lock(root: &Path, wait: std::time::Duration) -> Result<Guard, KeyError> {
    let path = root.join("lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&path).map_err(|e| io_err(&path, e))?;
    let deadline = std::time::Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Guard { file }),
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Err(KeyError::Busy { path });
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(io_err(&path, e)),
        }
    }
}

/// [`Store::default_location`] with its environment made explicit.
pub fn default_location_from(env: impl Fn(&str) -> Option<String>, windows: bool) -> Option<PathBuf> {
    crate::events::state_dir_from(&env)
        .or_else(|| {
            let profile = env("USERPROFILE").filter(|p| windows && !p.trim().is_empty())?;
            Some(PathBuf::from(profile.trim()).join(".ct-agent"))
        })
        .map(|dir| dir.join("topology"))
}

// ---- the store --------------------------------------------------------------------------

/// The key store under `<state dir>/topology`.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    lock_wait: std::time::Duration,
}

impl Store {
    /// A store rooted at `root` (the `topology` directory itself). Creates nothing.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into(), lock_wait: LOCK_WAIT }
    }

    /// How long [`Self::create`] waits for the lock before it gives up with [`KeyError::Busy`].
    pub fn with_lock_wait(mut self, wait: std::time::Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    /// The store of this agent's state directory: `CT_AGENT_STATE_DIR`, else `$HOME/.ct-agent`,
    /// and on Windows, where a plain shell sets no `HOME`, `%USERPROFILE%\.ct-agent` (the rule
    /// the state of the other commands follows). Creates nothing.
    pub fn default_location() -> io::Result<Self> {
        default_location_from(|k| std::env::var(k).ok(), cfg!(windows))
            .map(Self::at)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no state directory: set CT_AGENT_STATE_DIR or HOME"))
    }

    /// The `topology` directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where the key of `role` in `scope` is (or would be).
    pub fn path(&self, scope: &str, role: Role) -> Result<PathBuf, KeyError> {
        if !valid_scope(scope) {
            return Err(KeyError::BadScope);
        }
        Ok(self.root.join(scope).join(role.file_name()))
    }

    /// Whether *anything* is at the key's path (a damaged file or a link included). A directory
    /// that is not there yet means no.
    pub fn exists(&self, scope: &str, role: Role) -> Result<bool, KeyError> {
        let path = self.path(scope, role)?;
        match std::fs::symlink_metadata(&path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_err(&path, e)),
        }
    }

    /// Load the key of `role` in `scope`. Never creates, repairs or replaces anything: a missing
    /// key is [`KeyError::Missing`], a bad file an error that names it. `N` must be the role's
    /// [`Role::secret_len`].
    pub fn load<const N: usize>(&self, scope: &str, role: Role) -> Result<Secret<N>, KeyError> {
        if role.secret_len() != N {
            return Err(KeyError::WrongSize { role, wanted: N });
        }
        let path = self.path(scope, role)?;
        // The directories first, so that a missing state directory reads as "no key", and a
        // loose or linked one as what it is.
        check_dir(&self.root).map_err(|e| self.missing_as(e, &path))?;
        check_dir(&self.root.join(scope)).map_err(|e| self.missing_as(e, &path))?;
        let mut file = open_key(&path)?;
        let expected = role.file_len();
        let found = file.metadata().map_err(|e| io_err(&path, e))?.len();
        if found != expected as u64 {
            return Err(KeyError::Damaged { path, why: Damage::Size { found, expected } });
        }
        // A fixed buffer, wiped when it goes out of scope: no Vec that could move the key
        // while it grows.
        let mut buf = Zeroizing::new([0u8; READ_BUF]);
        let mut len = 0;
        while len < buf.len() {
            let n = file.read(&mut buf[len..]).map_err(|e| io_err(&path, e))?;
            if n == 0 {
                break;
            }
            len += n;
        }
        decode::<N>(role, &buf[..len]).map_err(|why| KeyError::Damaged { path, why })
    }

    /// A node bundle, split.
    pub fn load_node(&self, scope: &str) -> Result<NodeBundle, KeyError> {
        Ok(NodeBundle::from_secret(&self.load::<128>(scope, Role::Node)?))
    }

    /// Make a new random key of `role` in `scope` and return it. Fails with
    /// [`KeyError::Exists`] where anything is already at the path, and never replaces it. The
    /// directories are made at `0700`, the file at `0600`, written in full and synced before it
    /// gets its name (`secret_file::write_private_new`). Two commands creating the same key at
    /// once: one wins, the other gets `Exists`.
    pub fn create<const N: usize>(&self, scope: &str, role: Role) -> Result<Secret<N>, KeyError> {
        if role.secret_len() != N {
            return Err(KeyError::WrongSize { role, wanted: N });
        }
        let path = self.path(scope, role)?;
        let dir = self.root.join(scope);
        create_private_dir_all(&self.root).map_err(|e| io_err(&self.root, e))?;
        check_dir(&self.root)?;
        let _lock = take_lock(&self.root, self.lock_wait)?;
        match std::fs::DirBuilder::new().mode_private().create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(&dir, e)),
        }
        check_dir(&dir)?;
        // Look first for the plain answer; `write_private_new` is the real guard (it cannot
        // replace), this only keeps from generating a key that is thrown away.
        if self.exists(scope, role)? {
            return Err(KeyError::Exists { path });
        }
        let mut secret = Zeroizing::new([0u8; N]);
        rand::rngs::OsRng.fill_bytes(&mut secret[..]);
        let file = encode(role, &secret[..]);
        match write_private_new(&path, &file) {
            Ok(()) => Ok(Secret::new(secret)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(KeyError::Exists { path }),
            Err(e) => Err(io_err(&path, e)),
        }
    }

    /// Put a key that exists elsewhere (a restored backup) in its place. Like [`Self::create`] it
    /// never replaces: where anything is at the path it fails with [`KeyError::Exists`].
    pub fn import<const N: usize>(&self, scope: &str, role: Role, secret: &[u8; N]) -> Result<(), KeyError> {
        if role.secret_len() != N {
            return Err(KeyError::WrongSize { role, wanted: N });
        }
        let path = self.path(scope, role)?;
        let dir = self.root.join(scope);
        create_private_dir_all(&self.root).map_err(|e| io_err(&self.root, e))?;
        check_dir(&self.root)?;
        let _lock = take_lock(&self.root, self.lock_wait)?;
        match std::fs::DirBuilder::new().mode_private().create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(&dir, e)),
        }
        check_dir(&dir)?;
        let file = encode(role, secret);
        match write_private_new(&path, &file) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(KeyError::Exists { path }),
            Err(e) => Err(io_err(&path, e)),
        }
    }

    /// A [`Self::create`] of a whole node bundle: three keys, one file.
    pub fn create_node(&self, scope: &str) -> Result<NodeBundle, KeyError> {
        Ok(NodeBundle::from_secret(&self.create::<128>(scope, Role::Node)?))
    }

    /// A missing directory above a key reads as a missing key.
    fn missing_as(&self, e: KeyError, key_path: &Path) -> KeyError {
        match e {
            KeyError::Missing { .. } => KeyError::Missing { path: key_path.to_path_buf() },
            other => other,
        }
    }
}

/// `DirBuilder` with the mode of a private directory where there is a mode.
trait PrivateDir {
    fn mode_private(&mut self) -> &mut Self;
}

impl PrivateDir for std::fs::DirBuilder {
    fn mode_private(&mut self) -> &mut Self {
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(self, 0o700);
        self
    }
}

#[cfg(test)]
mod tests;

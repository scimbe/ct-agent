//! The backup: one file, encrypted under a passphrase, made so that an empty machine can take
//! over, and tried by a restore before it counts.
//!
//! What it holds: the keeper state (the signed chain, the naming secret, the codes, the key of
//! the claim door, the history) and the key files (owner, issuer, lease, grant) that exist on the
//! machine. **What is lost without it, and cannot be made again:** the owner key (the topology's
//! identity: nobody can raise the epoch, rebind a place or erase it), the naming secret (the
//! opaque names of every place and connection: without it the admission lines of the chain
//! cannot be matched to anything), the machines' keys as the chain names them, and the codes that
//! were handed out. A topology without a backup is lost with the machine.
//!
//! Format: `CTBK` ‖ 1 ‖ iterations (u32 BE) ‖ salt (16) ‖ nonce (12) ‖ ChaCha20-Poly1305 of the
//! JSON, with the header as associated data. The key is PBKDF2-HMAC-SHA-256 of the passphrase.
//! **PBKDF2 is not memory-hard**: a weak passphrase can be guessed at by whoever holds the file.
//! Because of that the default secret is not a passphrase: `topology backup` generates a recovery
//! code of 128 bits from the system's generator, shows it once, and the KDF hardly matters. A
//! passphrase of the person's own is taken only on request, with a minimum strength.

use std::num::NonZeroU32;

use ct_common::ctwrap::hybrid_sig::HybridPublicKey;
use ct_common::hex::{decode, decode_32, encode};
use ct_topology::genesis::{Genesis, SignedDelegation};
use rand::rngs::OsRng;
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use serde::{Deserialize, Serialize};

use super::build::chain_state;
use super::core::{Ctx, KErr, KResult};
use super::provider::Provider;
use super::state::State;
use crate::secret_file::write_private;
use crate::topology::keys::{Role, Store};

const MAGIC: &[u8; 4] = b"CTBK";
pub const ITERATIONS: u32 = 600_000;
const MIN_ITERATIONS: u32 = if cfg!(test) { 1_000 } else { 200_000 };
pub const MIN_PASSPHRASE: usize = 20;

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn b32(bytes: &[u8], chars: usize) -> String {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, String::new());
    for b in bytes {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out.truncate(chars);
    out
}

fn unb32(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        let v = B32.iter().position(|x| *x == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 255) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // The spare bits are zero or it is not a code this program made.
    (acc == 0).then_some(out)
}

fn code_check(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    b32(&Sha256::digest([&b"ct-agent backup code v1"[..], data].concat()), 4)
}

/// A new recovery code: 128 random bits, 26 characters, and 4 check characters that make a typing
/// error noticed. Shown as groups of five.
pub fn generate_code() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let all = format!("{}{}", b32(&raw, 26), code_check(&raw));
    all.as_bytes().chunks(5).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("-")
}

/// What the person types back, turned into the string the key is derived from. A recovery code
/// is checked (case, dashes and spaces do not matter, a typing error is reported as one);
/// anything else is the person's own passphrase and is used as it is.
pub fn secret_from_input(input: &str) -> Result<String, String> {
    let flat: String = input.chars().filter(|c| !matches!(c, '-' | ' ')).collect::<String>().to_ascii_lowercase();
    if flat.len() == 30 && flat.bytes().all(|b| B32.contains(&b)) {
        let data = unb32(&flat[..26]).filter(|d| d.len() == 16).ok_or("this is not a recovery code of this program: check what was typed")?;
        if code_check(&data) != flat[26..] {
            return Err("a typing error: the check characters of the recovery code do not match what was typed".into());
        }
        return Ok(flat[..26].to_string());
    }
    Ok(input.to_string())
}

/// How the backup is locked.
pub enum Secret {
    /// The code `generate_code` made, as shown.
    Generated(String),
    /// The person's own passphrase, asked for explicitly.
    Own(String),
}

fn strong_enough(p: &str) -> Result<(), String> {
    let distinct = p.chars().collect::<std::collections::BTreeSet<_>>().len();
    if p.chars().count() < MIN_PASSPHRASE || distinct < 10 {
        return Err(format!("an own passphrase needs at least {MIN_PASSPHRASE} characters, ten of them different (a recovery code made by the program is the better choice)"));
    }
    if secret_from_input(p).map(|s| s != p).unwrap_or(true) {
        return Err("this passphrase looks like a recovery code: pick another".into());
    }
    Ok(())
}
const HEADER: usize = 4 + 1 + 4 + 16 + 12;

/// What the person is told when a backup is made or asked for.
pub const LOST_WITHOUT_BACKUP: &str = "Without this backup a lost machine takes with it: the owner key (nobody can raise the epoch, move a place or erase the topology again), the naming secret (the chain's opaque names can no longer be matched to places), the keys of the machines as the chain names them and every code handed out. The topology cannot be recovered. Keep the file and the passphrase apart, away from this machine.";

#[derive(Serialize, Deserialize)]
struct Plain {
    format: u32,
    state: State,
    /// `(role file name, hex of the secret)`.
    keys: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    pub epoch: u64,
    pub number: u64,
    pub head: String,
    pub machines: usize,
    pub has_owner: bool,
    /// The file is on the same disk as the keys: a lost disk takes both.
    pub same_disk: bool,
}

fn derive(pass: &str, salt: &[u8], iters: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(iters.max(1)).unwrap_or(NonZeroU32::MIN), salt, pass.as_bytes(), &mut key);
    key
}

fn aead(pass: &str, salt: &[u8], iters: u32) -> Result<LessSafeKey, String> {
    UnboundKey::new(&CHACHA20_POLY1305, &derive(pass, salt, iters)).map(LessSafeKey::new).map_err(|_| "no key".to_string())
}

fn seal_bytes(plain: &[u8], pass: &str, iters: u32) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let mut out = Vec::with_capacity(HEADER + plain.len() + 16);
    out.extend_from_slice(MAGIC);
    out.push(1);
    out.extend_from_slice(&iters.to_be_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let key = aead(pass, &salt, iters)?;
    let mut buf = plain.to_vec();
    let aad = out.clone();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf).map_err(|_| "sealing failed".to_string())?;
    out.extend_from_slice(&buf);
    Ok(out)
}

fn open_bytes(file: &[u8], pass: &str) -> Result<Vec<u8>, String> {
    if file.len() < HEADER + 16 || &file[..4] != MAGIC || file[4] != 1 {
        return Err("not a backup of this version".into());
    }
    let iters = u32::from_be_bytes([file[5], file[6], file[7], file[8]]);
    if !(MIN_ITERATIONS..=10_000_000).contains(&iters) {
        return Err("the work factor in the header is outside what is accepted".into());
    }
    let (salt, nonce) = (&file[9..25], &file[25..37]);
    let key = aead(pass, salt, iters)?;
    let mut buf = file[HEADER..].to_vec();
    let mut n12 = [0u8; 12];
    n12.copy_from_slice(nonce);
    let plain = key.open_in_place(Nonce::assume_unique_for_key(n12), Aad::from(&file[..HEADER]), &mut buf).map_err(|_| "wrong passphrase, or the file is damaged".to_string())?;
    Ok(plain.to_vec())
}

fn gather(keys: &Store, scope: &str, s: &State) -> KResult<Plain> {
    let mut v = Vec::new();
    for (role, name) in [(Role::Owner, "owner"), (Role::Issuer, "issuer"), (Role::Lease, "lease"), (Role::Grant, "grant")] {
        if keys.exists(scope, role)? {
            let hex = match role.secret_len() {
                64 => encode(keys.load::<64>(scope, role)?.expose()),
                _ => encode(keys.load::<32>(scope, role)?.expose()),
            };
            v.push((name.to_string(), hex));
        }
    }
    Ok(Plain { format: 1, state: s.clone(), keys: v })
}

/// Decrypt and *check*: the chain is replayed from its genesis, the keys must be the ones the
/// delegations and the genesis name. Used for the trial restore and by `restore`.
pub fn check(file: &[u8], input: &str, now: u64) -> Result<Summary, String> {
    let pass = secret_from_input(input)?;
    let plain: Plain = serde_json::from_slice(&open_bytes(file, &pass)?).map_err(|e| format!("the content is not a backup: {e}"))?;
    summarize(&plain, now)
}

fn key_hex(p: &Plain, name: &str) -> Option<Vec<u8>> {
    p.keys.iter().find(|(n, _)| n == name).and_then(|(_, h)| decode(h))
}

fn summarize(p: &Plain, now: u64) -> Result<Summary, String> {
    let s = &p.state;
    if s.format != super::state::FORMAT {
        return Err("the state is of another format".into());
    }
    let st = chain_state(s, now).map_err(|e| format!("the chain in the backup does not replay: {e}"))?;
    if st.number() != s.number || hex_head(&st) != s.head && s.number > 0 {
        return Err("the chain in the backup does not end at the number the state names".into());
    }
    let genesis = Genesis::decode(&decode(&s.genesis).ok_or("genesis")?).map_err(|e| e.to_string())?;
    for (name, del) in [("issuer", &s.issuer_delegation), ("lease", &s.lease_delegation)] {
        let hex = key_hex(p, name).ok_or_else(|| format!("the {name} key is not in the backup"))?;
        let secret: [u8; 64] = hex.try_into().map_err(|_| "key length".to_string())?;
        let key = ct_common::ctwrap::hybrid_sig::HybridSigningKey::from_secret_bytes(&secret);
        let d = SignedDelegation::decode(&decode(del).ok_or("delegation")?).map_err(|e| e.to_string())?;
        if d.body.key.fingerprint() != key.public().fingerprint() {
            return Err(format!("the {name} key in the backup is not the one its delegation names"));
        }
    }
    if key_hex(p, "grant").is_none() {
        return Err("the grant key is not in the backup".into());
    }
    let has_owner = match key_hex(p, "owner") {
        Some(h) => {
            let secret: [u8; 64] = h.try_into().map_err(|_| "key length".to_string())?;
            let key = ct_common::ctwrap::hybrid_sig::HybridSigningKey::from_secret_bytes(&secret);
            let g: &HybridPublicKey = &genesis.owner;
            if g.fingerprint() != key.public().fingerprint() {
                return Err("the owner key in the backup is not the one the genesis names".into());
            }
            true
        }
        None => false,
    };
    if decode_32(&s.naming_secret).is_none() {
        return Err("the naming secret is missing".into());
    }
    Ok(Summary { epoch: s.epoch, number: s.number, head: s.head.clone(), machines: s.slots.len(), has_owner, same_disk: false })
}

fn hex_head(st: &ct_topology::revision::ChainState) -> String {
    encode(st.head())
}

/// Make the file, then try it: read it back, decrypt, replay, compare. Only a file that passes
/// is recorded as the backup.
pub async fn make<P: Provider>(ctx: &Ctx<'_, P>, path: &std::path::Path, secret: &Secret) -> KResult<Summary> {
    let pass_owned = match secret {
        Secret::Generated(code) => secret_from_input(code).map_err(KErr::Msg)?,
        Secret::Own(p) => {
            strong_enough(p).map_err(KErr::Msg)?;
            p.clone()
        }
    };
    let pass = pass_owned.as_str();
    let dir = ctx.dir();
    let _l = ctx_lock(ctx)?;
    let mut s = State::load(&dir)?;
    // The generation the saved state will have: the file records exactly that one.
    let mut copy = s.clone();
    copy.generation += 1;
    copy.backup_generation = Some(copy.generation);
    copy.backup_verified = true;
    let plain = gather(ctx.keys, &ctx.scope, &copy)?;
    let json = serde_json::to_vec(&plain).map_err(|e| KErr::Msg(e.to_string()))?;
    let file = seal_bytes(&json, pass, ITERATIONS).map_err(KErr::Msg)?;
    write_private(path, &file).map_err(|e| KErr::Msg(format!("{}: {e}", path.display())))?;
    // Trial restore from what is on disk.
    let back = std::fs::read(path).map_err(|e| KErr::Msg(e.to_string()))?;
    let mut sum = check(&back, pass, ctx.now).map_err(|e| KErr::Msg(format!("the trial restore failed, the file does not count: {e}")))?;
    if sum.number != s.number || sum.head != s.head {
        return Err(KErr::Msg("the trial restore found another chain than the state: the file does not count".into()));
    }
    s.backup_verified = true;
    s.backup_generation = Some(s.generation + 1);
    s.save(&dir)?;
    sum.same_disk = same_disk(path, &dir);
    Ok(sum)
}

fn ctx_lock<P: Provider>(ctx: &Ctx<'_, P>) -> KResult<super::state::Lock> {
    Ok(super::state::take_lock(&ctx.dir(), std::time::Duration::from_secs(5))?)
}

/// Put a backup in place on an empty scope. The state is marked as restored: it signs nothing
/// until `finish_recovery` has raised the epoch with the owner key.
pub fn restore(keys: &Store, scope: &str, file: &[u8], input: &str, now: u64) -> KResult<Summary> {
    let pass = secret_from_input(input).map_err(KErr::Msg)?;
    let plain: Plain = serde_json::from_slice(&open_bytes(file, &pass).map_err(KErr::Msg)?).map_err(|e| KErr::Msg(format!("the content is not a backup: {e}")))?;
    let sum = summarize(&plain, now).map_err(KErr::Msg)?;
    let dir = keys.root().join(scope);
    if State::exists(&dir) {
        return Err(KErr::Msg("this scope has a keeper state already: restore only on an empty one".into()));
    }
    for (name, hex) in &plain.keys {
        let bytes = decode(hex).ok_or_else(|| KErr::Msg("key".into()))?;
        match name.as_str() {
            "owner" | "issuer" | "lease" => {
                let a: [u8; 64] = bytes.try_into().map_err(|_| KErr::Msg("key length".into()))?;
                keys.import::<64>(scope, role_of(name), &a)?;
            }
            "grant" => {
                let a: [u8; 32] = bytes.try_into().map_err(|_| KErr::Msg("key length".into()))?;
                keys.import::<32>(scope, Role::Grant, &a)?;
            }
            _ => return Err(KErr::Msg("unknown key in the backup".into())),
        }
    }
    let mut s = plain.state;
    s.recovered = true;
    s.backup_verified = true;
    s.save(&dir)?;
    Ok(sum)
}

fn role_of(n: &str) -> Role {
    match n {
        "owner" => Role::Owner,
        "issuer" => Role::Issuer,
        _ => Role::Lease,
    }
}

#[cfg(test)]
pub(super) fn open_for_test(file: &[u8], pass: &str) -> Vec<u8> {
    open_bytes(file, pass).unwrap()
}

#[cfg(test)]
pub(super) fn seal_for_test(plain: &[u8], pass: &str) -> Vec<u8> {
    seal_bytes(plain, pass, 1_000).unwrap()
}

/// Do the two paths live on one disk? A backup next to the keys is no backup against a lost disk.
pub fn same_disk(a: &std::path::Path, b: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dev = |p: &std::path::Path| p.ancestors().find_map(|x| std::fs::metadata(x).ok()).map(|m| m.dev());
        matches!((dev(a), dev(b)), (Some(x), Some(y)) if x == y)
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

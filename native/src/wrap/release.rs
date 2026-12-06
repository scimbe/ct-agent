//! The release manifest of ct-agent under a hybrid signature (Ed25519 and ML-DSA-65).
//!
//! A release manifest lists the artifacts of one version with their SHA-256 and size. It is
//! signed with the same hybrid scheme as grants and invitations, under a domain of its own,
//! so a verifier that trusts a release key accepts an artifact only if both signatures hold:
//! a break of either algorithm alone forges nothing.
//!
//! The manifest is text, one fact per line, in one canonical form (artifacts sorted by name):
//!
//! ```text
//! ct-agent-release v1
//! version 0.9.0
//! issued 1790000000
//! artifact <sha256 hex> <size> <name>
//! ```
//!
//! The signature covers exactly these bytes and travels beside them (`<manifest>.sig`: hex of
//! the hybrid signature). This module signs and verifies. `ct-agent update` requires such a
//! manifest (published as `release-manifest.hybrid`) once a hybrid release key is pinned in
//! `native/release-keys/hybrid.pub` -- see `self_update.rs`.

use ct_common::ctwrap::hybrid_sig::{HybridPublicKey, HybridSignature, HybridSigningKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

pub use super::state::unhex;
use crate::codec::{hex_decode, hex_encode};

/// The key types of a release signature, under the names the updater uses: it reaches the
/// hybrid signature through this module only.
pub type PublicKey = HybridPublicKey;
/// See [`PublicKey`].
pub type SigningKey = HybridSigningKey;

/// The pre-release line of the candidates that carry this module (`v0.9.0-ctwrap.rc.1`): what
/// the update channel `ct-wrap` follows besides the releases.
pub const CANDIDATE_LINE: &str = "ctwrap";

/// A release public key from the hex of its encoding.
pub fn decode_public_key(hex: &str) -> Result<PublicKey, String> {
    unhex(hex.trim())
        .and_then(|b| HybridPublicKey::decode(&b).ok())
        .ok_or_else(|| "not a hybrid release public key (hex of Ed25519 and ML-DSA-65)".to_string())
}

/// Signature domain of a release manifest.
pub const RELEASE_DOMAIN: &[u8] = b"ct-agent-release-manifest-v1";
const HEADER: &str = "ct-agent-release v1";
const MAX_ARTIFACTS: usize = 256;

/// One artifact of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// File name (no path).
    pub name: String,
    /// SHA-256 of the file.
    pub sha256: [u8; 32],
    /// Size in bytes.
    pub size: u64,
}

/// A release manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    /// Version, e.g. `0.9.0`.
    pub version: String,
    /// When it was signed (unix seconds).
    pub issued_at: u64,
    /// The artifacts.
    pub artifacts: Vec<Artifact>,
}

fn plain(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b)) && !s.starts_with('.')
}

impl ReleaseManifest {
    /// A manifest for `version` with the given files' names and contents.
    pub fn build(version: &str, issued_at: u64, files: &[(String, Vec<u8>)]) -> Result<Self, String> {
        let artifacts = files
            .iter()
            .map(|(name, bytes)| Artifact { name: name.clone(), sha256: Sha256::digest(bytes).into(), size: bytes.len() as u64 })
            .collect();
        let manifest = Self { version: version.to_string(), issued_at, artifacts };
        manifest.encode().map(|_| manifest)
    }

    /// The canonical text.
    pub fn encode(&self) -> Result<String, String> {
        if !plain(&self.version, 64) {
            return Err(format!("version {:?}: letters, digits, '.', '-', '_', '+' only", self.version));
        }
        if self.artifacts.is_empty() || self.artifacts.len() > MAX_ARTIFACTS {
            return Err(format!("a release has between 1 and {MAX_ARTIFACTS} artifacts"));
        }
        let mut artifacts: Vec<&Artifact> = self.artifacts.iter().collect();
        artifacts.sort_by(|a, b| a.name.cmp(&b.name));
        let mut out = format!("{HEADER}\nversion {}\nissued {}\n", self.version, self.issued_at);
        for (i, a) in artifacts.iter().enumerate() {
            if !plain(&a.name, 128) {
                return Err(format!("artifact name {:?}: a plain file name is required", a.name));
            }
            if i > 0 && artifacts[i - 1].name == a.name {
                return Err(format!("artifact {} listed twice", a.name));
            }
            out.push_str(&format!("artifact {} {} {}\n", hex_encode(&a.sha256), a.size, a.name));
        }
        Ok(out)
    }

    /// Parse the canonical text. Anything that would not encode to the same bytes is refused,
    /// so what was verified is what was parsed.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || "release manifest: malformed".to_string();
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(bad());
        }
        let version = lines.next().and_then(|l| l.strip_prefix("version ")).ok_or_else(bad)?.to_string();
        let issued_at = lines.next().and_then(|l| l.strip_prefix("issued ")).and_then(|v| v.parse().ok()).ok_or_else(bad)?;
        let mut artifacts = Vec::new();
        for line in lines {
            let mut parts = line.strip_prefix("artifact ").ok_or_else(bad)?.splitn(3, ' ');
            let sha256 = parts.next().and_then(hex_decode::<32>).ok_or_else(bad)?;
            let size = parts.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
            let name = parts.next().ok_or_else(bad)?.to_string();
            artifacts.push(Artifact { name, sha256, size });
        }
        let manifest = Self { version, issued_at, artifacts };
        if manifest.encode()? != text {
            return Err("release manifest: not in canonical form".to_string());
        }
        Ok(manifest)
    }

    /// Check `bytes` against the entry named `name`.
    pub fn check(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let entry = self.artifacts.iter().find(|a| a.name == name).ok_or_else(|| format!("{name}: not in the release manifest"))?;
        if entry.size != bytes.len() as u64 || entry.sha256 != <[u8; 32]>::from(Sha256::digest(bytes)) {
            return Err(format!("{name}: does not match the release manifest"));
        }
        Ok(())
    }
}

/// Sign a manifest's canonical text. Returns the content of the `.sig` file.
pub fn sign(manifest: &ReleaseManifest, key: &HybridSigningKey) -> Result<(String, String), String> {
    let text = manifest.encode()?;
    let signature = key.sign(RELEASE_DOMAIN, text.as_bytes(), &mut OsRng).map_err(|e| e.to_string())?;
    Ok((text, format!("{}\n", hex_encode(&signature.encode()))))
}

/// Verify `text` under `signature_hex` against the trusted release keys. Both halves of the
/// hybrid signature must hold under one of them.
pub fn verify(text: &str, signature_hex: &str, trusted: &[HybridPublicKey]) -> Result<ReleaseManifest, String> {
    let signature = unhex(signature_hex.trim())
        .and_then(|b| HybridSignature::decode(&b).ok())
        .ok_or_else(|| "release signature: malformed".to_string())?;
    if !trusted.iter().any(|key| key.verify(RELEASE_DOMAIN, text.as_bytes(), &signature).is_ok()) {
        return Err("release signature: not by a trusted release key".to_string());
    }
    ReleaseManifest::parse(text)
}

/// `ct-agent release-manifest keygen|sign|verify`. Returns the process exit code.
pub fn command(args: &[String]) -> i32 {
    const USAGE: &str = "\
ct-agent release-manifest keygen <secret-key-file>
ct-agent release-manifest sign --key <secret-key-file> --version V --out <manifest> <artifact>...
ct-agent release-manifest sign --key-env <VARIABLE> --version V --out <manifest> <artifact>...
ct-agent release-manifest verify --pubkey <hex> <manifest> [<artifact>...]
ct-agent release-manifest verify --pinned <manifest> [<artifact>...]
ct-agent release-manifest pinned

--key-env reads the secret key as hex from an environment variable, so it never is a file.
--pinned verifies against the release keys this build pins (the ones `ct-agent update`
trusts); `pinned` lists their fingerprints, one per line.

Signs and verifies a release manifest with Ed25519 and ML-DSA-65 (both must hold).
The signature is written to and read from <manifest>.sig.";
    let run = || -> Result<(), String> {
        let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();
        let files = |skip: &[&str]| -> Vec<String> {
            let mut out = Vec::new();
            let mut it = args.iter().skip(1);
            while let Some(a) = it.next() {
                if skip.contains(&a.as_str()) {
                    it.next();
                } else {
                    out.push(a.clone());
                }
            }
            out
        };
        match args.first().map(String::as_str) {
            Some("keygen") => {
                let path = args.get(1).ok_or(USAGE)?;
                if std::path::Path::new(path).exists() {
                    return Err(format!("{path} exists; a release key is never overwritten"));
                }
                let key = HybridSigningKey::generate(&mut OsRng);
                crate::secret_file::write_private(std::path::Path::new(path), &key.to_secret_bytes()[..]).map_err(|e| format!("{path}: {e}"))?;
                println!("{}", hex_encode(&key.public().encode()));
                Ok(())
            }
            Some("sign") => {
                let version = value("--version").ok_or(USAGE)?;
                let out = value("--out").ok_or(USAGE)?;
                let (source, secret) = match (value("--key"), value("--key-env")) {
                    (Some(path), None) => {
                        let bytes = zeroize::Zeroizing::new(std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?);
                        (path, bytes)
                    }
                    (None, Some(name)) => {
                        let hex = zeroize::Zeroizing::new(std::env::var(&name).map_err(|_| format!("{name}: not set"))?);
                        let bytes = zeroize::Zeroizing::new(unhex(hex.trim()).ok_or_else(|| format!("{name}: not hex"))?);
                        (name, bytes)
                    }
                    _ => return Err(USAGE.to_string()),
                };
                let secret: &[u8; 64] = secret.as_slice().try_into().map_err(|_| format!("{source}: not a release key"))?;
                let key = HybridSigningKey::from_secret_bytes(secret);
                let mut artifacts = Vec::new();
                for path in files(&["--key", "--key-env", "--version", "--out"]) {
                    let name = std::path::Path::new(&path).file_name().and_then(|n| n.to_str()).ok_or_else(|| format!("{path}: no file name"))?.to_string();
                    artifacts.push((name, std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?));
                }
                let manifest = ReleaseManifest::build(&version, crate::codec::now_unix(), &artifacts)?;
                let (text, signature) = sign(&manifest, &key)?;
                crate::secret_file::write_durable(std::path::Path::new(&out), text.as_bytes()).map_err(|e| format!("{out}: {e}"))?;
                crate::secret_file::write_durable(std::path::Path::new(&format!("{out}.sig")), signature.as_bytes()).map_err(|e| format!("{out}.sig: {e}"))?;
                println!("signed {out} ({} artifacts) with key {}", manifest.artifacts.len(), hex_encode(&key.public().fingerprint()[..8]));
                Ok(())
            }
            Some("verify") => {
                let pinned = args.iter().any(|a| a == "--pinned");
                let keys = match value("--pubkey") {
                    Some(_) if pinned => return Err(USAGE.to_string()),
                    Some(pubkey) => vec![unhex(pubkey.trim()).and_then(|b| HybridPublicKey::decode(&b).ok()).ok_or("--pubkey: not a hybrid public key (hex)")?],
                    None if pinned => {
                        let keys = crate::self_update::pinned_hybrid_keys()?;
                        if keys.is_empty() {
                            return Err("this build pins no hybrid release key".to_string());
                        }
                        keys
                    }
                    None => return Err(USAGE.to_string()),
                };
                let rest: Vec<String> = files(&["--pubkey"]).into_iter().filter(|a| a != "--pinned").collect();
                let (manifest_path, artifacts) = rest.split_first().ok_or(USAGE)?;
                let text = std::fs::read_to_string(manifest_path).map_err(|e| format!("{manifest_path}: {e}"))?;
                let signature = std::fs::read_to_string(format!("{manifest_path}.sig")).map_err(|e| format!("{manifest_path}.sig: {e}"))?;
                let manifest = verify(&text, &signature, &keys)?;
                for path in artifacts {
                    let name = std::path::Path::new(path).file_name().and_then(|n| n.to_str()).ok_or_else(|| format!("{path}: no file name"))?;
                    manifest.check(name, &std::fs::read(path).map_err(|e| format!("{path}: {e}"))?)?;
                }
                println!("ok: version {}, {} artifacts in the manifest, {} checked", manifest.version, manifest.artifacts.len(), artifacts.len());
                Ok(())
            }
            Some("pinned") => {
                for key in crate::self_update::pinned_hybrid_keys()? {
                    println!("{}", hex_encode(&key.fingerprint()));
                }
                Ok(())
            }
            _ => Err(USAGE.to_string()),
        }
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ct-agent release-manifest: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> ReleaseManifest {
        ReleaseManifest::build("0.9.0", 1_790_000_000, &[("ct-agent-linux-x86_64".into(), b"binary one".to_vec()), ("ct-agent-darwin-arm64".into(), b"binary two".to_vec())])
            .unwrap()
    }

    #[test]
    fn the_text_is_canonical_and_round_trips() {
        let m = manifest();
        let text = m.encode().unwrap();
        assert!(text.starts_with("ct-agent-release v1\nversion 0.9.0\nissued 1790000000\nartifact "));
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[3].ends_with(" 10 ct-agent-darwin-arm64") && lines[4].ends_with(" 10 ct-agent-linux-x86_64"), "sorted by name");
        let parsed = ReleaseManifest::parse(&text).unwrap();
        assert_eq!(parsed.encode().unwrap(), text);
        // The same facts in another order or with a stray byte are not the canonical text.
        let swapped = format!("{}\n{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], lines[4], lines[3]);
        assert!(ReleaseManifest::parse(&swapped).is_err());
        assert!(ReleaseManifest::parse(&format!("{text}\n")).is_err());
        assert!(ReleaseManifest::parse(&text.replace("issued 1790000000", "issued 01790000000")).is_err());
        assert!(ReleaseManifest::build("0.9.0", 1, &[("../evil".into(), vec![])]).is_err());
        assert!(ReleaseManifest::build("0.9.0", 1, &[("a".into(), vec![]), ("a".into(), vec![1])]).is_err());
        assert!(ReleaseManifest::build("0.9.0", 1, &[]).is_err());
    }

    #[test]
    fn a_release_verifies_only_with_both_signatures_of_a_trusted_key() {
        let key = HybridSigningKey::generate(&mut OsRng);
        let (text, sig) = sign(&manifest(), &key).unwrap();
        let trusted = [key.public().clone()];
        let m = verify(&text, &sig, &trusted).unwrap();
        m.check("ct-agent-linux-x86_64", b"binary one").unwrap();
        assert!(m.check("ct-agent-linux-x86_64", b"binary 0ne").is_err());
        assert!(m.check("ct-agent-linux-x86_64", b"binary one!").is_err());
        assert!(m.check("ct-agent-windows", b"binary one").is_err());
        // Another key, a changed manifest, a truncated signature.
        let other = [HybridSigningKey::generate(&mut OsRng).public().clone()];
        assert!(verify(&text, &sig, &other).is_err());
        assert!(verify(&text.replace("0.9.0", "0.9.1"), &sig, &trusted).is_err());
        assert!(verify(&text, &sig[..sig.len() - 9], &trusted).is_err());
        // Each half alone is not enough: flip one bit in the Ed25519 half, then in the
        // ML-DSA half, of an otherwise valid signature.
        let raw = unhex(sig.trim()).unwrap();
        for index in [5usize, 200] {
            let mut broken = raw.clone();
            broken[index] ^= 1;
            assert!(verify(&text, &hex_encode(&broken), &trusted).is_err(), "byte {index}");
        }
        // A grant-domain signature over the same bytes is not a release signature.
        let cross = key.sign(b"ct-wrap-revocations-v1", text.as_bytes(), &mut OsRng).unwrap();
        assert!(verify(&text, &hex_encode(&cross.encode()), &trusted).is_err());
    }

    #[test]
    fn the_command_signs_and_verifies_files() {
        let tmp = tempfile::tempdir().unwrap();
        let p = |n: &str| tmp.path().join(n).to_string_lossy().into_owned();
        std::fs::write(p("ct-agent"), b"the binary").unwrap();
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(command(&args(&["keygen", &p("release.key")])), 0);
        assert_eq!(command(&args(&["keygen", &p("release.key")])), 1, "never overwritten");
        let secret: [u8; 64] = std::fs::read(p("release.key")).unwrap().try_into().unwrap();
        let public = hex_encode(&HybridSigningKey::from_secret_bytes(&secret).public().encode());
        assert_eq!(command(&args(&["sign", "--key", &p("release.key"), "--version", "0.9.0", "--out", &p("manifest"), &p("ct-agent")])), 0);
        assert_eq!(command(&args(&["verify", "--pubkey", &public, &p("manifest"), &p("ct-agent")])), 0);
        std::fs::write(p("ct-agent"), b"another binary").unwrap();
        assert_eq!(command(&args(&["verify", "--pubkey", &public, &p("manifest"), &p("ct-agent")])), 1);
        assert_eq!(command(&args(&["verify", "--pubkey", &public, &p("manifest")])), 0);
        assert_eq!(command(&args(&["nonsense"])), 1);
        // The key from a variable (hex) signs the same way; a wrong value signs nothing.
        std::env::set_var("CT_TEST_RELEASE_KEY_HEX", hex_encode(&secret));
        assert_eq!(command(&args(&["sign", "--key-env", "CT_TEST_RELEASE_KEY_HEX", "--version", "0.9.0-ctwrap.rc.1", "--out", &p("manifest2"), &p("ct-agent")])), 0);
        assert_eq!(command(&args(&["verify", "--pubkey", &public, &p("manifest2"), &p("ct-agent")])), 0);
        std::env::set_var("CT_TEST_RELEASE_KEY_HEX", "abcd");
        assert_eq!(command(&args(&["sign", "--key-env", "CT_TEST_RELEASE_KEY_HEX", "--version", "0.9.0", "--out", &p("manifest3"), &p("ct-agent")])), 1);
        assert!(!std::path::Path::new(&p("manifest3")).exists());
        assert_eq!(command(&args(&["sign", "--key-env", "CT_TEST_RELEASE_KEY_UNSET", "--version", "0.9.0", "--out", &p("manifest3"), &p("ct-agent")])), 1);
        // A manifest of another key does not verify against the pinned keys of this build.
        assert_eq!(command(&args(&["verify", "--pinned", &p("manifest")])), 1);
    }
}

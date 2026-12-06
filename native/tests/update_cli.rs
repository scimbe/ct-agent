//! `ct-agent update` as the operator runs it: the built binary, started as a process, against
//! a release server on loopback. The installation under test is a copy of the binary in a
//! temporary directory, so the swap and the rollback happen to a real executable.
//!
//! The release keys are test keys handed to the process the way a private release stream
//! hands over its own (CT_AGENT_RELEASE_PUBKEY, CT_AGENT_RELEASE_HYBRID_PUBKEY).
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use base64::Engine;
use ct_agent::wrap::release::{sign, ReleaseManifest};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

const TAG: &str = "v9.9.9";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn asset_name() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    format!("ct-agent-{os}-{}", std::env::consts::ARCH)
}

fn ed_key() -> SigningKey {
    SigningKey::from_bytes(&[3u8; 32])
}

fn hybrid_key(seed: u8) -> HybridSigningKey {
    HybridSigningKey::from_secret_bytes(&[seed; 64])
}

/// Every file of a release of `version` whose asset for this platform is `asset`: the asset,
/// its checksum, the Ed25519 manifest with its signature, and the hybrid manifest with its
/// signature under `hybrid` over a manifest that lists `listed`.
fn release(version: &str, asset: &[u8], listed: &[u8], hybrid: &HybridSigningKey) -> HashMap<String, Vec<u8>> {
    let name = asset_name();
    let tag = format!("v{version}");
    let digest = hex(&Sha256::digest(asset));
    let json = format!(r#"{{"assets":{{"{name}":"{digest}"}},"created_at":1790000000,"schema":1,"tag":"{tag}"}}"#).into_bytes();
    let json_sig = format!("{}\n", base64::engine::general_purpose::STANDARD.encode(ed_key().sign(&json).to_bytes()));
    let manifest = ReleaseManifest::build(version, 1_790_000_000, &[(name.clone(), listed.to_vec())]).unwrap();
    let (text, sig) = sign(&manifest, hybrid).unwrap();
    let mut files = HashMap::new();
    files.insert(format!("{tag}/{name}"), asset.to_vec());
    files.insert(format!("{tag}/{name}.sha256"), format!("{digest}  {name}\n").into_bytes());
    files.insert(format!("{tag}/release-manifest.json"), json);
    files.insert(format!("{tag}/release-manifest.sig"), json_sig.into_bytes());
    files.insert(format!("{tag}/release-manifest.hybrid"), text.into_bytes());
    files.insert(format!("{tag}/release-manifest.hybrid.sig"), sig.into_bytes());
    files
}

/// Serve `files` by path. A path in `cut` is announced with its whole length and the
/// connection is closed after that many bytes of it.
fn serve(files: HashMap<String, Vec<u8>>, cut: Option<(String, usize)>) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let files = Arc::new(files);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let files = files.clone();
            let cut = cut.clone();
            std::thread::spawn(move || {
                let mut request = Vec::new();
                let mut buf = [0u8; 2048];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&request).to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                let path = path.split('?').next().unwrap_or(path).trim_start_matches('/').to_string();
                match files.get(&path) {
                    None => {
                        let _ = conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    Some(content) => {
                        let _ = conn.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", content.len()).as_bytes());
                        let upto = match &cut {
                            Some((name, n)) if *name == path => *n,
                            _ => content.len(),
                        };
                        let _ = conn.write_all(&content[..upto]);
                    }
                }
                let _ = conn.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    format!("http://{addr}")
}

/// An installation: the built binary under a second name in a directory of its own (a hard
/// link where the filesystem allows it -- an update renames over the name and never writes
/// into the file, so the build output is not touched).
struct Installation {
    dir: tempfile::TempDir,
    exe: PathBuf,
    original: String,
}

fn digest_of(path: &Path) -> String {
    let mut hasher = Sha256::new();
    std::io::copy(&mut std::fs::File::open(path).unwrap(), &mut hasher).unwrap();
    hex(&hasher.finalize())
}

fn installation() -> Installation {
    static ORIGINAL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let built = Path::new(env!("CARGO_BIN_EXE_ct-agent"));
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("bin").join("ct-agent");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    if std::fs::hard_link(built, &exe).is_err() {
        std::fs::copy(built, &exe).unwrap();
    }
    let original = ORIGINAL.get_or_init(|| digest_of(built)).clone();
    Installation { dir, exe, original }
}

impl Installation {
    fn run(&self, exe: &Path, server: &str, hybrid_pub: &HybridSigningKey, args: &[&str]) -> Output {
        Command::new(exe)
            .args(args)
            .env_clear()
            .env("HOME", self.dir.path())
            .env("CT_AGENT_STATE_DIR", self.dir.path().join("state"))
            .env("CT_AGENT_RELEASE_ROOT", server)
            .env("CT_AGENT_RELEASES_API", format!("{server}/api"))
            .env("CT_AGENT_RELEASE_PUBKEY", hex(ed_key().verifying_key().as_bytes()))
            .env("CT_AGENT_RELEASE_HYBRID_PUBKEY", hex(&hybrid_pub.public().encode()))
            .output()
            .unwrap()
    }

    fn update(&self, server: &str, args: &[&str]) -> Output {
        let mut all = vec!["update"];
        all.extend_from_slice(args);
        self.run(&self.exe, server, &hybrid_key(5), &all)
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.exe.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// The refused update left the installation exactly as it was.
    fn assert_refused(&self, out: &Output, why: &str) {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "exit code; stderr: {stderr}");
        assert!(stderr.contains(why), "expected {why:?} in: {stderr}");
        assert_eq!(digest_of(&self.exe), self.original, "the installed binary must not change");
        assert_eq!(self.files(), vec!["ct-agent".to_string()], "nothing may be left beside the binary");
    }
}

/// The asset of the "new release". On Linux it is the binary under test without its symbols
/// (`strip`): another file, small enough for the download cap, that is still a ct-agent and
/// can therefore run the rollback itself. Elsewhere, and without `strip`, a script.
fn new_asset() -> (Vec<u8>, bool) {
    if cfg!(target_os = "linux") {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("stripped");
        let stripped = Command::new("strip").arg("-o").arg(&out).arg(env!("CARGO_BIN_EXE_ct-agent")).status();
        if matches!(stripped, Ok(s) if s.success()) {
            return (std::fs::read(&out).unwrap(), true);
        }
    }
    (b"#!/bin/sh\necho 'ct-agent 9.9.9'\n".to_vec(), false)
}

/// A small asset for the cases in which nothing is installed anyway.
fn some_asset() -> Vec<u8> {
    (0..300_000u32).map(|i| (i % 251) as u8).collect()
}

#[test]
fn a_wrong_signature_installs_nothing() {
    let inst = installation();
    let asset = some_asset();
    // Signed by a hybrid key the installation does not trust.
    let server = serve(release("9.9.9", &asset, &asset, &hybrid_key(6)), None);
    inst.assert_refused(&inst.update(&server, &["--version", "9.9.9"]), "not by a trusted release key");
    // The Ed25519 release manifest signed by another key, everything else in order.
    let mut files = release("9.9.9", &asset, &asset, &hybrid_key(5));
    let json = files[&format!("{TAG}/release-manifest.json")].clone();
    let forged = SigningKey::from_bytes(&[4u8; 32]).sign(&json).to_bytes();
    files.insert(format!("{TAG}/release-manifest.sig"), base64::engine::general_purpose::STANDARD.encode(forged).into_bytes());
    let server = serve(files, None);
    inst.assert_refused(&inst.update(&server, &["--version", "9.9.9"]), "does not verify against any of the 1 pinned release key(s)");
    // No hybrid manifest at all.
    let mut files = release("9.9.9", &asset, &asset, &hybrid_key(5));
    files.remove(&format!("{TAG}/release-manifest.hybrid"));
    let server = serve(files, None);
    inst.assert_refused(&inst.update(&server, &["--version", "9.9.9"]), "publishes no release-manifest.hybrid");
}

#[test]
fn a_wrong_digest_installs_nothing() {
    let inst = installation();
    let asset = some_asset();
    // The hybrid manifest was signed over another binary.
    let server = serve(release("9.9.9", &asset, b"what was signed", &hybrid_key(5)), None);
    inst.assert_refused(&inst.update(&server, &["--version", "9.9.9"]), "disagrees with the signed release-manifest.hybrid");
    // All statements agree; the bytes served differ in one bit.
    let mut files = release("9.9.9", &asset, &asset, &hybrid_key(5));
    let mut served = asset.clone();
    served[100] ^= 1;
    files.insert(format!("{TAG}/{}", asset_name()), served);
    let server = serve(files, None);
    inst.assert_refused(&inst.update(&server, &["--version", "9.9.9"]), "SHA-256 mismatch");
}

#[test]
fn an_interrupted_download_installs_nothing() {
    let inst = installation();
    let asset = some_asset();
    let cut = (format!("{TAG}/{}", asset_name()), asset.len() / 2);
    let server = serve(release("9.9.9", &asset, &asset, &hybrid_key(5)), Some(cut));
    inst.assert_refused(&inst.update(&server, &["--version", "9.9.9"]), "reading body");
}

#[test]
fn an_update_installs_the_named_release_and_a_rollback_returns_to_the_previous_binary() {
    let inst = installation();
    let (asset, runs) = new_asset();
    let server = serve(release("9.9.9", &asset, &asset, &hybrid_key(5)), None);
    let own_version = env!("CARGO_PKG_VERSION");

    // --check changes nothing.
    let out = inst.update(&server, &["--version", "9.9.9", "--check"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("would install v9.9.9"), "{out:?}");
    assert_eq!(inst.files(), vec!["ct-agent".to_string()]);

    let out = inst.update(&server, &["--version", "9.9.9"]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("Ed25519 and ML-DSA-65"), "the log line names the check that happened: {stderr}");
    assert!(std::fs::read(&inst.exe).unwrap() == asset, "the release is installed");
    let previous = inst.exe.with_file_name("ct-agent.previous");
    assert_eq!(digest_of(&previous), inst.original, "the replaced binary is kept");
    assert_eq!(inst.files(), vec!["ct-agent", "ct-agent.previous", "ct-agent.previous.version"]);
    assert_eq!(std::fs::read_to_string(inst.exe.with_file_name("ct-agent.previous.version")).unwrap().trim(), own_version);

    // The way back, by the installed (new) binary itself.
    if runs {
        let out = inst.update(&server, &["--rollback"]);
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert!(stderr.contains(&format!("-> {own_version}")), "{stderr}");
        assert_eq!(digest_of(&inst.exe), inst.original, "the previous binary is back");
        assert!(std::fs::read(&previous).unwrap() == asset, "the rolled-back release is kept in turn");
        assert_eq!(inst.files(), vec!["ct-agent", "ct-agent.previous", "ct-agent.previous.version"]);
        let version = Command::new(&inst.exe).arg("--version").output().unwrap();
        assert!(String::from_utf8_lossy(&version.stdout).contains(own_version));
    }
}

#[test]
fn a_rollback_exchanges_the_binary_with_the_kept_one_and_refuses_without_one() {
    let inst = installation();
    let server = serve(HashMap::new(), None);
    // Nothing kept: nothing happens.
    inst.assert_refused(&inst.update(&server, &["--rollback"]), "nothing to roll back to");

    let previous = inst.exe.with_file_name("ct-agent.previous");
    let old = b"#!/bin/sh\necho 'ct-agent 0.8.1'\n";
    std::fs::write(&previous, old).unwrap();
    std::fs::write(inst.exe.with_file_name("ct-agent.previous.version"), "0.8.1\n").unwrap();
    let out = inst.update(&server, &["--rollback"]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("-> 0.8.1"), "{stderr}");
    assert_eq!(std::fs::read(&inst.exe).unwrap(), old);
    assert_eq!(digest_of(&previous), inst.original, "the binary that was rolled back is kept");
    let version = Command::new(&inst.exe).arg("--version").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&version.stdout).trim(), "ct-agent 0.8.1", "what was put back runs");
    assert_eq!(inst.files(), vec!["ct-agent", "ct-agent.previous", "ct-agent.previous.version"]);
}

#[test]
fn a_bare_update_follows_the_latest_release_only_and_a_channel_is_asked_for_by_name() {
    let inst = installation();
    let asset = some_asset();
    let mut files = release("9.9.9-ctwrap.rc.1", &asset, &asset, &hybrid_key(5));
    files.insert("api/latest".to_string(), br#"{"tag_name":"v0.0.1","prerelease":false}"#.to_vec());
    files.insert(
        "api".to_string(),
        br#"[{"tag_name":"v9.9.9-ctwrap.rc.1","draft":false,"prerelease":true},{"tag_name":"v0.0.1","draft":false,"prerelease":false}]"#.to_vec(),
    );
    let server = serve(files, None);

    // A candidate exists, the latest release is older than this build: a bare `update` (and
    // the stable channel) installs nothing.
    for args in [&[][..], &["--channel", "stable"]] {
        let out = inst.update(&server, args);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert_eq!(digest_of(&inst.exe), inst.original);
        assert_eq!(inst.files(), vec!["ct-agent".to_string()]);
    }
    let out = inst.update(&server, &["--channel", "ct-wrap", "--check"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("would install v9.9.9-ctwrap.rc.1"), "{out:?}");
    let out = inst.update(&server, &["--channel", "ct-wrap"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(std::fs::read(&inst.exe).unwrap() == asset);
}

#[test]
fn a_usage_error_exits_64_and_changes_nothing() {
    let inst = installation();
    let server = serve(HashMap::new(), None);
    for args in [&["--version"][..], &["--version", "latest"], &["--channel", "nightly"], &["--rollback", "--version", "1.2.3"], &["--force"]] {
        let out = inst.update(&server, args);
        assert_eq!(out.status.code(), Some(64), "{args:?}: {out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("USAGE:"));
    }
    let out = inst.run(&inst.exe, &server, &hybrid_key(5), &["self-update", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("ct-agent update --rollback"));
    assert_eq!(inst.files(), vec!["ct-agent".to_string()]);
}

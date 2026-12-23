//! The agent side of the edge's agent-key proof (scimbe/ct-agent#524).
//!
//! Without it, anybody who knows a tunnel's routing token can register for it and the newest
//! registration gets the traffic. With it, the agent holds an ed25519 key and a
//! [`SignedAgentBinding`] (an issuer's signature over "this key, for this token") and registers
//! with role `'V'`: the edge sends a nonce, the agent answers with the binding and a signature
//! over `(nonce, token, channel binding)`. The channel binding is the TLS exporter value of the
//! QUIC connection, so the answer cannot be relayed by an edge the agent is talking to
//! (`ct_common::agent_binding`, challenge v2).
//!
//! What this module decides:
//!
//! * **Where the key lives**: `CT_AGENT_KEY_FILE` (32 raw bytes, the format of `identity.key`),
//!   default `<CT_AGENT_STATE_DIR>/agent-key.key`; the binding in `CT_AGENT_KEY_BINDING_FILE`,
//!   default `<CT_AGENT_STATE_DIR>/agent-key.binding`. Both are re-read on every registration,
//!   so a renewed binding takes effect at the next reconnect without a restart. With nothing
//!   configured and no such file in the state directory the agent registers exactly as before
//!   (role `'A'`), and says nothing.
//! * **When `'V'` is used**: only with a key and a binding that pass the local checks (key
//!   matches binding, binding names this token, not expired). Anything else is logged once per
//!   distinct problem and the agent registers as before.
//! * **Old edges and refusals**: an edge that does not know `'V'` drops the connection after the
//!   role byte; an edge that does but refuses the proof answers `NO` after the nonce. Neither
//!   leaves a connection that can still register, so the [`ProofGate`] remembers the failure for
//!   [`PROOF_RETRY_AFTER`], fails this attempt with a typed error (never a revocation signal),
//!   and the reconnect loop's next attempt registers with `'A'`. After the interval the proof is
//!   tried again, which is how an edge upgrade or a renewed binding is picked up.
//!
//! * **The TLS-TCP fallback** has its own proof-bearing registration, role `'P'`: `'P' | role |
//!   token`, the same nonce / binding / signature exchange over the TLS exporter value of that
//!   connection, then the role's own message (`'K'`, `'L'`, `'B'`, `'A'`) as before. An edge that
//!   predates it drops the connection after the first byte, the gate remembers that for
//!   [`PROOF_RETRY_AFTER`] and the agent registers on a fresh connection as it always did. The
//!   framed role `'F'` has no proof variant (it registers as before).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use std::time::{Duration, Instant};

use ct_common::agent_binding::{SignedAgentBinding, CHANNEL_BINDING_LABEL, CHANNEL_BINDING_LEN};
use ct_common::RoutingToken;
use quinn::Connection;
use sha2::{Digest, Sha256};

use crate::identity::AgentIdentity;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Env var: the agent key file (32 raw bytes).
pub const KEY_FILE_ENV: &str = "CT_AGENT_KEY_FILE";
/// Env var: the signed binding file (`SignedAgentBinding::encode()` bytes).
pub const BINDING_FILE_ENV: &str = "CT_AGENT_KEY_BINDING_FILE";
/// Default key file name inside `CT_AGENT_STATE_DIR`.
pub const KEY_FILE_NAME: &str = "agent-key.key";
/// Default binding file name inside `CT_AGENT_STATE_DIR`.
pub const BINDING_FILE_NAME: &str = "agent-key.binding";

/// How long after a failed proof attempt the agent registers without the proof before it tries
/// the proof again.
pub const PROOF_RETRY_AFTER: Duration = Duration::from_secs(300);

/// How long the edge may take to send its nonce. An edge without `'V'` drops the connection a
/// few seconds after the role byte (its failed-admission grace is 3 s); this bounds an edge
/// that does neither.
const NONCE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long to wait for that close after the stream was dropped (the edge's grace is 3 s).
const OLD_EDGE_CLOSE_WAIT: Duration = Duration::from_secs(6);

/// After this many registration attempts in a row that got no nonce, the proof is treated as
/// unsupported: an edge that closes with another reason than [`OLD_EDGE_CLOSE_REASON`] must not
/// keep the agent from ever registering.
const UNANSWERED_BEFORE_GIVING_UP: u32 = 3;

/// The close reason an edge without role `'V'` gives: its role dispatch fails, it waits a short
/// grace for the peer to read a reply, then closes with this reason.
const OLD_EDGE_CLOSE_REASON: &[u8] = b"admission failed";

/// Where the key and the binding are read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentKeyFiles {
    pub key: PathBuf,
    pub binding: PathBuf,
    /// Set through `CT_AGENT_KEY_FILE`/`CT_AGENT_KEY_BINDING_FILE`: a missing file is a problem
    /// to report. Derived from the state directory: a missing key file means "not in use".
    pub explicit: bool,
}

impl AgentKeyFiles {
    /// Resolve from the environment (`get` is the lookup). `Ok(None)` when neither variable is
    /// set and there is no configured state directory.
    pub fn from_env_with(get: &impl Fn(&str) -> Option<String>) -> Result<Option<AgentKeyFiles>, String> {
        let var = |name: &str| get(name).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let (key_var, binding_var) = (var(KEY_FILE_ENV), var(BINDING_FILE_ENV));
        let state_dir = crate::events::configured_state_dir_from(get).map(PathBuf::from);
        let explicit = key_var.is_some() || binding_var.is_some();
        let pick = |given: Option<String>, name: &str, what: &str| -> Result<Option<PathBuf>, String> {
            match (given, &state_dir) {
                (Some(p), _) => Ok(Some(PathBuf::from(p))),
                (None, Some(dir)) => Ok(Some(dir.join(name))),
                (None, None) if explicit => Err(format!(
                    "{what} has no default without CT_AGENT_STATE_DIR: set {KEY_FILE_ENV} and {BINDING_FILE_ENV} together"
                )),
                (None, None) => Ok(None),
            }
        };
        let key = pick(key_var, KEY_FILE_NAME, KEY_FILE_ENV)?;
        let binding = pick(binding_var, BINDING_FILE_NAME, BINDING_FILE_ENV)?;
        Ok(key.zip(binding).map(|(key, binding)| AgentKeyFiles { key, binding, explicit }))
    }
}

/// Why the key and binding on disk cannot be used for a proof. Each one is logged, once per
/// distinct problem, and the agent registers without the proof meanwhile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyProblem {
    /// The key file is not there: nothing to log when it was only the default location.
    NoKeyFile,
    Unreadable(String),
    /// The binding file is missing, malformed or not decodable.
    BadBinding(String),
    /// The binding names another public key than the key file holds.
    KeyMismatch,
    /// The binding was issued for another routing token.
    OtherToken,
    /// `expires_at` is in the past: the issuer has to issue a new one.
    Expired { expires_at: u64 },
}

impl std::fmt::Display for KeyProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyProblem::NoKeyFile => f.write_str("no agent key file"),
            KeyProblem::Unreadable(e) => write!(f, "agent key unusable: {e}"),
            KeyProblem::BadBinding(e) => write!(f, "agent key binding unusable: {e}"),
            KeyProblem::KeyMismatch => f.write_str("the binding was issued for a different key than the key file holds"),
            KeyProblem::OtherToken => f.write_str("the binding was issued for a different routing token"),
            KeyProblem::Expired { expires_at } => {
                write!(f, "the binding expired at unix time {expires_at}; the issuer has to issue a new one")
            }
        }
    }
}

/// A key and binding that passed the local checks.
pub struct LoadedKey {
    identity: AgentIdentity,
    signed: SignedAgentBinding,
    encoded: Vec<u8>,
}

impl LoadedKey {
    /// Read and check the files against `token` at `now`.
    pub fn load(files: &AgentKeyFiles, token: &RoutingToken, now: u64) -> Result<LoadedKey, KeyProblem> {
        // Defaults in the state directory: no key, or a key the binding for which has not
        // arrived yet (enrolment creates the key first), is "not in use", not a problem.
        if !files.explicit && !(files.key.exists() && files.binding.exists()) {
            return Err(KeyProblem::NoKeyFile);
        }
        let identity = AgentIdentity::load_secret_from(&files.key).map_err(|e| KeyProblem::Unreadable(format!("{}: {e}", files.key.display())))?;
        let encoded = std::fs::read(&files.binding).map_err(|e| KeyProblem::BadBinding(format!("{}: {e}", files.binding.display())))?;
        let signed = SignedAgentBinding::decode(&encoded).map_err(|e| KeyProblem::BadBinding(format!("{}: {e}", files.binding.display())))?;
        if signed.binding.agent_pubkey != identity.public_key_bytes() {
            return Err(KeyProblem::KeyMismatch);
        }
        let token_hash: [u8; 32] = Sha256::digest(token.0).into();
        if signed.binding.token_hash != token_hash {
            return Err(KeyProblem::OtherToken);
        }
        if now >= signed.binding.expires_at {
            return Err(KeyProblem::Expired { expires_at: signed.binding.expires_at });
        }
        Ok(LoadedKey { identity, signed, encoded })
    }

    /// The public key, hex, for logs and for the issuer.
    pub fn fingerprint(&self) -> String {
        short_hex(&self.signed.binding.key_fingerprint())
    }

    pub fn expires_at(&self) -> u64 {
        self.signed.binding.expires_at
    }

    /// `(issued_at, expires_at)`.
    pub fn lifetime(&self) -> (u64, u64) {
        (self.signed.binding.issued_at, self.signed.binding.expires_at)
    }

    /// `true` once less than a fifth of the binding's lifetime is left: time to renew.
    pub fn renewal_due(&self, now: u64) -> bool {
        let b = &self.signed.binding;
        let lifetime = b.expires_at.saturating_sub(b.issued_at);
        b.expires_at.saturating_sub(now) < lifetime / 5
    }
}

fn short_hex(bytes: &[u8]) -> String {
    bytes.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The edge does not know role `'V'` (it dropped the connection after the role byte).
#[derive(Debug)]
pub struct EdgeLacksKeyProof;

impl std::fmt::Display for EdgeLacksKeyProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("edge does not support the agent-key proof")
    }
}

impl std::error::Error for EdgeLacksKeyProof {}

/// The edge sent no nonce and the connection did not close the way an edge without `'V'` closes
/// it: most likely a network failure, so not yet a reason to leave the proof.
#[derive(Debug)]
pub struct ProofUnanswered(pub String);

impl std::fmt::Display for ProofUnanswered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "agent-key proof: the edge sent no nonce ({})", self.0)
    }
}

impl std::error::Error for ProofUnanswered {}

/// The edge understood role `'V'` and refused the proof (an issuer it does not trust, an
/// expired binding, a policy). NOT a revocation: the revocation tracker must not see it.
#[derive(Debug)]
pub struct KeyProofRefused;

impl std::fmt::Display for KeyProofRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("edge refused the agent-key proof")
    }
}

impl std::error::Error for KeyProofRefused {}

/// Register this agent's tunnel with the proof: `'V' | token(32)`, read the nonce, answer with
/// `u16 BE len | binding | signature`, read `OK`/`NO`.
pub async fn register_tunnel_proof(conn: &Connection, token: &RoutingToken, key: &LoadedKey) -> Result<(), BoxError> {
    let (mut send, mut recv) = conn.open_bi().await?;
    let mut msg = vec![b'V'];
    msg.extend_from_slice(&token.0);
    send.write_all(&msg).await?;
    let mut nonce = [0u8; 32];
    match tokio::time::timeout(NONCE_TIMEOUT, recv.read_exact(&mut nonce)).await {
        Ok(Ok(())) => {}
        // The edge answered before it sent a nonce (its `NO`): it knows 'V' and says no.
        Ok(Err(quinn::ReadExactError::FinishedEarly(n))) if n > 0 => return Err(Box::new(KeyProofRefused)),
        Ok(Err(e)) => {
            // An edge without 'V' ends the stream at once, with nothing sent, and closes the
            // connection with a fixed reason after a short grace, so the reason is what tells
            // it from a network failure.
            let closed = tokio::time::timeout(OLD_EDGE_CLOSE_WAIT, conn.closed()).await;
            return Err(match closed {
                Ok(quinn::ConnectionError::ApplicationClosed(c)) if c.reason.as_ref() == OLD_EDGE_CLOSE_REASON => Box::new(EdgeLacksKeyProof),
                _ => Box::new(ProofUnanswered(e.to_string())),
            });
        }
        Err(_) => return Err(Box::new(ProofUnanswered(format!("no nonce within {NONCE_TIMEOUT:?}")))),
    }
    let mut channel = [0u8; CHANNEL_BINDING_LEN];
    conn.export_keying_material(&mut channel, CHANNEL_BINDING_LABEL, b"")
        .map_err(|_| -> BoxError { "agent-key proof: the TLS session cannot export keying material".into() })?;
    let signature = key
        .identity
        .sign(&ct_common::agent_binding::registration_challenge_bytes_v2(&nonce, &token.0, &channel))
        .to_bytes();
    let mut answer = Vec::with_capacity(2 + key.encoded.len() + 64);
    answer.extend_from_slice(&(key.encoded.len() as u16).to_be_bytes());
    answer.extend_from_slice(&key.encoded);
    answer.extend_from_slice(&signature);
    send.write_all(&answer).await?;
    send.finish()?;
    let ack = tokio::time::timeout(crate::transport::REGISTER_ACK_TIMEOUT, recv.read_to_end(8))
        .await
        .map_err(|_| -> BoxError { "agent-key proof: the edge's answer timed out".into() })??;
    if ack == b"OK" {
        Ok(())
    } else if ack.starts_with(b"NO") {
        Err(Box::new(KeyProofRefused))
    } else {
        Err("agent-key proof: unexpected answer from the edge".into())
    }
}

/// Register over a TLS-TCP fallback stream WITH the agent-key proof (role `'P'`):
/// `'P' | role | token(32)`, the edge's nonce, `u16 BE len | binding | signature` made over
/// `channel` (the TLS exporter value of THIS connection), then the role's own remaining message
/// (`host_len(u16 BE) | host` for `'B'`/`'L'`), then the edge's `OK`/`NO`. After `OK` the stream is
/// exactly where a plain `role` registration leaves it. `role` is one of `'A'`/`'K'`/`'B'`/`'L'`.
///
/// Errors are typed so the caller's gate learns from them: [`EdgeLacksKeyProof`] (the edge closed
/// the connection after the first byte: it does not know `'P'`), [`KeyProofRefused`] (it said `NO`),
/// [`ProofUnanswered`] (no nonce in time, or an error that is not a clean close).
pub async fn register_tunnel_stream_proven<S>(
    stream: &mut S,
    token: &RoutingToken,
    role: u8,
    host: Option<&str>,
    key: &LoadedKey,
    channel: &[u8; CHANNEL_BINDING_LEN],
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    debug_assert!(matches!(role, b'A' | b'K' | b'B' | b'L'));
    let mut msg = vec![b'P', role];
    msg.extend_from_slice(&token.0);
    stream.write_all(&msg).await?;
    stream.flush().await?;
    let mut nonce = [0u8; 32];
    let mut got = 0usize;
    let read = tokio::time::timeout(NONCE_TIMEOUT, async {
        while got < nonce.len() {
            match stream.read(&mut nonce[got..]).await {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    })
    .await;
    match read {
        Err(_) => return Err(Box::new(ProofUnanswered(format!("no nonce within {NONCE_TIMEOUT:?}")))),
        Ok(Err(e)) => return Err(Box::new(ProofUnanswered(e.to_string()))),
        Ok(Ok(())) if got == nonce.len() => {}
        // Something short of a nonce, then the end: the edge's `NO`.
        Ok(Ok(())) if got > 0 => return Err(Box::new(KeyProofRefused)),
        // Nothing at all and the end: an edge that does not know 'P' drops the connection.
        Ok(Ok(())) => return Err(Box::new(EdgeLacksKeyProof)),
    }
    let signature = key
        .identity
        .sign(&ct_common::agent_binding::registration_challenge_bytes_v2(&nonce, &token.0, channel))
        .to_bytes();
    let mut answer = Vec::with_capacity(2 + key.encoded.len() + 64 + host.map_or(0, |h| 2 + h.len()));
    answer.extend_from_slice(&(key.encoded.len() as u16).to_be_bytes());
    answer.extend_from_slice(&key.encoded);
    answer.extend_from_slice(&signature);
    if let Some(h) = host {
        answer.extend_from_slice(&(h.len() as u16).to_be_bytes());
        answer.extend_from_slice(h.as_bytes());
    }
    stream.write_all(&answer).await?;
    stream.flush().await?;
    let mut ack = [0u8; 2];
    tokio::time::timeout(crate::transport::REGISTER_ACK_TIMEOUT, stream.read_exact(&mut ack))
        .await
        .map_err(|_| -> BoxError { "agent-key proof over TCP: the edge's answer timed out".into() })??;
    match &ack {
        b"OK" => Ok(()),
        b"NO" => Err(Box::new(KeyProofRefused)),
        _ => Err("agent-key proof over TCP: unexpected answer from the edge".into()),
    }
}

/// The TLS exporter value of a TLS-TCP fallback connection: what [`register_tunnel_stream_proven`]
/// signs over and what the edge exports on its side of the same session.
pub fn tcp_channel_binding<IO>(tls: &tokio_rustls::client::TlsStream<IO>) -> Result<[u8; CHANNEL_BINDING_LEN], BoxError> {
    let mut out = [0u8; CHANNEL_BINDING_LEN];
    tls.get_ref()
        .1
        .export_keying_material(&mut out[..], CHANNEL_BINDING_LABEL, None)
        .map_err(|_| -> BoxError { "agent-key proof: the TLS session cannot export keying material".into() })?;
    Ok(out)
}

/// How a registration was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisteredAs {
    /// Role `'V'`, the edge verified the key.
    Proven,
    /// Role `'A'`, as every agent before this one.
    Plain,
}

/// Decides, per registration attempt, between `'V'` and `'A'`; holds the cooldown after a
/// failed proof and what has been logged already.
pub struct ProofGate {
    files: Option<AgentKeyFiles>,
    state: Mutex<GateState>,
    /// Set when an edge understood the proof and refused it: the binding may be stale (an owner's
    /// reset), so the enrolment worker should look for a new one soon.
    proof_refused: std::sync::atomic::AtomicBool,
    /// Wakes the enrolment worker when a proof is refused, however long it was going to sleep.
    refused_wake: tokio::sync::Notify,
}

#[derive(Default)]
struct GateState {
    /// No `'V'` before this instant.
    skip_proof_until: Option<Instant>,
    /// The last problem logged, so an unchanged one is not logged on every reconnect.
    last_problem: Option<KeyProblem>,
    renewal_logged: bool,
    /// Attempts in a row that got no nonce (see [`UNANSWERED_BEFORE_GIVING_UP`]).
    unanswered: u32,
    /// No `'P'` (the proof over the TCP fallback) before this instant.
    skip_tcp_proof_until: Option<Instant>,
    /// Attempts in a row of `'P'` that got no nonce.
    tcp_unanswered: u32,
}

impl ProofGate {
    pub fn new(files: Option<AgentKeyFiles>) -> ProofGate {
        ProofGate { files, state: Mutex::new(GateState::default()), proof_refused: std::sync::atomic::AtomicBool::new(false), refused_wake: tokio::sync::Notify::new() }
    }

    /// Register over `conn`: with the proof when there is a usable key and the last proof did
    /// not fail within [`PROOF_RETRY_AFTER`], otherwise as `'A'`. A failed proof returns
    /// [`EdgeLacksKeyProof`] or [`KeyProofRefused`] (the connection cannot register any more);
    /// the next call registers plain.
    pub async fn register(&self, conn: &Connection, token: &RoutingToken) -> Result<RegisteredAs, BoxError> {
        let Some(key) = self.usable_key(token) else {
            crate::transport::register_tunnel(conn, token).await?;
            return Ok(RegisteredAs::Plain);
        };
        match register_tunnel_proof(conn, token, &key).await {
            Ok(()) => {
                self.note_unanswered(false);
                eprintln!("ct-agent: registered with the agent-key proof (key {}, binding valid until unix time {})", key.fingerprint(), key.expires_at());
                Ok(RegisteredAs::Proven)
            }
            Err(e) => {
                let why = if e.downcast_ref::<EdgeLacksKeyProof>().is_some() {
                    self.note_unanswered(false);
                    "the edge does not support it yet"
                } else if e.downcast_ref::<KeyProofRefused>().is_some() {
                    self.note_unanswered(false);
                    self.note_proof_refused();
                    "the edge refused it (does it trust the issuer of this binding?)"
                } else if e.downcast_ref::<ProofUnanswered>().is_some() {
                    if !self.note_unanswered(true) {
                        return Err(e);
                    }
                    "the edge never answered it"
                } else {
                    return Err(e);
                };
                self.skip_proof_for(PROOF_RETRY_AFTER);
                eprintln!(
                    "ct-agent: agent-key proof not used: {why}; registering without it (role 'A') and trying the proof again in {} s",
                    PROOF_RETRY_AFTER.as_secs()
                );
                Err(e)
            }
        }
    }

    /// An edge understood the proof and refused it: the binding may be stale (an owner's reset
    /// made it older than the tunnel's floor). Stays set until a new binding is installed, and
    /// wakes the enrolment worker.
    pub fn note_proof_refused(&self) {
        self.proof_refused.store(true, std::sync::atomic::Ordering::Relaxed);
        self.refused_wake.notify_one();
    }

    /// Whether a refused proof is still waiting for a new binding.
    pub fn proof_refused_pending(&self) -> bool {
        self.proof_refused.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Completes when a proof is refused (or one was, since the last time this was awaited).
    pub async fn proof_refused_wake(&self) {
        self.refused_wake.notified().await;
    }

    /// A new binding was written: the next registration may use the proof again at once instead
    /// of waiting out the cooldown a refusal started.
    pub fn note_binding_installed(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.skip_proof_until = None;
            s.skip_tcp_proof_until = None;
            s.unanswered = 0;
        }
        self.proof_refused.store(false, std::sync::atomic::Ordering::Relaxed);
    }

    /// Count (or reset) attempts that got no nonce; `true` once there are too many.
    fn note_unanswered(&self, one_more: bool) -> bool {
        let Ok(mut s) = self.state.lock() else { return false };
        if one_more {
            s.unanswered += 1;
            s.unanswered >= UNANSWERED_BEFORE_GIVING_UP
        } else {
            s.unanswered = 0;
            false
        }
    }

    /// The key to prove with over the TCP fallback right now (role `'P'`), or `None`: the
    /// registration is made as before. Same key, same checks as [`usable_key`](Self::usable_key),
    /// with a cooldown of its own after an edge that does not know `'P'`.
    pub fn tcp_key(&self, token: &RoutingToken) -> Option<LoadedKey> {
        if let Ok(s) = self.state.lock() {
            if s.skip_tcp_proof_until.is_some_and(|t| Instant::now() < t) {
                return None;
            }
        }
        self.usable_key(token)
    }

    /// A role `'P'` registration worked.
    pub fn note_tcp_proof_ok(&self, key: &LoadedKey) {
        if let Ok(mut s) = self.state.lock() {
            s.tcp_unanswered = 0;
        }
        eprintln!("ct-agent: registered over the TCP fallback with the agent-key proof (key {})", key.fingerprint());
    }

    /// A role `'P'` registration failed with `e`. The connection is gone either way; the caller
    /// dials again and registers as before. Remembers what the edge told us.
    pub fn note_tcp_proof_failed(&self, e: &BoxError) {
        let why = if e.downcast_ref::<EdgeLacksKeyProof>().is_some() {
            "the edge does not support it over the TCP fallback yet"
        } else if e.downcast_ref::<KeyProofRefused>().is_some() {
            self.note_proof_refused();
            "the edge refused it (does it trust the issuer of this binding?)"
        } else if e.downcast_ref::<ProofUnanswered>().is_some() {
            let many = match self.state.lock() {
                Ok(mut s) => {
                    s.tcp_unanswered += 1;
                    s.tcp_unanswered >= UNANSWERED_BEFORE_GIVING_UP
                }
                Err(_) => false,
            };
            if !many {
                return;
            }
            "the edge never answered it"
        } else {
            return;
        };
        if let Ok(mut s) = self.state.lock() {
            s.skip_tcp_proof_until = Some(Instant::now() + PROOF_RETRY_AFTER);
            s.tcp_unanswered = 0;
        }
        eprintln!(
            "ct-agent: agent-key proof over the TCP fallback not used: {why}; registering without it and trying it again in {} s",
            PROOF_RETRY_AFTER.as_secs()
        );
    }

    fn skip_proof_for(&self, d: Duration) {
        if let Ok(mut s) = self.state.lock() {
            s.skip_proof_until = Some(Instant::now() + d);
        }
    }

    /// The key to prove with right now, or `None` (plain registration). Logs a problem the
    /// first time it appears, and again when it changes.
    fn usable_key(&self, token: &RoutingToken) -> Option<LoadedKey> {
        let files = self.files.as_ref()?;
        if let Ok(s) = self.state.lock() {
            if s.skip_proof_until.is_some_and(|t| Instant::now() < t) {
                return None;
            }
        }
        let now = unix_now();
        let loaded = LoadedKey::load(files, token, now);
        let mut s = self.state.lock().ok()?;
        match loaded {
            Ok(key) => {
                s.last_problem = None;
                if key.renewal_due(now) && !s.renewal_logged {
                    s.renewal_logged = true;
                    eprintln!(
                        "ct-agent: WARNING: the agent-key binding expires at unix time {}; have it renewed (the same key, a later expiry) before then, or this agent can no longer prove its key",
                        key.expires_at()
                    );
                } else if !key.renewal_due(now) {
                    s.renewal_logged = false;
                }
                Some(key)
            }
            Err(KeyProblem::NoKeyFile) => None,
            Err(problem) => {
                if s.last_problem.as_ref() != Some(&problem) {
                    eprintln!("ct-agent: agent-key proof disabled: {problem}; registering without it (role 'A')");
                    s.last_problem = Some(problem);
                }
                None
            }
        }
    }
}

/// `ct-agent agent-key init`: create the key file if there is none, return its public key
/// (hex). The public key is what an issuer binds to the routing token.
pub fn init_key(path: &Path) -> Result<(AgentIdentity, bool), BoxError> {
    match AgentIdentity::load_secret_from(path) {
        Ok(id) => Ok((id, false)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                crate::secret_file::create_private_dir_all(dir)?;
            }
            let id = AgentIdentity::generate();
            id.save_secret_to(path)?;
            Ok((id, true))
        }
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

/// `ct-agent agent-key init --force`: a NEW key in place of the one that is there (after the owner
/// reset the tunnel's key, the old one is burned and is of no use any more). The old file is kept
/// next to it as `<name>.replaced-<unix time>` -- never silently destroyed. Returns the new
/// identity and where the old one went, if there was one.
pub fn replace_key(path: &Path) -> Result<(AgentIdentity, Option<std::path::PathBuf>), BoxError> {
    let moved = if path.exists() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(format!(".replaced-{now}"));
        let dest = path.with_file_name(name);
        std::fs::rename(path, &dest).map_err(|e| format!("{}: {e}", path.display()))?;
        Some(dest)
    } else {
        None
    };
    let (id, _) = init_key(path)?;
    Ok((id, moved))
}

/// `ct-agent agent-key install <binding-file>`: check a binding against the key file and
/// (optionally) the token, then store it where the agent reads it.
pub fn install_binding(files: &AgentKeyFiles, source: &Path, token: Option<&RoutingToken>, now: u64) -> Result<SignedAgentBinding, BoxError> {
    let identity = AgentIdentity::load_secret_from(&files.key).map_err(|e| format!("{}: {e}", files.key.display()))?;
    let bytes = std::fs::read(source).map_err(|e| format!("{}: {e}", source.display()))?;
    let signed = SignedAgentBinding::decode(&bytes).map_err(|e| format!("{}: {e}", source.display()))?;
    if signed.binding.agent_pubkey != identity.public_key_bytes() {
        return Err(KeyProblem::KeyMismatch.to_string().into());
    }
    if now >= signed.binding.expires_at {
        return Err(KeyProblem::Expired { expires_at: signed.binding.expires_at }.to_string().into());
    }
    if let Some(token) = token {
        let hash: [u8; 32] = Sha256::digest(token.0).into();
        if signed.binding.token_hash != hash {
            return Err(KeyProblem::OtherToken.to_string().into());
        }
    }
    crate::secret_file::write_private(&files.binding, &bytes)?;
    Ok(signed)
}

/// Hex of the public key of `identity` (what `agent-key init` prints).
pub fn public_key_hex(identity: &AgentIdentity) -> String {
    ct_common::hex::encode(&identity.public_key_bytes())
}

//! Getting and renewing the agent-key binding from the control plane (scimbe/ct-agent#524).
//!
//! The registration side (`agent_key`) only *uses* a key and a binding it finds in files. This
//! module is what puts them there, by itself, when the control plane offers it:
//!
//! 1. The agent creates its key (`agent-key.key` in the state directory, owner-only) the first
//!    time it runs with a control-plane address and a state directory.
//! 2. It asks `GET <cp>/agent-key/challenge`, signs the challenge, the token hash and its public
//!    key (`ct_common::agent_binding::sign_enrol`) and sends that to `POST <cp>/agent-key/bind`
//!    with the routing token in the `x-ct-routing-token` header. The answer is a signed binding,
//!    written to `agent-key.binding`.
//! 3. It does that again whenever less than five sevenths of the binding's lifetime is left, or when
//!    the edge refused the proof (an owner's reset made the old binding stale) -- checked every
//!    [`CHECK_EVERY`] / [`REFUSED_CHECK_EVERY`].
//!
//! What this never does: touch a registration. Enrolling only writes two files; the next
//! registration that happens anyway (a reconnect, a restart) picks the binding up. A working
//! role-`'A'` registration is never redialled to upgrade it, and every failure here -- a control
//! plane that does not have the endpoint (`404`, silent for hours), one that is down, a refusal
//! -- ends in a log line and a longer wait, nothing else.
//!
//! The address comes from `CT_AGENT_CP_URL` (or `CT_AGENT_EDGE_CERT_URL`, which is the same
//! base). Without one, or without a state directory for the key, nothing happens at all. The
//! token travels in a header, so the URL must be `https`, or `http` to this machine.
//!
//! Consequences worth knowing: a state directory that does not survive a restart makes a new key
//! on every start, and only the first key a tunnel ever sees is accepted -- the tunnel stays on
//! role `'A'` until the owner resets the key in the portal. Redundant agents on one token that
//! do not share the key file behave the same: the first one binds, the others stay on `'A'`.

use std::time::Duration;

use ct_common::agent_binding::{
    enrol_signing_bytes, enrol_signing_bytes_with_code, token_hash, EnrolChallenge, EnrolPurpose, SignedAgentBinding, ENROL_CHALLENGE_LEN,
};
use ct_common::RoutingToken;
use serde::Deserialize;

use crate::agent_key::{AgentKeyFiles, ProofGate};
use crate::identity::AgentIdentity;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Renew once less than this share of the binding's lifetime is left: 5/7, i.e. ten days of a
/// fourteen-day binding. The control plane may be away for everything that is left, and every
/// hourly look in between is another chance to renew.
const RENEW_LEFT_NUM: u64 = 5;
const RENEW_LEFT_DEN: u64 = 7;
/// The longest a healthy agent goes between looks at its binding.
pub const CHECK_EVERY: Duration = Duration::from_secs(3600);
/// ... and the shortest: a lab binding of a few minutes is looked at every ten seconds.
const CHECK_MIN: Duration = Duration::from_secs(10);
/// How often it looks while the edge refuses its proof.
pub const REFUSED_CHECK_EVERY: Duration = Duration::from_secs(60);
/// Wait after a control plane without the endpoint.
const NOT_OFFERED_WAIT: Duration = Duration::from_secs(6 * 3600);
/// Wait after "this key is not the bound one".
const NOT_BOUND_WAIT: Duration = Duration::from_secs(3600);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Env var: path of a FILE holding the owner's one-time reset code (for containers: mount it as a
/// secret). Never the code itself in the environment, never on a command line.
pub const RESET_CODE_FILE_ENV: &str = "CT_AGENT_KEY_RESET_CODE_FILE";

/// Read a reset code from a file: the first non-blank line, at most 128 characters.
pub fn read_reset_code_file(path: &std::path::Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    code_from_text(&text).ok_or_else(|| format!("{}: no reset code in it", path.display()))
}

/// The code in `text` (a file or standard input): first non-blank line, trimmed, 4 to 128 characters.
pub fn code_from_text(text: &str) -> Option<String> {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    (4..=128).contains(&line.len()).then(|| line.to_string())
}

/// What one enrolment attempt came to.
#[derive(Debug, PartialEq, Eq)]
pub enum EnrolOutcome {
    /// A binding was written (`created`, `renewed` or `rotated`, as the control plane said).
    Installed { outcome: String, expires_at: u64 },
    /// The control plane has no such endpoint (an older one, or issuing is off).
    NotOffered,
    /// The control plane did not bind this key to this token. It does not say why.
    Refused,
    /// Too many requests.
    RateLimited,
    /// Could not reach it, or it answered something unreadable.
    Failed(String),
}

#[derive(Deserialize)]
struct ChallengeResp {
    challenge: String,
}

#[derive(Deserialize)]
struct BindResp {
    binding: String,
    outcome: String,
}

/// `https`, `http` to this machine, or `http` to a private or single-label host (a compose
/// service, a LAN: [`plain_http_beyond_this_machine`] says so once); anything else would send the
/// routing token in the clear across the internet.
pub fn check_cp_url(url: &str) -> Result<String, String> {
    reqwest::Url::parse(url.trim()).map_err(|_| format!("{url:?} is not a URL"))?;
    crate::edge_cert::check_url(url, false).map_err(|_| format!("{url:?} is not https and not a local address (the routing token is sent to it)"))?;
    Ok(url.trim().trim_end_matches('/').to_string())
}

/// `http` to a host that is not this machine (but passed [`check_cp_url`]).
pub fn plain_http_beyond_this_machine(url: &str) -> bool {
    matches!(crate::edge_cert::check_url(url, false), Ok(Some(_)))
}

/// The control-plane address from the environment, if any.
pub fn cp_url_from_env_with(get: &impl Fn(&str) -> Option<String>) -> Option<String> {
    ["CT_AGENT_CP_URL", "CT_AGENT_EDGE_CERT_URL"]
        .iter()
        .find_map(|k| get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

fn hex_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    if !s.is_ascii() {
        return None;
    }
    ct_common::hex::decode(s)?.try_into().ok()
}

/// Ask for a challenge. `Err(NotOffered)` is how an older control plane answers.
pub async fn fetch_challenge(client: &reqwest::Client, cp_url: &str) -> Result<EnrolChallenge, EnrolOutcome> {
    let failed = |why: String| EnrolOutcome::Failed(why);
    let resp = client
        .get(format!("{cp_url}/agent-key/challenge"))
        .send()
        .await
        .map_err(|e| failed(format!("control plane unreachable: {e}")))?;
    match resp.status().as_u16() {
        200 => {}
        404 | 405 | 501 => return Err(EnrolOutcome::NotOffered),
        429 => return Err(EnrolOutcome::RateLimited),
        s => return Err(failed(format!("challenge answered {s}"))),
    }
    let c: ChallengeResp = resp.json().await.map_err(|e| failed(format!("challenge unreadable: {e}")))?;
    hex_array::<ENROL_CHALLENGE_LEN>(&c.challenge).ok_or_else(|| failed("challenge malformed".to_string()))
}

/// The bind request for `challenge`; on success the binding bytes and what the control plane
/// did (`created`, `renewed`, `rotated`).
pub async fn bind_with(
    client: &reqwest::Client,
    cp_url: &str,
    identity: &AgentIdentity,
    token: &RoutingToken,
    challenge: &EnrolChallenge,
    reset_code: Option<&str>,
) -> Result<(Vec<u8>, String), EnrolOutcome> {
    let failed = |why: String| EnrolOutcome::Failed(why);
    let pubkey = identity.public_key_bytes();
    let mut body = serde_json::json!({
        "challenge": ct_common::hex::encode(challenge),
        "pubkey": ct_common::hex::encode(&pubkey),
    });
    // With the owner's one-time reset code the new key's signature covers the code too.
    let signature = match reset_code {
        Some(code) => {
            body["reset_code"] = code.into();
            identity.sign(&enrol_signing_bytes_with_code(
                challenge,
                &token_hash(&token.0),
                EnrolPurpose::BindWithCode,
                &pubkey,
                Some(code),
            ))
        }
        None => identity.sign(&enrol_signing_bytes(challenge, &token_hash(&token.0), EnrolPurpose::Bind, &pubkey)),
    }
    .to_bytes();
    body["signature"] = ct_common::hex::encode(&signature).into();
    let resp = client
        .post(format!("{cp_url}/agent-key/bind"))
        .header("x-ct-routing-token", ct_common::hex::encode(&token.0))
        .json(&body)
        .send()
        .await
        .map_err(|e| failed(format!("control plane unreachable: {e}")))?;
    match resp.status().as_u16() {
        200 => {
            let b: BindResp = resp.json().await.map_err(|e| failed(format!("answer unreadable: {e}")))?;
            let bytes = ct_common::hex::decode(&b.binding).ok_or_else(|| failed("binding is not hex".to_string()))?;
            Ok((bytes, b.outcome))
        }
        403 => Err(EnrolOutcome::Refused),
        404 | 405 | 501 => Err(EnrolOutcome::NotOffered),
        429 => Err(EnrolOutcome::RateLimited),
        // The challenge expired between the two calls: the caller asks once more.
        422 => Err(failed("challenge expired".to_string())),
        s => Err(failed(format!("bind answered {s}"))),
    }
}

/// What the files say about whether to ask the control plane now.
fn needs_binding(files: &AgentKeyFiles, token: &RoutingToken, now: u64) -> bool {
    match crate::agent_key::LoadedKey::load(files, token, now) {
        Err(_) => true,
        Ok(k) => {
            let (issued, expires) = k.lifetime();
            expires.saturating_sub(now) < expires.saturating_sub(issued) * RENEW_LEFT_NUM / RENEW_LEFT_DEN
        }
    }
}

/// How long to wait between looks: a twentieth of the binding's lifetime, between ten seconds
/// and an hour (so a 14-day binding is looked at hourly), or the hour when there is none.
fn check_interval(files: &AgentKeyFiles, token: &RoutingToken, now: u64) -> Duration {
    match crate::agent_key::LoadedKey::load(files, token, now) {
        Ok(k) => {
            let (issued, expires) = k.lifetime();
            Duration::from_secs(expires.saturating_sub(issued) / 20).clamp(CHECK_MIN, CHECK_EVERY)
        }
        Err(_) => CHECK_EVERY,
    }
}

/// Keep the key and the binding current for as long as the agent runs. Spawn once; it ends
/// only with the process.
pub async fn run(files: AgentKeyFiles, cp_url: String, token: RoutingToken, gate: std::sync::Arc<ProofGate>) {
    // Do not ask in the first moments of a start: registration comes first.
    run_after(Duration::from_secs(5), REFUSED_CHECK_EVERY, files, cp_url, token, gate).await
}

/// [`run`] with the start delay and the shortest gap between two enrolment attempts chosen (tests
/// start at once and use a short gap).
pub async fn run_after(start_delay: Duration, min_gap: Duration, files: AgentKeyFiles, cp_url: String, token: RoutingToken, gate: std::sync::Arc<ProofGate>) {
    let client = match reqwest::Client::builder().timeout(REQUEST_TIMEOUT).build() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ct-agent: agent-key enrolment off: HTTP client unavailable: {e}");
            return;
        }
    };
    if plain_http_beyond_this_machine(&cp_url) {
        eprintln!("ct-agent: WARNING: the agent-key control plane address {cp_url} is plain http on a local network; the routing token is sent over it. Use https where you can");
    }
    let mut enroller = Enroller::with_reset_code_file(std::env::var_os(RESET_CODE_FILE_ENV).filter(|p| !p.is_empty()).map(Into::into));
    let mut last_step: Option<tokio::time::Instant> = None;
    tokio::time::sleep(start_delay).await;
    loop {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut wait = if gate.proof_refused_pending() || needs_binding(&files, &token, now) {
            // However often an edge refuses the proof, the control plane is asked at most once per
            // `min_gap` (a key another agent pinned first would otherwise be a loop).
            if let Some(t) = last_step {
                tokio::time::sleep_until(t + min_gap).await;
            }
            let wait = enroller.step(&client, &cp_url, &files, &token, &gate).await;
            last_step = Some(tokio::time::Instant::now());
            wait
        } else {
            check_interval(&files, &token, now)
        };
        // While an edge refuses the proof, look sooner than the hour -- unless the control plane
        // has said it will not help (not offered, not this key): those waits stand.
        if gate.proof_refused_pending() && wait < CHECK_EVERY {
            wait = wait.min(REFUSED_CHECK_EVERY);
        }
        // A refusal that arrives while this sleeps ends it.
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = gate.proof_refused_wake() => {}
        }
    }
}

/// The memory of the enrolment loop between steps: what it last said, and how often in a row
/// it failed.
#[derive(Default)]
pub struct Enroller {
    log: Dedup,
    failures: u32,
    /// File with the owner's one-time reset code ([`RESET_CODE_FILE_ENV`]); used only when the
    /// control plane has refused the plain request.
    reset_code_file: Option<std::path::PathBuf>,
}

impl Enroller {
    pub fn with_reset_code_file(path: Option<std::path::PathBuf>) -> Self {
        Self { reset_code_file: path, ..Self::default() }
    }

    /// One attempt: ask the control plane for a binding and install it. Returns how long to wait
    /// before the next look. Never touches a registration.
    pub async fn step(
        &mut self,
        client: &reqwest::Client,
        cp_url: &str,
        files: &AgentKeyFiles,
        token: &RoutingToken,
        gate: &ProofGate,
    ) -> Duration {
        let (log, failures) = (&mut self.log, &mut self.failures);
        attempt(client, cp_url, files, token, gate, log, failures, self.reset_code_file.as_deref()).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn attempt(
    client: &reqwest::Client,
    cp_url: &str,
    files: &AgentKeyFiles,
    token: &RoutingToken,
    gate: &ProofGate,
    log: &mut Dedup,
    failures: &mut u32,
    reset_code_file: Option<&std::path::Path>,
) -> Duration {
    // Ask first, create the key second: a control plane that does not offer bindings must not
    // leave a key file behind.
    let challenge = match fetch_challenge(client, cp_url).await {
        Ok(c) => c,
        Err(e) => return after_error(e, None, log, failures),
    };
    let identity = match crate::agent_key::init_key(&files.key) {
        Ok((id, created)) => {
            if created {
                eprintln!("ct-agent: agent-key: created the agent key {} ({})", short(&id), files.key.display());
            }
            id
        }
        Err(e) => {
            log.say(format!("ct-agent: agent-key enrolment off: key file unusable: {e}"));
            return NOT_OFFERED_WAIT;
        }
    };
    let mut bound = bind_fresh(client, cp_url, &identity, token, Some(challenge), None).await;
    // The plain request was refused: this key is not the bound one. If the owner left a reset code
    // for this agent (a file), the key may be the one the reset is waiting for.
    if matches!(bound, Err(EnrolOutcome::Refused)) {
        if let Some(path) = reset_code_file {
            match read_reset_code_file(path) {
                Ok(code) => {
                    bound = bind_fresh(client, cp_url, &identity, token, None, Some(&code)).await;
                    if matches!(bound, Err(EnrolOutcome::Refused)) {
                        log.say(format!(
                            "ct-agent: agent-key: the control plane refused the reset code in {} (used up, expired, withdrawn, or for another tunnel); \
                             issue a new one on the tunnel's page in the portal",
                            path.display()
                        ));
                    }
                }
                Err(e) => log.say(format!("ct-agent: agent-key: {RESET_CODE_FILE_ENV}: {e}")),
            }
        }
    }
    match bound {
        Ok((bytes, outcome)) => {
            *failures = 0;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            match store_binding(files, token, &identity, &bytes, now) {
                Ok(expires_at) => {
                    gate.note_binding_installed();
                    eprintln!("ct-agent: agent-key: binding {outcome} (valid until unix time {expires_at}); used at the next registration");
                    log.reset();
                    check_interval(files, token, now)
                }
                Err(e) => {
                    log.say(format!("ct-agent: agent-key: the control plane's binding is not usable here: {e}"));
                    NOT_BOUND_WAIT
                }
            }
        }
        Err(e) => after_error(e, Some(&identity), log, failures),
    }
}

/// One bind request on a challenge of its own (`given` when the caller already has a fresh one),
/// asked once more when the challenge expired in between.
async fn bind_fresh(
    client: &reqwest::Client,
    cp_url: &str,
    identity: &AgentIdentity,
    token: &RoutingToken,
    given: Option<EnrolChallenge>,
    reset_code: Option<&str>,
) -> Result<(Vec<u8>, String), EnrolOutcome> {
    let challenge = match given {
        Some(c) => c,
        None => fetch_challenge(client, cp_url).await?,
    };
    let bound = bind_with(client, cp_url, identity, token, &challenge, reset_code).await;
    if matches!(&bound, Err(EnrolOutcome::Failed(w)) if w == "challenge expired") {
        let c = fetch_challenge(client, cp_url).await?;
        return bind_with(client, cp_url, identity, token, &c, reset_code).await;
    }
    bound
}

/// `ct-agent agent-key enrol`: one enrolment, now, with what is on this machine. The plain request
/// first (a bound key renews, a first key is bound); when that is refused and `reset_code` is given,
/// the code request. Installs the binding. Returns what happened, for the operator.
pub async fn enrol_once(
    files: &AgentKeyFiles,
    cp_url: &str,
    token: &RoutingToken,
    reset_code: Option<&str>,
) -> Result<String, String> {
    let cp_url = check_cp_url(cp_url)?;
    let client = reqwest::Client::builder().timeout(REQUEST_TIMEOUT).build().map_err(|e| format!("HTTP client unavailable: {e}"))?;
    let cp_url = cp_url.trim_end_matches('/');
    let challenge = fetch_challenge(&client, cp_url).await.map_err(describe)?;
    let (identity, _) = crate::agent_key::init_key(&files.key).map_err(|e| format!("key file unusable: {e}"))?;
    let mut bound = bind_fresh(&client, cp_url, &identity, token, Some(challenge), None).await;
    if let (Err(EnrolOutcome::Refused), Some(code)) = (&bound, reset_code) {
        bound = bind_fresh(&client, cp_url, &identity, token, None, Some(code)).await;
    }
    let (bytes, outcome) = bound.map_err(|e| match e {
        EnrolOutcome::Refused if reset_code.is_some() => {
            "refused: the reset code is used up, expired, withdrawn or for another tunnel, or this key was reset away \
             (after a reset make a new key with `ct-agent agent-key init --force`)"
                .to_string()
        }
        EnrolOutcome::Refused => {
            "refused: this tunnel is bound to another key (or was reset: then pass the owner's code with --reset-code-file)".to_string()
        }
        other => describe(other),
    })?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let expires_at = store_binding(files, token, &identity, &bytes, now).map_err(|e| e.to_string())?;
    Ok(format!("binding {outcome}, valid until unix time {expires_at}"))
}

fn describe(e: EnrolOutcome) -> String {
    match e {
        EnrolOutcome::NotOffered => "the control plane does not offer key bindings".to_string(),
        EnrolOutcome::Refused => "refused".to_string(),
        EnrolOutcome::RateLimited => "rate limited; try again in a minute".to_string(),
        EnrolOutcome::Failed(why) => why,
        EnrolOutcome::Installed { .. } => "installed".to_string(),
    }
}

/// Says a line once until something else is said (or [`Dedup::reset`]): the same failure every
/// hour must not fill the log.
#[derive(Default)]
struct Dedup(Option<String>);

impl Dedup {
    fn say(&mut self, line: String) {
        if self.0.as_deref() != Some(line.as_str()) {
            eprintln!("{line}");
            self.0 = Some(line);
        }
    }

    fn reset(&mut self) {
        self.0 = None;
    }
}

fn short(identity: &AgentIdentity) -> String {
    crate::agent_key::public_key_hex(identity).get(..16).unwrap_or("").to_string()
}

/// The log line and the wait for everything that is not a binding.
fn after_error(e: EnrolOutcome, identity: Option<&AgentIdentity>, log: &mut Dedup, failures: &mut u32) -> Duration {
    match e {
        EnrolOutcome::NotOffered => {
            log.say("ct-agent: agent-key: the control plane does not offer key bindings; registering as before".to_string());
            NOT_OFFERED_WAIT
        }
        EnrolOutcome::Refused => {
            log.say(format!(
                "ct-agent: agent-key: the control plane did not bind this agent's key ({}); this tunnel is bound to another key or no longer exists. \
                 Copy the bound key's file here, or reset the key on the tunnel's page in the portal. Registering as before",
                identity.map(short).unwrap_or_default()
            ));
            NOT_BOUND_WAIT
        }
        EnrolOutcome::RateLimited => Duration::from_secs(600),
        EnrolOutcome::Failed(why) => {
            *failures = failures.saturating_add(1);
            log.say(format!("ct-agent: agent-key: could not get a binding from the control plane ({why}); trying again later"));
            Duration::from_secs(60 * 2u64.saturating_pow((*failures).min(5))).min(CHECK_EVERY)
        }
        EnrolOutcome::Installed { .. } => CHECK_EVERY,
    }
}

/// Check the control plane's binding against our key and token, then write it.
fn store_binding(files: &AgentKeyFiles, token: &RoutingToken, identity: &AgentIdentity, bytes: &[u8], now: u64) -> Result<u64, BoxError> {
    let signed = SignedAgentBinding::decode(bytes).map_err(|e| format!("undecodable: {e}"))?;
    if signed.binding.agent_pubkey != identity.public_key_bytes() {
        return Err("it names another key".into());
    }
    if signed.binding.token_hash != token_hash(&token.0) {
        return Err("it names another token".into());
    }
    if now >= signed.binding.expires_at {
        return Err("it is already expired (is this machine's clock right?)".into());
    }
    crate::secret_file::write_private(&files.binding, bytes)?;
    Ok(signed.binding.expires_at)
}

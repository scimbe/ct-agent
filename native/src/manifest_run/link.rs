//! One link, one step: `ct-agent manifest up <link>` and `ct-agent manifest link`.
//!
//! A manifest link is the manifest's location with the CALLER's parameters in the URL fragment,
//! which a browser or HTTP client never sends to the server:
//!
//! ```text
//! link      = location [ "#" params ]
//! location  = an https:// URL without "#" (a bare local path only where this agent's own
//!             CT_MANIFEST_ALLOW_LOCAL_PATH=1 allows local paths -- the same check as CT_MANIFEST_URL)
//! params    = param *( "&" param )
//! param     = key "=" value                   ; key and value percent-decoded separately
//! key       = "project" | "approval" | "plan"
//! project   = a project name (the CT_MANIFEST_PROJECT_NAME rules), at most once
//! approval  = base64url without padding of the JSON `ct-agent manifest approve` printed,
//!             repeatable, at most 8
//! plan      = "1"                             ; only plan, never activate; at most once
//! ```
//!
//! What a link may carry is WHICH manifest, the name to isolate it as, and approvals an approver
//! already signed (each one is checked against this agent's own `CT_MANIFEST_APPROVERS`, so a
//! link can never approve anything by itself). Everything that decides trust -- the publisher
//! allowlist, the approvers and their scope, the work directory, the sandbox opt-out, strict
//! mode, local paths, the audit log -- comes only from the operator's environment. A link that
//! names any of them is refused with the parameter named, as is every other unknown key: a
//! parameter that is silently ignored is one somebody believed had an effect.
//!
//! `manifest up` then does in one step what `manifest plan && manifest activate` does: plan
//! (approval check included), stop with the plan when it would refuse, else activate. Approvals
//! from a link reach the unchanged activation path as files: each is written to a private (0600)
//! file in a fresh (0700) temporary directory, and `CT_MANIFEST_APPROVAL` is overridden with the
//! comma-separated paths in the lookup the configs are read through -- exactly how
//! `bridge/manifest-install` overrides `CT_MANIFEST_URL`.

use std::path::PathBuf;
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

use super::controls::{self, Approval};
use super::{
    activation_dir_name, flag_set, plan_json_with_install_dir, report_is_ok, report_json_with_install_dir,
    require_manifest_location, run_activate, run_plan_blocking, Activation, ActivateCliConfig, PlanCliConfig, Planned,
};

/// The longest link accepted, in bytes (eight approvals take about 4.5 KiB).
pub const MAX_LINK_BYTES: usize = 16 * 1024;
/// The most approvals one link may carry.
pub const MAX_LINK_APPROVALS: usize = 8;
/// The longest approval JSON accepted, in bytes (`manifest approve` prints about 400).
const MAX_APPROVAL_JSON: usize = 4096;

/// An environment lookup that can be shared with the blocking pool.
pub type Env = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// A value of `env`, trimmed, `None` when blank (what `super::opt` does, for a `dyn` lookup).
fn val(env: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    env(key).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// The process environment as an [`Env`].
pub fn process_env() -> Env {
    Arc::new(|k: &str| std::env::var(k).ok())
}

/// A parsed manifest link: what the caller chose. Nothing in it is a trust decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestLink {
    /// The manifest's location, without the fragment.
    pub manifest_location: String,
    /// `project=`: overrides `CT_MANIFEST_PROJECT_NAME`.
    pub project: Option<String>,
    /// `approval=`: replace `CT_MANIFEST_APPROVAL` when there is at least one.
    pub approvals: Vec<Approval>,
    /// `plan=1`: plan only.
    pub plan_only: bool,
}

/// Link parameters that name a setting only the operator's environment decides, with that
/// setting's variable. Keys are compared lowercased with `-` read as `_`; any key starting with
/// `ct_` is refused the same way (it is a variable's name).
const OPERATOR_ONLY: &[(&[&str], &str, &str)] = &[
    (
        &["allowlist", "trust_allowlist", "trust", "trusted", "publisher", "publishers"],
        "the publisher trust allowlist",
        "CT_MANIFEST_TRUST_ALLOWLIST or CT_MANIFEST_TRUST_ALLOWLIST_FILE",
    ),
    (&["approvers", "approver"], "the approvers", "CT_MANIFEST_APPROVERS"),
    (&["scope", "approval_scope"], "the approval scope", "CT_MANIFEST_APPROVAL_SCOPE"),
    (&["approver_key", "key"], "the approver key", "CT_MANIFEST_APPROVER_KEY (and never an agent)"),
    (&["approval_valid_secs"], "the approval lifetime", "CT_MANIFEST_APPROVAL_VALID_SECS"),
    (&["work_dir", "workdir", "dir", "install_dir"], "the work directory", "CT_MANIFEST_WORK_DIR"),
    (
        &["unsandboxed", "allow_unsandboxed", "sandbox", "require_binary_sandbox"],
        "the sandbox requirement",
        "CT_ALLOW_UNSANDBOXED",
    ),
    (&["strict"], "strict mode", "CT_MANIFEST_STRICT"),
    (&["allow_local_path", "local_path"], "whether local paths are allowed", "CT_MANIFEST_ALLOW_LOCAL_PATH"),
    (&["allow_private_fetch", "private_fetch"], "whether private addresses may be fetched", "CT_MANIFEST_ALLOW_PRIVATE_FETCH"),
    (&["audit_log", "audit"], "the audit log", "CT_MANIFEST_AUDIT_LOG"),
    (&["principal"], "who acts", "CT_MANIFEST_PRINCIPAL"),
    (&["env_file", "env", "env_passthrough"], "the service's secrets", "CT_MANIFEST_ENV_FILE / CT_MANIFEST_ENV_PASSTHROUGH"),
    (&["protected_names"], "the protected names", "CT_MANIFEST_PROTECTED_NAMES"),
    (
        &["registry", "registry_url", "registry_write_token", "token", "activator_pubkey"],
        "the registry ledger",
        "CT_MANIFEST_REGISTRY_URL / CT_MANIFEST_REGISTRY_WRITE_TOKEN / CT_MANIFEST_ACTIVATOR_PUBKEY",
    ),
    (&["on_expiry"], "what reconcile does", "CT_MANIFEST_ON_EXPIRY"),
    (&["compose_file"], "the local compose file", "CT_MANIFEST_COMPOSE_FILE"),
];

/// The refusal of a link parameter that is not `project`, `approval` or `plan`.
fn refuse_key(key: &str) -> String {
    let shown: String = key.chars().take(64).collect();
    let norm = key.to_ascii_lowercase().replace('-', "_");
    if norm.starts_with("ct_") {
        return format!(
            "link parameter {shown:?} is refused: environment variables come only from this agent's own \
             environment, never from a link"
        );
    }
    if matches!(norm.as_str(), "manifest" | "manifest_url" | "url" | "location") {
        return format!("link parameter {shown:?} is refused: the manifest's location is the part of the link before '#'");
    }
    if let Some((_, what, var)) = OPERATOR_ONLY.iter().find(|(keys, _, _)| keys.contains(&norm.as_str())) {
        return format!(
            "link parameter {shown:?} is refused: {what} comes only from the operator's environment ({var}), never \
             from a link"
        );
    }
    format!("unknown link parameter {shown:?} (a link carries only project, approval and plan)")
}

/// `%HH` decoding, strict: a `%` not followed by two hex digits, or bytes that are not UTF-8,
/// are an error. `+` is a plus sign, not a space.
fn percent_decode(s: &str, what: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = |b: u8| (b as char).to_digit(16);
            match (bytes.get(i + 1).and_then(|b| hex(*b)), bytes.get(i + 2).and_then(|b| hex(*b))) {
                (Some(hi), Some(lo)) => out.push((hi * 16 + lo) as u8),
                _ => return Err(format!("{what}: '%' at byte {i} is not followed by two hex digits")),
            }
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| format!("{what}: the percent-decoded bytes are not UTF-8"))
}

/// Percent-encode everything but RFC 3986's unreserved characters.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// One `approval=` value: base64url without padding of an approval's JSON.
fn decode_approval(value: &str, n: usize) -> Result<Approval, String> {
    let what = format!("link parameter approval #{n}");
    if value.len() > MAX_APPROVAL_JSON.div_ceil(3) * 4 {
        return Err(format!("{what} is longer than an approval can be"));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|e| format!("{what} is not base64url without padding: {e}"))?;
    serde_json::from_slice::<Approval>(&raw)
        .map_err(|e| format!("{what} is not the JSON `ct-agent manifest approve` prints: {e}"))
}

impl ManifestLink {
    /// A link from its parts, held to the same rules [`parse_link`] applies: the location passes
    /// the `CT_MANIFEST_URL` check under `allow_local_path` (the AGENT's flag) and has no `#`,
    /// the project name the `CT_MANIFEST_PROJECT_NAME` rules, at most
    /// [`MAX_LINK_APPROVALS`] approvals and none twice.
    pub fn new(
        manifest_location: &str,
        project: Option<&str>,
        approvals: Vec<Approval>,
        plan_only: bool,
        allow_local_path: bool,
    ) -> Result<Self, String> {
        if manifest_location.is_empty() {
            return Err("the link names no manifest location (the part before '#')".to_string());
        }
        if manifest_location.contains('#') {
            return Err("the manifest location contains '#': only the link's fragment may carry parameters".to_string());
        }
        require_manifest_location(manifest_location, allow_local_path)
            .map_err(|e| format!("the link's manifest location is refused: {e}"))?;
        if manifest_location.starts_with("https://") {
            let url = reqwest::Url::parse(manifest_location)
                .map_err(|e| format!("the link's manifest location is not a valid URL: {e}"))?;
            if url.host_str().is_none_or(str::is_empty) {
                return Err("the link's manifest location names no host".to_string());
            }
        }
        let project = match project {
            Some(p) => Some(activation_dir_name(p).map_err(|e| format!("link parameter project: {e}"))?),
            None => None,
        };
        if approvals.len() > MAX_LINK_APPROVALS {
            return Err(format!("a link carries at most {MAX_LINK_APPROVALS} approvals, this one {}", approvals.len()));
        }
        for (i, a) in approvals.iter().enumerate() {
            if approvals[..i].iter().any(|b| b.approval_id.eq_ignore_ascii_case(&a.approval_id)) {
                return Err(format!("approval {} is given twice", a.approval_id));
            }
        }
        Ok(Self { manifest_location: manifest_location.to_string(), project, approvals, plan_only })
    }
}

/// Parse a manifest link (see the module doc for the grammar). `allow_local_path` is THIS
/// agent's `CT_MANIFEST_ALLOW_LOCAL_PATH`, never something the link says.
pub fn parse_link(link: &str, allow_local_path: bool) -> Result<ManifestLink, String> {
    if link.len() > MAX_LINK_BYTES {
        return Err(format!("the link has {} bytes, more than {MAX_LINK_BYTES}", link.len()));
    }
    let link = link.trim_matches(|c: char| c.is_ascii_whitespace());
    if let Some(at) = link.find(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(format!("the link contains whitespace or a control character at byte {at}"));
    }
    let (location, fragment) = match link.split_once('#') {
        Some((location, fragment)) => (location, Some(fragment)),
        None => (link, None),
    };
    let (mut project, mut approvals, mut plan) = (None::<String>, Vec::new(), None::<bool>);
    if let Some(fragment) = fragment.filter(|f| !f.is_empty()) {
        if fragment.contains('#') {
            return Err("the link contains a second '#'".to_string());
        }
        for (n, pair) in fragment.split('&').enumerate() {
            if pair.is_empty() {
                return Err(format!("link parameter #{} is empty (two '&' in a row, or one at an end)", n + 1));
            }
            let Some((key, value)) = pair.split_once('=') else {
                let key = percent_decode(pair, "a link parameter's name")?;
                return Err(format!("link parameter {:?} has no value (key=value)", key.chars().take(64).collect::<String>()));
            };
            let key = percent_decode(key, "a link parameter's name")?;
            let value = percent_decode(value, &format!("the value of link parameter {key:?}"))?;
            match key.as_str() {
                "project" => {
                    if project.replace(value).is_some() {
                        return Err("link parameter project is given more than once".to_string());
                    }
                }
                "approval" => {
                    if approvals.len() == MAX_LINK_APPROVALS {
                        return Err(format!("a link carries at most {MAX_LINK_APPROVALS} approvals"));
                    }
                    approvals.push(decode_approval(&value, approvals.len() + 1)?);
                }
                "plan" => {
                    if value != "1" {
                        return Err(format!("link parameter plan={value:?}: the only value is 1 (plan only)"));
                    }
                    if plan.replace(true).is_some() {
                        return Err("link parameter plan is given more than once".to_string());
                    }
                }
                other => return Err(refuse_key(other)),
            }
        }
    }
    ManifestLink::new(location, project.as_deref(), approvals, plan.unwrap_or(false), allow_local_path)
}

/// Build a link from its parts: the inverse of [`parse_link`]. Approvals go in as compact JSON
/// (the signature covers the approval's fields, not their formatting). The caller checks the
/// result with [`parse_link`]; `ct-agent manifest link` does.
pub fn build_link(manifest_url: &str, project: Option<&str>, approvals: &[Approval], plan_only: bool) -> String {
    let mut params = Vec::new();
    if let Some(p) = project {
        params.push(format!("project={}", percent_encode(p)));
    }
    for a in approvals {
        // Serializing a struct of strings and an integer cannot fail.
        let json = serde_json::to_vec(a).unwrap_or_default();
        params.push(format!("approval={}", URL_SAFE_NO_PAD.encode(json)));
    }
    if plan_only {
        params.push("plan=1".to_string());
    }
    if params.is_empty() {
        manifest_url.to_string()
    } else {
        format!("{manifest_url}#{}", params.join("&"))
    }
}

/// The approvals of a link, on disk for the time of one `up`: a fresh 0700 directory under the
/// system's temporary directory with one 0600 file each. Removed on drop.
struct ApprovalFiles {
    dir: PathBuf,
    paths: Vec<PathBuf>,
}

impl ApprovalFiles {
    fn write(approvals: &[Approval]) -> Result<Self, String> {
        use rand::RngCore;
        use std::io::Write;
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let dir = std::env::temp_dir().join(format!("ct-agent-link-{}", crate::codec::hex_encode(&id)));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        // `create`, not `create_all`: a directory that is already there was not made by us.
        builder.create(&dir).map_err(|e| format!("create a private directory for the link's approvals {}: {e}", dir.display()))?;
        let mut files = Self { dir, paths: Vec::new() };
        for (i, a) in approvals.iter().enumerate() {
            let path = files.dir.join(format!("approval-{}.json", i + 1));
            let path_text = path.to_string_lossy();
            if path_text.contains(',') {
                return Err(format!("the temporary path {path_text} contains ',' and cannot go into {}", controls::APPROVAL_ENV));
            }
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let json = serde_json::to_vec(a).map_err(|e| format!("serialize approval: {e}"))?;
            options
                .open(&path)
                .and_then(|mut f| f.write_all(&json).and_then(|_| f.sync_data()))
                .map_err(|e| format!("write the link's approval {}: {e}", path.display()))?;
            files.paths.push(path);
        }
        Ok(files)
    }

    /// The value `CT_MANIFEST_APPROVAL` takes: the paths, comma-separated.
    fn env_value(&self) -> String {
        self.paths.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>().join(",")
    }
}

impl Drop for ApprovalFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The environment `up` reads its configs through: the operator's `env`, with exactly the
/// caller's choices on top -- the manifest location, the project name, the link's approvals
/// (when it carries any) and, for the MCP plan tool, a compose file.
struct Staged {
    lookup: Env,
    _approvals: Option<ApprovalFiles>,
}

fn stage(link: &ManifestLink, env: Env, compose_file: Option<String>) -> Result<Staged, String> {
    let project = match (&link.project, val(&*env, "CT_MANIFEST_PROJECT_NAME")) {
        (Some(p), _) => p.clone(),
        (None, Some(p)) => p,
        (None, None) => {
            return Err("no project name: the link carries no project=<name> and CT_MANIFEST_PROJECT_NAME is not \
                        set (the isolated compose project and directory name for this install; there is no default)"
                .to_string())
        }
    };
    let files = if link.approvals.is_empty() {
        None
    } else {
        if val(&*env, controls::APPROVERS_ENV).is_none() {
            return Err(format!(
                "the link carries {} approval(s) but {} is not set on this agent: approvals are off here, so they \
                 would be ignored -- name the approvers in {} or use a link without approvals",
                link.approvals.len(),
                controls::APPROVERS_ENV,
                controls::APPROVERS_ENV
            ));
        }
        Some(ApprovalFiles::write(&link.approvals)?)
    };
    let approval = files.as_ref().map(ApprovalFiles::env_value);
    let location = link.manifest_location.clone();
    let lookup: Env = Arc::new(move |k: &str| match k {
        "CT_MANIFEST_URL" => Some(location.clone()),
        "CT_MANIFEST_PROJECT_NAME" => Some(project.clone()),
        controls::APPROVAL_ENV if approval.is_some() => approval.clone(),
        "CT_MANIFEST_COMPOSE_FILE" if compose_file.is_some() => compose_file.clone(),
        other => env(other),
    });
    Ok(Staged { lookup, _approvals: files })
}

/// How far `up` went.
#[derive(Debug)]
pub enum UpOutcome {
    /// The plan names at least one refusal; nothing was activated.
    Refused(Planned),
    /// Plan only (`plan=1`, or a dry run), and the plan would not refuse.
    Planned(Planned),
    /// Planned without refusal, then activated; the report says whether it succeeded.
    Activated { planned: Planned, activation: Box<Activation> },
}

impl UpOutcome {
    /// Whether the step succeeded: no refusal, and an activation (when there was one) that is ok.
    pub fn ok(&self) -> bool {
        match self {
            Self::Refused(_) => false,
            Self::Planned(_) => true,
            Self::Activated { activation, .. } => report_is_ok(&activation.report),
        }
    }

    /// `{step, ok, plan, activation?}`: the whole outcome as one object (what the MCP tools return).
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Refused(p) | Self::Planned(p) => {
                serde_json::json!({ "step": "plan", "ok": self.ok(), "plan": plan_json_with_install_dir(p) })
            }
            Self::Activated { planned, activation } => serde_json::json!({
                "step": "activate",
                "ok": self.ok(),
                "plan": plan_json_with_install_dir(planned),
                "activation": report_json_with_install_dir(activation),
            }),
        }
    }
}

/// Plan the manifest of `link` under the operator's `env` (the caller's choices on top, see
/// [`stage`]). Blocking: fetches the manifest.
pub fn plan_link_blocking(link: &ManifestLink, env: Env, compose_file: Option<String>) -> Result<Planned, String> {
    let staged = stage(link, env, compose_file)?;
    let lookup = staged.lookup.clone();
    let cfg = PlanCliConfig::from_lookup(move |k| lookup(k))?;
    run_plan_blocking(cfg)
}

/// Who drives a `manifest up`: the CLI, or an MCP client through `ct-agent mcp --manifest`.
/// The audit records of an MCP-driven activation say so (`principal_source` `mcp:...`); the
/// caller of [`run_up`] decides this, never anything in the link or a tool argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    Cli,
    Mcp,
}

/// `manifest up`: plan; stop if the plan refuses or only a plan is asked for (`plan_only`, or
/// the link's `plan=1`); else activate through the unchanged `manifest activate` path, which
/// checks everything again (signature, allowlist, approval -- now consuming it -- sandbox).
pub async fn run_up(link: ManifestLink, env: Env, plan_only: bool, caller: Caller) -> Result<UpOutcome, String> {
    let staged = stage(&link, env, None)?;
    let lookup = staged.lookup.clone();
    let planned = tokio::task::spawn_blocking(move || {
        let cfg = PlanCliConfig::from_lookup(move |k| lookup(k))?;
        run_plan_blocking(cfg)
    })
    .await
    .map_err(|e| format!("plan task failed: {e}"))??;
    if planned.plan.would_refuse() {
        return Ok(UpOutcome::Refused(planned));
    }
    if plan_only || link.plan_only {
        return Ok(UpOutcome::Planned(planned));
    }
    let lookup = staged.lookup.clone();
    let mut cfg = ActivateCliConfig::from_lookup(move |k| lookup(k))?;
    // What runs is what was planned: the gate refuses a manifest whose signed content changed
    // in between -- also one that kept the `manifest_id` (the publisher chooses it).
    cfg.expected_manifest_digest = Some(planned.manifest_digest.clone());
    if caller == Caller::Mcp {
        cfg.principal = cfg.principal.via_mcp();
    }
    let activation = run_activate(cfg).await?;
    drop(staged);
    Ok(UpOutcome::Activated { planned, activation: Box::new(activation) })
}

/// `manifest link`: a link from `CT_MANIFEST_URL`, `CT_MANIFEST_PROJECT_NAME` and the optional
/// `CT_MANIFEST_APPROVAL` (comma-separated approval files, each read and inlined), checked by
/// parsing it back under this agent's own `CT_MANIFEST_ALLOW_LOCAL_PATH`. Reads no network.
pub fn run_link(env: &dyn Fn(&str) -> Option<String>, plan_only: bool) -> Result<String, String> {
    let url = val(env, "CT_MANIFEST_URL").ok_or("CT_MANIFEST_URL required (the https:// URL of the signed manifest)")?;
    let project = val(env, "CT_MANIFEST_PROJECT_NAME")
        .ok_or("CT_MANIFEST_PROJECT_NAME required (the project name the link asks the install to use)")?;
    let mut approvals = Vec::new();
    for path in val(env, controls::APPROVAL_ENV).as_deref().unwrap_or("").split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let raw = std::fs::read(path).map_err(|e| format!("read {} {path}: {e}", controls::APPROVAL_ENV))?;
        if raw.len() > MAX_APPROVAL_JSON {
            return Err(format!("{} {path} is larger than an approval can be", controls::APPROVAL_ENV));
        }
        let a: Approval = serde_json::from_slice(&raw)
            .map_err(|e| format!("{} {path} is not an approval: {e}", controls::APPROVAL_ENV))?;
        approvals.push(a);
    }
    let allow_local = flag_set(val(env, "CT_MANIFEST_ALLOW_LOCAL_PATH"));
    let expected = ManifestLink::new(&url, Some(&project), approvals, plan_only, allow_local)?;
    let link = build_link(&url, expected.project.as_deref(), &expected.approvals, plan_only);
    let back = parse_link(&link, allow_local)?;
    if back != expected {
        return Err("the built link does not parse back to what it was built from".to_string());
    }
    Ok(link)
}

pub const UP_USAGE: &str = "\
ct-agent manifest up '<link>'
    Plan, then activate, the manifest a link names, in one step: exit 1 with the plan JSON when
    the plan refuses, else the activation's report JSON (exit 0 only when it is ok). A link is
    the manifest's https:// URL with the caller's choices in its fragment:
        https://host/path/manifest.json#project=NAME&approval=BASE64URL&plan=1
    project overrides CT_MANIFEST_PROJECT_NAME, approval (repeatable, at most 8) replaces
    CT_MANIFEST_APPROVAL, plan=1 stops after the plan. Everything else -- trust allowlist,
    approvers and scope, work directory, sandbox, strict mode -- comes from this agent's
    environment exactly as for `manifest activate`; a link naming any of it is refused.
    Quote the link: '&' and '#' mean something to the shell.
";

pub const LINK_USAGE: &str = "\
ct-agent manifest link [--plan]
    Print the link for CT_MANIFEST_URL with project=CT_MANIFEST_PROJECT_NAME and every approval
    file in CT_MANIFEST_APPROVAL (comma-separated) inlined; --plan adds plan=1.
";

/// `ct-agent manifest up <link>`; returns the exit code.
pub async fn up_command(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{UP_USAGE}");
        return 0;
    }
    let [link] = args else {
        eprintln!("ct-agent manifest up: exactly one argument, the link, is required\n");
        eprint!("{UP_USAGE}");
        return 1;
    };
    let env = process_env();
    let outcome = match parse_link(link, flag_set(val(&*env, "CT_MANIFEST_ALLOW_LOCAL_PATH"))) {
        Ok(link) => run_up(link, env, false, Caller::Cli).await,
        Err(e) => Err(e),
    };
    match outcome {
        Err(e) => {
            eprintln!("ct-agent manifest up: {e}");
            1
        }
        Ok(outcome) => {
            let json = match &outcome {
                UpOutcome::Refused(p) | UpOutcome::Planned(p) => plan_json_with_install_dir(p),
                UpOutcome::Activated { activation, .. } => report_json_with_install_dir(activation),
            };
            println!("{}", serde_json::to_string_pretty(&json).unwrap_or_default());
            i32::from(!outcome.ok())
        }
    }
}

/// `ct-agent manifest link [--plan]`; returns the exit code.
pub fn link_command(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{LINK_USAGE}");
        return 0;
    }
    let plan_only = match args {
        [] => false,
        [flag] if flag == "--plan" => true,
        _ => {
            eprintln!("ct-agent manifest link: the only option is --plan\n");
            eprint!("{LINK_USAGE}");
            return 1;
        }
    };
    match run_link(&|k| std::env::var(k).ok(), plan_only) {
        Ok(link) => {
            println!("{link}");
            0
        }
        Err(e) => {
            eprintln!("ct-agent manifest link: {e}");
            1
        }
    }
}

/// A signed Binary manifest with a local bundle, and an approver -- the fixture of the `up`
/// and MCP tests (the same shape as `controls_e2e_tests`).
#[cfg(all(test, unix))]
pub(crate) mod fixture {
    use super::super::*;
    use std::collections::HashMap;

    pub struct Fixture {
        pub _tmp: tempfile::TempDir,
        pub root: PathBuf,
        pub manifest_path: PathBuf,
        pub publisher: [u8; 32],
        pub manifest_id: [u8; 32],
        pub bundle_sha: [u8; 32],
    }

    pub fn fixture() -> Fixture {
        use sha2::{Digest, Sha256};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let src = root.join("src");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("run.sh"), "#!/bin/sh\ntouch ran\necho ok\n").unwrap();
        std::fs::write(src.join("verify.sh"), "#!/bin/sh\nexit 0\n").unwrap();
        let bundle = root.join("bundle.tar.gz");
        let status = std::process::Command::new("tar")
            .args(["-czf", bundle.to_str().unwrap(), "-C", src.to_str().unwrap(), "run.sh", "verify.sh"])
            .status()
            .unwrap();
        assert!(status.success());
        let bundle_sha: [u8; 32] = Sha256::digest(std::fs::read(&bundle).unwrap()).into();
        let key = SigningKey::from_bytes(&[0x3a; 32]);
        let manifest_id = [0x4b; 32];
        let manifest = ServiceManifest::sign_new(
            &key,
            manifest_id,
            "link-e2e".to_string(),
            "0.1.0".to_string(),
            InstallerKind::Binary,
            BundleRef { url: bundle.to_str().unwrap().to_string(), sha256: bundle_sha, compose_file: "run.sh".to_string() },
            vec![],
            VerifySpec { script: "verify.sh".to_string(), timeout_secs: 30 },
            0,
            u64::MAX / 2,
            None,
            None,
        );
        let manifest_path = root.join("manifest.json");
        std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        Fixture { publisher: key.verifying_key().to_bytes(), _tmp: tmp, root, manifest_path, manifest_id, bundle_sha }
    }

    pub fn approver() -> SigningKey {
        SigningKey::from_bytes(&[0x5c; 32])
    }

    pub fn approval(fx: &Fixture, id: u8) -> controls::Approval {
        controls::sign_approval(&approver(), [id; 16], &fx.manifest_id, &fx.bundle_sha, u64::MAX / 4)
    }

    /// The operator's environment of the fixture: approvals required for risky activations,
    /// local paths allowed, unsandboxed. No project name, no approval: those come from a link.
    pub fn operator_env(fx: &Fixture, extra: &[(&str, String)]) -> super::Env {
        let mut m: HashMap<String, String> = [
            ("CT_MANIFEST_ALLOW_LOCAL_PATH", "1".to_string()),
            ("CT_MANIFEST_TRUST_ALLOWLIST", hex_encode(&fx.publisher)),
            ("CT_MANIFEST_WORK_DIR", fx.root.join("work").to_str().unwrap().to_string()),
            ("CT_ALLOW_UNSANDBOXED", "1".to_string()),
            ("CT_MANIFEST_PRINCIPAL", "ops@test".to_string()),
            ("CT_MANIFEST_APPROVERS", hex_encode(&approver().verifying_key().to_bytes())),
            ("CT_MANIFEST_APPROVAL_SCOPE", "risky".to_string()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        for (k, v) in extra {
            if v.is_empty() {
                m.remove(*k);
            } else {
                m.insert(k.to_string(), v.clone());
            }
        }
        std::sync::Arc::new(move |k: &str| m.get(k).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approval(id: u8) -> Approval {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
        controls::sign_approval(&key, [id; 16], &[0x01; 32], &[0x02; 32], 1_000)
    }

    const URL: &str = "https://registry.example/manifests/abc/manifest.json";

    #[test]
    fn build_and_parse_round_trip() {
        let approvals = vec![approval(1), approval(2)];
        for (project, plan) in [(Some("svc-1"), false), (None, true), (Some("a.b_c"), true)] {
            let link = build_link(URL, project, &approvals, plan);
            assert!(link.starts_with(&format!("{URL}#")), "{link}");
            let parsed = parse_link(&link, false).unwrap();
            assert_eq!(parsed.manifest_location, URL);
            assert_eq!(parsed.project.as_deref(), project);
            assert_eq!(parsed.approvals, approvals);
            assert_eq!(parsed.plan_only, plan);
        }
        assert_eq!(build_link(URL, None, &[], false), URL, "no parameters: the bare URL");
        let bare = parse_link(URL, false).unwrap();
        assert_eq!((bare.project, bare.approvals.len(), bare.plan_only), (None, 0, false));
        assert_eq!(parse_link(&format!("{URL}#"), false).unwrap().manifest_location, URL, "an empty fragment");
        assert_eq!(parse_link(&format!("  {URL}#project=x\n"), false).unwrap().project.as_deref(), Some("x"));
    }

    #[test]
    fn values_are_percent_decoded() {
        let p = parse_link(&format!("{URL}#%70roject=svc%2D1&pl%61n=%31"), false).unwrap();
        assert_eq!(p.project.as_deref(), Some("svc-1"));
        assert!(p.plan_only);
        let a = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&approval(3)).unwrap());
        let encoded: String = a.bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(parse_link(&format!("{URL}#approval={encoded}"), false).unwrap().approvals, [approval(3)]);
        assert!(parse_link(&format!("{URL}#project=a%2"), false).unwrap_err().contains("two hex digits"));
        assert!(parse_link(&format!("{URL}#project=a%zz"), false).unwrap_err().contains("two hex digits"));
        assert!(parse_link(&format!("{URL}#project=%ff"), false).unwrap_err().contains("UTF-8"));
        // A decoded '/' or space is still held to the project-name rules.
        assert!(parse_link(&format!("{URL}#project=a%2Fb"), false).unwrap_err().contains("not usable"));
        assert!(parse_link(&format!("{URL}#project=a+b"), false).unwrap_err().contains("'+'"));
        assert_eq!(percent_encode("a b/ä"), "a%20b%2F%C3%A4");
        assert_eq!(percent_decode(&percent_encode("a b/ä&="), "x").unwrap(), "a b/ä&=");
    }

    #[test]
    fn every_operator_setting_is_refused_by_name() {
        for key in [
            "allowlist", "trust_allowlist", "approvers", "scope", "approval_scope", "work_dir", "work-dir", "unsandboxed",
            "allow_unsandboxed", "strict", "allow_local_path", "audit_log", "principal", "env_file", "approver_key",
            "registry_url", "on_expiry", "compose_file", "STRICT",
        ] {
            let err = parse_link(&format!("{URL}#project=a&{key}=1"), false).unwrap_err();
            assert!(err.contains(&format!("{key:?}")), "{key}: {err}");
            assert!(err.contains("only from the operator's environment") && err.contains("CT_"), "{key}: {err}");
        }
        let err = parse_link(&format!("{URL}#CT_ALLOW_UNSANDBOXED=1"), false).unwrap_err();
        assert!(err.contains("\"CT_ALLOW_UNSANDBOXED\"") && err.contains("environment variables"), "{err}");
        let err = parse_link(&format!("{URL}#manifest_url=https://evil.example/m.json"), false).unwrap_err();
        assert!(err.contains("before '#'"), "{err}");
        let err = parse_link(&format!("{URL}#colour=blue"), false).unwrap_err();
        assert!(err.contains("unknown link parameter \"colour\"") && err.contains("project, approval and plan"), "{err}");
        let err = parse_link(&format!("{URL}#Project=a"), false).unwrap_err();
        assert!(err.contains("unknown link parameter \"Project\""), "keys are exact: {err}");
        let err = parse_link(&format!("{URL}#%0a=1"), false).unwrap_err();
        assert!(err.contains("\"\\n\""), "a decoded control character is shown escaped: {err}");
    }

    #[test]
    fn malformed_fragments_are_refused() {
        let cases = [
            (format!("{URL}#project=a&project=b"), "more than once"),
            (format!("{URL}#plan=1&plan=1"), "more than once"),
            (format!("{URL}#plan=0"), "the only value is 1"),
            (format!("{URL}#plan=yes"), "the only value is 1"),
            (format!("{URL}#project"), "has no value"),
            (format!("{URL}#project=a&&plan=1"), "is empty"),
            (format!("{URL}#project=a&"), "is empty"),
            (format!("{URL}#project=a#plan=1"), "second '#'"),
            (format!("{URL}#project="), "it is empty"),
            (format!("{URL}#project=.hidden"), "must not start with '.'"),
            (format!("{URL}#project=-x"), "must not start with '-'"),
            (format!("{URL}#project={}", "a".repeat(65)), "longer than 64"),
            (format!("{URL}#project=a b"), "whitespace"),
            (format!("{URL}\t#project=a"), "whitespace"),
        ];
        for (link, want) in cases {
            let err = parse_link(&link, false).unwrap_err();
            assert!(err.contains(want), "{link}: {err}");
        }
    }

    #[test]
    fn approvals_are_checked_when_parsed() {
        let one = |a: &Approval| URL_SAFE_NO_PAD.encode(serde_json::to_vec(a).unwrap());
        let nine: Vec<String> = (1..=9).map(|i| format!("approval={}", one(&approval(i)))).collect();
        let err = parse_link(&format!("{URL}#{}", nine.join("&")), false).unwrap_err();
        assert!(err.contains("at most 8"), "{err}");
        let eight = nine[..8].join("&");
        assert_eq!(parse_link(&format!("{URL}#{eight}"), false).unwrap().approvals.len(), 8);
        let twice = format!("{URL}#approval={}&approval={}", one(&approval(1)), one(&approval(1)));
        assert!(parse_link(&twice, false).unwrap_err().contains("given twice"));
        let padded = base64::engine::general_purpose::URL_SAFE.encode(serde_json::to_vec(&approval(1)).unwrap());
        if padded.ends_with('=') {
            assert!(parse_link(&format!("{URL}#approval={padded}"), false).unwrap_err().contains("without padding"));
        }
        let std_alphabet = format!("{URL}#approval=ab+/");
        assert!(parse_link(&std_alphabet, false).unwrap_err().contains("base64url"));
        let not_json = format!("{URL}#approval={}", URL_SAFE_NO_PAD.encode(b"hello"));
        assert!(parse_link(&not_json, false).unwrap_err().contains("approval #1 is not the JSON"));
        let mut extra = serde_json::to_value(approval(1)).unwrap();
        extra["scope"] = "all".into();
        let smuggled = format!("{URL}#approval={}", URL_SAFE_NO_PAD.encode(serde_json::to_vec(&extra).unwrap()));
        assert!(parse_link(&smuggled, false).unwrap_err().contains("unknown field"), "no extra field rides along");
        let huge = format!("{URL}#approval={}", "A".repeat(6000));
        assert!(parse_link(&huge, false).unwrap_err().contains("longer than an approval"));
    }

    #[test]
    fn the_location_is_held_to_the_manifest_url_rules() {
        assert!(parse_link("http://registry.example/m.json#project=a", true).unwrap_err().contains("https://"));
        assert!(parse_link("file:///etc/m.json", true).unwrap_err().contains("file://"));
        assert!(parse_link("ftp://x/m.json", true).unwrap_err().contains("unsupported scheme"));
        let local = "/srv/manifests/m.json#project=a";
        assert!(parse_link(local, false).unwrap_err().contains("CT_MANIFEST_ALLOW_LOCAL_PATH=1"));
        assert_eq!(parse_link(local, true).unwrap().manifest_location, "/srv/manifests/m.json");
        assert!(parse_link("#project=a", true).unwrap_err().contains("no manifest location"));
        assert!(parse_link("https://#project=a", false).is_err());
        assert!(parse_link(&format!("https://x.example/{}", "a".repeat(MAX_LINK_BYTES)), false)
            .unwrap_err()
            .contains("more than 16384"));
        assert!(ManifestLink::new("https://x.example/a#b", None, vec![], false, false).unwrap_err().contains("'#'"));
    }

    #[test]
    fn manifest_link_builds_from_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        let (a1, a2) = (dir.path().join("a1.json"), dir.path().join("a2.json"));
        std::fs::write(&a1, serde_json::to_string_pretty(&approval(1)).unwrap()).unwrap();
        std::fs::write(&a2, serde_json::to_vec(&approval(2)).unwrap()).unwrap();
        let approvals = format!("{}, {}", a1.display(), a2.display());
        let env = |extra: &'static [(&'static str, &'static str)], approval: Option<String>| {
            move |k: &str| -> Option<String> {
                if k == controls::APPROVAL_ENV {
                    return approval.clone();
                }
                extra.iter().find(|(key, _)| *key == k).map(|(_, v)| v.to_string())
            }
        };
        let base: &[(&str, &str)] = &[("CT_MANIFEST_URL", URL), ("CT_MANIFEST_PROJECT_NAME", "svc")];
        let link = run_link(&env(base, Some(approvals)), true).unwrap();
        let back = parse_link(&link, false).unwrap();
        assert_eq!((back.project.as_deref(), back.approvals, back.plan_only), (Some("svc"), vec![approval(1), approval(2)], true));
        assert_eq!(run_link(&env(base, None), false).unwrap(), format!("{URL}#project=svc"));

        assert!(run_link(&env(&[("CT_MANIFEST_PROJECT_NAME", "svc")], None), false).unwrap_err().contains("CT_MANIFEST_URL"));
        assert!(run_link(&env(&[("CT_MANIFEST_URL", URL)], None), false).unwrap_err().contains("CT_MANIFEST_PROJECT_NAME"));
        let missing = run_link(&env(base, Some("/nonexistent/approval.json".into())), false).unwrap_err();
        assert!(missing.contains("CT_MANIFEST_APPROVAL /nonexistent/approval.json"), "{missing}");
        std::fs::write(&a1, b"{}").unwrap();
        assert!(run_link(&env(base, Some(a1.display().to_string())), false).unwrap_err().contains("is not an approval"));
        let local: &[(&str, &str)] = &[("CT_MANIFEST_URL", "/srv/m.json"), ("CT_MANIFEST_PROJECT_NAME", "svc")];
        assert!(run_link(&env(local, None), false).unwrap_err().contains("CT_MANIFEST_ALLOW_LOCAL_PATH"));
        let local_ok: &[(&str, &str)] =
            &[("CT_MANIFEST_URL", "/srv/m.json"), ("CT_MANIFEST_PROJECT_NAME", "svc"), ("CT_MANIFEST_ALLOW_LOCAL_PATH", "1")];
        assert_eq!(run_link(&env(local_ok, None), false).unwrap(), "/srv/m.json#project=svc");
        let bad_project: &[(&str, &str)] = &[("CT_MANIFEST_URL", URL), ("CT_MANIFEST_PROJECT_NAME", "../x")];
        assert!(run_link(&env(bad_project, None), false).unwrap_err().contains("not usable"));
    }

    #[cfg(unix)]
    #[test]
    fn approval_files_are_private_and_go_away() {
        use std::os::unix::fs::PermissionsExt;
        let files = ApprovalFiles::write(&[approval(1), approval(2)]).unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&files.dir), 0o700);
        for p in &files.paths {
            assert_eq!(mode(p), 0o600);
        }
        let value = files.env_value();
        assert_eq!(value.split(',').count(), 2);
        let first: Approval = serde_json::from_slice(&std::fs::read(&files.paths[0]).unwrap()).unwrap();
        assert_eq!(first, approval(1));
        let dir = files.dir.clone();
        drop(files);
        assert!(!dir.exists());
    }
}

/// `manifest up` end to end through `run_plan_blocking` and `run_activate`.
#[cfg(all(test, unix))]
mod up_tests {
    use super::fixture::{approval, fixture, operator_env};
    use super::*;
    use crate::codec::hex_encode;
    use controls::{verify_audit_chain, AUDIT_FILE};

    fn link(fx: &super::fixture::Fixture, project: Option<&str>, approvals: &[Approval], plan: bool) -> ManifestLink {
        parse_link(&build_link(fx.manifest_path.to_str().unwrap(), project, approvals, plan), true).unwrap()
    }

    #[tokio::test]
    async fn without_an_approval_the_plan_refuses_and_nothing_is_activated() {
        let fx = fixture();
        let outcome = run_up(link(&fx, Some("noapproval"), &[], false), operator_env(&fx, &[]), false, Caller::Cli).await.unwrap();
        let UpOutcome::Refused(planned) = &outcome else { panic!("expected a plan refusal, got {outcome:?}") };
        assert!(planned.plan.refusals.iter().any(|r| r.starts_with("approval: approval required")), "{:?}", planned.plan.refusals);
        assert!(!outcome.ok());
        assert_eq!(outcome.to_json()["step"], "plan");
        assert_eq!(outcome.to_json()["plan"]["would_refuse"], true);
        assert!(!planned.install_dir.exists(), "a plan creates no directory");
        assert!(!fx.root.join("work").join(AUDIT_FILE).exists(), "nothing was activated, so nothing was recorded");
    }

    #[tokio::test]
    async fn a_link_with_an_approval_plans_and_activates_in_one_step() {
        let fx = fixture();
        let a = approval(&fx, 0x11);
        let outcome = run_up(link(&fx, Some("up-ok"), std::slice::from_ref(&a), false), operator_env(&fx, &[]), false, Caller::Cli)
            .await
            .unwrap();
        let UpOutcome::Activated { planned, activation } = &outcome else { panic!("expected an activation, got {outcome:?}") };
        assert!(!planned.plan.would_refuse());
        assert!(report_is_ok(&activation.report), "{:?}", activation.report);
        assert!(activation.install_dir.join("ran").exists(), "the bundle ran");
        assert!(activation.install_dir.ends_with("up-ok"), "the link's project names the directory");
        assert!(outcome.ok());
        let json = outcome.to_json();
        assert_eq!((json["step"].as_str(), json["activation"]["status"].as_str()), (Some("activate"), Some("ok")));
        let log = fx.root.join("work").join(AUDIT_FILE);
        assert_eq!(verify_audit_chain(&log).unwrap(), 2);
        let first: serde_json::Value = serde_json::from_str(std::fs::read_to_string(&log).unwrap().lines().next().unwrap()).unwrap();
        assert_eq!(first["approval"]["approval_ids"], serde_json::json!([a.approval_id.clone()]));
        assert_eq!(first["principal_source"], "env:CT_MANIFEST_PRINCIPAL", "a CLI `up` is not marked as MCP");

        // The same link again: the approval is spent; a new project name changes nothing about that.
        let again = run_up(link(&fx, Some("up-again"), &[a], false), operator_env(&fx, &[]), false, Caller::Cli).await.unwrap();
        // The plan checks without consuming, and it already names a spent approval: nothing is
        // activated, no directory is created.
        match &again {
            UpOutcome::Refused(planned) => {
                assert!(planned.plan.refusals.iter().any(|r| r.contains("already used")), "{:?}", planned.plan.refusals);
                assert!(!planned.install_dir.exists());
            }
            other => panic!("a spent approval must stop `up` at the plan, got {other:?}"),
        }
        assert!(!again.ok());
    }

    #[tokio::test]
    async fn plan_only_stops_after_the_plan() {
        let fx = fixture();
        let a = approval(&fx, 0x12);
        for (in_link, dry) in [(true, false), (false, true)] {
            let outcome = run_up(link(&fx, Some("planonly"), std::slice::from_ref(&a), in_link), operator_env(&fx, &[]), dry, Caller::Cli)
                .await
                .unwrap();
            assert!(matches!(outcome, UpOutcome::Planned(_)), "{outcome:?}");
            assert!(outcome.ok());
            assert!(!fx.root.join("work").join("planonly").exists());
        }
        // The approval was only checked: it still admits the real activation.
        let outcome = run_up(link(&fx, Some("planonly"), &[a], false), operator_env(&fx, &[]), false, Caller::Cli).await.unwrap();
        assert!(outcome.ok(), "{outcome:?}");
    }

    #[tokio::test]
    async fn the_project_comes_from_the_link_or_the_environment_and_is_never_guessed() {
        let fx = fixture();
        let err = run_up(link(&fx, None, &[], true), operator_env(&fx, &[]), false, Caller::Cli).await.unwrap_err();
        assert!(err.contains("project=") && err.contains("CT_MANIFEST_PROJECT_NAME"), "{err}");
        let env = operator_env(&fx, &[("CT_MANIFEST_PROJECT_NAME", "from-env".to_string())]);
        let UpOutcome::Refused(p) = run_up(link(&fx, None, &[], false), env.clone(), false, Caller::Cli).await.unwrap() else { panic!() };
        assert!(p.install_dir.ends_with("from-env"));
        let UpOutcome::Refused(p) = run_up(link(&fx, Some("from-link"), &[], false), env, false, Caller::Cli).await.unwrap() else { panic!() };
        assert!(p.install_dir.ends_with("from-link"), "the link's project wins");
    }

    #[tokio::test]
    async fn missing_operator_settings_are_named_and_a_link_cannot_supply_them() {
        let fx = fixture();
        for (var, want) in [
            ("CT_MANIFEST_TRUST_ALLOWLIST", "CT_MANIFEST_TRUST_ALLOWLIST"),
            ("CT_MANIFEST_WORK_DIR", "CT_MANIFEST_WORK_DIR"),
            ("CT_MANIFEST_APPROVAL_SCOPE", "CT_MANIFEST_APPROVAL_SCOPE"),
        ] {
            let env = operator_env(&fx, &[(var, String::new())]);
            let err = run_up(link(&fx, Some("p"), &[], false), env, false, Caller::Cli).await.unwrap_err();
            assert!(err.contains(want), "{var}: {err}");
        }
        // Approvals in a link where approvals are off: refused, not silently ignored.
        let env = operator_env(&fx, &[("CT_MANIFEST_APPROVERS", String::new()), ("CT_MANIFEST_APPROVAL_SCOPE", String::new())]);
        let err = run_up(link(&fx, Some("p"), &[approval(&fx, 1)], false), env, false, Caller::Cli).await.unwrap_err();
        assert!(err.contains("CT_MANIFEST_APPROVERS is not set"), "{err}");
        // An approval from a key that is not an approver: the plan refuses it.
        let stranger = controls::sign_approval(&ed25519_dalek::SigningKey::from_bytes(&[0x01; 32]), [9; 16], &fx.manifest_id, &fx.bundle_sha, u64::MAX / 4);
        let UpOutcome::Refused(p) = run_up(link(&fx, Some("p"), &[stranger], false), operator_env(&fx, &[]), false, Caller::Cli).await.unwrap() else {
            panic!("an approval from a stranger must not pass")
        };
        assert!(p.plan.refusals.iter().any(|r| r.contains("is not in CT_MANIFEST_APPROVERS")), "{:?}", p.plan.refusals);
        // A publisher the operator does not trust: refused, whatever the link says.
        let env = operator_env(&fx, &[("CT_MANIFEST_TRUST_ALLOWLIST", hex_encode(&[0x77; 32]))]);
        let UpOutcome::Refused(p) = run_up(link(&fx, Some("p"), &[approval(&fx, 2)], false), env, false, Caller::Cli).await.unwrap() else { panic!() };
        assert!(p.plan.refusals.iter().any(|r| r.starts_with("publisher_not_on_trust_allowlist")), "{:?}", p.plan.refusals);
    }

    #[test]
    fn a_local_link_needs_the_agents_own_flag() {
        let fx = fixture();
        let l = build_link(fx.manifest_path.to_str().unwrap(), Some("p"), &[], false);
        assert!(parse_link(&l, false).unwrap_err().contains("CT_MANIFEST_ALLOW_LOCAL_PATH=1"));
    }
}

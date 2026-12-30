//! Local service-call plumbing -- the MCP/JSON-RPC client machinery a channel session
//! drives against its LOCAL side (consolidation program: module split, slice 3 -- moved
//! verbatim out of channel_run/mod.rs; visibilities widened to pub(crate) only where the
//! parent still calls in).
//!
//! Covers: [`ChannelLocal`] (the local stream the session pumps), the one-shot and
//! PERSISTENT (#19 envelope) service-call clients, the crew/role helpers, and the
//! service-handler subprocess runner with its #200 timeout.

use super::*;
use crate::task_guard::TaskGuard;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

/// The session side of an in-process duplex plus, when one exists, the guard of the task pumping
/// the OTHER side (ct-agent#180). The four `*_local` constructors below each spawn such a pump;
/// tying its guard to the stream means the pump is aborted the moment the session drops its local
/// -- the call's lifetime IS the pump's lifetime -- instead of running on until it happens to
/// notice the duplex EOF. Aborting the pump alone does NOT stop a serve-mode handler that is
/// already running: it executes on the blocking pool (`CT_AGENT_SERVICE_HANDLER_CMD`, up to
/// [`SERVICE_HANDLER_TIMEOUT`]), which a task abort cannot reach. So the serve-mode local also
/// carries a [`HandlerCancelGuard`] (ct-agent#354): dropping the local flips the flag the running
/// handler polls, and the handler kills its child's whole process group. `From<DuplexStream>`
/// is for a caller that drives the other half itself, inline, and has no task to own.
pub(crate) struct LocalDuplex {
    stream: tokio::io::DuplexStream,
    _pump: Option<TaskGuard<()>>,
    /// ct-agent#354: cancels the service handler running for this session when the local drops.
    _handler_cancel: Option<HandlerCancelGuard>,
    /// Fired on the session's first read of this side, i.e. once the session is up (the session
    /// reads its local side only after the Noise handshake). The forward engine starts its
    /// HELLO wait from here, not from its own start (third adversarial review of #274).
    first_read: Option<tokio::sync::oneshot::Sender<()>>,
    /// ct-agent#502: set by a forward engine that ended its session on its own. The EOF this side
    /// then reads is reported as an error with that reason (see `EngineEnd`).
    engine_end: Option<super::forward_stream::EngineEnd>,
}

impl From<tokio::io::DuplexStream> for LocalDuplex {
    fn from(stream: tokio::io::DuplexStream) -> Self {
        Self { stream, _pump: None, _handler_cancel: None, first_read: None, engine_end: None }
    }
}

impl LocalDuplex {
    pub(crate) fn with_pump(stream: tokio::io::DuplexStream, pump: TaskGuard<()>) -> Self {
        Self { stream, _pump: Some(pump), _handler_cancel: None, first_read: None, engine_end: None }
    }

    /// [`Self::with_pump`] that also reports the session's first read through `first_read`.
    pub(crate) fn with_pump_and_first_read(
        stream: tokio::io::DuplexStream,
        pump: TaskGuard<()>,
        first_read: tokio::sync::oneshot::Sender<()>,
    ) -> Self {
        Self { stream, _pump: Some(pump), _handler_cancel: None, first_read: Some(first_read), engine_end: None }
    }

    /// ct-agent#354: cancel the service handler of this session (kill its process group) when
    /// this local is dropped.
    pub(crate) fn with_handler_cancel(mut self, guard: HandlerCancelGuard) -> Self {
        self._handler_cancel = Some(guard);
        self
    }

    /// Report an engine's own end (see [`super::forward_stream::EngineEnd`]) as a read error.
    pub(crate) fn with_engine_end(mut self, end: super::forward_stream::EngineEnd) -> Self {
        self.engine_end = Some(end);
        self
    }
}

impl AsyncRead for LocalDuplex {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(tx) = this.first_read.take() {
            let _ = tx.send(());
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.stream).poll_read(cx, buf);
        // EOF: the engine's end of the duplex is gone. When the engine stopped on its own account
        // that is a failure of this side, not a clean end (ct-agent#502).
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() == before {
            if let Some(reason) = this.engine_end.as_ref().and_then(super::forward_stream::EngineEnd::reason) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, reason)));
            }
        }
        polled
    }
}

impl AsyncWrite for LocalDuplex {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// The channel session's local application duplex (#135 L2.1-cli). **Pipe** mode (default) is the
/// CLI's stdin/stdout — the historical one-shot behaviour (stdin-EOF tears the session down).
/// **Serve** mode (`CT_CHANNEL_SERVE=1`) makes the channel a persistent request/response *service*:
/// the session side of an in-process duplex whose other half runs
/// [`serve_request_loop`](ct_common::a2a::serve_request_loop), so the peer can call it many times
/// over one Noise tunnel. A single enum keeps the two shapes one concrete type for the generic pump.
pub(crate) enum ChannelLocal {
    Pipe(tokio::io::Join<tokio::io::Stdin, tokio::io::Stdout>),
    Serve(LocalDuplex),
    /// ct-agent#220: a persistent, UNFRAMED duplex to a spawned handler subprocess's own
    /// stdio -- the streaming counterpart to `Serve`'s framed MCP request/response dispatch.
    /// `Err` when the handler failed to spawn, captured at construction (not lost) so every
    /// poll on this session surfaces that same failure instead of silently falling back to a
    /// different mode -- a stream handler the operator explicitly configured either runs, or
    /// the session fails loud, never a quiet downgrade to an unconfigured default.
    Stream(Result<StreamHandlerProcess, std::sync::Arc<io::Error>>),
    /// scimbe/ct-agent#255 slice 2: the channel TCP forward, either side.
    /// `Err` only ever comes from the initiate side (a bad `CT_CHANNEL_FORWARD` value, or its
    /// loopback listener failing to bind) -- captured at construction, same "fail loud on
    /// every poll, never a silent downgrade" contract as `Stream` above.
    Forward(Result<LocalDuplex, std::sync::Arc<io::Error>>),
}

/// ct-agent#220: the spawned `CT_AGENT_STREAM_HANDLER_CMD` child, kept alive alongside its
/// piped stdio for as long as the channel session pumping bytes through it is alive. Unlike
/// the request/response handler (`run_service_handler_with_timeout`, spawned fresh per call
/// and always reaped by the time it returns), a streaming handler's lifetime IS the session's
/// lifetime -- so this owns the `Child` itself and kills it on drop, rather than letting
/// `ChildStdin`/`ChildStdout` alone go out of scope, which would leave the OS process running
/// detached (`tokio::process::Child`, like `std::process::Child`, is not killed by a plain
/// drop) -- a real resource leak for a long-running `--serve` process handling many streaming
/// sessions over time.
pub(crate) struct StreamHandlerProcess {
    pub(crate) child: tokio::process::Child,
    io: tokio::io::Join<tokio::process::ChildStdout, tokio::process::ChildStdin>,
}

impl Drop for StreamHandlerProcess {
    fn drop(&mut self) {
        // Best-effort: `start_kill` is sync (just sends the signal, doesn't wait for reaping)
        // so this can't block a drop. A handler that already exited on its own (e.g. on stdin
        // EOF, once the session tears down its send side) simply errors here, which is fine --
        // nothing left to kill.
        // #183 parity: the handler runs in its own process group, so its pipeline and
        // backgrounded grandchildren go with it. `id()` is None once the child was reaped,
        // so a recycled pid is never signalled.
        #[cfg(unix)]
        if let Some(pid) = self.child.id() {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
    }
}

/// Agent secrets a handler never needs. Handlers run LLM CLIs on peer-controlled input,
/// so anything left in their environment is one prompt injection away from the peer.
///
/// This is a denylist on purpose: handlers legitimately rely on the rest of the inherited
/// environment (PATH, the LLM CLI's own credentials, ...), so a strict allowlist would break
/// them. The price is that a new secret has to be added here: the test
/// `every_secret_looking_variable_the_agent_reads_is_removed_from_handlers` fails when the code
/// reads a secret-looking `CT_*` variable that is on neither this list nor its short, justified
/// list of exceptions (a path, a public key, a switch).
const HANDLER_SECRET_ENV: &[&str] = &[
    // Not a `CT_*` name: the releases-API token `ct-agent update` reads (self_update.rs).
    "GITHUB_TOKEN",
    "CT_BOOTSTRAP",
    "CT_AGENT_TOKEN",
    "CT_AGENT_JOIN_TOKEN",
    "CT_AGENT_MASQUE_TOKEN",
    "CT_AGENT_ORIGIN_KEY",
    "CT_AGENT_SSH_OWNER_KEY",
    "CT_AGENT_SUPERVISOR_STATUS_TOKEN",
    "CT_CHANNEL_HOLDER_KEY",
    "CT_CHANNEL_NOISE_KEY",
    "CT_CHANNEL_OPERATOR_KEY",
    "CT_CP_EDGE_ADMIN_TOKEN",
    "CT_DEBUG_DIRECT_TOKEN",
    "CT_LOCAL_AUTH_PASSWORD",
    "CT_MANIFEST_HOLDER_KEY",
    "CT_MANIFEST_APPROVER_KEY",
    // Where the audit log goes and the file with its bearer token: no LLM handler needs either.
    "CT_MANIFEST_AUDIT_FORWARD_URL",
    "CT_MANIFEST_AUDIT_FORWARD_TOKEN_FILE",
    "CT_MANIFEST_REGISTRY_WRITE_TOKEN",
    "CT_OIDC_TOKEN",
    "CT_RELAY_NODE_KEY",
];

impl AsyncRead for StreamHandlerProcess {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl AsyncWrite for StreamHandlerProcess {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// ct-agent#220: spawn `CT_AGENT_STREAM_HANDLER_CMD` (via `sh -c`, same convention as
/// [`run_service_handler_with_timeout_to`]) with its stdin/stdout piped for the raw duplex
/// pump, `CT_SERVICE_TYPE` set in its env for parity with the request/response handler
/// (useful if one script backs both modes and branches on it), and stderr inherited (flows
/// straight to this process's own stderr, unprefixed -- simpler than the request/response
/// handler's bounded/prefixed forwarding; tightening this to match #105 is a reasonable
/// follow-up, not required for a correct first cut).
pub(crate) fn spawn_stream_handler(cmd: &str, service: &str) -> io::Result<StreamHandlerProcess> {
    let mut command = tokio::process::Command::new("sh");
    command
        .arg("-c")
        .arg(cmd)
        .env("CT_SERVICE_TYPE", service)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
    for key in HANDLER_SECRET_ENV {
        command.env_remove(key);
    }
    #[cfg(unix)]
    command.process_group(0);
    let mut child = command.spawn()?;
    // `.take()` on a freshly spawned `Child` whose stdin/stdout were both just requested as
    // `Stdio::piped()` above cannot actually be `None` -- but this crate's panic-free gate
    // (clippy::expect_used, native/src/lib.rs) forbids asserting that with `.expect()`, so a
    // genuinely-impossible `None` here surfaces as an honest `io::Error` instead of a panic.
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("spawned child has no piped stdout (requested Stdio::piped())"))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("spawned child has no piped stdin (requested Stdio::piped())"))?;
    Ok(StreamHandlerProcess { child, io: tokio::io::join(stdout, stdin) })
}

/// Any concrete stream a [`ChannelLocal`] variant may hold. Blanket-implemented so
/// [`ChannelLocal::io`] can return one trait object instead of every poll method repeating the
/// same six-arm match (ct-agent#402).
trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

impl ChannelLocal {
    /// The inner stream to poll, or the construction error stored for a `Stream`/`Forward`
    /// variant that failed to set up (fail loud on every poll, never a silent downgrade --
    /// see the doc comments on those two variants above).
    fn io(&mut self) -> io::Result<&mut (dyn AsyncReadWrite + Unpin)> {
        match self {
            ChannelLocal::Pipe(p) => Ok(p),
            ChannelLocal::Serve(d) => Ok(d),
            ChannelLocal::Stream(Ok(s)) => Ok(s),
            ChannelLocal::Stream(Err(e)) => Err(io::Error::new(e.kind(), e.to_string())),
            ChannelLocal::Forward(Ok(d)) => Ok(d),
            ChannelLocal::Forward(Err(e)) => Err(io::Error::new(e.kind(), e.to_string())),
        }
    }
}

impl AsyncRead for ChannelLocal {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut().io() {
            Ok(s) => Pin::new(s).poll_read(cx, buf),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncWrite for ChannelLocal {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut().io() {
            Ok(s) => Pin::new(s).poll_write(cx, buf),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().io() {
            Ok(s) => Pin::new(s).poll_flush(cx),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().io() {
            Ok(s) => Pin::new(s).poll_shutdown(cx),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

/// Serve-mode local (#135 L2.1-cli): spawn [`serve_request_loop`](ct_common::a2a::serve_request_loop)
/// with `handle` on one half of an in-process duplex and return the *session* half — the pump drives
/// it, so the peer's framed requests are answered by `handle` over the one persistent Noise tunnel.
pub(crate) fn serve_local<H, F>(handle: H) -> LocalDuplex
where
    H: FnMut(Vec<u8>) -> F + Send + 'static,
    F: std::future::Future<Output = Vec<u8>> + Send,
{
    let (session_side, serve_side) = tokio::io::duplex(1 << 16);
    // ct-agent#180: guarded -- the serve loop (and a handler it is awaiting) ends with the
    // session that owns the returned local, not whenever its next write happens to fail.
    let pump = TaskGuard::spawn(async move {
        let (mut recv, mut send) = tokio::io::split(serve_side);
        // ct-agent#115: `serve_request_loop`'s `Err` used to be silently discarded here (`let _ =`)
        // -- including `write_message`'s pre-wire rejection of an oversize response
        // (`ct_common::a2a::MAX_MESSAGE_BYTES`, 65535 bytes). That left a peer seeing a bare "early
        // eof" with zero diagnostic on this side, even under `CT_DEBUG_A2A_TIMING`. A clean peer
        // close still returns `Ok`, so this only ever fires on a genuine session-ending error.
        if let Err(e) = ct_common::a2a::serve_request_loop(&mut send, &mut recv, handle).await {
            eprintln!("ct-agent channel: serve session ended: {e}");
        }
    });
    LocalDuplex::with_pump(session_side, pump)
}

/// Call-mode local (#135 L2.3, client side): spawn a one-shot MCP client on one half of an in-process
/// duplex — write ONE JSON-RPC request, print the peer's response body, then close — and return the
/// session half for the pump. So `ct-agent channel --call <method>` = connect, invoke a peer's tool
/// once, print the JSON-RPC reply, exit.
/// One MCP request/response over a duplex's split halves (#135 L2.3 client core): frame + write the
/// request, then read + return the peer's response body. Testable in isolation; `call_local` prints
/// what it returns.
pub(crate) async fn mcp_call_over<W, R>(
    send: &mut W,
    recv: &mut R,
    method: &str,
    params: serde_json::Value,
) -> io::Result<Vec<u8>>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let request = ct_common::mcp::encode_request(1, method, params);
    ct_common::a2a::write_message(send, &request).await?;
    ct_common::noise::read_frame(recv).await
}

/// Crew-bridge c2 atom (#171/#173): call a peer's `service/<slug>` tool over an already-established
/// channel duplex and return the service's `output` string. Frames the fixed
/// `service/<slug>({input}) -> {output}` shape (#149-A.1), reads the reply, and extracts
/// `result.output`. **Fails closed:** a transport error, a JSON-RPC `error` (the service
/// rejected/failed), or a reply missing `result.output` all return `Err` — never a bogus fragment.
/// The crew bridge calls this once per role (safety_check, physics, art) over each dialed channel
/// and feeds the returned JSON into [`ct_common::crew`].
pub async fn call_role_service<W, R>(
    send: &mut W,
    recv: &mut R,
    slug: &str,
    input: &str,
) -> io::Result<String>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let params = serde_json::json!({ "name": format!("service/{slug}"), "arguments": { "input": input } });
    let body = mcp_call_over(send, recv, "tools/call", params).await?;
    let v: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if let Some(err) = v.get("error") {
        return Err(io::Error::other(format!("service/{slug} returned an error: {err}")));
    }
    v.get("result")
        .and_then(|r| r.get("output"))
        .and_then(|o| o.as_str())
        .map(String::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("service/{slug} reply missing result.output")))
}

/// Crew-bridge c2 driver (#171/#173): given already-connected channel duplexes to the three role
/// agents, run the crew end to end and return the browser's `{safety, auction, config}` — the
/// orchestration the `/crew/build` server (c3) wraps.
///
/// Order + fail-closed semantics:
/// 1. **safety_check** runs FIRST over the safety agent's channel; its output is `{ok, reason}`. A
///    `false` verdict short-circuits to a **rejection** (no fragment calls, no build) — the
///    authoritative live guard.
/// 2. **physics** then **art** run over their agents' channels (`service/text_generation`), and the
///    fragments are assembled by [`ct_common::crew`].
///
/// A transport/parse failure at any step returns `Err(reason)` — the c3 HTTP layer maps that to a
/// 5xx so the **browser fails closed to its local stand-in**. A clean policy rejection is
/// `Ok(rejected)`; a clean build is `Ok(built)`. `auction` (who won each role) is supplied by the
/// caller — the bridge derives it from a real `match_offer`/`convene`; a demo may pass the fixed crew.
pub async fn crew_build_over<S, P, A>(
    prompt: &str,
    safety_conn: S,
    physics_conn: P,
    art_conn: A,
    auction: Vec<ct_common::crew::RoleAuction>,
) -> Result<ct_common::crew::CrewBuildResponse, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
    A: AsyncRead + AsyncWrite + Unpin,
{
    // 1. safety_check — the authoritative live guard.
    let (mut sr, mut sw) = tokio::io::split(safety_conn);
    let safety_out = call_role_service(&mut sw, &mut sr, "safety_check", prompt)
        .await
        .map_err(|e| format!("safety_check service unreachable: {e}"))?;
    let verdict: serde_json::Value =
        serde_json::from_str(&safety_out).map_err(|e| format!("safety_check reply not JSON: {e}"))?;
    if verdict.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let reason = verdict.get("reason").and_then(|r| r.as_str()).unwrap_or("rejected by the safety agent");
        return Ok(ct_common::crew::CrewBuildResponse::rejected(reason.to_string()));
    }
    // 2. physics + art fragments — run CONCURRENTLY. They are independent (each only depends on
    //    safety_check having passed) and use separate channels, so their wall-clock is max(physics,
    //    art), not the sum. Measured (#173): each role's real `claude -p` is ~14s and the tunnel
    //    overhead is negligible, so sequential was safety+physics+art ≈ 40–55s; joining the two
    //    independent roles cuts it to ≈ safety + max(physics, art) ≈ ~28s.
    let physics = async {
        let (mut pr, mut pw) = tokio::io::split(physics_conn);
        call_role_service(&mut pw, &mut pr, "text_generation", prompt)
            .await
            .map_err(|e| format!("physics role unreachable: {e}"))
    };
    let art = async {
        let (mut ar, mut aw) = tokio::io::split(art_conn);
        call_role_service(&mut aw, &mut ar, "text_generation", prompt)
            .await
            .map_err(|e| format!("art role unreachable: {e}"))
    };
    let (physics_json, art_json) = tokio::join!(physics, art);
    let (physics_json, art_json) = (physics_json?, art_json?);
    // 3. assemble the real config from the fragments (fail-closed on a malformed fragment).
    let cfg = ct_common::crew::CrewConfig::from_fragment_json(&physics_json, &art_json)
        .map_err(|e| format!("crew fragments malformed: {e}"))?;
    Ok(ct_common::crew::CrewBuildResponse::built(cfg, auction))
}

pub(crate) fn call_local(method: String, params: serde_json::Value) -> LocalDuplex {
    let (session_side, serve_side) = tokio::io::duplex(1 << 16);
    // ct-agent#180: the pump's guard rides on the returned local, so a session that drops it
    // before the reply arrives aborts the pump. Its own `exit(1)` below still covers the case
    // that matters for #211 -- a failure the pump itself observes while the session is up.
    let pump = TaskGuard::spawn(async move {
        let (mut recv, mut send) = tokio::io::split(serve_side);
        match mcp_call_over(&mut send, &mut recv, &method, params).await {
            Ok(response) => println!("{}", String::from_utf8_lossy(&response)),
            // #211: a failed one-shot call (e.g. `write_message` rejecting an oversized request past
            // MAX_MESSAGE_BYTES) must exit NON-ZERO, not exit-0-with-empty-stdout — otherwise the
            // caller can't tell "the call failed" from "the call produced nothing", and a size
            // rejection surfaces downstream as a cryptic empty-output/JSON-parse failure. stderr is
            // unbuffered, so the message is out before we exit.
            Err(e) => {
                eprintln!("ct-agent channel --call: no response ({e})");
                std::process::exit(1);
            }
        }
        // Dropping serve_side EOFs the session side → the channel session ends → the process exits.
    });
    LocalDuplex::with_pump(session_side, pump)
}

/// Invoke the peer's `service/<slug>` tool with `input` over the channel's `local` duplex and return
/// the **bare** service output (`result.output`) — reusing the tested [`call_role_service`]. Unlike
/// [`call_local`]'s raw-method mode (which prints the whole JSON-RPC envelope for a caller-supplied
/// method + static params), this is the crew-native contract: one `service/<slug>` call, plain
/// output. Split out so it can be frozen-tested against an in-process serve peer.
#[cfg(test)]
pub(crate) async fn run_service_call<S>(local: S, slug: &str, input: &str) -> std::io::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (result, _local) = run_service_call_keeping_local(local, slug, input).await;
    result
}

/// [`run_service_call`], but also hands `local` back instead of dropping it -- so a caller
/// that wants to observe the result before the session actually ends (ct-agent#386:
/// `call_service_local` prints the moment the reply arrives, THEN holds `local` open for
/// [`upgrade_grace`]'s window) can do so without racing its own teardown against the result.
pub(crate) async fn run_service_call_keeping_local<S>(local: S, slug: &str, input: &str) -> (std::io::Result<String>, S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut recv, mut send) = tokio::io::split(local);
    let result = call_role_service(&mut send, &mut recv, slug, input).await;
    (result, recv.unsplit(send))
}

/// #248: a one-shot call used to drop its session (tearing the whole thing down) the INSTANT
/// the reply arrived -- structurally too fast for any concurrent relay->direct upgrade (#104's
/// in-band candidate exchange, or the relay-gate DCUtR hole-punch, both of which need real
/// network round-trips: address exchange, then a simultaneous connect attempt) to ever land,
/// even when the upgrade is actively in flight and would otherwise have succeeded.
/// Live-reproduced: dozens of real relay-gate DCUtR sessions, admission+circuit genuinely
/// established, none ever showed a completed hole-punch -- every one raced the reply against a
/// sub-200ms teardown and lost. Give a real upgrade attempt a fair window before tearing down,
/// but ONLY when one could plausibly be in flight (either upgrade mechanism configured) --
/// unconditional added latency on every call would be a real regression for latency-sensitive
/// production use (the crew bridge also drives this same one-shot path).
///
/// ct-agent#386: this used to run INSIDE [`run_service_call`], before it returned the result to
/// its caller -- so `call_service_local`'s `println!` of a successful reply was delayed by the
/// full grace window even though the result had already arrived. Callers now get the result
/// immediately and call this afterward, holding their side of the session open across it.
pub(crate) async fn upgrade_grace() {
    let upgrade_configured = std::env::var_os("CT_CHANNEL_RELAY_GATE").is_some()
        || std::env::var_os("CT_CHANNEL_CIRCUIT_RELAY").is_some()
        || std::env::var_os("CT_CHANNEL_DIRECT_UPGRADE").is_some();
    if upgrade_configured {
        // #248: 2s (the original fb5a799 value, tuned against local-loopback tests where a
        // hole-punch is near-instant) turned out too short for a REAL cross-NAT relay-gate
        // DCUtR attempt over genuine WAN paths -- live-reproduced on the bob-1<->bob-2
        // pairing after aad49fb finally got both sides' real reflexive addresses into
        // DCUtR's candidate pool: the swarm logged `Dialing` toward the peer's real address,
        // then the one-shot process exited (reply already received over the relay leg,
        // concurrently) before any `ConnectionEstablished`/`OutgoingConnectionError` for that
        // dial appeared, even with CT_DEBUG_A2A_TIMING on. A real hole-punch involves actual
        // network round-trips over the internet (address exchange, then a simultaneous
        // connect attempt, possibly retried) -- meaningfully slower than anything on
        // loopback. This is still a blind fixed sleep, not "wait for the actual upgrade
        // outcome" -- a real fix would have the channel session signal completion
        // (success/failure/timeout) instead of guessing a window, which remains open.
        const UPGRADE_GRACE: std::time::Duration = std::time::Duration::from_secs(6);
        tokio::time::sleep(UPGRADE_GRACE).await;
    }
}

/// #19: the initiator-side PERSISTENT service-call driver — the calling-side counterpart of the
/// accept side's `--serve` (#200). ONE channel session is established and then held for the
/// process's whole life; each line arriving on `lines` becomes one `service/<slug>` call over that
/// same session, answered as one NDJSON envelope line on `out`:
///
/// - success: `{"ok":true,"output":"<bare service output>"}`
/// - failure: `{"ok":false,"error":"<message>"}` — written BEFORE the `Err` return, so the
///   supervising caller always gets a structured last line to attribute, then sees the non-zero
///   exit and can re-spawn + retry the in-flight request.
///
/// Why this exists (measured, 2026-08-13): a caller making many calls to the same peer (the sort
/// arena bridge: ~1 call/second for ~95 rounds) previously paid a full join+pair+Noise handshake
/// per call via the one-shot `--call-service` — and rolled the accept side's re-park gap every
/// time, a structural 15-22% per-round transport-fault rate (#18). Holding the session makes it
/// ONE pairing per run: the gap is practically never rolled, and the per-round handshake overhead
/// disappears. The envelope (rather than raw output lines) is what keeps the stream parseable:
/// service outputs may legitimately contain anything, including newlines, so raw framing cannot
/// delimit responses — JSON-string escaping can.
///
/// The line source is an injected channel (not `stdin` directly) so the loop is testable without a
/// real process; production feeds it from a dedicated stdin-reader thread
/// ([`call_service_persistent_local`]). Returns `Ok(())` on source EOF (clean end-of-run teardown:
/// the caller closed stdin), `Err` after the first failed call — a persistent session that broke
/// mid-run is NOT silently re-dialed in-process: the process-supervision model (the bridge spawns
/// one process per RUN and can retry a round) stays the recovery layer, exactly as before, just at
/// run granularity instead of round granularity.
pub(crate) async fn run_service_calls_persistent<S, W>(
    local: S,
    slug: &str,
    lines: &mut tokio::sync::mpsc::Receiver<String>,
    out: &mut W,
    in_flight: Option<&std::sync::atomic::AtomicBool>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncWriteExt;
    let (mut recv, mut send) = tokio::io::split(local);
    while let Some(line) = lines.recv().await {
        let input = line.trim();
        if input.is_empty() {
            continue; // a blank line is a keep-alive/no-op, not a call
        }
        // ct-agent#353: mark the window in which this line has been taken off `lines` but
        // not yet answered -- the ONLY window in which dropping this future (the reconnect
        // loop's session ended) would lose the line with no envelope at all. Idle at
        // `lines.recv()` above, dropping this future is correct and lossless: the line
        // simply stays queued for the next session.
        if let Some(f) = in_flight {
            f.store(true, Ordering::SeqCst);
        }
        let result = call_role_service(&mut send, &mut recv, slug, input).await;
        if let Some(f) = in_flight {
            f.store(false, Ordering::SeqCst);
        }
        match result {
            Ok(output) => {
                let envelope = serde_json::json!({ "ok": true, "output": output });
                out.write_all(format!("{envelope}\n").as_bytes()).await?;
                out.flush().await?;
            }
            Err(e) => {
                let envelope = serde_json::json!({ "ok": false, "error": e.to_string() });
                let _ = out.write_all(format!("{envelope}\n").as_bytes()).await;
                let _ = out.flush().await;
                return Err(std::io::Error::other(format!(
                    "persistent service call failed mid-run: {e}"
                )));
            }
        }
    }
    Ok(()) // stdin EOF -> drop the halves -> the session ends cleanly
}

/// #19 production glue for [`run_service_calls_persistent`]: bridge the real process stdin into
/// the injected line channel via a dedicated blocking reader thread (tokio's async stdin is a
/// thread pool anyway, and a plain `BufRead::lines` thread is the simplest EOF-correct feed), run
/// the persistent loop against real stdout, and translate its outcome into the process contract:
/// clean source EOF ends the session (normal exit through the session driver), a mid-run call
/// failure exits non-zero AFTER the structured error envelope is out (same #211 fail-closed
/// discipline as the one-shot mode).
pub(crate) fn call_service_persistent_local(slug: String) -> LocalDuplex {
    let (session_side, serve_side) = tokio::io::duplex(1 << 16);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
    std::thread::spawn(move || {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if tx.blocking_send(l).is_err() {
                        break; // consumer gone (session over) -- stop reading
                    }
                }
                Err(_) => break,
            }
        }
        // Thread end drops `tx` -> the loop sees source EOF -> clean teardown.
    });
    // ct-agent#180: guarded. Without it a session that died left this pump parked on
    // `rx.recv()` -- the NEXT stdin line, however much later -- before it could notice.
    let pump = TaskGuard::spawn(async move {
        let mut stdout = tokio::io::stdout();
        if let Err(e) = run_service_calls_persistent(serve_side, &slug, &mut rx, &mut stdout, None).await {
            eprintln!("ct-agent channel --call-service {slug} (persistent): {e}");
            std::process::exit(1);
        }
        // Ok: serve_side was moved+dropped -> session EOF -> the process exits through the
        // normal session teardown (drain + exit 0), same as the one-shot mode's happy path.
    });
    LocalDuplex::with_pump(session_side, pump)
}

/// ct-agent#47: the internal-reconnect counterpart to [`call_service_persistent_local`] --
/// entry point for persistent `--call-service` when `CT_CHANNEL_CALL_RECONNECT` is on (the
/// default). Where that function spawns ONE admission+session attempt and exits(1) on failure,
/// this one owns a whole redial loop: the stdin-reading thread and its `mpsc` receiver are set
/// up exactly ONCE (the already-documented #248 trap -- re-entering `channel_local()`'s stdin
/// setup on every retry silently drops everything after the first attempt, since stdin is only
/// readable to EOF once), then each loop iteration builds a FRESH duplex, admits a FRESH session
/// over it via [`crate::channel_run::serving::run_one_admission_session_with_local`] (the exact
/// ladder/relay/admission logic every other caller uses, untouched), and races that admission's
/// session pump against [`run_service_calls_persistent`] driving the SAME shared receiver. A
/// stdin line that arrives mid-reconnect simply waits in the channel and is answered once the
/// next session is up, instead of being lost with the whole process the way it used to be.
///
/// Failure classification reuses #250's own `is_flapping_session`/`flapping_session_backoff`
/// (see `channel_run::errors`) rather than inventing a new backoff policy -- a session that dies
/// near-instantly repeatedly backs off exponentially (capped), exactly like the SERVE-side loop
/// already does for the same symptom class. Only a clean stdin EOF ends the process (exit 0).
pub(crate) async fn run_persistent_call_reconnect_loop(
    slug: String,
    cfg: &ChannelJoinCliConfig,
    request: &ChannelJoinRequest,
    broker_ladder: &[ChannelDialRung],
    relay_ladder: &[ChannelDialRung],
    front_door_cert: &Option<CertificateDer<'static>>,
) -> Result<(), BoxError> {
    // ct-agent#95: a persistent CALL wants to be parked when the acceptor arrives -- an
    // unbounded attempt, unlike a one-shot call's.
    // ct-agent#360: every redial reads the broker/relay as this refresher knows them now (a
    // moved edge is followed without a restart); it lives as long as the loop.
    let refresh = cfg.spawn_join_refresher();
    let refresh = refresh.as_ref();
    let admit = |local: ChannelLocal| {
        run_one_admission_session_with_local(
            cfg,
            request,
            broker_ladder,
            relay_ladder,
            front_door_cert,
            local,
            InitiateWait::Persistent,
            refresh,
        )
    };
    run_persistent_call_reconnect_loop_with(slug, cfg.call_reconnect, Some(request.grant.grant.expires_at), admit).await
}

/// [`run_persistent_call_reconnect_loop`]'s actual loop, parameterized over the admission step
/// (`admit`) so it's unit-testable without a real broker/edge -- mirrors `dial_ladder`'s own
/// injected-closure pattern (`channel_run::dialing`). See that function's doc comment for the
/// full rationale (the #248 stdin-reuse trap, the #250 backoff reuse, the select!-races-pump-
/// against-calls shape).
pub(crate) async fn run_persistent_call_reconnect_loop_with<A, Fut>(
    slug: String,
    call_reconnect: bool,
    own_expires_at: Option<u64>,
    admit: A,
) -> Result<(), BoxError>
where
    A: Fn(ChannelLocal) -> Fut,
    Fut: std::future::Future<Output = Result<(), BoxError>>,
{
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
    std::thread::spawn(move || {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if tx.blocking_send(l).is_err() {
                        break; // consumer gone (process exiting) -- stop reading
                    }
                }
                Err(_) => break,
            }
        }
        // Thread end drops `tx` -> the loop below sees source EOF -> clean teardown.
    });
    run_persistent_call_reconnect_loop_over(slug, call_reconnect, own_expires_at, admit, &mut rx, tokio::io::stdout())
        .await
}

/// The reconnect loop's core, split out one layer further so a test can feed it lines through an
/// `mpsc::Sender` it controls directly (no real stdin/process involved) and capture output via an
/// in-memory `out` instead of real stdout.
///
/// ct-agent#308: `own_expires_at` is this member's own grant expiry (`None` in tests that do not
/// watch one). Once that grant is over -- by its expiry, or an admission refusal that says so
/// (see [`own_grant_refusal`]) -- the loop ends with [`OwnGrantEnded`] (exit status 77) instead
/// of redialling for ever with a grant that never works again while stdin calls queue up
/// unanswered. Since every session ends at the own expiry (R1), that would happen at every
/// expiry, not only after a later session end.
pub(crate) async fn run_persistent_call_reconnect_loop_over<A, Fut, W>(
    slug: String,
    call_reconnect: bool,
    own_expires_at: Option<u64>,
    admit: A,
    rx: &mut tokio::sync::mpsc::Receiver<String>,
    mut out: W,
) -> Result<(), BoxError>
where
    A: Fn(ChannelLocal) -> Fut,
    Fut: std::future::Future<Output = Result<(), BoxError>>,
    W: AsyncWrite + Unpin,
{
    let retry_backoff = std::time::Duration::from_millis(200);
    let mut consecutive_flaps: u32 = 0;
    let own_end = |reason: String| -> BoxError {
        eprintln!("ct-agent channel --call-service {slug} (persistent): {reason} -- not reconnecting (#308)");
        OwnGrantEnded::boxed(reason)
    };
    let expired = |at: u64| format!("this member's channel grant expired (expires_at {at})");
    let expiry = || async move {
        match own_expires_at {
            Some(at) => {
                grant_expiry_timer(at).await;
                at
            }
            None => std::future::pending().await,
        }
    };

    loop {
        if let Some(at) = own_expires_at.filter(|&at| crate::codec::now_unix() >= at) {
            return Err(own_end(expired(at)));
        }
        let (session_side, serve_side) = tokio::io::duplex(1 << 16);
        let attempt_started = std::time::Instant::now();

        // No task to guard here: `calls` drives the other half inline (ct-agent#180).
        // ct-agent#308: inside a grant-end record, so this loop learns whose grant ended it.
        let record = GrantEndRecord::default();
        let pump = with_grant_end_record(record.clone(), admit(ChannelLocal::Serve(session_side.into())));
        // ct-agent#353: set only while `calls` is between taking a line off `rx` and writing
        // its envelope -- idle at `rx.recv()` (the common case between calls, and the whole
        // case when a session dies before ever being handed a line) this stays false, so the
        // behavior below is unchanged from before #353 in that case: drop `calls` at once,
        // the line stays queued for the next attempt.
        let in_flight = std::sync::atomic::AtomicBool::new(false);
        let calls = run_service_calls_persistent(serve_side, &slug, rx, &mut out, Some(&in_flight));
        let own_expiry = expiry();
        tokio::pin!(pump);
        tokio::pin!(calls);
        tokio::pin!(own_expiry);

        let clean_eof = tokio::select! {
            pumped = &mut pump => {
                // ct-agent#353: `calls` may be mid-`call_role_service` for a line already
                // taken from `rx` when the session ends here -- give it a bounded window to
                // notice its duplex half hit EOF and write that line's `{"ok":false}`
                // envelope (its own documented contract), instead of dropping the request
                // with no envelope at all and leaving the next session to answer a
                // DIFFERENT line as if it were this one.
                if in_flight.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = tokio::time::timeout(GRANT_TEARDOWN_BUDGET, &mut calls).await;
                }
                // ct-agent#308: this member's own grant is over -- the session's gate recorded
                // it (R1), or the edge refused the admission for it.
                if let Some(reason) = record
                    .ended()
                    .filter(|end| end.scope == GrantEndScope::Own)
                    .map(|end| end.reason)
                    .or_else(|| pumped.err().and_then(|e| own_grant_refusal(&e, own_expires_at, crate::codec::now_unix())))
                {
                    return Err(own_end(reason));
                }
                false
            }
            r = &mut calls => matches!(r, Ok(())),
            at = &mut own_expiry => {
                // The session's gate holds the same expiry (R1) and ends it the regular way
                // within the teardown budget; a session still being admitted is dropped.
                let _ = tokio::time::timeout(GRANT_TEARDOWN_BUDGET, &mut pump).await;
                // ct-agent#353: same bounded grace for an in-flight call's envelope as the
                // `pumped` branch above -- the own-expiry path ends the loop just as
                // definitively and must not silently swallow a pending request either.
                if in_flight.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = tokio::time::timeout(GRANT_TEARDOWN_BUDGET, &mut calls).await;
                }
                return Err(own_end(expired(at)));
            }
        };
        // Whichever future didn't finish is dropped here, cancelling it -- the same
        // shutdown-by-drop idiom this codebase already relies on elsewhere (e.g. the
        // shutdown-signal races in ct-edge's channel broker).

        if clean_eof {
            return Ok(());
        }

        if !call_reconnect {
            // Return, don't `std::process::exit` directly: the error envelope
            // `run_service_calls_persistent` already wrote (and flushed) for a mid-run call
            // failure happened before this point, so the process-contract from the pre-#47
            // behavior (envelope out, THEN nonzero exit) still holds once this Err propagates
            // through the normal one-shot session error path all the way to `main`'s own
            // `#[tokio::main]`-generated nonzero exit -- same observable outcome, but testable
            // without killing the test binary the way a direct `process::exit` call would.
            return Err(format!(
                "ct-agent channel --call-service {slug} (persistent): session ended, \
                 CT_CHANNEL_CALL_RECONNECT=0 -- not reconnecting (#47)"
            )
            .into());
        }

        if is_flapping_session(attempt_started.elapsed(), true) {
            consecutive_flaps += 1;
        } else {
            consecutive_flaps = 0;
        }
        let delay = equal_jitter(flapping_session_backoff(retry_backoff, consecutive_flaps), rand::random::<f64>());
        eprintln!(
            "ct-agent channel --call-service {slug} (persistent): session ended after {:?}, \
             reconnecting in {delay:?} (streak {consecutive_flaps}, #47)",
            attempt_started.elapsed()
        );
        // ct-agent#308: the own grant can run out during the backoff too.
        tokio::select! {
            biased;
            at = expiry() => return Err(own_end(expired(at))),
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// The initiator-side one-shot **service** call (#173 distributed crew topology): dial done by the
/// channel session, this drives the local side — call the peer's `service/<slug>` with `input`, print
/// the bare service output, then EOF the session so the process exits. This is exactly the
/// stdin→stdout contract the crew bridge's `CREW_*_CMD` expects, so `CREW_PHYSICS_CMD="ct-agent
/// channel"` (with `CT_CHANNEL_CALL_SERVICE=text_generation` + the source-2 channel-join env) dials
/// source-2 over the real Agent-Fabric tunnel and yields its fragment JSON — no jq/wrapper needed.
pub(crate) fn call_service_local(slug: String, input: String) -> LocalDuplex {
    let (session_side, serve_side) = tokio::io::duplex(1 << 16);
    // ct-agent#180: guarded, same reasoning as `call_local`.
    let pump = TaskGuard::spawn(async move {
        let (result, serve_side) = run_service_call_keeping_local(serve_side, &slug, &input).await;
        match result {
            // ct-agent#386: print (and flush -- stdout is line-buffered only when it's a
            // terminal; the crew bridge reads it through a pipe) the INSTANT the reply
            // arrives, rather than after `upgrade_grace`'s window. `serve_side` is still
            // held open across that window below, exactly as it was while the sleep used
            // to run before this result came back -- the #248 fix's actual guarantee (the
            // session outlives the reply by a fair margin) is unchanged, only the caller no
            // longer waits on it too.
            Ok(output) => {
                println!("{output}");
                use std::io::Write;
                let _ = std::io::stdout().flush();
                upgrade_grace().await;
            }
            // #211: fail closed AND exit NON-ZERO. Previously this only `eprintln!`'d and let the
            // process exit 0 with empty stdout — indistinguishable from "the role produced no output"
            // (the empty-stdout bugs #206/a3412fc). An oversized `input` is correctly rejected by
            // `write_message` (MAX_MESSAGE_BYTES, u16 wire ceiling) as an `Err` that propagates up
            // here; turning it into a non-zero exit lets the bridge surface the clear "message too
            // large" stderr instead of a cryptic downstream JSON-parse failure. stderr is unbuffered.
            Err(e) => {
                eprintln!("ct-agent channel --call-service {slug}: {e}");
                std::process::exit(1);
            }
        }
        drop(serve_side); // EOFs the session → the session ends.
    });
    LocalDuplex::with_pump(session_side, pump)
}

/// Parse a `CT_AGENT_SERVICES` entry (the same slugs `ct_common::mcp`'s `service/<slug>` tool
/// names use) into a [`ct_common::channel::ServiceType`]. The four fixed slugs above map to their
/// matching built-in variant; anything else becomes `ServiceType::Custom(s)` (#382 follow-up:
/// CADS-Tunnel core generalized `RequiredRole`/`convene()` beyond a closed service catalog, so a
/// pipeline designer can declare e.g. `static_analysis`/`android_instrumented_test` without a
/// CADS-Tunnel core release per new pipeline-stage type) — never silently dropped anymore. An
/// empty string still parses to nothing useful downstream but isn't specially rejected here; the
/// caller's own offer/catalog matching is still the real gate on what actually gets served.
pub(crate) fn parse_service_type(s: &str) -> Option<ct_common::channel::ServiceType> {
    use ct_common::channel::ServiceType::*;
    if s.is_empty() {
        // e.g. a stray double-comma in CT_AGENT_SERVICES -- still filtered out, same as before
        // Custom existed (an empty custom-service name is never a meaningful declaration).
        return None;
    }
    Some(match s {
        "code_generation" => CodeGeneration,
        "security_review" => SecurityReview,
        "safety_check" => SafetyCheck,
        "text_generation" => TextGeneration,
        other => Custom(other.to_string()),
    })
}

/// Bound how long a `CT_AGENT_SERVICE_HANDLER_CMD` child may run before it's killed (#149-A.1
/// serve-wiring: every other blocking step in this file is timed — `A2A_HANDSHAKE_TIMEOUT`,
/// `DIRECT_STREAM_SETUP_TIMEOUT`, `*_DRAIN_TIMEOUT` — this was the one unbounded exception, flagged
/// in review). Generous: a real LLM-backed handler can legitimately take tens of seconds.
pub(crate) const SERVICE_HANDLER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// How often a running service handler checks whether its session is gone (ct-agent#354). Bounds
/// how long a handler outlives its session; short enough to be prompt, long enough to cost nothing.
const HANDLER_CANCEL_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// ct-agent#354: "the session this handler works for is gone". Shared between the session (which
/// sets it, via [`HandlerCancelGuard`]) and the handler closure (which polls it while waiting
/// for the child). A plain sticky flag, so there is no ordering to get wrong between the child's
/// spawn and the cancel: whichever comes first, the next poll sees it.
#[derive(Clone, Default)]
pub(crate) struct HandlerCancel(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl HandlerCancel {
    pub(crate) fn cancel(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A guard that cancels this token when dropped.
    pub(crate) fn guard(&self) -> HandlerCancelGuard {
        HandlerCancelGuard(self.clone())
    }
}

/// Cancels its [`HandlerCancel`] on drop (ct-agent#354).
pub(crate) struct HandlerCancelGuard(HandlerCancel);

impl Drop for HandlerCancelGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Kill a handler child and everything it started: on Unix the whole process group (the child was
/// made its own group leader, see [`run_service_handler_cancellable_to`]), on Windows the
/// immediate child only.
fn kill_handler_tree(pid: u32) {
    // #183: `process_group(0)` made pgid == pid, and a NEGATIVE pid to kill(2) signals every
    // process in that group. Done via libc, not `Command::new("kill")`: minimal images ship no
    // `kill` binary, so the old spawn silently no-op'd there.
    #[cfg(unix)]
    unsafe {
        libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
    }
    // Windows: no raw kill-by-pid in std and no process-group equivalent -- shell out to the
    // always-present taskkill, which only reaches the immediate child, not any grandchild the
    // handler script spawned.
    #[cfg(not(unix))]
    {
        let _ = std::process::Command::new("taskkill").args(["/F", "/PID", &pid.to_string()]).status();
    }
}

/// Run the configured `CT_AGENT_SERVICE_HANDLER_CMD` for one `service/<slug>` call (#149-A.1
/// serve-wiring follow): spawn it via `sh -c`, write `input` to its stdin, and return its trimmed
/// stdout as the result. `CT_SERVICE_TYPE` is set in the child's environment so one handler script
/// can branch on which of several registered services was actually invoked. A non-zero exit, a
/// spawn/IO failure, or exceeding `timeout` becomes the tool error (surfaced to the caller as a
/// JSON-RPC error, never a panic). `timeout` is a parameter (the real call site below always passes
/// [`SERVICE_HANDLER_TIMEOUT`]) so the kill-on-timeout path is unit-testable without an actual
/// 120-second wait.
///
/// Two fixes from review, both real (caught reading `#149`'s wiring, not hypothetical):
/// - **stdin is written on its own thread**, concurrently with the wait/output-read below — writing
///   it inline, then calling `wait_with_output()`, is the textbook `std::process` pipe deadlock: an
///   `input` over the OS pipe buffer (~64 KiB) whose handler writes to stdout *before* finishing its
///   stdin read blocks both sides forever, and a consumer fully controls `input`'s size (`register_service_tools`
///   reads `args["input"]` with no cap) — a remote DoS on the provider, not just a footgun.
/// - **the child is bounded by `timeout` and killed if it's exceeded**, closing the one unbounded
///   blocking step in this file.
#[cfg(test)]
pub(crate) fn run_service_handler_with_timeout(
    cmd: &str,
    service: ct_common::channel::ServiceType,
    input: &str,
    timeout: std::time::Duration,
) -> Result<String, String> {
    run_service_handler_with_timeout_to(cmd, service, input, timeout, &mut std::io::stderr())
}

/// Upper bound on how much of one handler run's stderr is forwarded into this process's own
/// stderr (ct-agent#105 diagnosability): the TAIL of the child's stderr up to this many bytes.
/// Real handlers log heavily (an LLM CLI's whole progress chatter); the tail is what carries the
/// verdict-adjacent lines, and a runaway handler must not be able to flood `docker logs` through
/// this path.
pub(crate) const HANDLER_STDERR_PASSTHROUGH_MAX: usize = 64 * 1024;

/// A JSON-RPC 2.0 internal-error response (-32603) carrying `request`'s id when it has one.
pub(crate) fn jsonrpc_error_for(request: &[u8], message: &str) -> Vec<u8> {
    let id = serde_json::from_slice::<serde_json::Value>(request)
        .ok()
        .and_then(|v| v.get("id").cloned())
        .unwrap_or(serde_json::Value::Null);
    serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": -32603, "message": message },
    }))
    .unwrap_or_default()
}

/// A handler result larger than one channel message can never be delivered.
const HANDLER_STDOUT_MAX: usize = ct_common::a2a::MAX_MESSAGE_BYTES;
/// How much of a handler's stderr is kept in memory (its tail); the forwarding and
/// peer-facing renderings cut further.
const HANDLER_STDERR_KEEP: usize = 1024 * 1024;

/// Up to `cap` leading bytes of `r`, then drain the rest unbuffered.
fn read_head(r: &mut impl std::io::Read, cap: usize) -> Vec<u8> {
    use std::io::Read;
    let mut head = Vec::new();
    let _ = r.by_ref().take(cap as u64).read_to_end(&mut head);
    let _ = std::io::copy(r, &mut std::io::sink());
    head
}

/// The last `cap` bytes of `r`, read to EOF in fixed-size chunks.
fn read_tail(r: &mut impl std::io::Read, cap: usize) -> Vec<u8> {
    let mut tail: std::collections::VecDeque<u8> = std::collections::VecDeque::new();
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                tail.extend(&chunk[..n]);
                let excess = tail.len().saturating_sub(cap);
                tail.drain(..excess);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    tail.into()
}

/// [`run_service_handler_with_timeout`] with the diagnostic sink made explicit (ct-agent#105):
/// everything the handler child wrote to its stderr is forwarded to `diag`, line by line,
/// prefixed `service handler[<slug>] stderr: `, on BOTH the success and the non-zero-exit path.
///
/// Why: the child's stderr was only ever captured into the error string of a failed run. A
/// handler that succeeded (exit 0) had its stderr silently discarded, so `docker logs` on a
/// `--serve` container never showed a single handler-level log line -- which is exactly what made
/// ct-agent#105 (a caller-side envelope mismatch that LOOKED like a serve-side corruption) so
/// hard to localize. Production passes `std::io::stderr()` (unbuffered, so it interleaves
/// correctly with this process's own `eprintln!` lines); tests pass a `Vec<u8>`.
///
/// Not forwarded: a run killed by `timeout` (the child never finished, so `wait_with_output`
/// never returned its buffers -- the timeout error is the record of that run).
#[cfg(test)]
pub(crate) fn run_service_handler_with_timeout_to(
    cmd: &str,
    service: ct_common::channel::ServiceType,
    input: &str,
    timeout: std::time::Duration,
    diag: &mut dyn std::io::Write,
) -> Result<String, String> {
    run_service_handler_cancellable_to(cmd, service, input, timeout, diag, &HandlerCancel::default())
}

/// [`run_service_handler_with_timeout_to`] that also ends when `cancel` fires (ct-agent#354): the
/// session this call answers is gone, so nobody is left to receive the result -- the child's
/// whole process group is killed (same as on timeout) and the call returns an error promptly,
/// within [`HANDLER_CANCEL_POLL`]. The wait thread below still reaps the killed child, so no
/// zombie is left behind.
pub(crate) fn run_service_handler_cancellable_to(
    cmd: &str,
    service: ct_common::channel::ServiceType,
    input: &str,
    timeout: std::time::Duration,
    diag: &mut dyn std::io::Write,
    cancel: &HandlerCancel,
) -> Result<String, String> {
    use std::process::{Command, Stdio};
    if cancel.is_cancelled() {
        return Err("service handler cancelled: the session ended before it started".to_string());
    }
    // Reuse ct_common's own slug derivation (now `pub`, #382 follow-up) rather than a second,
    // driftable copy of this match here -- this is the SAME name the `service/<slug>` MCP tool
    // this call is answering was registered under, including the Custom(name) case.
    let slug = ct_common::mcp::service_slug(&service);
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(cmd)
        .env("CT_SERVICE_TYPE", slug.as_ref())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in HANDLER_SECRET_ENV {
        command.env_remove(key);
    }
    // #183: put the child in its OWN process group (pgid == its pid) on Unix so the timeout
    // kill below can signal the WHOLE subtree, not just the immediate `sh -c`. The handler
    // scripts shell out to a real LLM CLI as a GRANDCHILD; killing only the `sh` pid leaves an
    // orphaned (costed, running) LLM subprocess whenever the script pipes/backgrounds,
    // defeating SERVICE_HANDLER_TIMEOUT. `std::process::Command` has no process-group concept
    // on Windows, so the timeout kill there (below) only ever reaches the immediate child --
    // a narrower, documented guarantee than Unix's whole-group kill.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|e| format!("service handler spawn failed: {e}"))?;
    let pid = child.id();

    // Write stdin on its own thread so it can proceed concurrently with the wait/output-read
    // below (the deadlock fix). Best-effort: a handler that never reads stdin (or exits before
    // fully consuming it) makes this fail with a broken-pipe error, which we deliberately ignore
    // here — the child's own exit status/output is the actual verdict, not whether every stdin
    // byte landed.
    let mut stdin = child.stdin.take().ok_or("service handler: no stdin pipe")?;
    let input_owned = input.to_string();
    let _stdin_writer = std::thread::spawn(move || {
        use std::io::Write;
        let _ = stdin.write_all(input_owned.as_bytes());
    });

    // Run wait_with_output() (which itself reads stdout/stderr concurrently on its own threads —
    // std's own implementation, not reproduced here) on a background thread so this call can be
    // bounded: recv_timeout enforces SERVICE_HANDLER_TIMEOUT, and on timeout we kill the child by
    // pid (captured above, before ownership moved into the thread) so the still-running background
    // wait unblocks on its own rather than leaking a wedged process.
    // Bounded instead of `wait_with_output`: a runaway handler must not grow this process
    // without limit. stdout keeps its head (anything past the wire ceiling is an error
    // anyway), stderr its tail; both pipes are drained to EOF so the child never blocks.
    let mut stdout_pipe = child.stdout.take().ok_or("service handler: no stdout pipe")?;
    let mut stderr_pipe = child.stderr.take().ok_or("service handler: no stderr pipe")?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = std::thread::spawn(move || read_head(&mut stdout_pipe, HANDLER_STDOUT_MAX + 1));
        let err = std::thread::spawn(move || read_tail(&mut stderr_pipe, HANDLER_STDERR_KEEP));
        let status = child.wait();
        let stdout = out.join().unwrap_or_default();
        let stderr = err.join().unwrap_or_default();
        let _ = tx.send(status.map(|status| std::process::Output { status, stdout, stderr }));
    });
    // Wait in short slices so a cancel (ct-agent#354) is noticed promptly; the overall `timeout`
    // is a deadline across the slices.
    let deadline = std::time::Instant::now() + timeout;
    let output = loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left.min(HANDLER_CANCEL_POLL)) {
            Ok(result) => break result.map_err(|e| format!("service handler wait failed: {e}"))?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if cancel.is_cancelled() {
                    kill_handler_tree(pid);
                    return Err(format!("service handler cancelled: the session ended (pid {pid} killed)"));
                }
                if std::time::Instant::now() >= deadline {
                    // #183: kill the whole process GROUP so a grandchild (the LLM CLI) can't
                    // survive the timeout as an orphan.
                    kill_handler_tree(pid);
                    return Err(format!(
                        "service handler timed out after {}s (pid {pid} killed)",
                        timeout.as_secs()
                    ));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err("service handler: wait thread disconnected unexpectedly".to_string())
            }
        }
    };
    forward_handler_stderr(diag, slug.as_ref(), &output.stderr);
    if !output.status.success() {
        // ct-agent#169: this error string is what the REMOTE peer receives as the JSON-RPC
        // error. The full stderr already went to the local diagnostic sink above (the
        // operator's own log); the peer gets the exit status plus a bounded, secret-redacted
        // tail -- never an unbounded crash trace that may quote the handler's API keys.
        return Err(format!(
            "service handler exited {}: {}",
            output.status,
            peer_facing_stderr_tail(&output.stderr)
        ));
    }
    if output.stdout.len() > HANDLER_STDOUT_MAX {
        return Err(format!(
            "service handler output exceeds {HANDLER_STDOUT_MAX} bytes (the channel message ceiling)"
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if stdout.is_empty() {
        // #206: every shipped handler script unconditionally prints either its real result or a
        // fallback on every code path — an exit-0-with-empty-stdout result is never a legitimate
        // success, only a process torn down externally (e.g. OOM) between spawn and its final print,
        // after this function's own timeout-kill path (which returns Err before reaching here). Left
        // untreated, the empty string flows on as a "successful" fragment and produces a cryptic
        // downstream `serde_json` "EOF while parsing a value" instead of an honest, attributable error.
        return Err(format!(
            "service handler exited {} but produced no output (killed mid-run?)",
            output.status
        ));
    }
    Ok(stdout)
}

/// ct-agent#105: forward a finished handler child's stderr into `diag`, one prefixed line per
/// stderr line, keeping only the last [`HANDLER_STDERR_PASSTHROUGH_MAX`] bytes (a cut is
/// announced so a reader never mistakes the tail for the whole). Empty stderr writes nothing --
/// a quiet handler must not add a blank line per call. Write errors on `diag` are ignored: the
/// diagnostic must never fail the call it describes.
pub(crate) fn forward_handler_stderr(diag: &mut dyn std::io::Write, slug: &str, stderr: &[u8]) {
    if stderr.is_empty() {
        return;
    }
    let (tail, cut) = if stderr.len() > HANDLER_STDERR_PASSTHROUGH_MAX {
        (&stderr[stderr.len() - HANDLER_STDERR_PASSTHROUGH_MAX..], true)
    } else {
        (stderr, false)
    };
    if cut {
        let _ = writeln!(
            diag,
            "service handler[{slug}] stderr: [... {} bytes cut, last {HANDLER_STDERR_PASSTHROUGH_MAX} shown]",
            stderr.len() - HANDLER_STDERR_PASSTHROUGH_MAX
        );
    }
    for line in String::from_utf8_lossy(tail).lines() {
        let _ = writeln!(diag, "service handler[{slug}] stderr: {line}");
    }
    let _ = diag.flush();
}

/// ct-agent#169: how much of a FAILED handler's stderr may travel to the remote peer inside the
/// tool error -- the tail, at most this many bytes, after [`redact_secrets`]. Deliberately far
/// below [`HANDLER_STDERR_PASSTHROUGH_MAX`] (the local sink's cap): the peer needs a hint of
/// what went wrong, the operator's own log keeps the record.
pub(crate) const HANDLER_STDERR_PEER_TAIL_MAX: usize = 2 * 1024;

/// ct-agent#169: the peer-facing rendering of a failed handler's stderr -- the last
/// [`HANDLER_STDERR_PEER_TAIL_MAX`] bytes (a cut is announced), trailing whitespace trimmed,
/// every secret-shaped span masked by [`redact_secrets`]. Empty stderr renders empty.
pub(crate) fn peer_facing_stderr_tail(stderr: &[u8]) -> String {
    if stderr.is_empty() {
        return String::new();
    }
    // Redact BEFORE cutting: a cut that lands between `api_key=` and its value would
    // otherwise leave a bare value the keyword rules no longer recognise. The extra
    // look-back gives the keyword of a value straddling the cut a chance to be seen.
    let window_len = (HANDLER_STDERR_PEER_TAIL_MAX + HANDLER_STDERR_REDACT_LOOKBACK).min(stderr.len());
    let window = &stderr[stderr.len() - window_len..];
    let text = redact_secrets(String::from_utf8_lossy(window).trim_end());
    if stderr.len() <= HANDLER_STDERR_PEER_TAIL_MAX {
        return text;
    }
    let mut start = text.len().saturating_sub(HANDLER_STDERR_PEER_TAIL_MAX);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    format!(
        "[... {} bytes cut, last {HANDLER_STDERR_PEER_TAIL_MAX} shown] {}",
        stderr.len() - HANDLER_STDERR_PEER_TAIL_MAX,
        &text[start..]
    )
}

/// How far before the peer-facing cut [`peer_facing_stderr_tail`] still redacts.
const HANDLER_STDERR_REDACT_LOOKBACK: usize = 1024;

/// [`run_service_handler_with_timeout`] bound to the real [`SERVICE_HANDLER_TIMEOUT`] — the seam
/// every non-test call site uses.
#[cfg(test)]
pub(crate) fn run_service_handler(
    cmd: &str,
    service: ct_common::channel::ServiceType,
    input: &str,
) -> Result<String, String> {
    run_service_handler_with_timeout(cmd, service, input, SERVICE_HANDLER_TIMEOUT)
}

/// [`run_service_handler`] that is cancelled with its session (ct-agent#354) -- what the serve
/// registry's service tools call.
pub(crate) fn run_service_handler_cancellable(
    cmd: &str,
    service: ct_common::channel::ServiceType,
    input: &str,
    cancel: &HandlerCancel,
) -> Result<String, String> {
    run_service_handler_cancellable_to(cmd, service, input, SERVICE_HANDLER_TIMEOUT, &mut std::io::stderr(), cancel)
}

/// #19 (v0.5.0 default flip): whether `--call-service` holds ONE session and multiplexes
/// NDJSON-framed calls over it (`true`, the default) or runs the legacy one-shot
/// bare-output call (`false`). Only an explicit `0`/`false`/`no` opts out — unset,
/// empty, or anything else keeps the session mode, so a typo can never silently
/// reintroduce the one-pairing-per-call cost this flip removes.
pub(crate) fn call_persistent_enabled_from(v: Option<&str>) -> bool {
    crate::envflag::flag(v, true)
}

/// ct-agent#94: the warning to print (if any) when `CT_CHANNEL_CALL_SERVICE` is in effect and
/// `CT_CHANNEL_CALL_PARAMS` is also set -- the latter is silently ignored by this mode (it only
/// belongs to the separate `CT_CHANNEL_CALL=<method>` client). Pure and unit-testable, same
/// shape as [`call_persistent_enabled_from`] above.
pub(crate) fn call_service_params_ignored_warning(params_env_is_set: bool) -> Option<String> {
    params_env_is_set.then(|| {
        "ct-agent channel: warning: CT_CHANNEL_CALL_PARAMS is set but CT_CHANNEL_CALL_SERVICE \
         does not read it -- this mode takes its call input from stdin, not this variable \
         (ct-agent#94). For a single params-driven call instead, use CT_CHANNEL_CALL=tools/call \
         with CT_CHANNEL_CALL_PARAMS='{\"name\":\"service/<slug>\",\"arguments\":<params>}'."
            .to_string()
    })
}

/// Register the `channel/grant` tool on `reg`, backed by `operator` (2026-09-01). Split out
/// from [`channel_local`]'s --serve construction so it's directly unit-testable against a
/// bare [`ct_common::mcp::ToolRegistry`] -- no env vars, no duplex streams, no async runtime
/// needed to prove the JSON-RPC wiring (argument parsing, error propagation, response shape)
/// is correct. See [`channel_local`]'s own comment at the call site for the design rationale
/// (replaces the removed local REST-server listener; no new network listener anywhere).
pub(crate) fn register_grant_tool(
    reg: &mut ct_common::mcp::ToolRegistry,
    operator: SigningKey,
    scope: GrantScope,
    issuers: GrantIssuers,
) {
    if scope.any {
        // ct-agent#174: the pre-#174 cross-channel behaviour, kept for one release behind an
        // explicit flag. Said once per process, at registration.
        static GRANT_ANY_LINE: std::sync::Once = std::sync::Once::new();
        GRANT_ANY_LINE.call_once(|| {
            eprintln!(
                "ct-agent channel: DEPRECATED: {GRANT_ANY_ENV}=1 lets channel/grant mint grants for ANY \
                 channel under this operator key -- any admitted member of this channel can then obtain \
                 a grant for every other channel this operator signs for; this override will be removed \
                 in a later release (ct-agent#174)"
            );
        });
    }
    reg.register_tool_ctx(
        "channel/grant",
        "Issue a channel grant FOR THIS AGENT'S OWN CHANNEL. Callable only by a configured grant \
         issuer (CT_CHANNEL_GRANT_ISSUERS, else CT_CHANNEL_BRIDGE_PEER) -- refused for every other \
         admitted channel member. Arguments: {channel, holder, \
         direction, expires_in} (64-hex channel id, 64-hex member holder pubkey, \
         \"initiate\"|\"accept\", a relative duration like \"30d\" -- the same fields `channel \
         grant --interactive` prompts for). Returns {grant: <hex>}. One channel per serving \
         process (ct-agent#174): `channel` must equal the channel this process serves \
         (CT_CHANNEL_ID, CT_GRANT_CHANNEL, or the channel inside its own CT_CHANNEL_GRANT); any \
         other channel id is refused, so an admitted \
         member of this channel can never mint grants for another channel the same operator key \
         signs for.",
        ct_common::mcp::Schema::object(vec![("channel", ct_common::mcp::Prop::string().min_len(64).max_len(64).describe("the channel id, 64 hex digits; must be the channel this process serves")), ("holder", ct_common::mcp::Prop::string().min_len(64).max_len(64).describe("the member holder public key, 64 hex digits")), ("direction", ct_common::mcp::Prop::one_of(&["initiate", "accept"])), ("expires_in", ct_common::mcp::Prop::string().min_len(1).max_len(32).describe("a relative duration such as 30d"))], &["channel", "holder", "direction", "expires_in"]),
        move |ctx: &ct_common::mcp::CallContext, args: &serde_json::Value| {
            issuers.check(ctx.peer)?;
            let field = |name: &str| -> Result<&str, String> {
                args.get(name)
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| format!("missing string field `{name}`"))
            };
            let channel = field("channel")?;
            scope.check(channel)?;
            let grant = issue_grant_from_fields(
                operator.clone(),
                channel,
                field("holder")?,
                field("direction")?,
                field("expires_in")?,
            )?;
            Ok(serde_json::json!({ "grant": grant }))
        },
    );
}

/// Env var naming the channel members allowed to call `channel/grant`: their Noise public keys,
/// 64 hex each, separated by commas or whitespace.
pub(crate) const GRANT_ISSUERS_ENV: &str = "CT_CHANNEL_GRANT_ISSUERS";

/// Who may call `channel/grant`. The audit finding: the tool checked only the channel, so ANY
/// admitted member -- even one holding an initiate-only grant -- could mint operator-signed
/// grants for any holder and direction on this channel: promote itself to `accept` (and so
/// receive other members' calls), or admit strangers. Issuing grants is an operator action, so
/// the caller must be one of the Noise keys named in [`GRANT_ISSUERS_ENV`], or -- when that is
/// unset -- the configured bridge peer (`CT_CHANNEL_BRIDGE_PEER`, the operator's own portal
/// connection). With neither, every call is refused, naming what to set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct GrantIssuers {
    pub(crate) allowed: Vec<[u8; 32]>,
    /// Entries of [`GRANT_ISSUERS_ENV`] that were not 64 hex (reported once at registration).
    pub(crate) invalid: Vec<String>,
}

impl GrantIssuers {
    pub(crate) fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Read from a variable lookup (the testable seam).
    pub(crate) fn from_lookup(f: impl Fn(&str) -> Option<String>) -> Self {
        let mut issuers = Self::default();
        match f(GRANT_ISSUERS_ENV).filter(|v| !v.trim().is_empty()) {
            Some(list) => {
                for entry in list.split(|c: char| c == ',' || c.is_whitespace()).filter(|e| !e.is_empty()) {
                    match decode_hex_32_bridge_peer(entry) {
                        Some(key) => issuers.allowed.push(key),
                        None => issuers.invalid.push(entry.to_string()),
                    }
                }
            }
            None => issuers.allowed.extend(f("CT_CHANNEL_BRIDGE_PEER").and_then(|v| decode_hex_32_bridge_peer(v.trim()))),
        }
        issuers
    }

    /// Only these callers -- what a test or an explicit caller constructs.
    #[cfg(test)]
    pub(crate) fn only(keys: &[[u8; 32]]) -> Self {
        Self { allowed: keys.to_vec(), invalid: Vec::new() }
    }

    /// Refuse unless `caller` (the session's attested Noise key) is an allowed issuer.
    pub(crate) fn check(&self, caller: Option<[u8; 32]>) -> Result<(), String> {
        if self.allowed.is_empty() {
            return Err(format!(
                "channel/grant: no grant issuer is configured on this agent -- set {GRANT_ISSUERS_ENV} \
                 (the Noise public keys allowed to issue grants) or CT_CHANNEL_BRIDGE_PEER"
            ));
        }
        match caller {
            Some(peer) if self.allowed.contains(&peer) => Ok(()),
            _ => Err(format!(
                "channel/grant: caller is not an authorized grant issuer ({GRANT_ISSUERS_ENV})"
            )),
        }
    }
}

/// ct-agent#174: env var restoring `channel/grant`'s pre-#174 cross-channel issuance for one
/// release (`1`/`true`/`yes`). Logged as deprecated once per process when in effect.
pub(crate) const GRANT_ANY_ENV: &str = "CT_CHANNEL_GRANT_ANY";

/// ct-agent#174: which channel(s) this process's `channel/grant` tool may issue grants for.
/// The audit finding: `CallContext` carries no channel id and the tool had no scoping check,
/// so any admitted member of ANY channel served under one operator key could mint
/// operator-signed grants for a DIFFERENT channel. The model is one channel per serving
/// process, so the fix is the simplest possible: the caller's `channel` must equal this
/// process's own configured channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GrantScope {
    /// This process's own channel -- `CT_CHANNEL_ID`, else `CT_GRANT_CHANNEL` (the same alias
    /// order every other channel-scoped request in this crate uses), else the channel named
    /// inside this member's own `CT_CHANNEL_GRANT` (what a `--serve` session is admitted with,
    /// so it is exactly "the channel this process serves" -- and the only one of the three a
    /// typical serve deployment has set at all). `None` when none of them yields a channel: the
    /// tool then refuses every call, naming what is missing.
    pub(crate) own_channel: Option<[u8; 32]>,
    /// `CT_CHANNEL_GRANT_ANY=1`: skip the check (deprecated, one release).
    pub(crate) any: bool,
}

impl GrantScope {
    pub(crate) fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Read from a variable lookup (the testable seam). A malformed channel id is treated as
    /// unset rather than silently accepted: the tool will refuse and say what it needs.
    pub(crate) fn from_lookup(f: impl Fn(&str) -> Option<String>) -> Self {
        let own_channel = ["CT_CHANNEL_ID", "CT_GRANT_CHANNEL"]
            .into_iter()
            .find_map(&f)
            .and_then(|v| decode_hex_32_bridge_peer(v.trim()))
            .or_else(|| {
                let bytes = hex_bytes(&f("CT_CHANNEL_GRANT")?)?;
                let grant = ct_common::channel::SignedChannelGrant::decode(&bytes).ok()?;
                Some(grant.grant.channel.0)
            });
        let any = matches!(
            f(GRANT_ANY_ENV).as_deref().map(str::trim),
            Some(s) if s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
        );
        Self { own_channel, any }
    }

    /// Only this channel, no override -- what a test or an explicit caller constructs.
    #[cfg(test)]
    pub(crate) fn own(channel: [u8; 32]) -> Self {
        Self { own_channel: Some(channel), any: false }
    }

    /// Refuse unless `requested_channel_hex` is this process's own channel (or the deprecated
    /// override is on). Both refusals name what the caller can do about it.
    pub(crate) fn check(&self, requested_channel_hex: &str) -> Result<(), String> {
        if self.any {
            return Ok(());
        }
        let own = self.own_channel.ok_or_else(|| {
            "channel/grant: grant issuance needs CT_CHANNEL_ID (or CT_GRANT_CHANNEL, or this member's \
             own CT_CHANNEL_GRANT) set on this agent -- it only issues grants for its own channel \
             (ct-agent#174)"
                .to_string()
        })?;
        let requested = decode_hex_32_bridge_peer(requested_channel_hex.trim())
            .ok_or_else(|| "channel/grant: `channel` must be exactly 64 hex characters".to_string())?;
        if requested != own {
            return Err(format!(
                "channel/grant: this agent only issues grants for its own channel {}... (requested {}...) \
                 (ct-agent#174)",
                hex_prefix(&own),
                hex_prefix(&requested)
            ));
        }
        Ok(())
    }
}

/// The first four bytes of an id as 8 lowercase hex chars -- enough to tell channels apart in
/// an error line without echoing a whole id back.
fn hex_prefix(id: &[u8; 32]) -> String {
    id[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode `CT_CHANNEL_BRIDGE_PEER`'s 64 lowercase-hex chars into the raw pubkey, or `None`.
/// Chunks raw BYTES and `from_utf8`s each 2-byte chunk rather than slicing the `&str` by byte
/// offset -- the established fix for the char-boundary panic family this codebase has hit
/// repeatedly on malformed hex input (a naive `s[i..i+2]` slice panics if a multi-byte UTF-8
/// char straddles the boundary; chunking bytes first can't ever split one).
pub(crate) fn decode_hex_32_bridge_peer(s: &str) -> Option<[u8; 32]> {
    crate::codec::hex_decode(s)
}

/// ct-agent#178: every bridge tool is wrapped so ONE `bridge_call {tool, ok}` event is emitted
/// per invocation (a refused caller is `ok=false` like any other error).
fn bridge_traced(
    tool: &'static str,
    bridge_peer: [u8; 32],
    handler: impl Fn(&ct_common::mcp::CallContext, &serde_json::Value) -> Result<serde_json::Value, String>
        + Send
        + Sync
        + 'static,
) -> impl Fn(&ct_common::mcp::CallContext, &serde_json::Value) -> Result<serde_json::Value, String>
       + Send
       + Sync
       + 'static {
    move |ctx: &ct_common::mcp::CallContext, args: &serde_json::Value| {
        // ct-agent#382: the peer-gate check used to be copied into every one of the ten
        // handlers below (and in register_bridge_manifest_plan_tool); doing it once here
        // means a new bridge tool cannot be registered without the gate, and the refusal
        // text (which the tests pin per tool) is generated from `tool` instead of hand-typed.
        if ctx.peer != Some(bridge_peer) {
            let out = Err(format!("{tool}: caller is not this agent's configured bridge peer"));
            crate::events::emit(crate::events::BRIDGE_CALL, serde_json::json!({ "tool": tool, "ok": false }));
            return out;
        }
        let out = handler(ctx, args);
        crate::events::emit(crate::events::BRIDGE_CALL, serde_json::json!({ "tool": tool, "ok": out.is_ok() }));
        out
    }
}

/// Register the "Agent bridges" tool tranche (2026-09-01, CADS-Tunnel portal remote-control
/// design) on `reg`, each gated to `bridge_peer` — the ONE Noise pubkey this agent trusts as
/// its bridge (`CT_CHANNEL_BRIDGE_PEER`; today, the deployment's single shared bridge identity,
/// scimbe's explicit "simple, if secure" call over a per-account one). Every handler below is
/// `register_ctx`, not `register`: it MUST check `ctx.peer == Some(bridge_peer)` and refuse
/// otherwise, because `ChannelGrant`/`Direction`/`Rights` (crates/common/src/channel.rs) only
/// gate the transport session, not which tool a caller may invoke -- ANY channel member
/// admitted with a valid grant can otherwise call ANY registered tool (see `channel/grant`'s own
/// tool above, deliberately open to every member; these tools must NOT be). Refusing a
/// non-bridge caller is the entire security boundary "nur der richtig eingeloggte Nutzer darf
/// den Agent steuern" rests on at the agent's own admission point, independent of whatever the
/// portal itself checks. `bridge/status`, `bridge/config`, `bridge/channel-members`,
/// `bridge/allowlist-list`, `bridge/allowlist-add`, `bridge/allowlist-remove`,
/// `bridge/manifest-list`, `bridge/manifest-install` ship in this pass; `bridge/manifest-plan`
/// (scimbe/ct-agent#183, the dry run the portal shows before an install) joins them. The mutating
/// allowlist-add/remove tools ARE gated (bridge-peer-only, same as everything else here) but
/// the portal's own confirmation-before-calling UX is separate, not-yet-built work -- this
/// tool existing safely does not mean the portal should call it without one yet. Only
/// `bridge/cert-status` (needs cross-process state -- the `channel --serve` process and the
/// `certificate` renewal daemon are separate processes, not yet wired to share tier state) remains;
/// `bridge/channel-revoke` revokes one grant of this agent's own channel.
///
/// What the read-only tools return (CADS-Tunnel#763, the portal renders these directly):
/// `bridge/config` is the non-secret summary from [`bridge_config_summary`] -- role/broker/relay
/// plus `*_configured` readiness booleans and the `oidc_credential` kind, so the portal can show
/// a readiness table and grey out the tools whose prerequisites are missing BEFORE the owner
/// clicks them into an error. `bridge/manifest-list` is `{registry_url, manifests: [...]}` from
/// [`enrich_manifest_list`], each registry entry carrying an added `manifest_url` the portal can
/// hand straight back to `bridge/manifest-install` as `manifest_location`.
pub(crate) fn register_bridge_tools(reg: &mut ct_common::mcp::ToolRegistry, bridge_peer: [u8; 32]) {
    reg.register_tool_ctx(
        "bridge/status",
        "Agent bridge status: this agent's version and that the bridge gate is active. Callable \
         only by this agent's configured bridge peer (CT_CHANNEL_BRIDGE_PEER) -- refused for any \
         other channel member, even an otherwise-admitted one.",
        ct_common::mcp::Schema::empty(),
        bridge_traced("bridge/status", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, _args: &serde_json::Value| {
            Ok(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "bridge_gated": true,
            }))
        }),
    );
    reg.register_tool_ctx(
        "bridge/config",
        "This agent's own non-secret configuration summary: role, broker/relay addresses, \
         whether MASQUE fallback and channel/grant issuance are configured, plus readiness flags \
         saying which bridge tools can work from here: channel-members and allowlist-* need \
         cp_url_configured + channel_id_configured + an oidc_credential (\"env\", \"stored\" or \
         \"stored-expired-refreshable\" -- \"stored-expired\" means the login on disk can no longer be \
         refreshed and \"none\" that there is no credential at all); manifest-list needs \
         manifest_registry_configured; manifest-install additionally \
         needs manifest_trust_allowlist_configured + manifest_work_dir_configured, and \
         docker_available for compose-kind manifests. Never returns actual key/token/secret VALUES, \
         only which optional features are turned on. No arguments.",
        ct_common::mcp::Schema::empty(),
        bridge_traced("bridge/config", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, _args: &serde_json::Value| {
            Ok(bridge_config_summary(
                |k| std::env::var(k).ok(),
                crate::login::oidc_credential_state(),
                docker_on_path(),
            ))
        }),
    );
    // ct-agent#181: the four CP-backed tools below resolve the bearer through
    // `resolve_oidc_token_with_retry`, so an IdP that is briefly unreachable while the
    // stored login is being refreshed costs a retry, not a "run ct-agent login" error
    // surfaced to an unattended sidecar's operator.
    reg.register_tool_ctx(
        "bridge/channel-members",
        "List this agent's own channel's members (holder + Noise pubkey per member). Needs \
         CT_AGENT_CP_URL and CT_CHANNEL_ID (or CT_GRANT_CHANNEL) configured, plus a usable OIDC \
         credential -- CT_OIDC_TOKEN, a CT_OIDC_TOKEN_FILE, or a prior `ct-agent login` (same \
         resolution `channel register`/`channel allowlist` already use). The channel is always THIS agent's \
         own -- never caller-supplied, so a bridge peer can't use this to enumerate an unrelated \
         channel's membership. No arguments.",
        ct_common::mcp::Schema::empty(),
        bridge_traced("bridge/channel-members", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, _args: &serde_json::Value| {
            let env = |k: &str| std::env::var(k).ok();
            let cp_url = env("CT_AGENT_CP_URL")
                .ok_or_else(|| "bridge/channel-members: this agent has no CT_AGENT_CP_URL configured".to_string())?
                .trim_end_matches('/')
                .to_string();
            let channel_hex = hex_encode(&req_hex32_aliased(&env, "CT_CHANNEL_ID", "CT_GRANT_CHANNEL", "64 hex channel id")?);
            let body = tokio::runtime::Handle::current().block_on(async {
                let token = crate::login::resolve_oidc_token_with_retry(
                    crate::login::OIDC_REFRESH_RETRY_ATTEMPTS,
                    crate::login::OIDC_REFRESH_RETRY_BASE,
                )
                .await?;
                crate::http::shared()
                    .get(format!("{cp_url}/me/channels/{channel_hex}/members"))
                    .header("authorization", format!("Bearer {token}"))
                    .send()
                    .await
                    .map_err(|e| format!("GET .../channels/{channel_hex}/members: {e}"))?
                    .error_for_status()
                    .map_err(|e| format!("GET .../channels/{channel_hex}/members: {e}"))?
                    .json::<serde_json::Value>()
                    .await
                    .map_err(|e| format!("GET .../channels/{channel_hex}/members: invalid JSON response: {e}"))
            })?;
            Ok(body)
        }),
    );
    reg.register_tool_ctx(
        "bridge/channel-revoke",
        "Revoke ONE channel grant of this agent's own channel at the control plane (owner session): \
         the edge refuses it from then on and cuts relays carrying it, and a running forward ends \
         at its next re-check. Argument: {\"grant\": \"<the signed grant, hex>\"}. The grant must \
         belong to THIS agent's channel (CT_CHANNEL_ID / CT_GRANT_CHANNEL). Needs CT_AGENT_CP_URL \
         and a usable OIDC credential, like `bridge/channel-members`. The portal should confirm \
         with the owner before calling it.",
        ct_common::mcp::Schema::object(vec![("grant", ct_common::mcp::Prop::string().min_len(2).describe("the grant to revoke, hex"))], &["grant"]),
        bridge_traced("bridge/channel-revoke", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, args: &serde_json::Value| {
            let env = |k: &str| std::env::var(k).ok();
            let cp_url = env("CT_AGENT_CP_URL")
                .ok_or_else(|| "bridge/channel-revoke: this agent has no CT_AGENT_CP_URL configured".to_string())?;
            let own = req_hex32_aliased(&env, "CT_CHANNEL_ID", "CT_GRANT_CHANNEL", "64 hex channel id")?;
            let grant = args
                .get("grant")
                .and_then(|g| g.as_str())
                .ok_or_else(|| "bridge/channel-revoke: argument `grant` (hex) is required".to_string())
                .and_then(|g| super::grant_revoke::decode_grant_hex(g).map_err(|e| format!("bridge/channel-revoke: {e}")))?;
            if grant.grant.channel.0 != own {
                return Err("bridge/channel-revoke: that grant belongs to another channel than this agent's own".to_string());
            }
            let out = tokio::runtime::Handle::current().block_on(async {
                let token = crate::login::resolve_oidc_token_with_retry(
                    crate::login::OIDC_REFRESH_RETRY_ATTEMPTS,
                    crate::login::OIDC_REFRESH_RETRY_BASE,
                )
                .await?;
                super::grant_revoke::revoke_as_owner(&cp_url, &token, &grant).await
            })?;
            Ok(serde_json::json!({
                "revoked": true,
                "already": out.already,
                "grant_digest": hex_encode(&super::grant_watch::grant_digest(&grant)),
            }))
        }),
    );
    reg.register_tool_ctx(
        "bridge/allowlist-list",
        "List the e-mails allow-listed for self-service claim on this agent's own channel \
         (ChannelAllowlistRequest/ControlPlaneClient::channel_allowlist_list -- the exact \
         already-shipped call `ct-agent channel allowlist list` itself makes). No arguments.",
        ct_common::mcp::Schema::empty(),
        bridge_traced("bridge/allowlist-list", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, _args: &serde_json::Value| {
            let env = |k: &str| std::env::var(k).ok();
            let emails = tokio::runtime::Handle::current().block_on(async {
                let token = crate::login::resolve_oidc_token_with_retry(
                    crate::login::OIDC_REFRESH_RETRY_ATTEMPTS,
                    crate::login::OIDC_REFRESH_RETRY_BASE,
                )
                .await?;
                let req = ChannelAllowlistRequest::from_lookup_with_token(env, token)?;
                ct_control_plane::client::ControlPlaneClient::new(req.cp_url.clone())
                    .channel_allowlist_list(&req.channel_hex, &req.token)
                    .await
                    .map_err(|e| e.to_string())
            })?;
            Ok(serde_json::json!({ "emails": emails }))
        }),
    );
    reg.register_tool_ctx(
        "bridge/allowlist-add",
        "Allow-list an e-mail for self-service claim on this agent's own channel. Arguments: \
         {email}. Same call `ct-agent channel allowlist add <email>` already makes \
         (ControlPlaneClient::channel_allowlist_add) -- owner-scoped by the resolved OIDC \
         bearer token, not by anything the caller supplies.",
        ct_common::mcp::Schema::object(vec![("email", ct_common::mcp::Prop::string().min_len(3).max_len(254).describe("the e-mail address to allow"))], &["email"]),
        bridge_traced("bridge/allowlist-add", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, args: &serde_json::Value| {
            let email = args
                .get("email")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "bridge/allowlist-add: missing string field `email`".to_string())?
                .to_string();
            let env = |k: &str| std::env::var(k).ok();
            tokio::runtime::Handle::current().block_on(async {
                let token = crate::login::resolve_oidc_token_with_retry(
                    crate::login::OIDC_REFRESH_RETRY_ATTEMPTS,
                    crate::login::OIDC_REFRESH_RETRY_BASE,
                )
                .await?;
                let req = ChannelAllowlistRequest::from_lookup_with_token(env, token)?;
                ct_control_plane::client::ControlPlaneClient::new(req.cp_url.clone())
                    .channel_allowlist_add(&req.channel_hex, &email, &req.token)
                    .await
                    .map_err(|e| e.to_string())
            })?;
            Ok(serde_json::json!({ "allow_listed": email }))
        }),
    );
    reg.register_tool_ctx(
        "bridge/allowlist-remove",
        "Remove an e-mail from this agent's own channel's self-service allow-list. Arguments: \
         {email}. Same call `ct-agent channel allowlist remove <email>` already makes \
         (ControlPlaneClient::channel_allowlist_remove) -- owner-scoped by the resolved OIDC \
         bearer token, not by anything the caller supplies. Does NOT revoke an already-claimed \
         membership -- only stops a NEW claim of that e-mail going forward.",
        ct_common::mcp::Schema::object(vec![("email", ct_common::mcp::Prop::string().min_len(3).max_len(254).describe("the e-mail address to remove"))], &["email"]),
        bridge_traced("bridge/allowlist-remove", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, args: &serde_json::Value| {
            let email = args
                .get("email")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "bridge/allowlist-remove: missing string field `email`".to_string())?
                .to_string();
            let env = |k: &str| std::env::var(k).ok();
            tokio::runtime::Handle::current().block_on(async {
                let token = crate::login::resolve_oidc_token_with_retry(
                    crate::login::OIDC_REFRESH_RETRY_ATTEMPTS,
                    crate::login::OIDC_REFRESH_RETRY_BASE,
                )
                .await?;
                let req = ChannelAllowlistRequest::from_lookup_with_token(env, token)?;
                ct_control_plane::client::ControlPlaneClient::new(req.cp_url.clone())
                    .channel_allowlist_remove(&req.channel_hex, &email, &req.token)
                    .await
                    .map_err(|e| e.to_string())
            })?;
            Ok(serde_json::json!({ "removed": email }))
        }),
    );
    reg.register_tool_ctx(
        "bridge/manifest-list",
        "List manifests available from this agent's configured registry (CT_MANIFEST_REGISTRY_URL). \
         Returns {registry_url, manifests: [...]}: the registry's own entries (manifest_id, \
         publisher_pubkey, name, version, guardrail_verdict, published_at) each with an added \
         `manifest_url` ({registry_url}/manifests/{manifest_id}) that bridge/manifest-install accepts \
         as `manifest_location` verbatim. An entry's `installer_kind`, where the registry reports one, \
         is \"compose\" (sandboxed, Docker) or \"binary\" (raw, bare executable) -- the portal's picker \
         surfaces this directly, no separate flag. No arguments.",
        ct_common::mcp::Schema::empty(),
        bridge_traced("bridge/manifest-list", bridge_peer, move |_ctx: &ct_common::mcp::CallContext, _args: &serde_json::Value| {
            let registry_url = std::env::var("CT_MANIFEST_REGISTRY_URL")
                .map_err(|_| "bridge/manifest-list: this agent has no CT_MANIFEST_REGISTRY_URL configured".to_string())?
                .trim_end_matches('/')
                .to_string();
            let body = tokio::runtime::Handle::current()
                .block_on(async {
                    crate::http::shared()
                        .get(format!("{registry_url}/manifests"))
                        .send()
                        .await
                        .map_err(|e| format!("GET {registry_url}/manifests: {e}"))?
                        .error_for_status()
                        .map_err(|e| format!("GET {registry_url}/manifests: {e}"))?
                        .json::<serde_json::Value>()
                        .await
                        .map_err(|e| format!("GET {registry_url}/manifests: invalid JSON response: {e}"))
                })?;
            Ok(enrich_manifest_list(&registry_url, body))
        }),
    );
    register_bridge_manifest_install_tool(reg, bridge_peer, |k| std::env::var(k).ok());
    register_bridge_manifest_plan_tool(reg, bridge_peer, |k| std::env::var(k).ok());
}

/// The most approvals one bridge call may present (`approvals`).
pub(crate) const BRIDGE_MAX_APPROVALS: u64 = 8;

/// The `approvals` argument of `bridge/manifest-install`/`-plan`: up to [`BRIDGE_MAX_APPROVALS`]
/// approval objects, each exactly the JSON `ct-agent manifest approve` prints.
fn bridge_approvals_prop() -> ct_common::mcp::Prop {
    use ct_common::mcp::{Prop, Schema};
    let hex = |n: u64, what: &str| Prop::string().min_len(n).max_len(n).describe(what);
    Prop::array(Prop::object(Schema::object(
        vec![
            ("approval_id", hex(32, "32 hex, the approval's one-time id")),
            ("manifest_id", hex(64, "64 hex, the manifest approved")),
            ("bundle_sha256", hex(64, "64 hex, the bundle approved")),
            ("expires_at", Prop::integer().min(0).describe("unix seconds after which the approval is void")),
            ("approver_pubkey", hex(64, "64 hex, the approver's public key")),
            ("signature", hex(128, "128 hex ed25519 signature")),
        ],
        &["approval_id", "manifest_id", "bundle_sha256", "expires_at", "approver_pubkey", "signature"],
    )))
    .max_items(BRIDGE_MAX_APPROVALS)
    .describe(
        "optional; approvals as `ct-agent manifest approve` prints them, for an agent that asks for approvals \
         (CT_MANIFEST_APPROVERS); they replace the agent's own CT_MANIFEST_APPROVAL for this call",
    )
}

/// Approvals a bridge caller presented, each written to its own 0600 file in a fresh 0700
/// directory under the system temp dir, so `CT_MANIFEST_APPROVAL` can name them exactly like an
/// operator's own files. The directory is removed when this is dropped; a consumed approval is
/// recorded under `<CT_MANIFEST_WORK_DIR>/.ct-agent-approvals/`, not here.
pub(crate) struct BridgeApprovals {
    dir: Option<std::path::PathBuf>,
    /// `None`: the caller sent no `approvals` (the agent's own CT_MANIFEST_APPROVAL applies, as
    /// before). `Some(list)`: the caller's approvals, and only those.
    csv: Option<Option<String>>,
}

impl Drop for BridgeApprovals {
    fn drop(&mut self) {
        if let Some(dir) = &self.dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

impl BridgeApprovals {
    /// Parse and write `args.approvals`. Only the approvals come from the caller: approvers,
    /// scope, the required count and everything else stay this agent's own (`env`).
    pub(crate) fn from_args(
        tool: &str,
        args: &serde_json::Value,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        use crate::manifest_run::controls::{Approval, APPROVERS_ENV, APPROVAL_ENV};
        let Some(list) = args.get("approvals") else { return Ok(Self { dir: None, csv: None }) };
        let list = list.as_array().ok_or_else(|| format!("{tool}: `approvals` must be an array"))?;
        if list.len() as u64 > BRIDGE_MAX_APPROVALS {
            return Err(format!("{tool}: at most {BRIDGE_MAX_APPROVALS} approvals per call"));
        }
        if list.is_empty() {
            return Ok(Self { dir: None, csv: Some(None) });
        }
        if env(APPROVERS_ENV).is_none_or(|v| v.trim().is_empty()) {
            return Err(format!(
                "{tool}: `approvals` given, but this agent asks for none ({APPROVERS_ENV} is not set on it) -- call \
                 without `approvals`"
            ));
        }
        let approvals = list
            .iter()
            .enumerate()
            .map(|(i, v)| {
                serde_json::from_value::<Approval>(v.clone())
                    .map_err(|e| format!("{tool}: approvals[{i}] is not an approval as `manifest approve` prints it: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut id = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
        let dir = std::env::temp_dir().join(format!("ct-agent-bridge-approvals-{}", hex_encode(&id)));
        if dir.to_string_lossy().contains(',') {
            return Err(format!(
                "{tool}: the temp directory {} contains ',' and cannot be listed in {APPROVAL_ENV}",
                dir.display()
            ));
        }
        // `mut` is only needed for the Unix mode (Windows builds run with -D warnings).
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).map_err(|e| format!("{tool}: create {}: {e}", dir.display()))?;
        let mut me = Self { dir: Some(dir.clone()), csv: None };
        let mut paths = Vec::new();
        for (i, a) in approvals.iter().enumerate() {
            let path = dir.join(format!("approval-{i}.json"));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let body = serde_json::to_vec(a).map_err(|e| format!("{tool}: serialize approvals[{i}]: {e}"))?;
            options
                .open(&path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, &body))
                .map_err(|e| format!("{tool}: write {}: {e}", path.display()))?;
            paths.push(path.to_string_lossy().into_owned());
        }
        me.csv = Some(Some(paths.join(",")));
        Ok(me)
    }

    /// The `CT_MANIFEST_APPROVAL` value for this call, when the caller decides it.
    pub(crate) fn lookup(&self, key: &str) -> Option<Option<String>> {
        (key == crate::manifest_run::controls::APPROVAL_ENV).then(|| self.csv.clone()).flatten()
    }
}

/// The audit principal of a bridge call: the channel-authenticated caller, never the OS user.
fn bridge_principal(ctx: &ct_common::mcp::CallContext) -> crate::manifest_run::controls::Principal {
    match ctx.peer {
        Some(peer) => crate::manifest_run::controls::Principal {
            name: format!("channel:{}", hex_encode(&peer)),
            source: "channel_grant",
        },
        // Unreachable behind `bridge_traced`'s gate; never the OS user regardless.
        None => crate::manifest_run::controls::Principal { name: "unknown".to_string(), source: "unknown" },
    }
}

/// `bridge/manifest-install`. Split out of [`register_bridge_tools`] (which registers it with the
/// real process environment) so the env lookup is injectable, like
/// [`register_bridge_manifest_plan_tool`].
pub(crate) fn register_bridge_manifest_install_tool(
    reg: &mut ct_common::mcp::ToolRegistry,
    bridge_peer: [u8; 32],
    env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
) {
    reg.register_tool_ctx(
        "bridge/manifest-install",
        "Install a manifest from this agent's configured registry. Arguments: {manifest_location, \
         project_name, approvals?} (a URL/id from bridge/manifest-list's output, and an isolated project name \
         for THIS install -- the same explicit, no-default choice `ct-agent manifest activate` \
         itself always requires). The project name isolates the docker compose project AND selects \
         the per-activation directory <CT_MANIFEST_WORK_DIR>/<project_name> the bundle is unpacked \
         into, which is refused unless it is absent or empty (#165) -- so a second install can never \
         overwrite the first's files; reuse of a project name is an error, not a silent replace. \
         Trust allowlist, work directory, and registry-ledger config all come from this agent's OWN \
         configuration (CT_MANIFEST_TRUST_ALLOWLIST[_FILE]/CT_MANIFEST_WORK_DIR/CT_MANIFEST_*), \
         never from the caller -- the portal picks WHICH manifest, never WHO is trusted to publish \
         one. When this agent asks for approvals (CT_MANIFEST_APPROVERS, CT_MANIFEST_APPROVAL_SCOPE, \
         CT_MANIFEST_APPROVALS_REQUIRED -- all its own, never the caller's), `approvals` carries up to 8 \
         approval objects exactly as `ct-agent manifest approve` prints them; each is consumed once. \
         The audit log records the caller as principal channel:<its channel key>. Returns the same \
         structured InstallReport `ct-agent manifest activate` prints, plus \
         `install_dir`. Refused unconditionally, for every caller including the bridge peer, when \
         this agent's own CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL is set -- the owner's own \
         opt-out, independent of who the bridge peer or trust allowlist otherwise trust. A binary \
         manifest is installed FAIL CLOSED (#183): refused when no sandbox backend is usable on \
         this host, unless the agent's OWN process environment carries CT_ALLOW_UNSANDBOXED=1 -- \
         that opt-out is inherited from the agent's environment and is never caller-controlled. \
         Call bridge/manifest-plan first to see the verdict without installing.",
        ct_common::mcp::Schema::object(
            vec![
                ("manifest_location", ct_common::mcp::Prop::string().min_len(1).max_len(2048).describe("where the signed manifest is fetched from")),
                ("project_name", ct_common::mcp::Prop::string().min_len(1).max_len(128).describe("the project to install it as")),
                ("approvals", bridge_approvals_prop()),
            ],
            &["manifest_location", "project_name"],
        ),
        bridge_traced("bridge/manifest-install", bridge_peer, move |ctx: &ct_common::mcp::CallContext, args: &serde_json::Value| {
            if env("CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL").is_some() {
                return Err(
                    "bridge/manifest-install: disabled on this agent (CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL \
                     is set) -- unset it locally to allow remote manifest installs again"
                        .to_string(),
                );
            }
            let manifest_location = args
                .get("manifest_location")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "bridge/manifest-install: missing string field `manifest_location`".to_string())?
                .to_string();
            let project_name = args
                .get("project_name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "bridge/manifest-install: missing string field `project_name`".to_string())?
                .to_string();
            // Kept alive until the activation returns: the files are read inside its gate.
            let approvals = BridgeApprovals::from_args("bridge/manifest-install", args, &env)?;
            // Every OTHER field (trust allowlist, work dir, registry ledger config, approvers and
            // the approval scope) still comes from this agent's own process environment, exactly
            // like `ct-agent manifest activate` -- only which manifest, what to isolate it as and
            // the approvals presented are caller-supplied. That includes
            // `CT_MANIFEST_ALLOW_LOCAL_PATH` (ct-agent#170): the `other` arm below is what makes
            // the https://-only policy in `ActivateCliConfig::from_lookup` read the local-path
            // opt-in from THIS process, so a caller-supplied `manifest_location` can never be a
            // filesystem probe unless the agent's owner allowed local paths.
            let mut cfg = crate::manifest_run::ActivateCliConfig::from_lookup(|k| match k {
                "CT_MANIFEST_URL" => Some(manifest_location.clone()),
                "CT_MANIFEST_PROJECT_NAME" => Some(project_name.clone()),
                other => approvals.lookup(other).unwrap_or_else(|| env(other)),
            })?;
            cfg.principal = bridge_principal(ctx);
            let activation = tokio::runtime::Handle::current().block_on(crate::manifest_run::run_activate(cfg))?;
            drop(approvals);
            Ok(crate::manifest_run::report_json_with_install_dir(&activation))
        }),
    );
}

/// `bridge/manifest-plan` (scimbe/ct-agent#183): the dry run of `bridge/manifest-install`, so the
/// portal can show what an install WOULD do -- and every reason it would be refused -- before
/// the owner clicks install. Split out of [`register_bridge_tools`] (which registers it with
/// the real process environment) so the env lookup is injectable: the plan's whole config
/// (trust allowlist, work dir, sandbox opt-out) comes from `env`, and a test can supply one
/// without touching process-global state. The handler runs the blocking plan inline: the
/// registry's `dispatch_ctx` already executes on Tokio's blocking pool (see `channel_local`),
/// and a plan does nothing async -- no ledger POST, no docker -- so there is nothing to await.
/// Never accepts a compose-file path from the caller: a local path would let the bridge peer
/// point the static scan at any file this agent can read.
pub(crate) fn register_bridge_manifest_plan_tool(
    reg: &mut ct_common::mcp::ToolRegistry,
    bridge_peer: [u8; 32],
    env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
) {
    reg.register_tool_ctx(
        "bridge/manifest-plan",
        "Dry-run a manifest install (#183): what bridge/manifest-install WOULD do on this agent's \
         host, computed without fetching a bundle, creating a directory, or running anything (a \
         binary manifest probes the sandbox backend, nothing more). Arguments: {manifest_location, \
         project_name, approvals?}, exactly as bridge/manifest-install takes them (the approvals are \
         checked, never consumed: a spent or missing one is a refusal). Returns the plan JSON: \
         `backend` (the sandbox backend a binary run would use; null for compose or an unsandboxed \
         opt-out run), `argv_preview` (secret values redacted), `compose_overrides` (the hardening \
         every compose service must carry), `refusals` (EVERY reason the install would be rejected, \
         in the order the checks run: signature/expiry and trust allowlist first, then the \
         environment contract, the sandbox requirement, and the compose guardrails when the compose \
         text is available), plus `would_refuse`, `install_dir` and `manifest_id`. The static \
         compose scan is skipped here (the bundle is not fetched and no caller-supplied file is ever \
         read); the real install scans the unpacked bundle. Trust allowlist, work directory and the \
         CT_ALLOW_UNSANDBOXED opt-out come from this agent's OWN environment, never from the caller. \
         Not gated by CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL: a plan installs nothing.",
        ct_common::mcp::Schema::object(
            vec![
                ("manifest_location", ct_common::mcp::Prop::string().min_len(1).max_len(2048).describe("where the signed manifest is fetched from")),
                ("project_name", ct_common::mcp::Prop::string().min_len(1).max_len(128).describe("the project to plan it as")),
                ("approvals", bridge_approvals_prop()),
            ],
            &["manifest_location", "project_name"],
        ),
        bridge_traced("bridge/manifest-plan", bridge_peer, move |ctx: &ct_common::mcp::CallContext, args: &serde_json::Value| {
            let manifest_location = args
                .get("manifest_location")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "bridge/manifest-plan: missing string field `manifest_location`".to_string())?
                .to_string();
            let project_name = args
                .get("project_name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "bridge/manifest-plan: missing string field `project_name`".to_string())?
                .to_string();
            let approvals = BridgeApprovals::from_args("bridge/manifest-plan", args, &env)?;
            let mut cfg = crate::manifest_run::PlanCliConfig::from_lookup(|k| match k {
                "CT_MANIFEST_URL" => Some(manifest_location.clone()),
                "CT_MANIFEST_PROJECT_NAME" => Some(project_name.clone()),
                // Never a caller path (see the doc above); `create`'s meaning of this variable
                // in the agent's environment is a path INSIDE a bundle and must not be scanned.
                "CT_MANIFEST_COMPOSE_FILE" => None,
                other => approvals.lookup(other).unwrap_or_else(|| env(other)),
            })?;
            cfg.activate.principal = bridge_principal(ctx);
            let planned = crate::manifest_run::run_plan_blocking(cfg)?;
            drop(approvals);
            Ok(crate::manifest_run::plan_json_with_install_dir(&planned))
        }),
    );
}

/// The `bridge/config` tool's whole answer, built purely from `env` (a `CT_*` lookup), the
/// OIDC credential's state (`crate::login::oidc_credential_state`, judged without refreshing),
/// and whether `docker` is on PATH -- so the readiness logic is unit-testable without touching
/// the process environment (CADS-Tunnel#763). Only ever reports non-secret values: addresses/role
/// as-is, everything else as a presence boolean or, for the OIDC credential, WHICH kind and
/// state (ct-agent#181): `"env"` = `CT_OIDC_TOKEN` or a `CT_OIDC_TOKEN_FILE`, `"stored"` = a usable
/// login on disk, `"stored-expired-refreshable"` = one the next call will refresh,
/// `"stored-expired"` = one that can no longer be refreshed (re-login or `CT_OIDC_TOKEN_FILE`
/// needed), `"none"` -- the same precedence `crate::login::resolve_oidc_token` applies, and the
/// three pre-#181 spellings unchanged. The `*_configured` flags mirror exactly what each bridge
/// tool checks before it can work: `bridge/channel-members` and `bridge/allowlist-*` need
/// `cp_url_configured` + `channel_id_configured` + a credential; `bridge/manifest-list` needs
/// `manifest_registry_configured`; `bridge/manifest-install` (and `bridge/manifest-plan`) also needs
/// `manifest_trust_allowlist_configured` + `manifest_work_dir_configured`, and `docker_available`
/// for compose-kind manifests. A `bool` can't leak a secret, so the portal may render this table
/// freely.
pub(crate) fn bridge_config_summary(
    env: impl Fn(&str) -> Option<String>,
    oidc: crate::login::OidcCredentialState,
    docker_on_path: bool,
) -> serde_json::Value {
    let set = |k: &str| env(k).is_some_and(|v| !v.trim().is_empty());
    let masque_configured = [
        "CT_AGENT_MASQUE_PROXY",
        "CT_AGENT_MASQUE_SNI_HOST",
        "CT_AGENT_MASQUE_TARGET",
        "CT_AGENT_MASQUE_TOKEN",
    ]
    .iter()
    .all(|&k| env(k).is_some());
    let oidc_credential = oidc.as_str();
    serde_json::json!({
        "role": env("CT_CHANNEL_ROLE"),
        "broker": env("CT_CHANNEL_BROKER"),
        "relay": env("CT_CHANNEL_RELAY"),
        "direct_upgrade": env("CT_CHANNEL_DIRECT_UPGRADE").is_some(),
        "masque_fallback_configured": masque_configured,
        "grant_issuance_configured": env("CT_CHANNEL_OPERATOR_KEY").is_some(),
        "manifest_registry_configured": env("CT_MANIFEST_REGISTRY_URL").is_some(),
        "manifest_install_disabled": env("CT_CHANNEL_BRIDGE_DISABLE_MANIFEST_INSTALL").is_some(),
        "cp_url_configured": set("CT_AGENT_CP_URL"),
        "channel_id_configured": env("CT_CHANNEL_ID").is_some() || env("CT_GRANT_CHANNEL").is_some(),
        "oidc_credential": oidc_credential,
        "manifest_trust_allowlist_configured": env("CT_MANIFEST_TRUST_ALLOWLIST").is_some()
            || env("CT_MANIFEST_TRUST_ALLOWLIST_FILE").is_some(),
        "manifest_work_dir_configured": env("CT_MANIFEST_WORK_DIR").is_some(),
        "docker_available": docker_on_path,
    })
}

/// Whether a `docker` executable sits in one of this process's `PATH` directories -- i.e. whether
/// a compose-kind manifest could be installed from here at all (CADS-Tunnel#763). A pure
/// filesystem probe, deliberately NOT a `docker version` subprocess: `bridge/config` is a cheap
/// read-only status call and must not spawn anything (or hang on a wedged daemon socket).
fn docker_on_path() -> bool {
    std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).any(|dir| dir.join("docker").is_file()))
        .unwrap_or(false)
}

/// Shape the registry's `GET {registry_url}/manifests` answer into `bridge/manifest-list`'s
/// result (CADS-Tunnel#763): `{registry_url, manifests}`. When `body` is the registry's JSON
/// array, every object entry with a string `manifest_id` gains a `manifest_url` of
/// `{registry_url}/manifests/{manifest_id}` -- the exact `manifest_location`
/// `bridge/manifest-install` (and `ct-agent manifest activate`) accept -- unless the registry
/// already supplied one, which is then left untouched; non-object elements pass through as-is. A
/// non-array `body` (an older/other registry shape) is wrapped under `manifests` unchanged
/// rather than dropped, so the portal always sees the same envelope.
pub(crate) fn enrich_manifest_list(registry_url: &str, body: serde_json::Value) -> serde_json::Value {
    let manifests = match body {
        serde_json::Value::Array(entries) => serde_json::Value::Array(
            entries
                .into_iter()
                .map(|entry| match entry {
                    serde_json::Value::Object(mut obj) => {
                        let id = obj.get("manifest_id").and_then(|v| v.as_str()).map(str::to_string);
                        if let Some(id) = id.filter(|_| !obj.contains_key("manifest_url")) {
                            obj.insert(
                                "manifest_url".to_string(),
                                serde_json::Value::String(format!("{registry_url}/manifests/{id}")),
                            );
                        }
                        serde_json::Value::Object(obj)
                    }
                    other => other,
                })
                .collect(),
        ),
        other => other,
    };
    serde_json::json!({
        "registry_url": registry_url,
        "manifests": manifests,
    })
}

/// The serve-mode local for `reg` (#135 L2.3): each framed request is dispatched against the
/// tool registry on the blocking pool, and the response is the JSON-RPC reply. `cancel` is the
/// token the registry's service handlers poll; it fires when the returned local is dropped, i.e.
/// when the session ends (ct-agent#354).
pub(crate) fn serve_registry_local(
    reg: ct_common::mcp::ToolRegistry,
    peer: Option<[u8; 32]>,
    cancel: HandlerCancel,
) -> LocalDuplex {
    let registry = std::sync::Arc::new(reg);
    let ctx = ct_common::mcp::CallContext { peer };
    serve_local(move |req: Vec<u8>| {
        let registry = registry.clone();
        let ctx = ctx;
        // #248-follow: `ToolRegistry::dispatch` is synchronous, and when a
        // `CT_AGENT_SERVICE_HANDLER_CMD` service tool is registered it can block this
        // call for real wall-clock time (`run_service_handler`'s
        // `std::process::Command::wait`, up to `SERVICE_HANDLER_TIMEOUT`). Calling it
        // inline inside this async block used to block whichever Tokio worker thread
        // was running this connection's task for that whole duration -- starving the
        // SAME connection's own read/write pump (no bytes flow while the handler runs)
        // and, on a runtime with few worker threads (this host: 2 CPUs), starving
        // *other* connections' admission/keepalive handling too. Live-reproduced: a
        // registered service handler -- even a near-instant one -- made the responder's
        // reply never reach the initiator (seen as a clean, fast "early eof"), and under
        // slightly different timing a completely unrelated fresh channel's own admission
        // exchange stalled for the full #140 window while this one was blocked. Moving
        // the actual dispatch onto Tokio's dedicated blocking-thread pool fixes both:
        // the async worker stays free to keep pumping bytes and servicing other
        // connections while the handler subprocess runs.
        async move {
            let req_for_error = req.clone();
            match tokio::task::spawn_blocking(move || registry.dispatch_ctx(&ctx, &req)).await {
                // Past the wire ceiling `write_message` would reject the frame and end the
                // whole session with a bare EOF at the caller; answer this call instead.
                Ok(resp) if resp.len() > ct_common::a2a::MAX_MESSAGE_BYTES => jsonrpc_error_for(
                    &req_for_error,
                    &format!(
                        "response of {} bytes exceeds the channel message ceiling ({} bytes)",
                        resp.len(),
                        ct_common::a2a::MAX_MESSAGE_BYTES
                    ),
                ),
                Ok(resp) => resp,
                Err(_) => jsonrpc_error_for(&req_for_error, "tool handler panicked"),
            }
        }
    })
    .with_handler_cancel(cancel.guard())
}

/// Build the channel session's local app duplex from the environment (#135 L2.x). `CT_CHANNEL_CALL=<method>`
/// → one-shot MCP **client** (invoke a peer's tool, print the reply, exit). `CT_CHANNEL_SERVE=1` → the
/// persistent MCP **service** (JSON-RPC `tools/list`/`tools/call` via the tool registry). Neither → the
/// historical stdin/stdout pipe.
/// `peer`: the channel-authenticated remote's Noise static public key, when already known at
/// the call site (e.g. a resolved broker admission, or a direct-mode config's configured peer
/// key) — threaded into the `--serve` registry's dispatch as a [`ct_common::mcp::CallContext`]
/// so identity-aware tools (bridge tools, gated to one specific configured caller — see
/// `register_bridge_tools`) can refuse anyone else. `None` when not yet known at this call site
/// (pre-admission paths) or not applicable (`Pipe`/one-shot `--call` mode never dispatches
/// through a registry at all) — identical to today's always-anonymous `dispatch()` behaviour.
pub(crate) fn channel_local(peer: Option<[u8; 32]>) -> ChannelLocal {
    // scimbe/ct-agent#255 slice 2, initiate side: CT_CHANNEL_FORWARD turns
    // this session into a TCP port-forward client -- an EXCLUSIVE mode, same posture as
    // CT_AGENT_STREAM_HANDLER_CMD below (no ping/serve/call semantics share this session).
    // Checked first because, like that branch, a construction failure (a bad spec, or the
    // loopback listener failing to bind) must fail THIS session loudly, never silently fall
    // through to a Pipe/Serve session the operator never asked for.
    if let Some(raw) = crate::envflag::env_value_nonempty(super::forward_stream::FORWARD_ENV) {
        let max_streams = super::forward_stream::max_streams_from_env(
            std::env::var(super::forward_stream::FORWARD_MAX_STREAMS_ENV)
                .ok()
                .as_deref(),
        );
        let idle = super::forward_stream::idle_timeout_from_env(
            std::env::var(super::forward_stream::FORWARD_IDLE_SECS_ENV)
                .ok()
                .as_deref(),
        );
        let built = super::forward_stream::parse_forward_spec(&raw)
            .map_err(io::Error::other)
            .and_then(|spec| super::forward_stream::forward_initiate_local(&spec, max_streams, idle).map(|(d, bound)| (d, bound, spec.target)))
            .map(|(local, bound, target)| {
                eprintln!(
                    "ct-agent channel: CT_CHANNEL_FORWARD {bound} -> {target} (max_streams={max_streams}, \
                     idle={idle:?}, scimbe/ct-agent#255)"
                );
                local
            });
        return ChannelLocal::Forward(built.map_err(std::sync::Arc::new));
    }
    // Accept side of the same feature: a non-empty CT_CHANNEL_FORWARD_ALLOW makes this member
    // ready to dial forward targets for its paired peer -- also exclusive, mirroring the
    // initiate branch above so the two sides of one forward pairing are symmetric. The
    // allowlist/non-loopback strings are captured HERE (not re-read from the live environment
    // per request) so the policy this session enforces is pinned to what was configured when
    // the session started.
    if super::forward::forward_allow_configured() {
        let max_streams = super::forward_stream::max_streams_from_env(
            std::env::var(super::forward_stream::FORWARD_MAX_STREAMS_ENV)
                .ok()
                .as_deref(),
        );
        let idle = super::forward_stream::idle_timeout_from_env(
            std::env::var(super::forward_stream::FORWARD_IDLE_SECS_ENV)
                .ok()
                .as_deref(),
        );
        eprintln!(
            "ct-agent channel: {} configured -- accepting TCP forward requests for this session \
             (max_streams={max_streams}, idle={idle:?}, scimbe/ct-agent#255)",
            super::forward::FORWARD_ALLOW_ENV
        );
        let allow_raw = std::env::var(super::forward::FORWARD_ALLOW_ENV).ok();
        let non_loopback_raw = std::env::var(super::forward::FORWARD_ALLOW_NON_LOOPBACK_ENV).ok();
        return ChannelLocal::Forward(Ok(super::forward_stream::forward_accept_local(
            allow_raw,
            non_loopback_raw,
            max_streams,
            idle,
        )));
    }
    // #173 distributed crew: one-shot `service/<slug>` client. Reads the prompt on stdin, calls the
    // peer's service, prints the BARE output — the crew-bridge `CREW_*_CMD` contract. Checked before
    // the raw CT_CHANNEL_CALL below because it's the service-specific (and jq-free) path.
    if let Some(slug) = crate::envflag::env_value_nonempty("CT_CHANNEL_CALL_SERVICE") {
        // ct-agent#94: CT_CHANNEL_CALL_PARAMS is a real, working env var -- just for the OTHER
        // client mode below (CT_CHANNEL_CALL=<method>). It is never read on this branch (input
        // comes from stdin instead), and silently ignoring it is exactly the "worst failure
        // mode" #94 reported: no join/call/error, just a silent success-shaped exit, because
        // nothing ever told the caller their params never reached anything. Diagnostic-only --
        // does not change what CT_CHANNEL_CALL_SERVICE does, only makes the misconfiguration
        // visible.
        if let Some(warning) = call_service_params_ignored_warning(std::env::var("CT_CHANNEL_CALL_PARAMS").is_ok())
        {
            eprintln!("{warning}");
        }
        // #19: persistent call mode -- hold ONE session and multiplex line-framed calls over it
        // until stdin EOF, instead of one pairing per call. THE DEFAULT since v0.5.0 (the
        // operator-staged flip: opt-in through v0.4.x, default once the reference bridges
        // migrated to the NDJSON envelope -- sort runs it in the field at 85-92 ms/round,
        // faults 0). `CT_CHANNEL_CALL_PERSISTENT=0` opts a deliberate one-shot caller back
        // into the old contract (ONE bare-output call, then exit); only an explicit off
        // value disables, so a typo can never silently drop the session mode (same posture
        // as `phase_marker_enabled_from`). Deliberately NOT combined with the DCUtR retry
        // modes (their per-attempt channel_local() re-entry would contend for the single
        // stdin feed -- the #248 trap class below); the arena/front-door path this exists
        // for calls channel_local() exactly once.
        if call_persistent_enabled_from(crate::envflag::env_value("CT_CHANNEL_CALL_PERSISTENT", true).as_deref()) {
            eprintln!(
                "ct-agent channel: --call-service {slug} (persistent: one held session, NDJSON calls over stdio until EOF, #19)"
            );
            return ChannelLocal::Serve(call_service_persistent_local(slug));
        }
        // #248: cache the stdin read -- this function is called fresh on every
        // relay-gate/circuit-relay DCUtR retry attempt (each attempt needs its own owned
        // ChannelLocal), and stdin is only readable to EOF once. A naive re-read on retry
        // doesn't error, it silently returns empty ("" is a valid, if useless, read) --
        // the real message only ever reached the FIRST attempt; every retry silently sent
        // nothing, which the peer can reasonably react to by closing early. Live-reproduced
        // on bob2's retried rounds: no input-related error anywhere, just an unexplained
        // "early eof" a step later than expected.
        static INPUT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let input = INPUT
            .get_or_init(|| {
                let mut input = String::new();
                use std::io::Read;
                let _ = std::io::stdin().read_to_string(&mut input);
                input.trim().to_string()
            })
            .clone();
        eprintln!("ct-agent channel: --call-service {slug} (one service call over the channel, then exit)");
        return ChannelLocal::Serve(call_service_local(slug, input));
    }
    // #135 L2.3 client: one MCP request/response over the channel, then exit.
    if let Ok(method) = std::env::var("CT_CHANNEL_CALL") {
        let method = method.trim().to_string();
        // ct-agent#374: distinguish unset (fine, params default to null) from set-but-invalid
        // JSON (a local config mistake, not a request to send `params: null`) -- the #94
        // warning just above already covers the sibling "set but ignored" case for the OTHER
        // mode, so this one should fail the same way rather than silently sending nothing.
        let params_raw = std::env::var("CT_CHANNEL_CALL_PARAMS").ok();
        let params = match params_raw.as_deref().map(str::trim) {
            None | Some("") => serde_json::Value::Null,
            Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ct-agent channel: CT_CHANNEL_CALL_PARAMS is not valid JSON: {e}");
                    std::process::exit(1);
                }
            },
        };
        eprintln!("ct-agent channel: --call {method} (one MCP request over the channel, then exit)");
        return ChannelLocal::Serve(call_local(method, params));
    }
    // The same reading as `should_serve_loop`: with `yes` there the process ran the serve
    // loop while every session here fell back to a bare stdin/stdout pipe.
    let serve = crate::envflag::env_flag("CT_CHANNEL_SERVE", false);
    if serve {
        // ct-agent#220: a streaming handler is an EXCLUSIVE mode for this session -- a raw,
        // unframed duplex can't be multiplexed with the MCP/JSON-RPC tool dispatch below on
        // the same wire, so when configured it short-circuits the rest of this branch entirely
        // (no ping/agent-card/service/<slug> tools on a session running this). An operator
        // wanting both request/response services AND a streaming one runs two separate
        // `--serve` channels (two `CT_CHANNEL_ID`s), same as any two differently-shaped
        // services already would.
        if let Some(cmd) = crate::envflag::env_value_nonempty("CT_AGENT_STREAM_HANDLER_CMD") {
            let service = std::env::var("CT_AGENT_STREAM_SERVICE").unwrap_or_default();
            eprintln!(
                "ct-agent channel: --serve mode (streaming; unframed duplex piped to a '{service}' \
                 handler subprocess via CT_AGENT_STREAM_HANDLER_CMD, one handler per session)"
            );
            return ChannelLocal::Stream(spawn_stream_handler(&cmd, &service).map_err(std::sync::Arc::new));
        }
        // #135 L2.3: each framed request body is a JSON-RPC 2.0 message dispatched against the agent's
        // MCP tool registry; the response body is the JSON-RPC reply. Arc so the registry is shared
        // across the persistent session's calls. #144×#135: if the agent has AgentCard config
        // (CT_CHANNEL_HOLDER_KEY + CT_AGENT_CARD_*), also expose `agent/card` — its signed identity
        // over the authenticated channel; otherwise just the default `ping` tool.
        fn now_secs() -> u64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        }
        let mut reg = match AgentCardCliConfig::from_env() {
            Ok(cfg) => {
                let card_json = serde_json::to_value(cfg.build_card(now_secs()))
                    .unwrap_or(serde_json::Value::Null);
                eprintln!("ct-agent channel: --serve mode (MCP-over-channel; tools: ping, agent/card)");
                ct_common::mcp::registry_with_card(card_json)
            }
            Err(_) => {
                eprintln!(
                    "ct-agent channel: --serve mode (MCP-over-channel; tool: ping — set CT_AGENT_CARD_* to also expose agent/card)"
                );
                ct_common::mcp::default_registry()
            }
        };
        // #152: if an offer is configured (CT_AGENT_OFFER_*), also expose the #147 auction tools
        // (`auction/offer` + `auction/bid`) over the same authenticated channel — the CLI parity that
        // lets the marketplace be demoed live the way `agent/card` is. The seller stamps time itself
        // (`now_secs`), never the caller.
        // #152/#167: build the offer config ONCE — the signed offer drives both the auction tools
        // and the ceiling on which `service/<slug>` tools may be registered, so the two can't drift.
        let offer_cfg = AgentOfferCliConfig::from_env().ok();
        if let Some(cfg) = &offer_cfg {
            let offer = cfg.build_offer(now_secs());
            // ct-agent#505: the capacity tally lives in a `CapacityEscrow`, so a buyer's locked
            // escrow keeps its hold past ct-common's 600 s. The agent keeps no buyer balances and
            // has no wire tool that locks escrow, so today every hold is unpaid and behaves as in
            // ct-common's own tool.
            let _book = auction::register_auction_tools(
                &mut reg,
                offer,
                now_secs,
                cfg.max_bids_per_window,
                cfg.window_secs,
                std::collections::BTreeMap::new(),
            );
            // ct-agent#17: ONCE per process, and worded as the config report it is --
            // channel_local() is rebuilt on every (re-)admission attempt, and the old
            // per-attempt print was misread as "handler is live" during a 49-cycle
            // admission hot-loop that never admitted once.
            static AUCTION_LINE: std::sync::Once = std::sync::Once::new();
            AUCTION_LINE.call_once(|| {
                eprintln!(
                    "ct-agent channel: --serve configured to expose auction/offer + auction/bid (CT_AGENT_OFFER_*) -- served to peers only after a confirmed admission"
                );
            });
        }
        // #149-A.1 serve-wiring + #167 declared-vs-served: expose one schema-typed `service/<slug>`
        // tool per service, backed by shelling out to `CT_AGENT_SERVICE_HANDLER_CMD` (`input` on
        // stdin, trimmed stdout is the result, `CT_SERVICE_TYPE` names the slug; runs synchronously —
        // fine for a low-concurrency demo, a multi-tenant host would want `spawn_blocking`).
        //
        // #167: the signed offer's **declared** service catalog is the ceiling. A service is
        // registered only if the offer declares it, so what a buyer can cryptographically verify the
        // agent offers is exactly what it will serve. `CT_AGENT_SERVICES`, when set, is an explicit
        // override *filtered to* the declared catalog (undeclared entries are refused loudly, never
        // registered); when unset with an offer, the declared catalog itself is the list (one knob).
        // With no offer configured there is no cryptographic ceiling and `CT_AGENT_SERVICES` stands
        // alone — the unchanged self-asserted regime.
        let handler_cancel = HandlerCancel::default();
        if let Ok(handler_cmd) = std::env::var("CT_AGENT_SERVICE_HANDLER_CMD") {
            let requested: Vec<ct_common::channel::ServiceType> = match std::env::var("CT_AGENT_SERVICES") {
                Ok(s) => s.split(',').filter_map(|t| parse_service_type(t.trim())).collect(),
                Err(_) => offer_cfg.as_ref().map(|c| c.services.clone()).unwrap_or_default(),
            };
            let services: Vec<ct_common::channel::ServiceType> = match &offer_cfg {
                Some(cfg) => {
                    let (allowed, refused): (Vec<_>, Vec<_>) =
                        requested.into_iter().partition(|s| cfg.services.contains(s));
                    if !refused.is_empty() {
                        eprintln!(
                            "ct-agent channel: REFUSING {} service tool(s) not in the signed offer's declared catalog (#167): {:?}",
                            refused.len(),
                            refused
                        );
                    }
                    allowed
                }
                None => requested,
            };
            if !services.is_empty() {
                let n = services.len();
                // ct-agent#354: the handler dies with the session (see `serve_registry_local`).
                let cancel = handler_cancel.clone();
                ct_common::mcp::register_service_tools(&mut reg, &services, move |service, input| {
                    run_service_handler_cancellable(&handler_cmd, service, input, &cancel)
                });
                // ct-agent#17: same Once + honest wording as the auction line above.
                static SERVICE_LINE: std::sync::Once = std::sync::Once::new();
                SERVICE_LINE.call_once(|| {
                    eprintln!(
                        "ct-agent channel: --serve configured to expose {n} service tool(s) via CT_AGENT_SERVICE_HANDLER_CMD -- served to peers only after a confirmed admission"
                    );
                });
            }
        }
        // Grant issuance over the already-authenticated channel (2026-09-01). Replaces
        // the removed local REST-server listener (`rest_server.rs`, deleted after it
        // caused a real crash on one operator's install and, more fundamentally, was
        // architecturally unnecessary): an agent that holds the channel operator's own
        // key can expose a `channel/grant` tool right here, on the SAME session already
        // open for --serve mode -- no new network listener anywhere, on either side.
        // Only a peer this operator already admitted to the channel (the channel's own
        // grant-based admission, unrelated to this tool) can ever reach it at all.
        // Silently absent (not registered) when CT_CHANNEL_OPERATOR_KEY isn't set, same
        // "only exists if configured" posture as agent/card and the auction tools above.
        if let Ok(operator) = operator_key_from_env() {
            // ct-agent#174: scoped to this process's own channel (CT_CHANNEL_ID, else
            // CT_GRANT_CHANNEL, else the channel inside this member's own CT_CHANNEL_GRANT);
            // with none of them the tool is still registered but refuses every call naming
            // what it needs, so the misconfiguration is visible to the caller rather than
            // silently widening to every channel.
            let scope = GrantScope::from_env();
            let scope_line = match (&scope.own_channel, scope.any) {
                (_, true) => "for ANY channel (CT_CHANNEL_GRANT_ANY=1, deprecated)".to_string(),
                (Some(own), false) => format!("for its own channel {}... only", hex_prefix(own)),
                (None, false) => "-- but none of CT_CHANNEL_ID/CT_GRANT_CHANNEL/CT_CHANNEL_GRANT names a channel, so every call will be refused (ct-agent#174)".to_string(),
            };
            let issuers = GrantIssuers::from_env();
            let issuer_line = match (issuers.allowed.len(), issuers.invalid.is_empty()) {
                (0, _) => format!(
                    "-- but no grant issuer is configured ({GRANT_ISSUERS_ENV} or CT_CHANNEL_BRIDGE_PEER), \
                     so every call will be refused"
                ),
                (n, true) => format!("callable by {n} configured issuer(s)"),
                (n, false) => format!(
                    "callable by {n} configured issuer(s); ignored invalid {GRANT_ISSUERS_ENV} entries: {}",
                    issuers.invalid.join(", ")
                ),
            };
            register_grant_tool(&mut reg, operator, scope, issuers);
            static GRANT_TOOL_LINE: std::sync::Once = std::sync::Once::new();
            GRANT_TOOL_LINE.call_once(|| {
                eprintln!(
                    "ct-agent channel: --serve configured to expose channel/grant \
                     (CT_CHANNEL_OPERATOR_KEY set) {scope_line}, {issuer_line} -- no new network listener"
                );
            });
        }
        // Agent bridges (2026-09-01): a curated, explicitly peer-gated tool tranche for the
        // CADS-Tunnel portal's remote-control feature -- see `register_bridge_tools`'s own doc
        // for why every handler there re-checks the caller's identity even though the channel
        // itself already authenticated them. Silently absent unless CT_CHANNEL_BRIDGE_PEER is
        // set to a valid 64-hex Noise pubkey, same "only exists if configured" posture as
        // channel/grant and the auction tools above.
        if let Ok(raw) = std::env::var("CT_CHANNEL_BRIDGE_PEER") {
            match decode_hex_32_bridge_peer(raw.trim()) {
                Some(bridge_peer) => {
                    register_bridge_tools(&mut reg, bridge_peer);
                    static BRIDGE_TOOLS_LINE: std::sync::Once = std::sync::Once::new();
                    BRIDGE_TOOLS_LINE.call_once(|| {
                        eprintln!(
                            "ct-agent channel: --serve configured to expose Agent-bridge tools \
                             (CT_CHANNEL_BRIDGE_PEER set) -- served only to that one configured \
                             peer, refused for every other admitted channel member"
                        );
                    });
                }
                None => {
                    eprintln!(
                        "ct-agent channel: CT_CHANNEL_BRIDGE_PEER is set but not valid 64-hex -- \
                         Agent-bridge tools NOT registered"
                    );
                }
            }
        }
        ChannelLocal::Serve(serve_registry_local(reg, peer, handler_cancel))
    } else {
        // The user's pipe: its sessions offer the end-to-end delivery confirmation (v2), so that
        // success means the peer delivered every byte (see `session::offer_pipe_delivery_ack`).
        super::session::offer_pipe_delivery_ack();
        ChannelLocal::Pipe(tokio::io::join(tokio::io::stdin(), tokio::io::stdout()))
    }
}

#[cfg(test)]
mod handler_secret_env_tests {
    use super::HANDLER_SECRET_ENV;

    /// Variable names this crate reads that look like secrets by name but are not secret
    /// *values*, so a handler may keep inheriting them. A name that is neither here nor in
    /// [`HANDLER_SECRET_ENV`] fails the scan below: the author has to decide which list it is on.
    const NOT_A_SECRET_VALUE: &[(&str, &str)] = &[
        ("CT_MESH_PQ_KEY", "path of a key file, not the key"),
        ("CT_AGENT_TLS_KEY", "path of a PEM file, not the key"),
        ("CT_CHANNEL_PEER_NOISE_KEY", "the peer's PUBLIC Noise key"),
        ("CT_DIRECT_REQUIRE_TOKEN", "an on/off switch"),
        ("CT_TEST_RELEASE_KEY_HEX", "only set by the release-signing tests"),
        ("CT_TEST_RELEASE_KEY_UNSET", "only set by the release-signing tests"),
    ];

    /// Names that are not `CT_*` but are read by the agent and are secrets.
    const NON_CT_SECRETS: &[&str] = &["GITHUB_TOKEN"];

    fn looks_secret(name: &str) -> bool {
        // File, directory and path variables and public keys name where a secret lives or what
        // is public; the secret itself is in the file.
        if ["_FILE", "_PATH", "_DIR", "_PUBKEY"].iter().any(|s| name.ends_with(s)) {
            return false;
        }
        name.split('_').any(|w| matches!(w, "TOKEN" | "KEY" | "SECRET" | "PASSWORD" | "PASSWD" | "BOOTSTRAP"))
    }

    fn quoted_names(src: &str) -> Vec<String> {
        let mut out = Vec::new();
        let b = src.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'"' && src[i + 1..].starts_with("CT_") {
                let rest = &src[i + 1..];
                let n = rest.bytes().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_').count();
                if rest.as_bytes().get(n) == Some(&b'"') {
                    out.push(rest[..n].to_string());
                }
            }
            i += 1;
        }
        out
    }

    fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                rust_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }

    /// The handler runs LLM CLIs on peer-controlled input: a secret the agent reads from its own
    /// environment and that is missing from the list is one prompt injection away from the peer.
    /// This fails when the code starts reading a secret-looking `CT_*` variable nobody listed.
    #[test]
    fn every_secret_looking_variable_the_agent_reads_is_removed_from_handlers() {
        let mut files = Vec::new();
        rust_files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        assert!(files.len() > 20, "the scan found the sources");
        let mut missing = std::collections::BTreeSet::new();
        for f in files {
            for name in quoted_names(&std::fs::read_to_string(&f).unwrap()) {
                if looks_secret(&name)
                    && !HANDLER_SECRET_ENV.contains(&name.as_str())
                    && !NOT_A_SECRET_VALUE.iter().any(|(n, _)| *n == name)
                {
                    missing.insert(name);
                }
            }
        }
        assert!(
            missing.is_empty(),
            "secret-looking variables read by the agent but neither in HANDLER_SECRET_ENV nor in NOT_A_SECRET_VALUE: {missing:?}"
        );
    }

    #[test]
    fn the_non_ct_secrets_and_the_exceptions_are_consistent() {
        for n in NON_CT_SECRETS {
            assert!(HANDLER_SECRET_ENV.contains(n), "{n} must be removed from handlers");
        }
        for (n, why) in NOT_A_SECRET_VALUE {
            assert!(!HANDLER_SECRET_ENV.contains(n) && !why.is_empty(), "{n}: listed on both sides or without a reason");
        }
        let mut sorted = HANDLER_SECRET_ENV.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), HANDLER_SECRET_ENV.len(), "no duplicates in HANDLER_SECRET_ENV");
    }

    #[test]
    fn the_scan_itself_spots_a_new_secret_name() {
        // Built at run time: a quoted literal here would be found by the scan of this very file.
        let new_secret = ["CT", "NEW", "API", "TOKEN"].join("_");
        let src = format!("x(\"{new_secret}\") y(\"CT_A\")");
        assert_eq!(quoted_names(&src), [new_secret.clone(), "CT_A".to_string()]);
        assert!(looks_secret(&new_secret) && looks_secret(&["CT", "X", "KEY"].join("_")));
        assert!(!looks_secret(&["CT", "REKEY", "MAX", "BYTES"].join("_")) && !looks_secret("CT_OIDC_TOKEN_FILE"));
    }
}

/// The seller-side auction tools over one capacity book (ct-agent#505).
///
/// `ct_common::mcp::register_auction_tools` keeps its capacity tally private, and a hold in it
/// ends after `min(bid expiry, 600 s)` (CADS-Tunnel#1237). A buyer who has locked escrow for the
/// match must not lose the capacity that way, and ct-common joins the two only in
/// `settlement::CapacityEscrow` (#1239). So the two tools are registered here over a
/// `CapacityEscrow` owned by the registry's session: same tool names, argument shape, result and
/// error texts, order of checks and tally lifetime as the ct-common tool, so a buyer sees the same
/// bytes as before as long as no escrow is locked.
mod auction {
    use ct_common::channel::{CapacityBid, CapacityOffer, UnixSeconds, UsageReceipt};
    use ct_common::mcp::ToolRegistry;
    use ct_common::ratelimit::KeyedRateLimiter;
    use ct_common::settlement::{Account, Amount, CapacityEscrow, CapacityEscrowError, Hold};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// Same bound as ct-common's own (its constant is private): with `window_secs == 0` there is
    /// one all-time window, and without a cap every distinct peer ever seen would accumulate.
    const MAX_TRACKED_RATE_LIMIT_PEERS: usize = 100_000;

    pub(super) type SharedAuctionBook = Arc<Mutex<AuctionBook>>;

    /// Capacity holds, bookings and locked escrow of the offer a session serves.
    pub(super) struct AuctionBook {
        capacity: CapacityEscrow,
    }

    #[cfg_attr(not(test), allow(dead_code))]
    impl AuctionBook {
        pub(super) fn new(buyer_balances: BTreeMap<Account, Amount>) -> Self {
            AuctionBook { capacity: CapacityEscrow::new(buyer_balances) }
        }

        /// Reserve capacity for a cleared match, after giving back the capacity of every escrow
        /// that has run out by `now` (so no timer is needed).
        pub(super) fn commit(
            &mut self,
            offer: &CapacityOffer,
            match_ref: [u8; 32],
            units: u64,
            bid_expires_at: UnixSeconds,
            now: UnixSeconds,
        ) -> bool {
            self.capacity.refund_expired(now);
            self.capacity.commit(offer, match_ref, units, bid_expires_at, now)
        }

        /// Lock the buyer's escrow for a match that still holds capacity and turn the hold into a
        /// booking that no longer ends after 600 s.
        pub(super) fn lock(&mut self, offer: &CapacityOffer, hold: &Hold, now: UnixSeconds) -> Result<(), CapacityEscrowError> {
            self.capacity.refund_expired(now);
            self.capacity.lock(offer, hold, now)
        }

        pub(super) fn release(&mut self, receipt: &UsageReceipt, now: UnixSeconds) -> Result<(), CapacityEscrowError> {
            self.capacity.release(receipt, now)
        }

        pub(super) fn refund(&mut self, match_ref: &[u8; 32], now: UnixSeconds) -> Result<(), CapacityEscrowError> {
            self.capacity.refund(match_ref, now)
        }

        pub(super) fn remaining(&self, offer: &CapacityOffer, now: UnixSeconds) -> u64 {
            self.capacity.commitments().remaining(offer, now)
        }
    }

    pub(super) fn register_auction_tools(
        reg: &mut ToolRegistry,
        offer: CapacityOffer,
        now_fn: impl Fn() -> UnixSeconds + Send + Sync + 'static,
        max_bids_per_window: u32,
        window_secs: u64,
        buyer_balances: BTreeMap<Account, Amount>,
    ) -> SharedAuctionBook {
        let book: SharedAuctionBook = Arc::new(Mutex::new(AuctionBook::new(buyer_balances)));
        let offer_for_get = offer.clone();
        reg.register_tool(
            "auction/offer",
            "the agent's holder-signed CapacityOffer — its advertised idle capacity + floor terms",
            ct_common::mcp::Schema::empty(),
            move |_| serde_json::to_value(&offer_for_get).map_err(|e| e.to_string()),
        );
        let limiter = Mutex::new(KeyedRateLimiter::<[u8; 32]>::with_max_tracked_keys(
            max_bids_per_window,
            MAX_TRACKED_RATE_LIMIT_PEERS,
        ));
        let tally = book.clone();
        reg.register_tool_ctx(
            "auction/bid",
            "submit a signed CapacityBid; returns the cleared CapacityMatch, or a no-match tool error",
            ct_common::mcp::Schema::object(vec![("bid", ct_common::mcp::Prop::any_object().describe("the holder-signed CapacityBid, as its JSON profile"))], &["bid"]),
            move |ctx, args| {
                let peer = ctx.peer.ok_or("auction/bid requires an authenticated channel peer")?;
                let bid_val = args.get("bid").ok_or("missing `bid` object")?;
                let bid: CapacityBid =
                    serde_json::from_value(bid_val.clone()).map_err(|e| format!("malformed bid: {e}"))?;
                let now = now_fn();
                if !bid.is_valid(now) {
                    return Err("bid signature invalid or expired".to_string());
                }
                let window = now.checked_div(window_secs).unwrap_or(0);
                if !limiter
                    .lock()
                    .map_err(|_| "auction rate limiter lock poisoned")?
                    .allow(&peer, window)
                {
                    return Err("bid rate limit exceeded for this consumer — slow down".to_string());
                }
                match ct_common::channel::match_offer(&offer, &bid, now) {
                    Some(m) => {
                        if !tally
                            .lock()
                            .map_err(|_| "auction commitments lock poisoned")?
                            .commit(&offer, m.match_ref, m.units, bid.expires_at, now)
                        {
                            return Err(
                                "offer capacity already committed to prior matches (or this bid's hold expired) — not enough units remain"
                                    .to_string(),
                            );
                        }
                        serde_json::to_value(m).map_err(|e| e.to_string())
                    }
                    None => Err(
                        "bid does not clear against this offer (kind/model/units/floor/expiry)".to_string(),
                    ),
                }
            },
        );
        book
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use ct_common::channel::{CapacityKind, CapacityMatch};
        use ct_common::mcp::{default_registry, CallContext};
        use ed25519_dalek::SigningKey;
        use serde_json::{json, Value};
        use std::sync::atomic::{AtomicU64, Ordering};

        const T0: u64 = 1_000;
        const UNITS: u64 = 100;
        /// One second past the 600 s a hold lives in ct-common.
        const LATE: u64 = T0 + 601;

        fn key(n: u8) -> SigningKey {
            SigningKey::from_bytes(&[n; 32])
        }
        fn acct(k: &SigningKey) -> Account {
            k.verifying_key().to_bytes()
        }

        struct Fixture {
            reg: ToolRegistry,
            book: SharedAuctionBook,
            clock: Arc<AtomicU64>,
            offer: CapacityOffer,
            provider: SigningKey,
            buyer_a: SigningKey,
            buyer_b: SigningKey,
        }

        fn offer_of(provider: &SigningKey) -> CapacityOffer {
            CapacityOffer::sign_new(provider, CapacityKind::CloudApiQuota, vec!["m".into()], UNITS, 100, "c".into(), T0, T0 + 90_000)
        }

        fn fixture() -> Fixture {
            let (provider, buyer_a, buyer_b) = (key(2), key(1), key(3));
            let offer = offer_of(&provider);
            let clock = Arc::new(AtomicU64::new(T0));
            let mut reg = default_registry();
            let c = clock.clone();
            let book = register_auction_tools(
                &mut reg,
                offer.clone(),
                move || c.load(Ordering::SeqCst),
                1_000,
                1,
                BTreeMap::from([(acct(&buyer_a), 1_000)]),
            );
            Fixture { reg, book, clock, offer, provider, buyer_a, buyer_b }
        }

        fn bid(buyer: &SigningKey, units: u64) -> CapacityBid {
            CapacityBid::sign_new(buyer, CapacityKind::CloudApiQuota, "m".into(), units, 150, T0, 80_000)
        }

        fn call(reg: &ToolRegistry, peer: Option<Account>, name: &str, args: Value) -> Vec<u8> {
            let req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": args } });
            reg.dispatch_ctx(&CallContext { peer }, req.to_string().as_bytes())
        }

        fn call_bid(reg: &ToolRegistry, buyer: &SigningKey, bid: &CapacityBid) -> Result<CapacityMatch, String> {
            let raw = call(reg, Some(acct(buyer)), "auction/bid", json!({ "bid": serde_json::to_value(bid).unwrap() }));
            let resp: Value = serde_json::from_slice(&raw).unwrap();
            match resp.get("error") {
                Some(e) => Err(e["message"].as_str().unwrap_or_default().to_string()),
                None => Ok(serde_json::from_value(resp["result"].clone()).expect("a cleared match")),
            }
        }

        fn lock_hold(f: &Fixture, m: &CapacityMatch, now: u64, until: u64) -> Result<(), CapacityEscrowError> {
            let hold = Hold::sign_new(&f.buyer_a, acct(&f.provider), 40, m.match_ref, 0, until);
            f.book.lock().unwrap().lock(&f.offer, &hold, now)
        }

        #[test]
        fn locked_escrow_keeps_the_whole_offer_booked_past_600s_505() {
            let f = fixture();
            let m = call_bid(&f.reg, &f.buyer_a, &bid(&f.buyer_a, UNITS)).expect("the bid clears");
            f.clock.store(T0 + 10, Ordering::SeqCst);
            lock_hold(&f, &m, T0 + 10, T0 + 5_000).expect("escrow locks on the live hold");

            f.clock.store(LATE, Ordering::SeqCst);
            assert_eq!(f.book.lock().unwrap().remaining(&f.offer, LATE), 0, "the booking does not lapse");
            assert!(
                call_bid(&f.reg, &f.buyer_b, &bid(&f.buyer_b, UNITS)).is_err(),
                "a second buyer must not be able to overbook a locked offer"
            );
        }

        #[test]
        fn an_unpaid_hold_still_ends_after_600s_505() {
            let f = fixture();
            call_bid(&f.reg, &f.buyer_a, &bid(&f.buyer_a, UNITS)).expect("the bid clears");
            f.clock.store(LATE, Ordering::SeqCst);
            call_bid(&f.reg, &f.buyer_b, &bid(&f.buyer_b, UNITS)).expect("capacity nobody paid for is bookable again");
        }

        #[test]
        fn escrow_cannot_be_locked_after_the_hold_ended_505() {
            let f = fixture();
            let m = call_bid(&f.reg, &f.buyer_a, &bid(&f.buyer_a, UNITS)).expect("the bid clears");
            f.clock.store(LATE, Ordering::SeqCst);
            call_bid(&f.reg, &f.buyer_b, &bid(&f.buyer_b, UNITS)).expect("another buyer takes the freed capacity");
            assert_eq!(
                lock_hold(&f, &m, LATE, LATE + 5_000),
                Err(CapacityEscrowError::NotHeld { match_ref: m.match_ref })
            );
            assert_eq!(f.book.lock().unwrap().remaining(&f.offer, LATE), 0, "the other buyer's units count once");
        }

        #[test]
        fn the_escrow_deadline_gives_the_capacity_back_exactly_once_505() {
            let f = fixture();
            let m = call_bid(&f.reg, &f.buyer_a, &bid(&f.buyer_a, UNITS)).expect("the bid clears");
            lock_hold(&f, &m, T0, T0 + 5_000).expect("escrow locks");
            f.clock.store(T0 + 4_999, Ordering::SeqCst);
            assert!(call_bid(&f.reg, &f.buyer_b, &bid(&f.buyer_b, UNITS)).is_err(), "still booked before the deadline");
            f.clock.store(T0 + 5_000, Ordering::SeqCst);
            call_bid(&f.reg, &f.buyer_b, &bid(&f.buyer_b, UNITS)).expect("freed by the sweep in the bid handler");
            assert!(f.book.lock().unwrap().refund(&m.match_ref, T0 + 5_001).is_err(), "a replayed refund is refused");
            assert_eq!(f.book.lock().unwrap().remaining(&f.offer, T0 + 5_001), 0, "freed once, not twice");
        }

        #[test]
        fn a_receipt_releases_the_capacity_once_505() {
            let f = fixture();
            let m = call_bid(&f.reg, &f.buyer_a, &bid(&f.buyer_a, UNITS)).expect("the bid clears");
            lock_hold(&f, &m, T0, T0 + 5_000).expect("escrow locks");
            let receipt = UsageReceipt::co_sign(
                &f.provider,
                &f.buyer_a,
                CapacityKind::CloudApiQuota,
                "m".into(),
                UNITS,
                m.match_ref,
                T0 + 5,
            );
            f.book.lock().unwrap().release(&receipt, T0 + 6).expect("the receipt releases");
            assert_eq!(f.book.lock().unwrap().remaining(&f.offer, T0 + 6), UNITS);
            call_bid(&f.reg, &f.buyer_b, &bid(&f.buyer_b, UNITS)).expect("freed units are bookable");
            assert!(f.book.lock().unwrap().release(&receipt, T0 + 7).is_err(), "a replayed receipt is refused");
            assert_eq!(f.book.lock().unwrap().remaining(&f.offer, T0 + 7), 0);
        }

        /// With no escrow locked the tools answer byte for byte like ct-common's own: the same
        /// calls against both registries, same clock, same offer, compared as raw responses.
        #[test]
        fn without_locked_escrow_the_answers_are_ct_commons_505() {
            let f = fixture();
            let mut theirs = default_registry();
            let c = f.clock.clone();
            ct_common::mcp::register_auction_tools(&mut theirs, f.offer.clone(), move || c.load(Ordering::SeqCst), 1_000, 1);
            let bid_args = |b: &CapacityBid| json!({ "bid": serde_json::to_value(b).unwrap() });
            let low = CapacityBid::sign_new(&f.buyer_a, CapacityKind::CloudApiQuota, "m".into(), 10, 50, T0, 80_000);
            let other_model = CapacityBid::sign_new(&f.buyer_b, CapacityKind::CloudApiQuota, "x".into(), 1, 150, T0, 80_000);
            let expired = CapacityBid::sign_new(&f.buyer_b, CapacityKind::CloudApiQuota, "m".into(), 1, 150, 1, 2);
            let mut steps: Vec<(u64, Option<Account>, &str, Value)> = vec![
                (T0, Some(acct(&f.buyer_a)), "auction/offer", json!({})),
                (T0, None, "auction/offer", json!({})),
                (T0, None, "auction/bid", bid_args(&bid(&f.buyer_a, 1))),
                (T0, Some(acct(&f.buyer_a)), "auction/bid", json!({})),
                (T0, Some(acct(&f.buyer_a)), "auction/bid", json!({ "bid": 7 })),
                (T0, Some(acct(&f.buyer_a)), "auction/bid", bid_args(&low)),
                (T0, Some(acct(&f.buyer_b)), "auction/bid", bid_args(&other_model)),
                (T0, Some(acct(&f.buyer_b)), "auction/bid", bid_args(&expired)),
                (T0, Some(acct(&f.buyer_a)), "auction/bid", bid_args(&bid(&f.buyer_a, 60))),
                // the identical bid again is idempotent
                (T0 + 1, Some(acct(&f.buyer_a)), "auction/bid", bid_args(&bid(&f.buyer_a, 60))),
                // not enough units left for a second buyer
                (T0 + 2, Some(acct(&f.buyer_b)), "auction/bid", bid_args(&bid(&f.buyer_b, 60))),
                (T0 + 2, Some(acct(&f.buyer_b)), "auction/bid", bid_args(&bid(&f.buyer_b, 40))),
                // the first hold ends after 600 s, the identical bid is then refused
                (LATE, Some(acct(&f.buyer_a)), "auction/bid", bid_args(&bid(&f.buyer_a, 60))),
                (LATE, Some(acct(&f.buyer_b)), "auction/bid", bid_args(&bid(&f.buyer_b, 60))),
                (LATE, Some(acct(&f.buyer_b)), "auction/bid", bid_args(&bid(&f.buyer_b, 61))),
                (T0 + 90_001, Some(acct(&f.buyer_b)), "auction/offer", json!({})),
            ];
            steps.sort_by_key(|s| s.0);
            for (now, peer, name, args) in steps {
                f.clock.store(now, Ordering::SeqCst);
                assert_eq!(
                    call(&f.reg, peer, name, args.clone()),
                    call(&theirs, peer, name, args.clone()),
                    "{name} at {now} with {args}"
                );
            }
        }

        #[test]
        fn the_bid_tool_keeps_ct_commons_checks_and_error_texts_505() {
            let f = fixture();
            let anon = call(&f.reg, None, "auction/bid", json!({ "bid": serde_json::to_value(bid(&f.buyer_a, 1)).unwrap() }));
            let resp: Value = serde_json::from_slice(&anon).unwrap();
            assert!(resp["error"]["message"].as_str().unwrap().contains("authenticated"));
            let low = CapacityBid::sign_new(&f.buyer_a, CapacityKind::CloudApiQuota, "m".into(), 10, 50, T0, 80_000);
            assert!(call_bid(&f.reg, &f.buyer_a, &low).unwrap_err().contains("does not clear"));
            call_bid(&f.reg, &f.buyer_a, &bid(&f.buyer_a, UNITS)).expect("clears");
            assert!(call_bid(&f.reg, &f.buyer_b, &bid(&f.buyer_b, 1)).unwrap_err().contains("already committed"));
        }
    }
}

//! Reference provider for the browser tests: the accept side of a ct-wrap web channel.
//!
//! What `ct-agent expose --web` does, reduced to what the browser path needs and built from
//! the same parts: [`ct_wrap_shell::Delivery`] for everything below `/.ct-wrap/`, the
//! production responder `ct_common::ctwrap::e2e::e2e_respond` behind a WebSocket, grants and
//! invitations from `ct_common::ctwrap::{grant, invite}`, and a forward accept side that
//! speaks the wire of `native/src/channel_run/forward_wire.rs` to an unchanged web
//! application on a TCP port. Test code: keys live in memory and die with the process.
//!
//!   reference_provider --listen 127.0.0.1:P --admin 127.0.0.1:Q --app 127.0.0.1:R \
//!       --bundle DIR [--grant-secs N] [--script-cookies] [--signed-by KEY] [--public-url URL]
//!   reference_provider --sign-bundle DIR --key-out KEY
//!
//! `--signed-by KEY` pins a hybrid public key: the bundle is delivered only if its
//! `manifest.sig` verifies with it ([`Trust::Signed`]); otherwise the provider says why and
//! exits with 65 before it listens anywhere. `--sign-bundle` is the test's release process:
//! a fresh key signs `DIR/manifest.json` into `DIR/manifest.sig`, the public half goes to KEY.
//! `--public-url` is the address browsers use when something sits in front of `--listen`.
//!
//! The admin port is the test's handle: `POST /invite` (a new invite code), `POST /kill`,
//! `POST /unkill`, `POST /drop` (close every tunnel socket), `GET /sockets` (how many are open), `POST /revoke` (end all
//! memberships), `GET /sessions` (handshake hashes of established sessions, one per line).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ct_agent_wasm::wrap::mux::Frame;
use ct_common::channel::{ChannelGrant, Direction, Rights};
use ct_common::ctwrap::channel_id::{PolicyFlags, WrapChannelDescriptor};
use ct_common::ctwrap::e2e::{e2e_respond, Admission, Authorized, GateKey, UnlimitedKemGate, SUITE_ID_E2E1};
use ct_common::ctwrap::grant::{authorize_handshake_peer, ChannelGrantV2, SignedChannelGrantV2};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::invite::{create_invitation, issue_grant, MemoryJournal, RedeemRequest, RedemptionJournal, SignedWrapInvitation};
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::noise::frame;
use ct_wrap_shell::keyhost::{place_of, Names};
use ct_wrap_shell::{is_navigation, provider_headers, Bundle, Delivery, Outcome, ProviderCall, Req, Settings, Trust, MAX_PROVIDER_BODY};
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

const FC_WINDOW: usize = 256 * 1024;
const RECORD: usize = 16 * 1024;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

struct Provider {
    operator: HybridSigningKey,
    descriptor: WrapChannelDescriptor,
    noise_private: [u8; 32],
    mlkem: MlKemKeypair,
    accept_grant: Vec<u8>,
    app: SocketAddr,
    grant_secs: u64,
    public_url: String,
    state: Mutex<State>,
}

struct State {
    delivery: Delivery,
    journal: MemoryJournal,
    invitations: HashMap<[u8; 32], SignedWrapInvitation>,
    /// Noise keys of members whose membership was ended.
    revoked: HashSet<[u8; 32]>,
    members: HashSet<[u8; 32]>,
    sessions: Vec<String>,
    drop: Vec<tokio::sync::watch::Sender<bool>>,
}

struct Head {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    rest: Vec<u8>,
}

async fn read_head(stream: &mut TcpStream) -> Option<Head> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 32 * 1024 {
            return None;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let text = std::str::from_utf8(&buf[..end]).ok()?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_string(), first.next()?);
    let path = target.split('?').next()?.to_string();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    Some(Head { method, path, headers, rest: buf[end + 4..].to_vec() })
}

async fn write_response(stream: &mut TcpStream, status: u16, headers: &[(&str, String)], body: &[u8]) {
    let mut out = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

async fn read_body(stream: &mut TcpStream, head: &Head) -> Option<Vec<u8>> {
    let len: usize = head.headers.get("content-length")?.parse().ok()?;
    if len > MAX_PROVIDER_BODY {
        return None;
    }
    let mut body = head.rest.clone();
    while body.len() < len {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Some(body)
}

impl Provider {
    fn short_grant(&self, mut claims: ChannelGrantV2) -> Vec<u8> {
        claims.base.expires_at = now() + self.grant_secs;
        match SignedChannelGrantV2::sign(claims, &self.operator, &mut OsRng) {
            Ok(g) => g.encode(),
            Err(_) => Vec::new(),
        }
    }

    fn invite(&self) -> String {
        let issued = create_invitation(
            &self.operator,
            &self.descriptor,
            Direction::Initiate,
            Rights::ReadWrite,
            now() + 600,
            now() + self.grant_secs,
            &self.public_url,
            &mut OsRng,
        )
        .expect("the operator key is the channel's");
        let mut state = self.state.lock().unwrap();
        let commit = issued.signed.invitation.seed_commit;
        state.journal.record_issued(&commit, &issued.redeem_key).expect("memory journal");
        state.invitations.insert(commit, issued.signed);
        issued.code.to_code_string().to_string()
    }
}

async fn serve(provider: Arc<Provider>, mut stream: TcpStream, peer: SocketAddr) {
    let Some(head) = read_head(&mut stream).await else { return };
    let navigation = is_navigation(head.headers.get("accept").map(String::as_str), head.headers.get("sec-fetch-mode").map(String::as_str));
    // Which of the two names of the application the request is for: the Host decides. A host
    // that has no key origin (an address) gets nothing.
    let place = match place_of(&Names::default(), head.headers.get("host").map(String::as_str)) {
        Ok(place) => place,
        Err(_) => return write_response(&mut stream, 421, &provider_headers(), b"no key origin can be named for this host").await,
    };
    let req = Req {
        method: &head.method,
        path: &head.path,
        navigation,
        if_none_match: head.headers.get("if-none-match").map(String::as_str),
    };
    let outcome = provider.state.lock().unwrap().delivery.respond(&place, &req);
    match outcome {
        Outcome::Response(r) => write_response(&mut stream, r.status, &r.headers, &r.body).await,
        Outcome::Provider(ProviderCall::Channel) => {
            write_response(&mut stream, 200, &provider_headers(), &provider.descriptor.encode()).await
        }
        Outcome::Provider(ProviderCall::Invitation { seed_commit }) => {
            let found = provider.state.lock().unwrap().invitations.get(&seed_commit).map(|i| i.encode());
            match found {
                Some(bytes) => write_response(&mut stream, 200, &provider_headers(), &bytes).await,
                None => write_response(&mut stream, 404, &provider_headers(), b"unknown invitation").await,
            }
        }
        Outcome::Provider(ProviderCall::Redeem) => {
            let Some(body) = read_body(&mut stream, &head).await else {
                return write_response(&mut stream, 400, &provider_headers(), b"bad request").await;
            };
            let answer = match RedeemRequest::decode(&body) {
                Err(e) => Err(e.to_string()),
                Ok(request) => {
                    let mut state = provider.state.lock().unwrap();
                    issue_grant(&provider.operator, &provider.descriptor, &request, &mut state.journal, now(), &mut OsRng)
                        .map(|issued| {
                            state.members.insert(issued.grant.grant.noise_pubkey);
                            issued.grant.encode()
                        })
                        .map_err(|e| e.to_string())
                }
            };
            match answer {
                Ok(grant) => write_response(&mut stream, 200, &provider_headers(), &grant).await,
                Err(why) => write_response(&mut stream, 403, &provider_headers(), why.as_bytes()).await,
            }
        }
        Outcome::Provider(ProviderCall::Socket) => {
            let Some(key) = head.headers.get("sec-websocket-key") else {
                return write_response(&mut stream, 400, &provider_headers(), b"websocket expected").await;
            };
            // The tunnel socket is for pages of the key origin only.
            let origin = head.headers.get("origin").cloned().unwrap_or_default();
            if !place.is_keys_origin(&origin) {
                return write_response(&mut stream, 403, &provider_headers(), b"foreign origin").await;
            }
            let accept = derive_accept_key(key.as_bytes());
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
            let ws = WebSocketStream::from_raw_socket(stream, Role::Server, None).await;
            tunnel(provider, ws, peer).await;
        }
    }
}

enum Event {
    /// A ciphertext record from the browser, or the end of the socket.
    Record(Option<Vec<u8>>),
    /// Bytes from the application for a stream (credit already taken), or its end.
    FromApp(u32, Option<Vec<u8>>, bool),
    /// The application took bytes of a stream.
    Written(u32, usize),
}

struct StreamHandle {
    to_app: mpsc::UnboundedSender<Option<Vec<u8>>>,
    credit: Arc<Semaphore>,
    unreported: usize,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

fn control(payload: &[u8]) -> Vec<u8> {
    Frame::Data { id: 0, payload: payload.to_vec() }.encode()
}

async fn tunnel(provider: Arc<Provider>, ws: WebSocketStream<TcpStream>, peer: SocketAddr) {
    // The WebSocket as a byte stream, for the responder.
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (near, far) = tokio::io::duplex(1 << 20);
    let (mut far_rd, mut far_wr) = tokio::io::split(far);
    let (mut rd, mut wr) = tokio::io::split(near);
    let inbound = tokio::spawn(async move {
        while let Some(Ok(message)) = ws_rx.next().await {
            match message {
                Message::Binary(bytes) => {
                    if far_wr.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = far_wr.shutdown().await;
    });
    let outbound = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match far_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    });

    let channel = provider.descriptor.channel_id();
    let member = Arc::new(Mutex::new(None::<ChannelGrantV2>));
    let authorize = {
        let (provider, member) = (provider.clone(), member.clone());
        move |peer_static: &[u8; 32], offer: &[u8]| {
            let grant = authorize_handshake_peer(&provider.descriptor, offer, peer_static, now()).ok()?;
            if provider.state.lock().unwrap().revoked.contains(peer_static) {
                return None;
            }
            *member.lock().unwrap() = Some(grant.grant.clone());
            Some(Authorized { peer_mlkem: grant.grant.holder_mlkem.clone(), answer: provider.accept_grant.clone() })
        }
    };
    let gate = UnlimitedKemGate;
    let admission = Admission::new(&gate, GateKey::source(peer.ip().to_string().as_bytes()));
    let established =
        e2e_respond(&mut wr, &mut rd, &channel, &provider.noise_private, &provider.mlkem, admission, authorize, &mut OsRng).await;
    let mut session = match established {
        Ok(s) => s,
        Err(e) => {
            eprintln!("handshake refused: {e}");
            let _ = wr.shutdown().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), outbound).await;
            inbound.abort();
            return;
        }
    };
    let member = member.lock().unwrap().clone().expect("authorized");
    let (drop_tx, mut drop_rx) = tokio::sync::watch::channel(false);
    {
        let mut state = provider.state.lock().unwrap();
        state.sessions.push(ct_common::hex::encode(&session.handshake_hash));
        state.drop.push(drop_tx);
    }

    let (events_tx, mut events) = mpsc::unbounded_channel::<Event>();
    let reader = {
        let events_tx = events_tx.clone();
        tokio::spawn(async move {
            loop {
                let mut len = [0u8; 2];
                if rd.read_exact(&mut len).await.is_err() {
                    break;
                }
                let mut record = vec![0u8; u16::from_be_bytes(len) as usize];
                if rd.read_exact(&mut record).await.is_err() {
                    break;
                }
                if events_tx.send(Event::Record(Some(record))).is_err() {
                    return;
                }
            }
            let _ = events_tx.send(Event::Record(None));
        })
    };

    let mut streams: HashMap<u32, StreamHandle> = HashMap::new();
    let session_credit = Arc::new(Semaphore::new(0));
    let mut plain_in = Vec::new();
    let mut out = control(&[&[1, b'C', b'F', b'C', 2][..], &(FC_WINDOW as u32).to_be_bytes()].concat());
    let mut hello_seen = false;
    let expires = tokio::time::sleep(Duration::from_secs(member.base.expires_at.saturating_sub(now())));
    tokio::pin!(expires);

    'session: loop {
        // Everything queued goes out as records of at most 16 KiB of plaintext.
        for part in out.chunks(RECORD) {
            let mut ct = vec![0u8; part.len() + 16];
            let Ok(n) = session.transport.write_message(part, &mut ct) else { break 'session };
            if wr.write_all(&frame(&ct[..n])).await.is_err() {
                break 'session;
            }
        }
        out.clear();

        let event = tokio::select! {
            event = events.recv() => match event { Some(e) => e, None => break },
            _ = drop_rx.changed() => break,
            _ = &mut expires => break, // the session ends with the member's grant
        };
        match event {
            Event::Record(None) => break,
            Event::Record(Some(record)) => {
                let mut pt = vec![0u8; record.len()];
                let Ok(n) = session.transport.read_message(&record, &mut pt) else { break };
                plain_in.extend_from_slice(&pt[..n]);
                loop {
                    let (frame, used) = match Frame::parse(&plain_in) {
                        Ok(Some(x)) => x,
                        Ok(None) => break,
                        Err(_) => break 'session,
                    };
                    plain_in.drain(..used);
                    match frame {
                        Frame::Data { id: 0, payload } => match payload.first() {
                            Some(1) if payload.len() == 9 && !hello_seen => {
                                hello_seen = true;
                                let window = u32::from_be_bytes([payload[5], payload[6], payload[7], payload[8]]);
                                session_credit.add_permits(window as usize);
                            }
                            Some(2) if payload.len() == 9 => {
                                let id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                                let n = u32::from_be_bytes([payload[5], payload[6], payload[7], payload[8]]);
                                if let Some(s) = streams.get(&id) {
                                    s.credit.add_permits(n as usize);
                                }
                            }
                            Some(4) if payload.len() == 5 => {
                                session_credit.add_permits(u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]) as usize);
                            }
                            _ => {}
                        },
                        Frame::Open { id, target } => {
                            if !hello_seen || streams.contains_key(&id) {
                                break 'session;
                            }
                            if target == "ct-wrap:grant" {
                                let revoked = provider.state.lock().unwrap().revoked.contains(&member.noise_pubkey);
                                if revoked {
                                    out.extend(Frame::Close { id, reason: Some("membership ended".into()) }.encode());
                                } else {
                                    out.extend(Frame::Data { id, payload: provider.short_grant(member.clone()) }.encode());
                                    out.extend(Frame::Close { id, reason: None }.encode());
                                }
                                continue;
                            }
                            if target != "web" {
                                out.extend(Frame::Close { id, reason: Some("unknown service".into()) }.encode());
                                continue;
                            }
                            let Ok(app) = TcpStream::connect(provider.app).await else {
                                out.extend(Frame::Close { id, reason: Some("service unreachable".into()) }.encode());
                                continue;
                            };
                            let (mut app_rd, mut app_wr) = app.into_split();
                            let (to_app, mut from_tunnel) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
                            let credit = Arc::new(Semaphore::new(FC_WINDOW));
                            let writer = {
                                let events_tx = events_tx.clone();
                                tokio::spawn(async move {
                                    while let Some(item) = from_tunnel.recv().await {
                                        match item {
                                            Some(bytes) => {
                                                if app_wr.write_all(&bytes).await.is_err() {
                                                    break;
                                                }
                                                let _ = events_tx.send(Event::Written(id, bytes.len()));
                                            }
                                            None => {
                                                let _ = app_wr.shutdown().await;
                                            }
                                        }
                                    }
                                })
                            };
                            let pump = {
                                let (events_tx, credit, session_credit) = (events_tx.clone(), credit.clone(), session_credit.clone());
                                tokio::spawn(async move {
                                    let mut buf = vec![0u8; RECORD];
                                    loop {
                                        match app_rd.read(&mut buf).await {
                                            Ok(0) => {
                                                let _ = events_tx.send(Event::FromApp(id, None, false));
                                                return;
                                            }
                                            Ok(n) => {
                                                // Never more than the browser granted: per stream and per session.
                                                let (Ok(a), Ok(b)) = (credit.acquire_many(n as u32).await, session_credit.acquire_many(n as u32).await)
                                                else {
                                                    return;
                                                };
                                                a.forget();
                                                b.forget();
                                                if events_tx.send(Event::FromApp(id, Some(buf[..n].to_vec()), false)).is_err() {
                                                    return;
                                                }
                                            }
                                            Err(_) => {
                                                let _ = events_tx.send(Event::FromApp(id, None, true));
                                                return;
                                            }
                                        }
                                    }
                                })
                            };
                            streams.insert(id, StreamHandle { to_app, credit, unreported: 0, tasks: vec![writer, pump] });
                        }
                        Frame::Data { id, payload } => {
                            // Receipt is acknowledged for the session window, at once.
                            out.extend(control(&[&[4u8][..], &(payload.len() as u32).to_be_bytes()].concat()));
                            if let Some(s) = streams.get(&id) {
                                let _ = s.to_app.send(Some(payload));
                            }
                        }
                        Frame::Close { id, reason: None } => {
                            if let Some(s) = streams.get(&id) {
                                let _ = s.to_app.send(None);
                            }
                        }
                        Frame::Close { id, reason: Some(_) } => {
                            if let Some(s) = streams.remove(&id) {
                                s.tasks.iter().for_each(|t| t.abort());
                            }
                        }
                    }
                }
            }
            Event::FromApp(id, Some(bytes), _) => {
                if streams.contains_key(&id) {
                    out.extend(Frame::Data { id, payload: bytes }.encode());
                } else {
                    // The browser reset the stream while these bytes waited here: they are never sent, so it
                    // never acknowledges them. Give them back, or every reset shrinks the session's window,
                    // until no stream of the session can send any more.
                    session_credit.add_permits(bytes.len());
                }
            }
            Event::FromApp(id, None, failed) => {
                if let Some(s) = streams.remove(&id) {
                    out.extend(Frame::Close { id, reason: failed.then(|| "service error".to_string()) }.encode());
                    // The application is done; whatever the browser still sends has nowhere to go.
                    s.tasks.iter().for_each(|t| t.abort());
                }
            }
            Event::Written(id, n) => {
                if let Some(s) = streams.get_mut(&id) {
                    s.unreported += n;
                    if s.unreported >= FC_WINDOW / 2 {
                        let n = std::mem::take(&mut s.unreported) as u32;
                        out.extend(control(&[&[2u8][..], &id.to_be_bytes(), &n.to_be_bytes()].concat()));
                    }
                }
            }
        }
    }
    for s in streams.values() {
        s.tasks.iter().for_each(|t| t.abort());
    }
    reader.abort();
    let _ = wr.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), outbound).await;
    inbound.abort();
}

async fn admin(provider: Arc<Provider>, mut stream: TcpStream) {
    let Some(head) = read_head(&mut stream).await else { return };
    let body = match (head.method.as_str(), head.path.as_str()) {
        ("POST", "/invite") => provider.invite(),
        ("POST", "/kill") | ("POST", "/unkill") => {
            let mut state = provider.state.lock().unwrap();
            let mut settings = state.delivery.settings().clone();
            settings.kill = head.path == "/kill";
            state.delivery.set_settings(settings);
            "ok".to_string()
        }
        ("POST", "/drop") => {
            let senders = std::mem::take(&mut provider.state.lock().unwrap().drop);
            senders.iter().for_each(|s| {
                let _ = s.send(true);
            });
            format!("{}", senders.iter().filter(|s| s.receiver_count() > 0).count())
        }
        // The tunnel sockets that are open now (a socket that ended is not counted).
        ("GET", "/sockets") => format!("{}", provider.state.lock().unwrap().drop.iter().filter(|s| s.receiver_count() > 0).count()),
        ("POST", "/revoke") => {
            let mut state = provider.state.lock().unwrap();
            let members: Vec<_> = state.members.iter().copied().collect();
            state.revoked.extend(members);
            "ok".to_string()
        }
        ("GET", "/sessions") => provider.state.lock().unwrap().sessions.join("\n"),
        _ => return write_response(&mut stream, 404, &[], b"not found").await,
    };
    write_response(&mut stream, 200, &[("Content-Type", "text/plain".to_string())], body.as_bytes()).await;
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let value = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let need = |name: &str| value(name).unwrap_or_else(|| panic!("{name} is required"));
    if let Some(dir) = value("--sign-bundle") {
        let key = HybridSigningKey::generate(&mut OsRng);
        let manifest = std::fs::read(PathBuf::from(&dir).join("manifest.json")).expect("manifest.json");
        let signature = ct_wrap_shell::sign_manifest(&manifest, &key, &mut OsRng).expect("sign");
        std::fs::write(PathBuf::from(&dir).join("manifest.sig"), signature).expect("write manifest.sig");
        std::fs::write(need("--key-out"), key.public().encode()).expect("write --key-out");
        return;
    }
    let listen: SocketAddr = need("--listen").parse().expect("--listen");
    let admin_addr: SocketAddr = need("--admin").parse().expect("--admin");
    let app: SocketAddr = need("--app").parse().expect("--app");
    let grant_secs: u64 = value("--grant-secs").map(|v| v.parse().expect("--grant-secs")).unwrap_or(900);
    let pinned = value("--signed-by").map(|path| {
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("--signed-by {path}: {e}"));
        ct_common::ctwrap::hybrid_sig::HybridPublicKey::decode(&bytes).unwrap_or_else(|_| panic!("--signed-by {path}: not a hybrid public key"))
    });
    let trust = match &pinned {
        Some(key) => Trust::Signed(key),
        None => Trust::Manifest,
    };
    let bundle = match Bundle::load(&PathBuf::from(need("--bundle")), trust) {
        Ok(bundle) => bundle,
        Err(e) => {
            // Nothing is bound yet: a bundle that does not verify is delivered to nobody.
            eprintln!("bundle refused: {e}");
            std::process::exit(65);
        }
    };
    let settings = Settings { script_cookies: args.iter().any(|a| a == "--script-cookies"), ..Settings::default() };

    let operator = HybridSigningKey::generate(&mut OsRng);
    let holder = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let mut noise_private = [0u8; 32];
    OsRng.fill_bytes(&mut noise_private);
    let noise_public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(noise_private)).to_bytes();
    let mlkem = MlKemKeypair::generate(&mut OsRng);
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    let descriptor = WrapChannelDescriptor {
        operator: operator.public().clone(),
        suite: SUITE_ID_E2E1,
        policy: PolicyFlags::legacy_forward(false),
        holder: holder.verifying_key().to_bytes(),
        noise: noise_public,
        mlkem: mlkem.public().clone(),
        edge_ca_hash: [0; 32],
        salt,
    };
    let accept_claims = ChannelGrantV2 {
        base: ChannelGrant {
            channel: descriptor.channel_id(),
            holder: descriptor.holder,
            direction: Direction::Accept,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: now() + 365 * 86_400,
        },
        noise_pubkey: noise_public,
        holder_mlkem: mlkem.public().clone(),
    };
    let accept_grant = SignedChannelGrantV2::sign(accept_claims, &operator, &mut OsRng).expect("sign").encode();

    let statement = ct_common::ctwrap::shell::sign_shell(&operator, &descriptor.channel_id(), bundle.manifest(), &mut OsRng).expect("sign");
    println!("build {}", bundle.build_id());
    println!("channel {}", ct_common::hex::encode(&descriptor.channel_id().0));
    let provider = Arc::new(Provider {
        operator,
        descriptor,
        noise_private,
        mlkem,
        accept_grant,
        app,
        grant_secs,
        public_url: value("--public-url").unwrap_or_else(|| format!("http://{listen}")),
        state: Mutex::new(State {
            delivery: Delivery::new(bundle, settings).with_statement(statement),
            journal: MemoryJournal::new(),
            invitations: HashMap::new(),
            revoked: HashSet::new(),
            members: HashSet::new(),
            sessions: Vec::new(),
            drop: Vec::new(),
        }),
    });

    let public = TcpListener::bind(listen).await.expect("bind --listen");
    let admin_listener = TcpListener::bind(admin_addr).await.expect("bind --admin");
    println!("ready");
    loop {
        tokio::select! {
            Ok((stream, peer)) = public.accept() => {
                tokio::spawn(serve(provider.clone(), stream, peer));
            }
            Ok((stream, _)) = admin_listener.accept() => {
                tokio::spawn(admin(provider.clone(), stream));
            }
        }
    }
}

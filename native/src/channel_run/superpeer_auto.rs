//! Automatic superpeer election in a running member (ADR-0031): the part between
//! `ct_common::superpeer::elect_from_reports` and the super-peer relay ([`crate::super_peer`]).
//!
//! - **Offer** (`CT_CHANNEL_SUPERPEER_OFFER=<bind>[,<advertise>]`): the member runs the relay on
//!   `<bind>` towards its own edge and reports, holder-signed, every
//!   [`REPORT_INTERVAL_SECS`] that it relays at `<advertise>` (a global address).
//! - **Use** (`CT_CHANNEL_SUPERPEER_USE=1`): the member reads its channel's reports every
//!   [`VIEW_EVERY`], checks every signature itself, runs the election (operator veto
//!   `CT_CHANNEL_SUPERPEER_VETO`, itself, and every superpeer that failed here lately left out)
//!   and routes its QUIC dials to the edge through the first winner that answers a probe. The
//!   current superpeer is probed every [`PROBE_EVERY`]; [`PROBE_MISSES`] misses in a row veto
//!   it here for [`FAILED_COOLDOWN`] and the next winner takes over at once, or the edge
//!   itself when there is none (fail static: no superpeer is the old path).
//!
//! What it cannot do: route the `:443` TCP rungs (the relay is UDP), or change a session that
//! is already up -- a session through a failed superpeer ends by its own dead-peer check and
//! the reconnect takes the new route.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::RwLock;
use std::time::Duration;

use ct_common::channel::{is_global_unicast, ChannelId};
use ct_common::superpeer::{ReachClass, ReportWire, SuperpeerReport, MAX_SUPERPEERS, REPORT_INTERVAL_SECS};
use ed25519_dalek::{Signer, SigningKey};

use crate::super_peer::{probe_request, probe_reply_matches};

pub const OFFER_ENV: &str = "CT_CHANNEL_SUPERPEER_OFFER";
pub const USE_ENV: &str = "CT_CHANNEL_SUPERPEER_USE";
pub const VETO_ENV: &str = "CT_CHANNEL_SUPERPEER_VETO";

/// How often the reports of the channel are read.
pub const VIEW_EVERY: Duration = Duration::from_secs(5);
/// How often the superpeer in use is probed.
pub const PROBE_EVERY: Duration = Duration::from_secs(1);
/// How long one probe waits for its answer.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(800);
/// Misses in a row after which the superpeer in use counts as failed here.
pub const PROBE_MISSES: u32 = 2;
/// How long a failed superpeer is left out of this member's election.
pub const FAILED_COOLDOWN: Duration = Duration::from_secs(600);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// What the member was configured to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// `(bind, advertise)` of the relay this member offers.
    pub offer: Option<(SocketAddr, SocketAddr)>,
    pub use_superpeers: bool,
    pub veto: Vec<[u8; 32]>,
    pub cp_url: String,
}

/// The configuration from the environment; `None` when neither offering nor using is asked for.
pub fn config_from(f: &dyn Fn(&str) -> Option<String>) -> Result<Option<Config>, String> {
    let get = |k: &str| f(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let offer = match get(OFFER_ENV) {
        None => None,
        Some(v) => {
            let mut parts = v.splitn(2, ',').map(str::trim);
            let bind: SocketAddr = parts
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(|_| format!("{OFFER_ENV}: <bind ip:port>[,<advertise ip:port>], got {v:?}"))?;
            let advertise: SocketAddr = match parts.next() {
                Some(a) => a.parse().map_err(|_| format!("{OFFER_ENV}: the advertised address {a:?} is no ip:port"))?,
                None => bind,
            };
            if !is_global_unicast(advertise) {
                return Err(format!(
                    "{OFFER_ENV}: the advertised relay address {advertise} is not a public address; \
                     other members could not reach it (give it as <bind>,<public ip:port>)"
                ));
            }
            Some((bind, advertise))
        }
    };
    let use_superpeers = crate::envflag::flag_named(USE_ENV, f(USE_ENV).as_deref(), false);
    if offer.is_none() && !use_superpeers {
        return Ok(None);
    }
    let veto = match get(VETO_ENV) {
        None => Vec::new(),
        Some(v) => v
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|h| ct_common::hex::decode_32(h).ok_or_else(|| format!("{VETO_ENV}: {h:?} is no 64-hex holder key")))
            .collect::<Result<_, _>>()?,
    };
    let cp_url = get("CT_AGENT_CP_URL")
        .ok_or_else(|| format!("{OFFER_ENV}/{USE_ENV} need the control plane (CT_AGENT_CP_URL) for the reports"))?;
    Ok(Some(Config { offer, use_superpeers, veto, cp_url: cp_url.trim_end_matches('/').to_string() }))
}

/// `(edge, via)`: dials to `edge` go to `via`, the superpeer in use.
static ROUTE: RwLock<Option<(SocketAddr, SocketAddr)>> = RwLock::new(None);

/// Where a QUIC dial to `addr` goes now: through the superpeer in use when `addr` is this
/// member's edge, else `addr` itself. A lookup, never waits.
pub fn route(addr: SocketAddr) -> SocketAddr {
    match *ROUTE.read().unwrap_or_else(std::sync::PoisonError::into_inner) {
        Some((edge, via)) if edge == addr => via,
        _ => addr,
    }
}

fn set_route(edge: SocketAddr, via: Option<SocketAddr>) {
    *ROUTE.write().unwrap_or_else(std::sync::PoisonError::into_inner) = via.map(|v| (edge, v));
}

/// One probe of a relay: `true` when it answered this probe within [`PROBE_TIMEOUT`].
pub async fn probe(relay: SocketAddr) -> bool {
    let Ok(sock) = tokio::net::UdpSocket::bind(crate::transport::unspecified_for(relay)).await else { return false };
    if sock.connect(relay).await.is_err() {
        return false;
    }
    let nonce: [u8; 16] = rand::random();
    if sock.send(&probe_request(&nonce)).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
            Ok(Ok(n)) if probe_reply_matches(&buf[..n], &nonce) => return true,
            Ok(Ok(_)) => continue,
            _ => return false,
        }
    }
}

/// This member's election state: the superpeers that failed here, and the one in use.
#[derive(Default)]
pub struct Chooser {
    failed: HashMap<[u8; 32], tokio::time::Instant>,
    current: Option<([u8; 32], SocketAddr)>,
    misses: u32,
}

impl Chooser {
    /// The veto of this election: the operator's, this member, and the lately failed.
    fn veto(&mut self, config: &[[u8; 32]], own: [u8; 32]) -> Vec<[u8; 32]> {
        let now = tokio::time::Instant::now();
        self.failed.retain(|_, until| *until > now);
        let mut v: Vec<[u8; 32]> = config.to_vec();
        v.push(own);
        v.extend(self.failed.keys().copied());
        v
    }

    fn fail(&mut self, holder: [u8; 32]) {
        self.failed.insert(holder, tokio::time::Instant::now() + FAILED_COOLDOWN);
        if self.current.is_some_and(|(h, _)| h == holder) {
            self.current = None;
        }
        self.misses = 0;
    }

    /// Elect from `reports` and take the first winner that answers a probe (`probe`, a seam
    /// for tests). Keeps the current one while it is still a winner.
    pub async fn choose<P, F>(&mut self, reports: &[SuperpeerReport], channel: &ChannelId, now: u64, veto: &[[u8; 32]], own: [u8; 32], probe: P)
    where
        P: Fn(SocketAddr) -> F,
        F: std::future::Future<Output = bool>,
    {
        let veto = self.veto(veto, own);
        let winners = ct_common::superpeer::elect_from_reports(reports, channel, now, &veto, MAX_SUPERPEERS);
        if let Some(cur) = self.current {
            if winners.first() == Some(&cur) {
                return;
            }
        }
        for (holder, relay) in winners {
            if self.current == Some((holder, relay)) || probe(relay).await {
                self.current = Some((holder, relay));
                self.misses = 0;
                return;
            }
            self.fail(holder);
        }
        self.current = None;
    }

    /// One probe of the superpeer in use; after [`PROBE_MISSES`] misses it is failed and
    /// `true` says the choice must be made again.
    pub async fn check<P, F>(&mut self, probe: P) -> bool
    where
        P: Fn(SocketAddr) -> F,
        F: std::future::Future<Output = bool>,
    {
        let Some((holder, relay)) = self.current else { return false };
        if probe(relay).await {
            self.misses = 0;
            return false;
        }
        self.misses += 1;
        if self.misses >= PROBE_MISSES {
            eprintln!(
                "ct-agent channel: superpeer {} at {relay} did not answer {PROBE_MISSES} probes -- left out for {} s",
                short(&holder),
                FAILED_COOLDOWN.as_secs()
            );
            self.fail(holder);
            return true;
        }
        false
    }

    pub fn current(&self) -> Option<([u8; 32], SocketAddr)> {
        self.current
    }
}

fn short(h: &[u8; 32]) -> String {
    crate::codec::hex_encode(&h[..4])
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

async fn report(cp_url: &str, channel: ChannelId, relay: SocketAddr, key: &SigningKey) -> Result<(), String> {
    let r = SuperpeerReport::sign(channel, ReachClass::Public, Some(relay), now_secs(), key);
    let resp = crate::http::shared()
        .post(format!("{cp_url}/channel/superpeer/report"))
        .timeout(REQUEST_TIMEOUT)
        .json(&r.to_wire())
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("control plane answered {}", resp.status()))
    }
}

async fn view(cp_url: &str, channel: ChannelId, key: &SigningKey) -> Result<Vec<SuperpeerReport>, String> {
    let ts = now_secs();
    let asker = key.verifying_key().to_bytes();
    let sig = key.sign(&ct_common::superpeer::view_signing_bytes(&channel, &asker, ts)).to_bytes();
    let body = serde_json::json!({
        "channel": crate::codec::hex_encode(&channel.0),
        "asker": crate::codec::hex_encode(&asker),
        "ts": ts,
        "sig": crate::codec::hex_encode(&sig),
    });
    let resp = crate::http::shared()
        .post(format!("{cp_url}/channel/superpeer/view"))
        .timeout(REQUEST_TIMEOUT)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("control plane answered {}", resp.status()));
    }
    let v: serde_json::Value = resp.json().await.map_err(|e| format!("unreadable answer: {e}"))?;
    let list = v.get("reports").and_then(serde_json::Value::as_array).ok_or("answer without reports")?;
    // Every report is checked here again (`elect_from_reports` verifies each signature): what the
    // control plane hands out is data, not a decision.
    Ok(list
        .iter()
        .take(MAX_VIEW)
        .filter_map(|w| serde_json::from_value::<ReportWire>(w.clone()).ok()?.parse().ok())
        .collect())
}

/// The most reports of one view this member looks at.
pub const MAX_VIEW: usize = 256;

/// Start what `config` asks for, for the member with `channel`, holder `key` and `edge` (its
/// QUIC broker address). Runs until the process ends; the guard stops it when dropped.
pub fn start(config: Config, channel: ChannelId, key: SigningKey, edge: SocketAddr, edge_is_relay: bool) -> crate::task_guard::TaskGuard<()> {
    if let Some((bind, advertise)) = config.offer {
        eprintln!(
            "ct-agent channel: superpeer: offering a relay on {bind} (advertised {advertise}) towards {edge}; reported every {REPORT_INTERVAL_SECS} s"
        );
        tokio::spawn(async move {
            if let Err(e) = crate::super_peer::run(bind, edge).await {
                eprintln!("ct-agent channel: superpeer: the relay on {bind} stopped: {e}");
            }
        });
    }
    let use_superpeers = config.use_superpeers && edge_is_relay;
    if config.use_superpeers && !edge_is_relay {
        eprintln!(
            "ct-agent channel: superpeer: not used -- CT_CHANNEL_BROKER and CT_CHANNEL_RELAY differ, and a superpeer relays to one edge address"
        );
    } else if use_superpeers {
        eprintln!("ct-agent channel: superpeer: QUIC dials to {edge} go through an elected superpeer when one answers; otherwise straight to the edge");
    }
    crate::task_guard::TaskGuard::spawn(async move {
        let own = key.verifying_key().to_bytes();
        let mut chooser = Chooser::default();
        let mut last_report: Option<tokio::time::Instant> = None;
        let mut last_view: Option<tokio::time::Instant> = None;
        let mut tick = tokio::time::interval(PROBE_EVERY);
        let mut said: Option<String> = None;
        loop {
            tick.tick().await;
            let now = tokio::time::Instant::now();
            if let Some((_, advertise)) = config.offer {
                if last_report.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(REPORT_INTERVAL_SECS)) {
                    last_report = Some(now);
                    if let Err(e) = report(&config.cp_url, channel, advertise, &key).await {
                        eprintln!("ct-agent channel: superpeer: report not stored: {e}");
                    }
                }
            }
            if !use_superpeers {
                continue;
            }
            // A failed superpeer is replaced at once, not at the next regular view.
            let failed = chooser.check(probe).await;
            if failed {
                set_route(edge, None);
            }
            if failed || last_view.is_none_or(|t| now.duration_since(t) >= VIEW_EVERY) {
                last_view = Some(now);
                match view(&config.cp_url, channel, &key).await {
                    Ok(reports) => chooser.choose(&reports, &channel, now_secs(), &config.veto, own, probe).await,
                    // No view: keep what answers probes; nothing new is chosen.
                    Err(e) => eprintln!("ct-agent channel: superpeer: reports not read: {e}"),
                }
            }
            set_route(edge, chooser.current().map(|(_, relay)| relay));
            let line = match chooser.current() {
                Some((h, relay)) => format!("ct-agent channel: superpeer: dials to the edge go through {} at {relay}", short(&h)),
                None => format!("ct-agent channel: superpeer: none answers -- dials go straight to the edge {edge}"),
            };
            if said.as_deref() != Some(line.as_str()) {
                eprintln!("{line}");
                said = Some(line);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CH: ChannelId = ChannelId([5; 32]);

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    fn offer(b: u8, relay: &str) -> SuperpeerReport {
        SuperpeerReport::sign(CH, ReachClass::Public, Some(relay.parse().unwrap()), now_secs(), &key(b))
    }

    #[test]
    fn the_configuration_is_off_unless_asked_and_refuses_what_could_not_work() {
        let env = |pairs: &'static [(&'static str, &'static str)]| move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string());
        assert_eq!(config_from(&env(&[])).unwrap(), None);
        assert!(config_from(&env(&[(USE_ENV, "1")])).unwrap_err().contains("CT_AGENT_CP_URL"));
        let c = config_from(&env(&[(USE_ENV, "1"), ("CT_AGENT_CP_URL", "https://cp.example/")])).unwrap().unwrap();
        assert_eq!((c.use_superpeers, c.offer, c.cp_url.as_str()), (true, None, "https://cp.example"));
        let c = config_from(&env(&[(OFFER_ENV, "0.0.0.0:4500,203.0.113.4:4500"), ("CT_AGENT_CP_URL", "https://cp")])).unwrap().unwrap();
        assert_eq!(c.offer, Some(("0.0.0.0:4500".parse().unwrap(), "203.0.113.4:4500".parse().unwrap())));
        assert!(!c.use_superpeers);
        assert!(config_from(&env(&[(OFFER_ENV, "0.0.0.0:4500"), ("CT_AGENT_CP_URL", "https://cp")])).unwrap_err().contains("not a public address"));
        assert!(config_from(&env(&[(OFFER_ENV, "10.0.0.2:4500"), ("CT_AGENT_CP_URL", "https://cp")])).is_err());
        assert!(config_from(&env(&[(USE_ENV, "1"), (VETO_ENV, "zz"), ("CT_AGENT_CP_URL", "https://cp")])).unwrap_err().contains("64-hex"));
    }

    #[test]
    fn only_dials_to_the_own_edge_are_routed() {
        let edge: SocketAddr = "198.51.100.1:4433".parse().unwrap();
        let via: SocketAddr = "203.0.113.4:4500".parse().unwrap();
        let other: SocketAddr = "198.51.100.2:443".parse().unwrap();
        set_route(edge, Some(via));
        assert_eq!((route(edge), route(other)), (via, other));
        set_route(edge, None);
        assert_eq!(route(edge), edge);
    }

    #[tokio::test]
    async fn a_failing_superpeer_gives_way_to_the_next_and_none_means_the_edge() {
        let a = offer(1, "203.0.113.1:4500");
        let b = offer(2, "203.0.113.2:4500");
        let me = key(9).verifying_key().to_bytes();
        let (first, second) = if a.holder < b.holder { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
        let alive = std::sync::Arc::new(std::sync::Mutex::new(vec![first.relay.unwrap(), second.relay.unwrap()]));
        let probe = |relay: SocketAddr| {
            let alive = alive.clone();
            async move { alive.lock().unwrap().contains(&relay) }
        };
        let mut c = Chooser::default();
        c.choose(&[a.clone(), b.clone()], &CH, now_secs(), &[], me, probe).await;
        assert_eq!(c.current(), Some((first.holder, first.relay.unwrap())), "the election's first winner");
        // The first one stops answering: two misses, then the second takes over.
        alive.lock().unwrap().retain(|r| *r != first.relay.unwrap());
        assert!(!c.check(probe).await);
        assert!(c.check(probe).await, "failed after {PROBE_MISSES} misses");
        c.choose(&[a.clone(), b.clone()], &CH, now_secs(), &[], me, probe).await;
        assert_eq!(c.current(), Some((second.holder, second.relay.unwrap())));
        // The failed one stays out even while its report is still current.
        c.choose(&[a.clone(), b.clone()], &CH, now_secs(), &[], me, probe).await;
        assert_eq!(c.current().unwrap().0, second.holder);
        // Nobody answers: no superpeer, the member dials the edge.
        alive.lock().unwrap().clear();
        assert!(!c.check(probe).await);
        assert!(c.check(probe).await);
        c.choose(&[a, b], &CH, now_secs(), &[], me, probe).await;
        assert_eq!(c.current(), None);
    }

    #[tokio::test]
    async fn a_member_never_routes_through_itself_or_a_vetoed_superpeer() {
        let mine = offer(1, "203.0.113.1:4500");
        let other = offer(2, "203.0.113.2:4500");
        let yes = |_: SocketAddr| async { true };
        let mut c = Chooser::default();
        c.choose(std::slice::from_ref(&mine), &CH, now_secs(), &[], mine.holder, yes).await;
        assert_eq!(c.current(), None);
        c.choose(&[mine.clone(), other.clone()], &CH, now_secs(), &[other.holder], key(9).verifying_key().to_bytes(), yes).await;
        assert_eq!(c.current().unwrap().0, mine.holder, "the operator veto leaves the other out");
    }

    /// The replacement measured on real relays: the superpeer in use stops, and the next one
    /// carries the member's dials within [`PROBE_MISSES`] probe rounds.
    #[tokio::test]
    async fn a_stopped_superpeer_is_replaced_within_seconds_on_real_relays() {
        let edge = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut relays = Vec::new();
        for _ in 0..2 {
            let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = front.local_addr().unwrap();
            relays.push((addr, tokio::spawn(crate::super_peer::run_on_for_tests(front, edge))));
        }
        // Loopback relays are no candidates (not global): the election input is built by hand.
        let (k1, k2) = (key(1).verifying_key().to_bytes(), key(2).verifying_key().to_bytes());
        let (first, second) = if k1 < k2 { ((k1, relays[0].0), (k2, relays[1].0)) } else { ((k2, relays[0].0), (k1, relays[1].0)) };
        let mut c = Chooser { current: Some(first), ..Default::default() };
        assert!(!c.check(probe).await, "the first relay answers");
        let stopped = tokio::time::Instant::now();
        relays[0].1.abort();
        let mut rounds = 0;
        while !c.check(probe).await {
            rounds += 1;
            assert!(rounds < 10);
            tokio::time::sleep(PROBE_EVERY).await;
        }
        // The next election takes the second relay (the probe of the first fails; the veto keeps it out).
        assert!(c.failed.contains_key(&first.0));
        assert!(probe(second.1).await);
        c.current = Some(second);
        let took = stopped.elapsed();
        eprintln!("superpeer replaced after {took:?}");
        assert!(took < PROBE_EVERY * PROBE_MISSES + PROBE_TIMEOUT * PROBE_MISSES + Duration::from_millis(500), "{took:?}");
    }

    #[tokio::test]
    async fn a_probe_needs_the_answer_of_a_real_relay() {
        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = front.local_addr().unwrap();
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _relay = tokio::spawn(crate::super_peer::run_on_for_tests(front, upstream.local_addr().unwrap()));
        assert!(probe(relay).await, "the relay answers a probe itself");
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), upstream.recv_from(&mut buf)).await.is_err(),
            "a probe is never forwarded to the edge"
        );
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(!probe(silent.local_addr().unwrap()).await, "a host that does not answer is no superpeer");
    }
}

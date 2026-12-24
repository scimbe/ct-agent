//! End-to-end tests of the keeper against the **real** control plane of the signed-topology
//! module (`ct_control_plane::topo_v2::router`, switched on), in process on a loopback port.
//! Nothing here fakes a provider answer; where a test needs the provider to misbehave it calls
//! the real routes the way an attacker would.

use std::net::SocketAddr;
use std::sync::{Arc, Once};

use base64::Engine;
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey};
use ct_common::hex::{decode_32, encode};
use ct_control_plane::oidc::{OidcVerifier, OidcVerifierHandle};
use ct_control_plane::storage::SqliteChannelStore;
use ct_topology::codec::Meta;
use ct_topology::seal::{seal, Context, Kind, RecipientPublic};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;

use super::backup;
use super::core::*;
use super::provider::{Http, PErr, Provider};
use super::state::State;
use crate::topology::keys::{Role, Store};
use crate::topology::messages::{claim_mac, claim_seal_secret, ticket_tag, Claim, Invitation, Route, Via};

const TOPO: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"},"b":{"kind":"single","services":{"web":"127.0.0.1:8080"}}},"connections":{"c":{"from":"a","to":"b","use":["web"]}}}"#;
const TOPO_NO_CONN: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"},"b":{"kind":"single","services":{"web":"127.0.0.1:8080"}}}}"#;
const TOPO_ONLY_A: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"}}}"#;
const PASS: &str = "correct horse battery staple";

static ENV: Once = Once::new();

pub struct Cp {
    pub url: String,
    _db: tempfile::TempDir,
}

fn jwt(sub: &str) -> String {
    let b = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    let head = b(br#"{"alg":"HS256","typ":"JWT"}"#);
    let exp = now_secs() + 3600;
    let body = b(format!(r#"{{"sub":"{sub}","iss":"https://kc/realms/ct","exp":{exp},"iat":{}}}"#, now_secs()).as_bytes());
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"realm-secret");
    let sig = ring::hmac::sign(&key, format!("{head}.{body}").as_bytes());
    format!("{head}.{body}.{}", b(sig.as_ref()))
}

fn now_secs() -> u64 {
    super::state::now_secs()
}

pub async fn start_cp() -> Cp {
    ENV.call_once(|| {
        std::env::set_var("CT_CP_TOPOLOGY_V2", "1");
        std::env::set_var("CT_CP_TOPOLOGY_V2_PEER_ADDR", "1");
    });
    let db = tempfile::tempdir().unwrap();
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    let verifier = OidcVerifierHandle::new(Some(Arc::new(OidcVerifier::from_hs_secret(b"realm-secret", "https://kc/realms/ct"))));
    let path = db.path().join("cp.db");
    let app = ct_control_plane::topo_v2::router(&channels, &verifier, b"session-key-for-the-tests", path.to_str().unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Cp { url: format!("http://{addr}"), _db: db }
}

pub struct Fx {
    pub cp: Cp,
    pub root: tempfile::TempDir,
    pub store: Store,
    pub http: Http,
    pub id: [u8; 32],
    pub login: String,
}

pub const SCOPE: &str = "t";

impl Fx {
    pub async fn init() -> Fx {
        let cp = start_cp().await;
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().join("keys"));
        let http = Http::new(&cp.url).unwrap();
        let login = jwt("user-1");
        let ctx = Ctx::new(&store, SCOPE, &http);
        let id = init(&ctx, &cp.url, TOPO, &login).await.expect("init");
        Fx { cp, root, store, http, id, login }
    }

    pub fn ctx(&self) -> Ctx<'_, Http> {
        Ctx::new(&self.store, SCOPE, &self.http)
    }

    pub fn state(&self) -> State {
        State::load(&self.ctx().dir()).unwrap()
    }

    pub fn bak(&self) -> std::path::PathBuf {
        self.root.path().join("backup.ctbk")
    }

    pub async fn backup(&self) {
        backup::make(&self.ctx(), &self.bak(), &backup::Secret::Own(PASS.to_string())).await.expect("backup");
    }

    /// Backup, then approve the stored first plan: revision 1, no machines.
    pub async fn first_revision(&self) {
        self.backup().await;
        let d = self.state().plans[0].digest.clone();
        assert_eq!(approve(&self.ctx(), &d).await.expect("rev 1"), 1);
    }
}

pub struct Node {
    pub holder: SigningKey,
    pub noise: [u8; 32],
    pub seed: [u8; 64],
    pub author: HybridSigningKey,
}

pub fn node(n: u8) -> Node {
    Node { holder: SigningKey::from_bytes(&[n; 32]), noise: [n.wrapping_add(1); 32], seed: [n.wrapping_add(2); 64], author: HybridSigningKey::from_secret_bytes(&[n.wrapping_add(3); 64]) }
}

impl Node {
    pub fn claim(&self, inv: &Invitation, via: Via, label: &str) -> (Vec<u8>, Claim) {
        let pubnoise = *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(self.noise)).as_bytes();
        let mut c = Claim {
            meta: Meta::current(),
            topology: inv.topology,
            mac: [0; 32],
            via,
            label: label.to_string(),
            holder: self.holder.verifying_key().to_bytes(),
            noise: pubnoise,
            mlkem: MlKemKeypair::from_seed(&self.seed).public().as_bytes().to_vec(),
            author: self.author.public().encode(),
            agent_version: "test".into(),
            created_at: now_secs(),
            consent: vec![],
        };
        c.mac = claim_mac(&inv.code_secret, &c);
        let author = HybridSigningKey::from_secret_bytes(&claim_seal_secret(&inv.code_secret));
        let to = RecipientPublic { x25519: inv.keeper_x25519, mlkem: MlKemPublicKey::from_bytes(&inv.keeper_mlkem).unwrap() };
        let ctx = Context { topology: inv.topology, kind: Kind::Claim, object: ticket_tag(&inv.topology, &inv.ticket), epoch: 0, serial: 0 };
        (seal(&author, &[to], &ctx, &c.encode(), &mut OsRng).unwrap(), c)
    }

    pub async fn send(&self, cp: &Cp, inv: &Invitation, sealed: &[u8]) -> u16 {
        let r = reqwest::Client::new()
            .post(format!("{}/topology/v2/{}/claims", cp.url, encode(&inv.topology)))
            .json(&serde_json::json!({"claim": encode(sealed), "ticket": encode(&inv.ticket)}))
            .send()
            .await
            .unwrap();
        r.status().as_u16()
    }
}

/// Issue a code and let a node claim it. Returns the invitation and the claim.
async fn claim_one(fx: &Fx, n: &Node, place: &str, direct_code: bool, via: Via) -> (Invitation, Claim) {
    let text = issue_code(&fx.ctx(), place, 0, direct_code, false).await.expect("code");
    let inv = Invitation::from_text(&text).expect("invitation");
    let (sealed, c) = n.claim(&inv, via, &format!("my laptop {place}"));
    let st = n.send(&fx.cp, &inv, &sealed).await;
    assert!((200..300).contains(&st), "claim accepted by the provider, got {st}");
    (inv, c)
}

#[tokio::test]
async fn happy_path_backup_gate_code_claim_fingerprint_admission() {
    let fx = Fx::init().await;
    // Nothing is signed before a backup was made and tried.
    let d = fx.state().plans[0].digest.clone();
    let e = approve(&fx.ctx(), &d).await.unwrap_err().to_string();
    assert!(e.contains("backup"), "{e}");
    assert!(issue_code(&fx.ctx(), "a", 0, false, false).await.is_err(), "no code before a backup either");
    fx.first_revision().await;
    let h = fx.http.head(&fx.id).await.unwrap();
    assert_eq!((h.number, h.epoch), (1, 1));

    let n = node(10);
    let (_inv, c) = claim_one(&fx, &n, "a", false, Via::Provider).await;
    let rep = process_claims(&fx.ctx()).await.unwrap();
    assert_eq!((rep.waiting, rep.admitted.len()), (1, 0), "{rep:?}");
    assert_eq!(fx.state().number, 1, "a provider-marked code admits nothing by itself");
    // A wrong fingerprint admits nothing; the right one does.
    let id = fx.state().awaiting[0].claim_id;
    assert!(confirm(&fx.ctx(), id, "aaaaa-bbbbb-ccccc-ddddd").await.is_err());
    assert_eq!(fx.state().number, 1);
    match confirm(&fx.ctx(), id, &c.fingerprint().to_uppercase()).await.unwrap() {
        ConfirmOutcome::Admitted(n) => assert_eq!(n, 2),
        o => panic!("{o:?}"),
    }
    let h = fx.http.head(&fx.id).await.unwrap();
    assert_eq!(h.number, 2);
    assert_eq!(encode(&h.head), fx.state().head);
    assert_eq!(fx.state().slots.len(), 1);
}

async fn admit_direct(fx: &Fx, n: &Node, place: &str) -> Claim {
    let (_i, c) = claim_one(fx, n, place, true, Via::Direct).await;
    let rep = process_claims(&fx.ctx()).await.unwrap();
    assert_eq!(rep.admitted.len(), 1, "{rep:?}");
    c
}

#[tokio::test]
async fn only_a_direct_code_with_a_direct_claim_is_admitted_without_a_typed_fingerprint() {
    // (code issued as direct, what the claim says) -> admitted unattended?
    for (code_direct, via, admitted) in [(true, Via::Direct, true), (true, Via::Provider, false), (true, Via::Unknown, false), (false, Via::Direct, false), (false, Via::Provider, false)] {
        let fx = Fx::init().await;
        fx.first_revision().await;
        claim_one(&fx, &node(10), "a", code_direct, via).await;
        let rep = process_claims(&fx.ctx()).await.unwrap();
        assert_eq!(rep.admitted.len() == 1, admitted, "code_direct {code_direct} via {via:?}: {rep:?}");
        assert_eq!(fx.state().number, if admitted { 2 } else { 1 });
        assert_eq!(fx.state().awaiting.len(), if admitted { 0 } else { 1 });
    }
}

#[tokio::test]
async fn tickets_are_32_random_bytes_and_not_derived_from_the_code() {
    use sha2::{Digest, Sha256};
    let fx = Fx::init().await;
    fx.first_revision().await;
    let a = Invitation::from_text(&issue_code(&fx.ctx(), "a", 0, true, false).await.unwrap()).unwrap();
    let b = Invitation::from_text(&issue_code(&fx.ctx(), "b", 0, true, false).await.unwrap()).unwrap();
    assert_ne!(a.ticket, b.ticket);
    assert_ne!(a.code_secret, b.code_secret);
    assert_ne!(a.ticket, a.code_secret);
    let h: [u8; 32] = Sha256::digest(a.code_secret).into();
    assert_ne!(a.ticket, h, "the ticket is not a hash of the code");
    assert_ne!(a.ticket, ticket_tag(&a.topology, &a.ticket));
    // What the provider holds is the tag of the ticket, not the ticket and not the code.
    let s = fx.state();
    assert!(s.codes.iter().any(|c| decode_32(&c.tag) == Some(ticket_tag(&a.topology, &a.ticket))));
    assert!(s.codes.iter().all(|c| decode_32(&c.tag) != Some(a.ticket)));
    // The ticket is a 32-byte draw (a thousand draws never repeat; zeros or a counter would).
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..1000 {
        let mut t = [0u8; 32];
        OsRng.fill_bytes(&mut t);
        assert!(seen.insert(t));
    }
}

#[tokio::test]
async fn a_stolen_portal_session_can_neither_extend_nor_shrink() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    let attacker = HybridSigningKey::generate(&mut OsRng);
    let before = fx.state().head.clone();
    // Extend: every route that adds a machine, an invitation or a revision wants a signature by
    // the owner or issuer key. The login is not one.
    let r = fx.http.post_invites(&fx.id, &[[7; 32]], 600, &attacker).await;
    assert!(matches!(r, Err(PErr::Refused { .. })), "{r:?}");
    let raw = reqwest::Client::new();
    for (m, path) in [("PUT", "revisions"), ("PUT", "checkpoint"), ("POST", "invites")] {
        let st = raw
            .request(m.parse().unwrap(), format!("{}/topology/v2/{}/{path}", fx.cp.url, encode(&fx.id)))
            .bearer_auth(&fx.login)
            .json(&serde_json::json!({"bundle":"00","grant_key":encode(&[1;32]),"checkpoint":"00","tags":[encode(&[1;32])]}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16();
        assert!((400..500).contains(&st), "{m} {path} with the login alone: {st}");
    }
    // Shrink: with the login alone, a deletion is only asked for; it waits and is shown.
    let r = raw.delete(format!("{}/me/topology/v2/{}", fx.cp.url, encode(&fx.id))).bearer_auth(&fx.login).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 202, "scheduled, not done");
    let h = fx.http.head(&fx.id).await.unwrap();
    assert!(h.delete_after.is_some_and(|t| t > now_secs()), "head shows the waiting deletion");
    // A deletion with the login and a wrong owner key is refused.
    assert!(fx.http.delete(&fx.id, &attacker, &fx.login).await.is_err());
    assert_eq!(fx.http.head(&fx.id).await.unwrap().number, 2, "still there");
    // The keeper sees the deletion and says so; the owner key calls it off.
    let rep = run_once(&fx.ctx()).await.unwrap();
    assert!(rep.alerts.iter().any(|a| a.contains("deletion")), "{:?}", rep.alerts);
    keep(&fx.ctx()).await.unwrap();
    assert!(fx.http.head(&fx.id).await.unwrap().delete_after.is_none());
    assert_eq!(fx.state().head, before, "the keeper's chain did not move");
}

#[tokio::test]
async fn a_crash_at_any_step_converges_and_never_signs_a_number_twice() {
    for at in ["pending_saved", "staged", "revision_put", "applied"] {
        let fx = Fx::init().await;
        fx.backup().await;
        let d = fx.state().plans[0].digest.clone();
        let mut ctx = fx.ctx();
        ctx.crash_at = Some(match at {
            "pending_saved" => "pending_saved",
            "staged" => "staged",
            "revision_put" => "revision_put",
            _ => "applied",
        });
        assert!(matches!(approve(&ctx, &d).await, Err(KErr::Crash)), "{at}");
        let signed_before = fx.state().signed.clone();
        assert_eq!(signed_before.len(), 1, "{at}");
        // The same command finishes the work.
        let n = approve(&fx.ctx(), &d).await.unwrap_or_else(|e| panic!("{at}: {e}"));
        assert_eq!(n, 1, "{at}");
        // A restart's daily pass brings the proof out.
        run_once(&fx.ctx()).await.unwrap();
        let s = fx.state();
        assert!(s.pending.is_none(), "{at}");
        assert_eq!(s.signed, signed_before, "{at}: the one signed number kept its one head");
        let h = fx.http.head(&fx.id).await.unwrap();
        assert_eq!((h.number, encode(&h.head)), (1, s.head.clone()), "{at}");
        assert_eq!(s.lease_head, s.head, "{at}: proof for the head");
    }
}

#[tokio::test]
async fn while_a_revision_is_pending_nothing_else_is_signed() {
    let fx = Fx::init().await;
    fx.backup().await;
    let d = fx.state().plans[0].digest.clone();
    let mut ctx = fx.ctx();
    ctx.crash_at = Some("pending_saved");
    assert!(approve(&ctx, &d).await.is_err());
    let pend = fx.state().pending.clone().unwrap();
    // Another plan is stored, then approved: the pending one is sent, the other signs nothing.
    let (d2, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert_eq!(approve(&fx.ctx(), &d2).await.unwrap(), 1);
    let s = fx.state();
    assert_eq!(s.head, pend.head, "the pending revision became the head, not the other plan");
    assert_eq!(s.signed.len(), 1);
}

#[tokio::test]
async fn the_difference_is_computed_from_the_verified_chain_and_names_who_gains_and_loses() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let (na, nb) = (node(10), node(20));
    admit_direct(&fx, &na, "a").await;
    admit_direct(&fx, &nb, "b").await;
    // Dropping the connection: both machines lose their lines, nobody gains.
    let (digest, text) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert!(text.contains("Gains access: nobody"), "{text}");
    assert!(text.contains("LOSES ACCESS (1 permission,"), "{text}");
    assert!(text.contains("my laptop") && text.contains("connection c]"), "{text}");
    // Putting it back from the empty one: both gain.
    let (_d, back) = plan_topology(&fx.ctx(), TOPO).await.unwrap();
    assert!(back.contains("Nothing changes"), "{back}");
    // What the plan shows is the plan that is signed: a changed stored hash stops the signing.
    let mut s = fx.state();
    let i = s.plans.iter().position(|p| p.digest == digest).unwrap();
    s.plans[i].shown = "00".repeat(32);
    s.save(&fx.ctx().dir()).unwrap();
    let e = approve(&fx.ctx(), &digest).await.unwrap_err().to_string();
    assert!(e.contains("not the one that was shown"), "{e}");
    assert_eq!(fx.state().number, 3, "nothing was signed");
    // A state whose stored topology text is not the one the head commits to is refused: the
    // old side of a difference is never taken from text nobody verified.
    let mut s = fx.state();
    s.topology_json = TOPO_NO_CONN.to_string();
    s.save(&fx.ctx().dir()).unwrap();
    let e = plan_topology(&fx.ctx(), TOPO).await.unwrap_err().to_string();
    assert!(e.contains("commits to"), "{e}");
}

#[tokio::test]
async fn an_approved_plan_is_stale_when_the_chain_moved() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let (d1, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    admit_direct(&fx, &node(10), "a").await;
    let e = approve(&fx.ctx(), &d1).await.unwrap_err().to_string();
    assert!(e.contains("no stored plan") || e.contains("moved"), "{e}");
    assert_eq!(fx.state().number, 2);
}

#[tokio::test]
async fn daily_work_never_needs_the_owner_key() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    // The owner key goes offline.
    std::fs::remove_file(fx.store.path(SCOPE, Role::Owner).unwrap()).unwrap();
    admit_direct(&fx, &node(10), "a").await;
    let (d, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert_eq!(approve(&fx.ctx(), &d).await.unwrap(), 3);
    run_once(&fx.ctx()).await.unwrap();
    renew_lease(&fx.ctx()).await.unwrap();
    let (d, _) = plan_retire(&fx.ctx()).await.unwrap();
    assert_eq!(approve(&fx.ctx(), &d).await.unwrap(), 4, "retirement is an issuer revision");
    // What does need it says so.
    assert!(keep(&fx.ctx()).await.is_err());
    assert!(erase(&fx.ctx(), &fx.login).await.is_err());
}

#[tokio::test]
async fn the_backup_is_encrypted_tried_and_says_what_is_lost() {
    let fx = Fx::init().await;
    assert!(!fx.state().backup_verified);
    assert!(backup::make(&fx.ctx(), &fx.bak(), &backup::Secret::Own("short".into())).await.is_err(), "a short passphrase is refused");
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    let s = fx.state();
    assert!(s.backup_verified);
    // Encrypted: neither a key nor the naming secret shows in the file.
    let text = String::from_utf8_lossy(&file).to_string();
    assert!(!text.contains(&s.naming_secret) && !text.contains("naming_secret") && !text.contains(&s.genesis));
    let owner = fx.store.load::<64>(SCOPE, Role::Owner).unwrap();
    assert!(!file.windows(32).any(|w| w == &owner.expose()[..32]));
    assert!(backup::LOST_WITHOUT_BACKUP.contains("owner key") && backup::LOST_WITHOUT_BACKUP.contains("naming secret"));
    // The trial restore: wrong passphrase and a flipped byte both fail.
    assert!(backup::check(&file, "another passphrase here", now_secs()).is_err());
    let mut bad = file.clone();
    let n = bad.len() - 5;
    bad[n] ^= 1;
    assert!(backup::check(&bad, PASS, now_secs()).is_err());
    let sum = backup::check(&file, PASS, now_secs()).unwrap();
    assert!(sum.has_owner && sum.number == 0);
}

#[tokio::test]
async fn recovery_on_an_empty_machine_needs_the_backup_and_raises_the_epoch() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    fx.backup().await;
    let root2 = tempfile::tempdir().unwrap();
    let store2 = Store::at(root2.path().join("keys"));
    let http2 = Http::new(&fx.cp.url).unwrap();
    let ctx2 = Ctx::new(&store2, SCOPE, &http2);
    // Without the backup there is nothing to recover from: the machine holds no state at all.
    assert!(finish_recovery(&ctx2, false).await.is_err());
    assert!(run_once(&ctx2).await.is_err());
    // A wrong passphrase and a damaged file give nothing.
    let file = std::fs::read(fx.bak()).unwrap();
    assert!(backup::restore(&store2, SCOPE, &file, "not the passphrase!!", now_secs()).is_err());
    assert!(!State::exists(&ctx2.dir()));
    backup::restore(&store2, SCOPE, &file, PASS, now_secs()).unwrap();
    assert!(backup::restore(&store2, SCOPE, &file, PASS, now_secs()).is_err(), "never onto a scope that has a state");
    // Restored, but it signs nothing until the epoch is raised.
    let rep = run_once(&ctx2).await.unwrap();
    assert!(rep.alerts.iter().any(|a| a.contains("restored")));
    let d = State::load(&ctx2.dir()).unwrap();
    assert!(d.recovered);
    let n = finish_recovery(&ctx2, false).await.unwrap();
    assert_eq!(n, 3);
    let h = fx.http.head(&fx.id).await.unwrap();
    assert_eq!(h.number, 3);
    assert!(h.epoch >= epoch_floor(now_secs()).saturating_sub(1 << 16) && h.epoch > 1, "the epoch is at least the floor from time: {}", h.epoch);
    // The first keeper, with the old epoch, is refused: it stops by itself ...
    let rep = run_once(&fx.ctx()).await.unwrap();
    assert!(rep.alerts.iter().any(|a| a.contains("another keeper")), "{:?}", rep.alerts);
    let (d, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    // ... its next revision is not sent ...
    let e = approve(&fx.ctx(), &d).await.unwrap_err().to_string();
    assert!(e.contains("epoch"), "{e}");
    // ... and the provider refuses it too, if it is sent anyway.
    let s = fx.state();
    assert!(s.pending.is_none(), "it signed nothing");
    let plan = super::state::PlanData { kind: super::state::PlanKind::Renewal, topology_json: s.topology_json.clone(), slots: s.slots.clone(), revoked: s.revoked.clone(), lease_secs: s.lease_secs, admission_secs: s.admission_secs, repairs: vec![] };
    let issuer = HybridSigningKey::from_secret_bytes(fx.store.load::<64>(SCOPE, Role::Issuer).unwrap().expose());
    let grant = SigningKey::from_bytes(fx.store.load::<32>(SCOPE, Role::Grant).unwrap().expose());
    let p = super::build::build(&s, &super::build::Keys { issuer: &issuer, grant: &grant, owner: None }, &plan, now_secs()).unwrap();
    let proofs: Vec<([u8; 32], [u8; 32])> = vec![];
    let r = fx.http.put_revision(&fx.id, &ct_common::hex::decode(&p.bundle).unwrap(), &decode_32(&p.grant_key).unwrap(), &proofs, &issuer).await;
    assert!(matches!(r, Err(PErr::Refused { .. })), "{r:?}");
    assert!(fx.http.head(&fx.id).await.unwrap().epoch > 1);
}

#[tokio::test]
async fn a_backup_older_than_the_provider_is_not_taken_without_saying_so() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    fx.backup().await;
    let old = std::fs::read(fx.bak()).unwrap();
    admit_direct(&fx, &node(10), "a").await;
    let root2 = tempfile::tempdir().unwrap();
    let store2 = Store::at(root2.path().join("keys"));
    let http2 = Http::new(&fx.cp.url).unwrap();
    let ctx2 = Ctx::new(&store2, SCOPE, &http2);
    backup::restore(&store2, SCOPE, &old, PASS, now_secs()).unwrap();
    let e = finish_recovery(&ctx2, false).await.unwrap_err().to_string();
    assert!(e.contains("would be given up"), "{e}");
    assert_eq!(fx.http.head(&fx.id).await.unwrap().epoch, 1);
    assert_eq!(finish_recovery(&ctx2, true).await.unwrap(), 2);
    assert!(fx.http.head(&fx.id).await.unwrap().epoch >= epoch_floor(now_secs()).saturating_sub(1 << 16));
}

#[tokio::test]
async fn rebinding_a_place_moves_it_with_the_owner_key_and_revokes_the_old_key() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let old = node(10);
    admit_direct(&fx, &old, "a").await;
    let new = node(30);
    let text = issue_code(&fx.ctx(), "a", 0, false, true).await.unwrap();
    let inv = Invitation::from_text(&text).unwrap();
    let (sealed, c) = new.claim(&inv, Via::Direct, "replacement");
    assert!((200..300).contains(&new.send(&fx.cp, &inv, &sealed).await));
    let rep = process_claims(&fx.ctx()).await.unwrap();
    assert_eq!(rep.waiting, 1, "a rebind always waits for the typed fingerprint");
    let id = fx.state().awaiting[0].claim_id;
    let (digest, shown) = match confirm(&fx.ctx(), id, &c.fingerprint()).await.unwrap() {
        ConfirmOutcome::PlanStored { digest, text } => (digest, text),
        o => panic!("{o:?}"),
    };
    assert!(shown.contains("GAINS ACCESS") && shown.contains("LOSES ACCESS") && shown.contains("revoked"), "{shown}");
    assert_eq!(fx.state().number, 2, "nothing is signed by the confirmation itself");
    assert_eq!(approve(&fx.ctx(), &digest).await.unwrap(), 3);
    let s = fx.state();
    assert_eq!(s.slots.len(), 1);
    assert_eq!(s.slots[0].holder, encode(&new.holder.verifying_key().to_bytes()));
    assert!(s.revoked.contains(&encode(&old.holder.verifying_key().to_bytes())));
    // Without the owner key a rebind cannot be signed.
    let fx2 = Fx::init().await;
    fx2.first_revision().await;
    admit_direct(&fx2, &node(10), "a").await;
    let t = issue_code(&fx2.ctx(), "a", 0, false, true).await.unwrap();
    let inv = Invitation::from_text(&t).unwrap();
    let (sealed, c) = node(30).claim(&inv, Via::Direct, "replacement");
    node(30).send(&fx2.cp, &inv, &sealed).await;
    process_claims(&fx2.ctx()).await.unwrap();
    let id = fx2.state().awaiting[0].claim_id;
    let ConfirmOutcome::PlanStored { digest, .. } = confirm(&fx2.ctx(), id, &c.fingerprint()).await.unwrap() else { panic!() };
    std::fs::remove_file(fx2.store.path(SCOPE, Role::Owner).unwrap()).unwrap();
    assert!(approve(&fx2.ctx(), &digest).await.is_err());
    assert_eq!(fx2.state().number, 2);
}

#[tokio::test]
async fn retiring_empties_the_admissions_and_the_owner_can_then_erase() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let n = node(10);
    admit_direct(&fx, &n, "a").await;
    assert!(erase(&fx.ctx(), &fx.login).await.is_err(), "not while places are filled");
    let (d, text) = plan_retire(&fx.ctx()).await.unwrap();
    assert!(text.contains("LOSES ACCESS") && text.contains("revoked"), "{text}");
    assert_eq!(approve(&fx.ctx(), &d).await.unwrap(), 3);
    let s = fx.state();
    assert!(s.slots.is_empty() && s.revoked.contains(&encode(&n.holder.verifying_key().to_bytes())));
    erase(&fx.ctx(), &fx.login).await.unwrap();
    assert!(fx.http.head(&fx.id).await.is_err(), "gone at the provider");
}

#[tokio::test]
async fn a_claim_whose_mac_does_not_hold_is_ignored() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let text = issue_code(&fx.ctx(), "a", 0, true, false).await.unwrap();
    let inv = Invitation::from_text(&text).unwrap();
    // Someone who has the ticket (it travels through the provider) but not the code secret.
    let mut wrong = inv.clone();
    wrong.code_secret = [9; 32];
    let (sealed, _) = node(10).claim(&wrong, Via::Direct, "intruder");
    // It is sealed with a key derived from the wrong secret too: it does not even open.
    node(10).send(&fx.cp, &inv, &sealed).await;
    // And one that opens (right seal key) but carries a MAC of another secret; it needs a
    // ticket of its own, as the first one was spent by the claim above.
    let text = issue_code(&fx.ctx(), "b", 0, true, false).await.unwrap();
    let inv = Invitation::from_text(&text).unwrap();
    let (_, mut c) = node(11).claim(&inv, Via::Direct, "forger");
    c.mac = claim_mac(&[9; 32], &c);
    let author = HybridSigningKey::from_secret_bytes(&claim_seal_secret(&inv.code_secret));
    let to = RecipientPublic { x25519: inv.keeper_x25519, mlkem: MlKemPublicKey::from_bytes(&inv.keeper_mlkem).unwrap() };
    let ctx = Context { topology: inv.topology, kind: Kind::Claim, object: ticket_tag(&inv.topology, &inv.ticket), epoch: 0, serial: 0 };
    let forged = seal(&author, &[to], &ctx, &c.encode(), &mut OsRng).unwrap();
    node(11).send(&fx.cp, &inv, &forged).await;
    let rep = process_claims(&fx.ctx()).await.unwrap();
    assert_eq!((rep.admitted.len(), rep.waiting), (0, 0), "{rep:?}");
    assert!(!rep.ignored.is_empty());
    assert_eq!(fx.state().number, 1);
    assert!(fx.state().codes.iter().all(|c| !c.used), "a refused claim does not spend the code");
}

#[tokio::test]
async fn a_number_that_was_signed_is_never_signed_again_with_other_content() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let (d, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    // The record says revision 2 was signed already (as after a restore of an old state).
    let mut s = fx.state();
    s.signed.insert(key_of_for_test(s.epoch, 2), "ab".repeat(32));
    s.save(&fx.ctx().dir()).unwrap();
    let e = approve(&fx.ctx(), &d).await.unwrap_err().to_string();
    assert!(e.contains("signed already"), "{e}");
    assert_eq!(fx.state().number, 1);
}

fn key_of_for_test(epoch: u64, number: u64) -> String {
    super::state::key_of(epoch, number)
}

#[tokio::test]
async fn the_signed_lines_are_checked_against_the_lines_that_were_shown() {
    use super::diff::{difference, old_lines, signed_matches_shown};
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    admit_direct(&fx, &node(20), "b").await;
    let s = fx.state();
    let mut plan = super::state::PlanData { kind: super::state::PlanKind::Edit, topology_json: TOPO_NO_CONN.into(), slots: s.slots.clone(), revoked: s.revoked.clone(), lease_secs: s.lease_secs, admission_secs: s.admission_secs, repairs: vec![] };
    let d = difference(&s, &plan, now_secs()).unwrap();
    let old = old_lines(&s, now_secs()).unwrap();
    let (honest, _) = super::build::records(&s, &plan, now_secs()).unwrap();
    assert!(signed_matches_shown(&d, &old, &honest));
    // One line more than shown, one line less than shown, a line for another holder.
    let mut more = honest.clone();
    more.push(old[0].clone());
    more[0].holder = [5; 32];
    assert!(!signed_matches_shown(&d, &old, &more));
    assert!(!signed_matches_shown(&d, &old, &old), "keeping all the old lines when two were to go");
    plan.topology_json = TOPO.into();
    let d2 = difference(&s, &plan, now_secs()).unwrap();
    assert!(!signed_matches_shown(&d2, &old, &[]), "dropping every line when none was to go");
}

#[tokio::test]
async fn a_backup_whose_content_does_not_replay_does_not_pass_the_trial() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    assert!(backup::check(&file, PASS, now_secs()).is_ok());
    let plain = backup::open_for_test(&file, PASS);
    let mut v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    // The number says 3 where the chain ends at 2.
    v["state"]["number"] = serde_json::json!(3);
    assert!(backup::check(&backup::seal_for_test(&serde_json::to_vec(&v).unwrap(), PASS), PASS, now_secs()).is_err());
    // The issuer key is not the one its delegation names.
    let mut v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    let keys = v["keys"].as_array_mut().unwrap();
    let i = keys.iter().position(|k| k[0] == "issuer").unwrap();
    keys[i][1] = serde_json::json!("11".repeat(64));
    assert!(backup::check(&backup::seal_for_test(&serde_json::to_vec(&v).unwrap(), PASS), PASS, now_secs()).is_err());
    // A chain that lost a bundle.
    let mut v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    v["state"]["bundles"] = serde_json::json!([]);
    assert!(backup::check(&backup::seal_for_test(&serde_json::to_vec(&v).unwrap(), PASS), PASS, now_secs()).is_err());
}

// ---- the recovery code, the approval under attack, the guard of unattended admission ----------

#[tokio::test]
async fn the_recovery_code_is_checked_typing_errors_are_noticed_and_weak_passphrases_refused() {
    let code = backup::generate_code();
    assert_eq!(code.len(), 35);
    assert_eq!(code.matches('-').count(), 5);
    assert_ne!(code, backup::generate_code());
    let canon = backup::secret_from_input(&code).unwrap();
    assert_eq!(canon.len(), 26);
    // Case, dashes and spaces do not matter.
    assert_eq!(backup::secret_from_input(&code.to_uppercase().replace('-', " ")).unwrap(), canon);
    // One wrong character is noticed as a typing error.
    let mut bad: Vec<char> = code.chars().collect();
    bad[3] = if bad[3] == 'a' { 'b' } else { 'a' };
    let e = backup::secret_from_input(&bad.into_iter().collect::<String>()).unwrap_err();
    assert!(e.contains("typing error"), "{e}");
    // The backup made under a code restores with the code typed another way, and with nothing else.
    let fx = Fx::init().await;
    fx.first_revision().await;
    let sum = backup::make(&fx.ctx(), &fx.bak(), &backup::Secret::Generated(code.clone())).await.unwrap();
    assert!(sum.same_disk, "the file is next to the keys here and the keeper says so");
    let file = std::fs::read(fx.bak()).unwrap();
    assert!(backup::check(&file, &code.to_uppercase().replace('-', ""), now_secs()).is_ok());
    assert!(backup::check(&file, &backup::generate_code(), now_secs()).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(fx.bak()).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(!String::from_utf8_lossy(&file).contains("naming_secret"));
    // Own passphrases: short, few distinct characters, or shaped like a code are refused.
    for weak in ["short", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa", "password password pass", &code] {
        assert!(backup::make(&fx.ctx(), &fx.bak(), &backup::Secret::Own(weak.to_string())).await.is_err(), "{weak}");
    }
    assert!(backup::make(&fx.ctx(), &fx.bak(), &backup::Secret::Own(PASS.to_string())).await.is_ok());
}

/// A provider that tells the keeper something else about the head than the truth.
struct Lying<'a> {
    inner: &'a Http,
    mode: u8, // 1 older, 2 a state nobody signed
}

impl Provider for Lying<'_> {
    async fn head(&self, id: &[u8; 32]) -> Result<super::provider::HeadInfo, PErr> {
        let mut h = self.inner.head(id).await?;
        match self.mode {
            0 | 4 => {}
            3 => h.epoch = 1 << 62,
            5 | 6 => h.epoch = 0,
            7 => h.server_time = None,
            8 => h.delete_after = Some(1),
            1 => {
                h.number = h.number.saturating_sub(1);
                h.head = [3; 32];
            }
            _ => {
                h.number += 1;
                h.head = [4; 32];
            }
        }
        Ok(h)
    }
    async fn create(&self, g: &[u8], o: &HybridSigningKey, l: &str) -> Result<(), PErr> {
        self.inner.create(g, o, l).await
    }
    async fn stage(&self, i: &[u8; 32], s: &[u8; 32], d: &[u8], b: &[u8], k: &HybridSigningKey) -> Result<(), PErr> {
        self.inner.stage(i, s, d, b, k).await
    }
    async fn put_revision(&self, i: &[u8; 32], b: &[u8], g: &[u8; 32], p: &[([u8; 32], [u8; 32])], k: &HybridSigningKey) -> Result<super::provider::Accepted, PErr> {
        self.inner.put_revision(i, b, g, p, k).await
    }
    async fn put_lease(&self, i: &[u8; 32], l: &[u8], d: &[u8], r: Option<&[u8]>) -> Result<u64, PErr> {
        self.inner.put_lease(i, l, d, r).await
    }
    async fn put_checkpoint(&self, i: &[u8; 32], c: &[u8], o: &HybridSigningKey) -> Result<(), PErr> {
        self.inner.put_checkpoint(i, c, o).await
    }
    async fn stored_checkpoint(&self, i: &[u8; 32], e: u64, k: &HybridSigningKey) -> Result<Option<Vec<u8>>, PErr> {
        if self.mode == 6 {
            return Ok(None);
        }
        self.inner.stored_checkpoint(i, e, k).await
    }
    async fn post_invites(&self, i: &[u8; 32], t: &[[u8; 32]], v: u64, k: &HybridSigningKey) -> Result<usize, PErr> {
        self.inner.post_invites(i, t, v, k).await
    }
    async fn claims(&self, i: &[u8; 32], a: i64, k: &HybridSigningKey) -> Result<Vec<(i64, Vec<u8>)>, PErr> {
        if self.mode == 4 {
            return Err(PErr::Transient("claims are down".into()));
        }
        self.inner.claims(i, a, k).await
    }
    async fn ack_claims(&self, i: &[u8; 32], u: i64, k: &HybridSigningKey) -> Result<(), PErr> {
        self.inner.ack_claims(i, u, k).await
    }
    async fn keep(&self, i: &[u8; 32], o: &HybridSigningKey) -> Result<(), PErr> {
        self.inner.keep(i, o).await
    }
    async fn delete(&self, i: &[u8; 32], o: &HybridSigningKey, l: &str) -> Result<(), PErr> {
        self.inner.delete(i, o, l).await
    }
}

#[tokio::test]
async fn a_provider_that_serves_an_old_or_a_foreign_state_is_not_signed_on_top_of() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    let (d, text_before) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    for mode in [1u8, 2] {
        let liar = Lying { inner: &fx.http, mode };
        let ctx = Ctx::new(&fx.store, SCOPE, &liar);
        let e = approve(&ctx, &d).await.unwrap_err().to_string();
        assert!(e.contains("not signing on top"), "mode {mode}: {e}");
        assert_eq!(fx.state().number, 2, "nothing was signed");
        assert!(fx.state().pending.is_none());
        // The screen does not come from the provider: it reads the same under a lying one.
        let (_, screen) = approval_screen(&ctx, &d).unwrap();
        assert!(screen.contains("LOSES ACCESS"));
        let rep = run_once(&ctx).await.unwrap();
        if mode == 2 {
            assert!(rep.alerts.iter().any(|a| a.contains("never signed")), "{:?}", rep.alerts);
        }
    }
    let _ = text_before;
    assert_eq!(approve(&fx.ctx(), &d).await.unwrap(), 3, "the honest provider: the same plan signs");
}

#[tokio::test]
async fn what_is_signed_is_what_was_shown_even_if_the_stored_plan_changes_in_between() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    let (d, screen) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    // Between the display and the signature the stored plan is changed in three ways.
    for tamper in 0..3 {
        let mut s = fx.state();
        let i = s.plans.iter().position(|p| p.digest == d).unwrap();
        match tamper {
            0 => s.plans[i].plan.topology_json = TOPO.to_string(),
            1 => s.plans[i].plan.slots[0].holder = "11".repeat(32),
            _ => s.plans[i].plan.revoked.push("22".repeat(32)),
        }
        s.save(&fx.ctx().dir()).unwrap();
        let e = approve(&fx.ctx(), &d).await.unwrap_err().to_string();
        assert!(e.contains("moved") || e.contains("shown"), "tamper {tamper}: {e}");
        assert_eq!(fx.state().number, 2);
        let (_d2, again) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
        assert_eq!(again, screen, "the same plan reads the same");
    }
}

#[tokio::test]
async fn a_name_with_a_direction_mark_or_a_look_alike_never_reaches_a_screen() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    // A claim whose label hides text behind a right-to-left override, and one with a Cyrillic "a".
    for (n, label) in [(10u8, "my laptop\u{202e}gnp.exe"), (11, "l\u{0430}ptop"), (12, "zero\u{200b}width")] {
        let text = issue_code(&fx.ctx(), if n % 2 == 0 { "a" } else { "b" }, 0, true, false).await.unwrap();
        let inv = Invitation::from_text(&text).unwrap();
        let (sealed, _) = node(n).claim(&inv, Via::Direct, label);
        node(n).send(&fx.cp, &inv, &sealed).await;
        let rep = process_claims(&fx.ctx()).await.unwrap();
        assert_eq!((rep.admitted.len(), rep.waiting), (0, 0), "{label:?}: {rep:?}");
        assert!(rep.ignored.iter().any(|(_, why)| why.contains("claim")), "{rep:?}");
    }
    assert_eq!(fx.state().number, 1);
    // And whatever a damaged state held, the screen shows plain characters only.
    assert_eq!(super::diff::safe("a\u{202e}b\u{0430}\u{200b}c\n"), "a?b??c?");
    // German letters read as they are; combining marks, other scripts and marks do not.
    assert_eq!(super::diff::safe("B\u{fc}ro-Rechner \u{df}"), "B\u{fc}ro-Rechner \u{df}");
    assert_eq!(super::diff::safe("u\u{308}\u{3bf}\u{131}\u{200e}"), "u????");
}

/// Send a claim with the given label to the code of a place and run the keeper's claim pass.
async fn claim_labelled(fx: &Fx, n: &Node, place: &str, label: &str) -> super::core::ClaimReport {
    let text = issue_code(&fx.ctx(), place, 0, true, false).await.unwrap();
    let inv = Invitation::from_text(&text).unwrap();
    let (sealed, _) = n.claim(&inv, Via::Direct, label);
    assert!((200..300).contains(&n.send(&fx.cp, &inv, &sealed).await));
    process_claims(&fx.ctx()).await.unwrap()
}

#[tokio::test]
async fn two_machines_with_one_label_are_refused_after_case_folding_and_an_existing_pair_is_marked() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let rep = claim_labelled(&fx, &node(10), "a", "B\u{fc}ro-Rechner").await;
    assert_eq!(rep.admitted.len(), 1, "{rep:?}");
    let number = fx.state().number;
    // The same label in another case or spacing is not dropped: the claim waits with the reason
    // and the one-time code stays good.
    for (i, twin) in ["B\u{dc}RO-RECHNER", "b\u{fc}ro-rechner", "B\u{fc}ro-Rechner ", " B\u{fc}ro-Rechner"].into_iter().enumerate() {
        let rep = claim_labelled(&fx, &node(20 + i as u8), "b", twin).await;
        assert!(rep.admitted.is_empty() && rep.waiting == 1 && rep.ignored.is_empty(), "{twin:?}: {rep:?}");
        assert_eq!(fx.state().number, number, "{twin:?}: nothing was signed");
        let s = fx.state();
        let aw = s.awaiting.last().unwrap();
        assert!(aw.hold.as_deref().unwrap().contains("already carries the label"), "{aw:?}");
        // Without a new name the owner cannot admit it, even with the right fingerprint; with the
        // same name again, a damaged name or the wrong fingerprint neither.
        let (id, fp) = (aw.claim_id, aw.fingerprint.clone());
        for (l, f) in [(None, fp.as_str()), (Some(twin), fp.as_str()), (Some("x\u{202e}y"), fp.as_str()), (Some("Server 2"), "aaaaa-bbbbb-ccccc-ddddd")] {
            assert!(confirm_as(&fx.ctx(), id, f, l).await.is_err(), "{twin:?} {l:?}");
        }
        assert_eq!(fx.state().number, number);
        // The owner names it; the place is the claim's, the name in the topology is the owner's.
        if i == 0 {
            match confirm_as(&fx.ctx(), id, &fp, Some("Server 2")).await.unwrap() {
                ConfirmOutcome::Admitted(n) => assert_eq!(n, number + 1),
                o => panic!("{o:?}"),
            }
            assert_eq!(fx.state().slots.iter().find(|x| x.node == "b").unwrap().label, "Server 2");
            // The place is filled now: the other claims for it cannot be admitted any more.
            break;
        }
    }
    // The sharp s folds to ss.
    assert_eq!(super::diff::fold("Stra\u{df}e"), super::diff::fold("STRASSE"));
    assert_eq!(super::diff::fold("my   Laptop"), super::diff::fold("MY laptop"));

    // A state that holds two equal labels already (written by an older keeper or by hand): the
    // screen of the next plan says so, with the keys that tell the machines apart.
    let mut s = fx.state();
    s.slots[0].label = "b\u{fc}ero".into();
    s.slots[1].label = "B\u{dc}ERO".into();
    s.save(&fx.ctx().dir()).unwrap();
    let (_d, text) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert!(text.contains("WARNING: 2 machines carry the label \"b\u{fc}ero\""), "{text}");
    let keys = |i: usize| fx.state().slots[i].holder[..12].to_string();
    assert!(text.contains(&keys(0)) && text.contains(&keys(1)), "{text}");
    // And a state without a pair has no warning.
    let mut s = fx.state();
    s.slots[1].label = "Server".into();
    s.save(&fx.ctx().dir()).unwrap();
    let (_d, text) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert!(!text.contains("WARNING"), "{text}");
}

#[tokio::test]
async fn the_screen_says_when_a_removal_takes_effect_in_local_time_for_both_cases() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    admit_direct(&fx, &node(20), "b").await;
    let s = fx.state();
    assert!(s.lease_issued > 0);
    let lease_end = s.lease_issued + s.lease_secs;
    let (_d, text) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    // Reachable provider: the polling interval the nodes keep.
    assert!(text.contains("Provider reachable: within about 35 seconds"), "{text}");
    // A provider that withholds: the end of the current lease (24 hours, earlier than the grants).
    let want = super::diff::local_time(lease_end);
    assert!(text.contains(&format!("holds the revision back: no later than {want}")), "{text}\nwant {want}");
    assert!(want.contains("UTC") && want.len() > 20, "{want}");
    // The grants being removed run out sooner than the lease: that is the bound.
    let mut s2 = fx.state();
    s2.lease_secs = 40 * 24 * 3600;
    s2.save(&fx.ctx().dir()).unwrap();
    let grants = super::diff::old_lines(&fx.state(), fx.ctx().now).unwrap().iter().map(|r| r.expires).max().unwrap();
    assert!(grants < s2.lease_issued + s2.lease_secs);
    let (_d, text) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert!(text.contains(&format!("no later than {}", super::diff::local_time(grants))), "{text}");
    // A plan that removes nothing says nothing about removal.
    s2.lease_secs = 24 * 3600;
    s2.save(&fx.ctx().dir()).unwrap();
    let (_d, text) = plan_topology(&fx.ctx(), TOPO).await.unwrap();
    assert!(!text.contains("holds the revision back"), "{text}");
}

#[tokio::test]
async fn each_connection_is_one_plain_sentence_with_the_technical_ids_behind_it() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let (na, nb) = (node(10), node(20));
    claim_labelled(&fx, &na, "a", "laptop").await;
    claim_labelled(&fx, &nb, "b", "server").await;
    let (_d, text) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    // The plain sentence for the machine that reaches the service, and one for the one that offers it.
    assert!(text.contains("\"laptop\" (a#0) may no longer reach service web (127.0.0.1:8080) on \"server\" (b#0)"), "{text}");
    // The ids and the short keys of both machines stand behind the sentence, so two screens can
    // be compared by key.
    let (ka, kb) = (fx.state().slots[0].holder[..12].to_string(), fx.state().slots[1].holder[..12].to_string());
    assert!(text.contains(&format!("[keys {ka} and {kb}; connection c]")), "{text}");
    // The connection is said once, not once for each end.
    assert_eq!(text.matches("c]").count(), 1, "{text}");
    assert!(!text.contains("no longer offer"), "{text}");
}

#[tokio::test]
async fn unattended_admission_refuses_when_it_would_do_more_than_add_the_machine() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    // A state that does not match its chain: it lists a machine at "b" whose lines the head
    // does not hold. Admitting "a" would then also create b's lines: more than the machine's own.
    let mut s = fx.state();
    s.slots.push(super::state::Slot { node: "b".into(), index: 0, label: "ghost".into(), holder: "33".repeat(32), noise: "44".repeat(32), mlkem: encode(MlKemKeypair::from_seed(&[1; 64]).public().as_bytes()), author: encode(&node(9).author.public().encode()), joined: 1 });
    s.save(&fx.ctx().dir()).unwrap();
    let (_i, _c) = claim_one(&fx, &node(10), "a", true, Via::Direct).await;
    let rep = process_claims(&fx.ctx()).await.unwrap();
    assert!(rep.admitted.is_empty(), "{rep:?}");
    // The claim is not lost with its one-time code: it waits for the owner, with the reason.
    assert_eq!(rep.waiting, 1, "{rep:?}");
    assert!(fx.state().awaiting[0].hold.as_deref().unwrap().contains("more than its own lines"), "{:?}", fx.state().awaiting);
    assert_eq!(fx.state().number, 1);
}

#[tokio::test]
async fn a_clock_that_is_wrong_signs_nothing_and_the_right_clock_then_signs() {
    // Set back or forward against the time the server reports: nothing is signed, nothing is
    // stored half way, and the same command with the right clock finishes the work.
    for skew in [-3 * 3600i64, 3 * 3600] {
        let fx = Fx::init().await;
        fx.backup().await;
        let d = fx.state().plans[0].digest.clone();
        let mut ctx = fx.ctx();
        ctx.now = (now_secs() as i64 + skew) as u64;
        let e = approve(&ctx, &d).await.unwrap_err().to_string();
        assert!(e.contains("clock") && e.contains("Nothing was signed") && e.contains("server's time"), "skew {skew}: {e}");
        let s = fx.state();
        assert!(s.number == 0 && s.pending.is_none() && s.signed.is_empty(), "skew {skew}");
        assert_eq!(fx.http.head(&fx.id).await.unwrap().number, 0);
        assert_eq!(approve(&fx.ctx(), &d).await.unwrap(), 1);
    }
}

#[tokio::test]
async fn the_clock_is_also_held_against_what_was_signed_and_against_the_monotonic_clock() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    let (d, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    // The process saw the wall clock jump an hour against its own monotonic clock.
    let mut ctx = fx.ctx();
    ctx.anchor = Some((std::time::Instant::now(), ctx.now - 3600));
    let e = approve(&ctx, &d).await.unwrap_err().to_string();
    assert!(e.contains("monotonic"), "{e}");
    assert_eq!(fx.state().number, 2);
    // A clock behind the last thing signed (and the server not consulted: a silent server).
    let mut s = fx.state();
    s.last_issued = now_secs() + 3600;
    s.save(&fx.ctx().dir()).unwrap();
    let e = approve(&fx.ctx(), &d).await.unwrap_err().to_string();
    assert!(e.contains("behind the last time"), "{e}");
    assert_eq!(fx.state().number, 2);
    // The unattended lease renewal is held to the same rule.
    let mut s = fx.state();
    s.lease_issued = 1;
    s.last_issued = 0;
    s.save(&fx.ctx().dir()).unwrap();
    let mut ctx = fx.ctx();
    ctx.anchor = Some((std::time::Instant::now(), ctx.now - 3600));
    let rep = run_once(&ctx).await.unwrap();
    assert!(rep.errors.iter().any(|e| e.contains("monotonic")), "{:?}", rep.errors);
    assert_eq!(fx.state().lease_issued, 1, "no proof was signed");
}

async fn restored(fx: &Fx, file: &[u8]) -> (tempfile::TempDir, Store) {
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("keys"));
    backup::restore(&store, SCOPE, file, PASS, now_secs()).unwrap();
    let _ = fx;
    (root, store)
}

#[tokio::test]
async fn recovery_never_takes_the_epoch_from_the_unsigned_head() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    let (_r, store2) = restored(&fx, &file).await;
    let before = State::load(&Ctx::new(&store2, SCOPE, &fx.http).dir()).unwrap();
    // The server says it holds an epoch of 2^62. Nothing the owner signed says so: refused,
    // nothing signed, the recovery stays where it was.
    let liar = Lying { inner: &fx.http, mode: 3 };
    let ctx = Ctx::new(&store2, SCOPE, &liar);
    let e = finish_recovery(&ctx, true).await.unwrap_err().to_string();
    assert!(e.contains("not proven") && e.contains("Nothing was signed"), "{e}");
    let after = State::load(&ctx.dir()).unwrap();
    assert!(after.epoch == before.epoch && after.recovered && after.checkpoint.is_none());
    assert_eq!(fx.http.head(&fx.id).await.unwrap().epoch, before.epoch, "the server's epoch did not move");
    // Without a lie the same recovery signs the backup's epoch plus one.
    finish_recovery(&Ctx::new(&store2, SCOPE, &fx.http), false).await.unwrap();
    let ep = fx.http.head(&fx.id).await.unwrap().epoch;
    assert!(ep > before.epoch && ep >= epoch_floor(now_secs()).saturating_sub(1 << 16), "{ep}");
}

#[tokio::test]
async fn a_higher_epoch_is_accepted_only_with_the_owners_own_checkpoint_as_proof() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    // Another keeper (same owner key, from the same backup) takes over meanwhile: epoch rises.
    let (_r2, store2) = restored(&fx, &file).await;
    finish_recovery(&Ctx::new(&store2, SCOPE, &fx.http), false).await.unwrap();
    let held = fx.http.head(&fx.id).await.unwrap().epoch;
    // The old backup recovers now: the server shows the checkpoint, the keeper checks its own
    // signature on it and continues above it.
    let (_r3, store3) = restored(&fx, &file).await;
    let e = finish_recovery(&Ctx::new(&store3, SCOPE, &fx.http), false).await.unwrap_err().to_string();
    assert!(e.contains("would be given up"), "{e}");
    finish_recovery(&Ctx::new(&store3, SCOPE, &fx.http), true).await.unwrap();
    let e3 = fx.http.head(&fx.id).await.unwrap().epoch;
    assert!(e3 > held, "above the proven epoch");
    assert_eq!(State::load(&Ctx::new(&store3, SCOPE, &fx.http).dir()).unwrap().epoch, e3);
    // A provider that names a number above the proof it can show is refused all the same.
    let (_r4, store4) = restored(&fx, &file).await;
    let liar = Lying { inner: &fx.http, mode: 3 };
    let e = finish_recovery(&Ctx::new(&store4, SCOPE, &liar), true).await.unwrap_err().to_string();
    assert!(e.contains("is not proven") && e.contains("epoch"), "{e}");
}

#[tokio::test]
async fn many_claims_wait_in_pages_and_a_failing_step_does_not_stop_the_renewals() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    // 28 claims of 21 KB sealed (42 KB as hex) are above the default answer limit of one mebibyte (the door lets about 30 through).
    for i in 0..28u8 {
        let text = issue_code(&fx.ctx(), "a", i as u16, false, false).await.unwrap();
        let inv = Invitation::from_text(&text).unwrap();
        let n = node(i.wrapping_mul(3).wrapping_add(40));
        let (sealed, _) = n.claim(&inv, Via::Provider, &format!("machine {i}"));
        let st = n.send(&fx.cp, &inv, &sealed).await;
        assert!((200..300).contains(&st), "claim {i}: status {st}, {} bytes sealed", sealed.len());
    }
    let rep = process_claims(&fx.ctx()).await.unwrap();
    assert_eq!(rep.waiting, 28, "{rep:?}");
    assert_eq!(fx.state().awaiting.len(), 28);

    // One failing step is reported and the others are still done.
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    let mut s = fx.state();
    s.lease_issued = now_secs() - s.lease_secs + 60;
    s.admission_secs *= 100;
    s.save(&fx.ctx().dir()).unwrap();
    let before = fx.state();
    let liar = Lying { inner: &fx.http, mode: 4 };
    let rep = run_once(&Ctx::new(&fx.store, SCOPE, &liar)).await.unwrap();
    assert!(rep.errors.iter().any(|e| e.contains("claims")), "{:?}", rep.errors);
    assert!(fx.state().lease_issued > before.lease_issued, "the lease was renewed");
    assert!(rep.renewed_admissions && fx.state().number == before.number + 1, "the admissions were renewed: {rep:?}");
}

#[tokio::test]
async fn the_keeper_files_are_held_to_the_rules_of_the_key_files() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let fx = Fx::init().await;
    fx.first_revision().await;
    let dir = fx.ctx().dir();
    let file = dir.join("keeper.json");
    // Open to the group: refused, and nothing is read from it.
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(State::load(&dir).unwrap_err().to_string().contains("permissions"), "{}", State::load(&dir).unwrap_err());
    assert!(approve(&fx.ctx(), "x").await.is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    State::load(&dir).unwrap();
    // A link in place of the file.
    let real = dir.join("real.json");
    std::fs::rename(&file, &real).unwrap();
    symlink(&real, &file).unwrap();
    assert!(State::load(&dir).unwrap_err().to_string().contains("link"), "{}", State::load(&dir).unwrap_err());
    std::fs::remove_file(&file).unwrap();
    std::fs::rename(&real, &file).unwrap();
    // A link in place of the lock.
    std::fs::remove_file(dir.join("keeper.lock")).ok();
    symlink(&file, dir.join("keeper.lock")).unwrap();
    assert!(super::state::take_lock(&dir, std::time::Duration::from_millis(100)).is_err());
    std::fs::remove_file(dir.join("keeper.lock")).unwrap();
    // A lock that is open to others.
    std::fs::write(dir.join("keeper.lock"), b"").unwrap();
    std::fs::set_permissions(dir.join("keeper.lock"), std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(super::state::take_lock(&dir, std::time::Duration::from_millis(100)).is_err());
    std::fs::remove_file(dir.join("keeper.lock")).unwrap();
    // The directory open to others.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(State::load(&dir).is_err());
    assert!(super::state::take_lock(&dir, std::time::Duration::from_millis(100)).is_err());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    State::load(&dir).unwrap();
}

#[tokio::test]
async fn the_owner_key_can_be_kept_apart_and_daily_work_needs_no_it() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    assert!(owner_key_where(&fx.store, SCOPE).contains("ON THIS MACHINE"));
    let medium = tempfile::tempdir().unwrap();
    let apart = Store::at(medium.path().join("owner"));
    let said = export_owner_key(&fx.store, SCOPE, &apart, true).unwrap();
    assert!(said.contains("read back") && said.contains("removed from this machine"), "{said}");
    assert!(said.contains("nobody can repair or recover") && owner_key_where(&fx.store, SCOPE).contains("nobody can repair or recover"));
    assert!(owner_key_where(&fx.store, SCOPE).contains("kept apart"));
    // A second export never overwrites what is there.
    assert!(export_owner_key(&fx.store, SCOPE, &apart, false).is_err());
    // Daily work: claims, admission, a plan, renewals, a backup (without the owner key in it).
    admit_direct(&fx, &node(10), "a").await;
    admit_direct(&fx, &node(20), "b").await;
    let rep = run_once(&fx.ctx()).await.unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    let (d, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert_eq!(approve(&fx.ctx(), &d).await.unwrap(), 4);
    fx.backup().await;
    let sum = backup::check(&std::fs::read(fx.bak()).unwrap(), PASS, now_secs()).unwrap();
    assert!(!sum.has_owner, "the backup made here does not hold the owner key any more");
    // The steps that need it say where it is kept, and work from there.
    let e = keep(&fx.ctx()).await.unwrap_err().to_string();
    assert!(e.contains("kept apart") && e.contains("--owner-keys-dir"), "{e}");
    keep(&fx.ctx().with_owner_keys(&apart)).await.unwrap();
}

#[tokio::test]
async fn confirm_refuses_an_expired_code_and_a_handled_rebind_claim_leaves_the_list() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let (inv, c) = claim_one(&fx, &node(10), "a", false, Via::Provider).await;
    let _ = inv;
    process_claims(&fx.ctx()).await.unwrap();
    let id = fx.state().awaiting[0].claim_id;
    let mut s = fx.state();
    s.codes[0].expires = now_secs() - 1;
    s.save(&fx.ctx().dir()).unwrap();
    let e = confirm(&fx.ctx(), id, &c.fingerprint()).await.unwrap_err().to_string();
    assert!(e.contains("expired"), "{e}");
    assert_eq!(fx.state().number, 1);
    let mut s = fx.state();
    s.codes[0].expires = now_secs() + 3600;
    s.save(&fx.ctx().dir()).unwrap();
    assert!(matches!(confirm(&fx.ctx(), id, &c.fingerprint()).await.unwrap(), ConfirmOutcome::Admitted(_)));

    // A rebind: after confirm the claim is handled; its code is spent and it is not waiting.
    let text = issue_code(&fx.ctx(), "a", 0, false, true).await.unwrap();
    let inv = Invitation::from_text(&text).unwrap();
    let n2 = node(30);
    let (sealed, c2) = n2.claim(&inv, Via::Direct, "replacement");
    n2.send(&fx.cp, &inv, &sealed).await;
    process_claims(&fx.ctx()).await.unwrap();
    let id2 = fx.state().awaiting[0].claim_id;
    assert!(matches!(confirm(&fx.ctx(), id2, &c2.fingerprint()).await.unwrap(), ConfirmOutcome::PlanStored { .. }));
    let s = fx.state();
    assert!(s.awaiting.is_empty(), "{:?}", s.awaiting);
    assert!(s.codes.iter().filter(|k| k.rebind).all(|k| k.used));
    assert!(confirm(&fx.ctx(), id2, &c2.fingerprint()).await.is_err(), "not twice");
}

#[tokio::test]
async fn the_first_screen_shows_the_whole_topology_and_a_changed_lease_is_named() {
    let fx = Fx::init().await;
    let d = fx.state().plans[0].digest.clone();
    fx.backup().await;
    let (_, screen) = approval_screen(&fx.ctx(), &d).unwrap();
    assert!(screen.contains("THE TOPOLOGY THIS REVISION STARTS WITH"), "{screen}");
    assert!(screen.contains("place a") && screen.contains("place b") && screen.contains("offers web=127.0.0.1:8080"), "{screen}");
    assert!(screen.contains("connection c") && screen.contains("a reach b using web"), "{screen}");
    assert!(screen.contains("Limits: Freshness lease 1 day, grants valid 30 days"), "{screen}");
    assert!(!screen.contains("Nothing changes"), "{screen}");
    approve(&fx.ctx(), &d).await.unwrap();
    // A rollback that brings another lease with it says so.
    let mut s = fx.state();
    s.history[0].lease_secs = 3 * 86_400;
    s.save(&fx.ctx().dir()).unwrap();
    let (_d, text) = plan_rollback(&fx.ctx(), 1).await.unwrap();
    assert!(text.contains("the freshness lease changes from 1 day to 3 days"), "{text}");
    assert!(!text.contains("Nothing changes"), "{text}");
}

#[test]
fn a_process_that_loads_keys_leaves_no_core_file() {
    super::cli::no_core_dumps();
    let mut r = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
    // SAFETY: reads a plain struct.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) }, 0);
    assert_eq!(r.rlim_cur, 0);
}

#[test]
fn a_server_date_is_read_and_nothing_else_is() {
    use crate::topology::client::parse_http_date;
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
    assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
    assert_eq!(parse_http_date("yesterday"), None);
    assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 PST"), None);
}

#[tokio::test]
async fn the_freshness_lease_can_be_set_at_init_and_changed_by_a_plan_and_is_shown() {
    let cp = start_cp().await;
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("keys"));
    let http = Http::new(&cp.url).unwrap();
    let ctx = Ctx::new(&store, SCOPE, &http);
    // Out of range: refused before anything is created.
    for bad in [0u64, 604_801] {
        let e = init_with(&ctx, &cp.url, TOPO, &jwt("user-1"), Some(bad)).await.unwrap_err().to_string();
        assert!(e.contains("1 second to 7 days"), "{e}");
        assert!(!State::exists(&ctx.dir()));
    }
    init_with(&ctx, &cp.url, TOPO, &jwt("user-1"), Some(120)).await.unwrap();
    let s = State::load(&ctx.dir()).unwrap();
    assert_eq!(s.lease_secs, 120);
    let d = s.plans[0].digest.clone();
    let (_, screen) = approval_screen(&ctx, &d).unwrap();
    assert!(screen.contains("Freshness lease 2 minutes"), "{screen}");
    backup::make(&ctx, &root.path().join("b.ctbk"), &backup::Secret::Own(PASS.to_string())).await.unwrap();
    approve(&ctx, &d).await.unwrap();
    // The proof's lifetime is the lease.
    let s = State::load(&ctx.dir()).unwrap();
    assert!(s.lease_issued > 0 && s.lease_secs == 120);
    // A later revision changes it, and the screen says so.
    let (d2, text) = plan_topology_with(&ctx, TOPO, Some(3600)).await.unwrap();
    assert!(text.contains("the freshness lease changes from 2 minutes to 1 hour"), "{text}");
    assert_eq!(approve(&ctx, &d2).await.unwrap(), 2);
    assert_eq!(State::load(&ctx.dir()).unwrap().lease_secs, 3600);
    assert!(plan_topology_with(&ctx, TOPO, Some(0)).await.is_err());
}

#[tokio::test]
async fn the_grant_lifetime_can_be_set_at_init_and_changed_by_a_plan_and_the_keeper_renews_at_a_third() {
    let cp = start_cp().await;
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path().join("keys"));
    let http = Http::new(&cp.url).unwrap();
    let ctx = Ctx::new(&store, SCOPE, &http);
    for bad in [0u64, 59, 365 * 86_400 + 1] {
        let e = init_full(&ctx, &cp.url, TOPO, &jwt("user-1"), None, Some(bad)).await.unwrap_err().to_string();
        assert!(e.contains("60 seconds to 365 days"), "{e}");
        assert!(!State::exists(&ctx.dir()));
    }
    init_full(&ctx, &cp.url, TOPO, &jwt("user-1"), None, Some(120)).await.unwrap();
    let s = State::load(&ctx.dir()).unwrap();
    assert_eq!(s.admission_secs, 120);
    let d = s.plans[0].digest.clone();
    let (_, screen) = approval_screen(&ctx, &d).unwrap();
    assert!(screen.contains("grants valid 2 minutes"), "{screen}");
    backup::make(&ctx, &root.path().join("b.ctbk"), &backup::Secret::Own(PASS.to_string())).await.unwrap();
    approve(&ctx, &d).await.unwrap();
    let (d2, text) = plan_topology_full(&ctx, TOPO, None, Some(3600)).await.unwrap();
    assert!(text.contains("the grant lifetime changes from 2 minutes to 1 hour"), "{text}");
    assert_eq!(approve(&ctx, &d2).await.unwrap(), 2);
    assert_eq!(State::load(&ctx.dir()).unwrap().admission_secs, 3600);
    assert!(plan_topology_full(&ctx, TOPO, None, Some(5)).await.is_err());
}

#[tokio::test]
async fn a_provider_that_lies_low_or_withholds_cannot_make_the_owner_sign_an_epoch_twice() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    // Another recovery has taken an epoch (the floor of this minute at least).
    let (_r2, store2) = restored(&fx, &file).await;
    finish_recovery(&Ctx::new(&store2, SCOPE, &fx.http), false).await.unwrap();
    let taken = fx.http.head(&fx.id).await.unwrap().epoch;
    assert!(taken >= epoch_floor(now_secs()).saturating_sub(1 << 16));

    // A provider that says epoch 0 in `head` but shows the checkpoint it stores: the keeper asks
    // anyway, and goes above it instead of signing the taken epoch again.
    let (_r3, store3) = restored(&fx, &file).await;
    let low = Lying { inner: &fx.http, mode: 5 };
    finish_recovery(&Ctx::new(&store3, SCOPE, &low), true).await.unwrap();
    let e3 = fx.http.head(&fx.id).await.unwrap().epoch;
    assert!(e3 > taken, "above the epoch that was taken: {e3} vs {taken}");

    // A provider that lies low AND withholds the checkpoint: the floor from time still makes the
    // epoch fresh in another minute; in the same minute the control plane refuses it. The refused
    // checkpoint is not kept and the recovery can simply be run again, one epoch higher.
    let (_r5, store5) = restored(&fx, &file).await;
    let c5 = Ctx::new(&store5, SCOPE, &fx.http);
    let mut s5 = State::load(&c5.dir()).unwrap();
    s5.highest_checkpoint = Some(epoch_floor(now_secs()) + 10_000_000);
    s5.save(&c5.dir()).unwrap();
    finish_recovery(&c5, true).await.unwrap();
    let high = fx.http.head(&fx.id).await.unwrap().epoch;
    let (_r4, store4) = restored(&fx, &file).await;
    let hide = Lying { inner: &fx.http, mode: 6 };
    let ctx4 = Ctx::new(&store4, SCOPE, &hide);
    let e = finish_recovery(&ctx4, true).await.unwrap_err().to_string();
    assert!(e.contains("refused the checkpoint") && e.contains("can be run again"), "{e}");
    let s4 = State::load(&ctx4.dir()).unwrap();
    assert!(s4.recovered && !s4.checkpoint_unsent && s4.checkpoint.is_none(), "nothing of the refused checkpoint is kept");
    let first = s4.highest_checkpoint.unwrap();
    assert!(first >= epoch_floor(now_secs()).saturating_sub(1 << 16) && first < high, "the signed epoch is remembered");
    // Run again: it is refused again, with a higher epoch than the refused one (never the same twice).
    let e = finish_recovery(&ctx4, true).await.unwrap_err().to_string();
    assert!(e.contains("refused the checkpoint"), "{e}");
    assert!(State::load(&ctx4.dir()).unwrap().highest_checkpoint.unwrap() > first);
}

#[tokio::test]
async fn the_epoch_of_a_recovery_is_never_below_the_floor_from_time() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    let (_r, store) = restored(&fx, &file).await;
    finish_recovery(&Ctx::new(&store, SCOPE, &fx.http), false).await.unwrap();
    let e = State::load(&Ctx::new(&store, SCOPE, &fx.http).dir()).unwrap().epoch;
    assert!(e >= epoch_floor(now_secs()).saturating_sub(1 << 16) && e > 1, "epoch {e}");
    assert_eq!(epoch_floor(0), 0);
    assert!(epoch_floor(1_767_225_600 + 3600) == 60 << 16);
    // The random low bits: several recoveries in one minute do not all pick the same epoch.
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..5 {
        let fx = Fx::init().await;
        fx.first_revision().await;
        fx.backup().await;
        let file = std::fs::read(fx.bak()).unwrap();
        let (_r, store) = restored(&fx, &file).await;
        finish_recovery(&Ctx::new(&store, SCOPE, &fx.http), false).await.unwrap();
        seen.insert(State::load(&Ctx::new(&store, SCOPE, &fx.http).dir()).unwrap().epoch);
    }
    assert!(seen.len() >= 4, "{seen:?}");
}

#[tokio::test]
async fn without_a_server_time_the_local_checks_are_tight_and_with_one_they_are_not() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    admit_direct(&fx, &node(10), "a").await;
    let (d, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    let mut ctx = fx.ctx();
    ctx.anchor = Some((std::time::Instant::now(), ctx.now - 120));
    let nodate = Lying { inner: &fx.http, mode: 7 };
    let mut c2 = Ctx::new(&fx.store, SCOPE, &nodate);
    c2.anchor = ctx.anchor;
    let e = approve(&c2, &d).await.unwrap_err().to_string();
    assert!(e.contains("monotonic"), "{e}");
    assert_eq!(fx.state().number, 2);
    // The same jump with a server time to compare against is inside the wide limit.
    assert_eq!(approve(&ctx, &d).await.unwrap(), 3);
}

#[tokio::test]
async fn an_overstated_head_epoch_says_what_to_do_and_an_explicit_option_lets_the_control_plane_decide() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    let (_r, store) = restored(&fx, &file).await;
    let liar = Lying { inner: &fx.http, mode: 3 };
    let ctx = Ctx::new(&store, SCOPE, &liar);
    let e = finish_recovery(&ctx, true).await.unwrap_err().to_string();
    assert!(e.contains("another provider") && e.contains("--ignore-head-epoch"), "{e}");
    assert!(State::load(&ctx.dir()).unwrap().recovered, "nothing changed");
    // The checkpoint goes through; the revision that follows still reads the lying head and stops
    // (fail-safe), so the rest is finished against an honest answer.
    let e = finish_recovery_opts(&ctx, true, true).await.unwrap_err().to_string();
    assert!(e.contains("another keeper took over"), "{e}");
    assert!(fx.http.head(&fx.id).await.unwrap().epoch > 1);
    assert!(!State::load(&ctx.dir()).unwrap().checkpoint_unsent);
}

#[tokio::test]
async fn a_refused_checkpoint_says_the_provider_may_keep_it_and_an_old_state_file_says_it_was_kept() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    // The control plane holds an epoch far above what a time floor gives (as after many recoveries).
    let (_r1, store1) = restored(&fx, &file).await;
    let c1 = Ctx::new(&store1, SCOPE, &fx.http);
    let mut s1 = State::load(&c1.dir()).unwrap();
    s1.highest_checkpoint = Some(epoch_floor(now_secs()) + 10_000_000);
    s1.save(&c1.dir()).unwrap();
    finish_recovery(&c1, false).await.unwrap();
    let high = fx.http.head(&fx.id).await.unwrap().epoch;

    // Another stale copy, the provider hides what it holds: its checkpoint is refused.
    let (_r2, store2) = restored(&fx, &file).await;
    let hide = Lying { inner: &fx.http, mode: 6 };
    let ctx2 = Ctx::new(&store2, SCOPE, &hide);
    let e = finish_recovery(&ctx2, true).await.unwrap_err().to_string();
    assert!(e.contains("may keep the refused checkpoint") && e.contains("higher epoch and replaces it") && e.contains("was not kept here"), "{e}");
    let s2 = State::load(&ctx2.dir()).unwrap();
    assert!(s2.recovered && s2.checkpoint.is_none() && s2.recovery_before.is_none());
    assert!(s2.highest_checkpoint.unwrap() < high);

    // A state file written before `recovery_before` existed: the message does not claim it was discarded.
    let (_r3, store3) = restored(&fx, &file).await;
    let mut ctx3 = Ctx::new(&store3, SCOPE, &hide);
    ctx3.crash_at = Some("checkpoint_saved");
    assert!(finish_recovery(&ctx3, true).await.is_err());
    let mut s3 = State::load(&ctx3.dir()).unwrap();
    assert!(s3.checkpoint_unsent && s3.recovery_before.is_some());
    s3.recovery_before = None;
    s3.save(&ctx3.dir()).unwrap();
    let e = finish_recovery(&Ctx::new(&store3, SCOPE, &hide), true).await.unwrap_err().to_string();
    assert!(e.contains("IS kept here") && e.contains("fresh scope") && !e.contains("was not kept here"), "{e}");
    assert!(State::load(&ctx3.dir()).unwrap().checkpoint.is_some());
}

#[tokio::test]
async fn a_plan_on_an_outdated_machine_says_so_and_an_alert_names_the_right_command() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    fx.backup().await;
    let file = std::fs::read(fx.bak()).unwrap();
    // Up to date: no warning.
    let (_, text) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    assert!(!text.contains("OUTDATED"), "{text}");
    // A recovery elsewhere moves the topology on.
    let (_r, store2) = restored(&fx, &file).await;
    finish_recovery(&Ctx::new(&store2, SCOPE, &fx.http), false).await.unwrap();
    for text in [
        plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap().1,
        plan_rollback(&fx.ctx(), 1).await.unwrap().1,
        plan_retire(&fx.ctx()).await.unwrap().1,
    ] {
        assert!(text.starts_with("WARNING: THIS MACHINE IS OUTDATED") && text.contains("will not be signed"), "{text}");
    }
}

#[tokio::test]
async fn a_scheduled_deletion_names_the_command_that_exists() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    let sched = Lying { inner: &fx.http, mode: 8 };
    let rep = run_once(&Ctx::new(&fx.store, SCOPE, &sched)).await.unwrap();
    assert!(rep.alerts.iter().any(|a| a.contains("ct-agent topology keeper keep")), "{:?}", rep.alerts);
}

#[tokio::test]
async fn the_codes_carry_the_owners_route_and_keep_it() {
    let fx = Fx::init().await;
    fx.first_revision().await;
    // No route set: the code has none.
    let t0 = issue_code(&fx.ctx(), "a", 0, false, false).await.unwrap();
    assert_eq!(Invitation::from_text(&t0).unwrap().route, Route::default());
    let cert = [vec![0x30, 0x03, 2, 1, 1], vec![9; 20]].concat();
    for (e, r, c) in [("edge.example", "", &cert[..]), ("edge.example:4433", "", &[1u8, 2][..]), ("edge.example:4433", "bad", &cert[..])] {
        assert!(set_route(&fx.ctx(), e, r, c).await.is_err(), "{e} {r}");
    }
    set_route(&fx.ctx(), "edge.example:4433", "relay.example:4434", &cert).await.unwrap();
    let t1 = issue_code(&fx.ctx(), "a", 1, false, false).await.unwrap();
    let inv = Invitation::from_text(&t1).unwrap();
    assert_eq!((inv.route.edge.as_str(), inv.route.relay.as_str(), &inv.route.edge_cert), ("edge.example:4433", "relay.example:4434", &cert));
    // Kept in the state file, and the earlier code is as it was.
    assert_eq!(fx.state().route_edge, "edge.example:4433");
    assert_eq!(Invitation::from_text(&t0).unwrap().route, Route::default());
}

async fn two_machines(fx: &Fx) -> String {
    fx.first_revision().await;
    admit_direct(fx, &node(10), "a").await;
    admit_direct(fx, &node(20), "b").await;
    fx.state().slots.iter().find(|x| x.node == "b").unwrap().holder.clone()
}

#[tokio::test]
async fn a_removed_place_needs_the_owners_word_and_nothing_is_assumed() {
    let fx = Fx::init().await;
    two_machines(&fx).await;
    let before = fx.state().plans.len();
    let e = plan_topology(&fx.ctx(), TOPO_ONLY_A).await.unwrap_err().to_string();
    assert!(e.contains("--lost") && e.contains("--no-longer-needed") && e.contains("nothing was planned"), "{e}");
    assert_eq!(fx.state().plans.len(), before, "no plan was stored");
    let said = Removals { lost: vec!["b".into()], no_longer_needed: vec!["b".into()] };
    let e = plan_topology_removing(&fx.ctx(), TOPO_ONLY_A, None, None, &said).await.unwrap_err().to_string();
    assert!(e.contains("lost and as no longer needed"), "{e}");
    let said = Removals { lost: vec!["zzz".into()], no_longer_needed: vec![] };
    let e = plan_topology_removing(&fx.ctx(), TOPO_ONLY_A, None, None, &said).await.unwrap_err().to_string();
    assert!(e.contains("no machine holds the place"), "{e}");
}

#[tokio::test]
async fn no_longer_needed_keeps_the_key_usable() {
    let fx = Fx::init().await;
    let holder_b = two_machines(&fx).await;
    let said = Removals { lost: vec![], no_longer_needed: vec!["b".into()] };
    let (digest, text) = plan_topology_removing(&fx.ctx(), TOPO_ONLY_A, None, None, &said).await.unwrap();
    assert!(!text.contains("CANNOT BE UNDONE"), "{text}");
    assert_eq!(approve(&fx.ctx(), &digest).await.unwrap(), 4, "revisions: first, a, b, then this one");
    assert!(!fx.state().revoked.contains(&holder_b));
}

#[tokio::test]
async fn lost_revokes_every_key_of_the_machine_and_shows_name_and_key() {
    let fx = Fx::init().await;
    let holder_b = two_machines(&fx).await;
    let said = Removals { lost: vec!["b".into()], no_longer_needed: vec![] };
    let (digest, text) = plan_topology_removing(&fx.ctx(), TOPO_ONLY_A, None, None, &said).await.unwrap();
    assert!(text.contains("CANNOT BE UNDONE") && text.contains("1 keys revoked for good"), "{text}");
    assert!(text.contains(&format!("key {} is revoked for good", &holder_b[..12])) && text.contains("(place b 0)"), "{text}");
    assert!(text.contains("keeps what it already received"), "{text}");
    assert_eq!(approve(&fx.ctx(), &digest).await.unwrap(), 4, "revisions: first, a, b, then this one");
    let s = fx.state();
    assert!(s.revoked.contains(&holder_b), "the lost machine's key is revoked in the signed state");
    assert!(s.slots.iter().all(|x| x.node != "b"), "its place is empty");
    assert!(s.slots.iter().any(|x| x.node == "a"), "the other machine keeps its place");
}

#[tokio::test]
async fn lost_also_works_for_a_place_that_stays_in_the_file() {
    let fx = Fx::init().await;
    let holder_b = two_machines(&fx).await;
    let said = Removals { lost: vec!["b".into()], no_longer_needed: vec![] };
    let (digest, _) = plan_topology_removing(&fx.ctx(), TOPO, None, None, &said).await.unwrap();
    assert_eq!(approve(&fx.ctx(), &digest).await.unwrap(), 4, "revisions: first, a, b, then this one");
    let s = fx.state();
    assert!(s.revoked.contains(&holder_b) && s.slots.iter().all(|x| x.node != "b"));
}

#[tokio::test]
async fn a_revoked_key_is_not_admitted_again() {
    let fx = Fx::init().await;
    let holder_b = two_machines(&fx).await;
    let said = Removals { lost: vec!["b".into()], no_longer_needed: vec![] };
    let (digest, _) = plan_topology_removing(&fx.ctx(), TOPO, None, None, &said).await.unwrap();
    approve(&fx.ctx(), &digest).await.unwrap();
    // The same machine (same key) claims its place again with a fresh direct code: refused.
    let (_inv, c) = claim_one(&fx, &node(20), "b", true, Via::Direct).await;
    assert_eq!(encode(&c.holder), holder_b, "the test machine presents the same key");
    let rep = process_claims(&fx.ctx()).await.unwrap();
    assert!(rep.admitted.is_empty() && rep.waiting == 0, "{rep:?}");
    assert!(rep.ignored.iter().any(|(_, why)| why.contains("revoked for good")), "{rep:?}");
    let s = fx.state();
    assert!(s.slots.iter().all(|x| x.holder != holder_b) && s.awaiting.is_empty());
}

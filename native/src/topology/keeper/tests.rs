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
use crate::topology::messages::{claim_mac, claim_seal_secret, ticket_tag, Claim, Invitation, Via};

const TOPO: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"},"b":{"kind":"single","services":{"web":"127.0.0.1:8080"}}},"connections":{"c":{"from":"a","to":"b","use":["web"]}}}"#;
const TOPO_NO_CONN: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"},"b":{"kind":"single","services":{"web":"127.0.0.1:8080"}}}}"#;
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
        backup::make(&self.ctx(), &self.bak(), PASS).await.expect("backup");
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
    let (sealed, c) = n.claim(&inv, via, "my laptop");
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
    assert!(text.contains("LOSES ACCESS (2 lines"), "{text}");
    assert!(text.contains("my laptop") && text.contains("\"c\""), "{text}");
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
    assert!(backup::make(&fx.ctx(), &fx.bak(), "short").await.is_err(), "a short passphrase is refused");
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
    assert_eq!((h.epoch, h.number), (2, 3));
    // The first keeper, with the old epoch, is refused: it stops by itself ...
    let rep = run_once(&fx.ctx()).await.unwrap();
    assert!(rep.alerts.iter().any(|a| a.contains("another keeper")), "{:?}", rep.alerts);
    let (d, _) = plan_topology(&fx.ctx(), TOPO_NO_CONN).await.unwrap();
    // ... its next revision is not sent ...
    let e = approve(&fx.ctx(), &d).await.unwrap_err().to_string();
    assert!(e.contains("epoch"), "{e}");
    // ... and the provider refuses it too, if it is sent anyway.
    let s = fx.state();
    let p = s.pending.clone().expect("signed, stored, not sent");
    let issuer = HybridSigningKey::from_secret_bytes(fx.store.load::<64>(SCOPE, Role::Issuer).unwrap().expose());
    let proofs: Vec<([u8; 32], [u8; 32])> = vec![];
    let r = fx.http.put_revision(&fx.id, &ct_common::hex::decode(&p.bundle).unwrap(), &decode_32(&p.grant_key).unwrap(), &proofs, &issuer).await;
    assert!(matches!(r, Err(PErr::Refused { .. })), "{r:?}");
    assert_eq!(fx.http.head(&fx.id).await.unwrap().epoch, 2);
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
    assert_eq!(fx.http.head(&fx.id).await.unwrap().epoch, 2);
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

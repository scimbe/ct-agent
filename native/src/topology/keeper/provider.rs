//! What the keeper asks of the provider, as a trait, and the HTTP implementation of it.
//!
//! **The provider's answers are never what the keeper decides on.** `head` is compared with
//! what the keeper signed itself; claims are opened and checked by the keeper; the diff a
//! person approves comes from the keeper's own verified state. The trait exists so that the
//! crash tests can stop the keeper between two calls.
//!
//! Every request that changes anything is signed with a hybrid key (`ct-wrap-auth`): the
//! owner's for the owner-only steps, the issuer's for the daily ones. The portal login is
//! used for exactly one route (registering the topology), together with the owner's
//! signature; a login alone can neither add nor remove a machine.

use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::request::{Purpose, RequestAuth, AUTH_HEADER};
use ct_common::hex::{decode, decode_32, encode};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::topology::client::{Client, ClientError, Method, Request};

pub type PResult<T> = Result<T, PErr>;

#[derive(Debug)]
pub enum PErr {
    /// The provider said no (a 4xx), with its code.
    Refused { status: u16, code: String, message: String },
    /// No answer, or a server error: the same call may work later.
    Transient(String),
    /// The answer is not usable.
    Bad(String),
    /// A test hook: the process "died" here.
    Crash,
}

impl std::fmt::Display for PErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PErr::Refused { status, code, message } => write!(f, "the control plane refused ({status} {code}): {message}"),
            PErr::Transient(m) => write!(f, "{m}"),
            PErr::Bad(m) => write!(f, "unusable answer: {m}"),
            PErr::Crash => write!(f, "crash (test)"),
        }
    }
}

impl std::error::Error for PErr {}

impl PErr {
    pub fn code(&self) -> &str {
        match self {
            PErr::Refused { code, .. } => code,
            _ => "",
        }
    }
}

fn map(e: ClientError) -> PErr {
    match e {
        ClientError::Status { status, said, .. } if status < 500 && status != 408 && status != 429 => {
            PErr::Refused { status, code: said.code.unwrap_or_default(), message: said.message.unwrap_or_default() }
        }
        ClientError::BadAnswer(m) => PErr::Bad(m.to_string()),
        other => PErr::Transient(other.to_string()),
    }
}

/// What `GET head` says. Taken as a hint and compared with the keeper's own record.
#[derive(Debug, Clone)]
pub struct HeadInfo {
    pub epoch: u64,
    pub number: u64,
    pub head: [u8; 32],
    pub genesis: Vec<u8>,
    /// Set while a deletion asked for with the login alone waits.
    pub delete_after: Option<u64>,
    /// What the server's `Date` header says the time is: a hint to check the local clock with,
    /// never a fact (the server is not trusted).
    pub server_time: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Accepted {
    pub number: u64,
    pub head: [u8; 32],
}

#[allow(async_fn_in_trait)]
pub trait Provider {
    async fn head(&self, id: &[u8; 32]) -> PResult<HeadInfo>;
    async fn create(&self, genesis: &[u8], owner: &HybridSigningKey, login: &str) -> PResult<()>;
    async fn stage(&self, id: &[u8; 32], slot: &[u8; 32], delegation: &[u8], sealed: &[u8], issuer: &HybridSigningKey) -> PResult<()>;
    async fn put_revision(&self, id: &[u8; 32], bundle: &[u8], grant_key: &[u8; 32], proofs: &[([u8; 32], [u8; 32])], issuer: &HybridSigningKey) -> PResult<Accepted>;
    async fn put_lease(&self, id: &[u8; 32], lease: &[u8], delegation: &[u8], renewal: Option<&[u8]>) -> PResult<u64>;
    async fn put_checkpoint(&self, id: &[u8; 32], checkpoint: &[u8], owner: &HybridSigningKey) -> PResult<()>;
    /// The owner's checkpoint the provider stores, as a reader at epoch `epoch` is given it by the
    /// chain route (none when there is none). What comes back proves nothing until it is checked.
    async fn stored_checkpoint(&self, id: &[u8; 32], epoch: u64, key: &HybridSigningKey) -> PResult<Option<Vec<u8>>>;
    async fn post_invites(&self, id: &[u8; 32], tags: &[[u8; 32]], valid_secs: u64, key: &HybridSigningKey) -> PResult<usize>;
    async fn claims(&self, id: &[u8; 32], after: i64, key: &HybridSigningKey) -> PResult<Vec<(i64, Vec<u8>)>>;
    async fn ack_claims(&self, id: &[u8; 32], upto: i64, key: &HybridSigningKey) -> PResult<()>;
    async fn keep(&self, id: &[u8; 32], owner: &HybridSigningKey) -> PResult<()>;
    async fn delete(&self, id: &[u8; 32], owner: &HybridSigningKey, login: &str) -> PResult<()>;
}

pub struct Http {
    client: Client,
}

impl Http {
    pub fn new(base: &str) -> Result<Self, ClientError> {
        Ok(Http { client: Client::new(base)? })
    }

    fn signed(&self, key: &HybridSigningKey, method: &str, req: Request) -> Request {
        let mut nonce = [0u8; 16];
        let mut rnd = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let body = req.body.clone().unwrap_or_default();
        match RequestAuth::sign(key, Purpose::Request, method, &req.path, &body, ts, nonce, rnd) {
            Ok(auth) => req.header(AUTH_HEADER, &auth.to_header()),
            // Unsigned: the provider refuses it; nothing is sent in the key's name.
            Err(_) => req,
        }
    }
}

#[derive(Serialize)]
struct StageBody<'a> {
    delegation: String,
    slice: &'a str,
}

#[derive(Deserialize)]
struct HeadJson {
    epoch: u64,
    number: u64,
    head: String,
    genesis: String,
    #[serde(default)]
    delete_after: Option<u64>,
}

impl Provider for Http {
    async fn head(&self, id: &[u8; 32]) -> PResult<HeadInfo> {
        let (r, server_time) = self.client.send_dated(Request::get(format!("/topology/v2/{}/head", encode(id)))).await.map_err(map)?;
        let j: HeadJson = r.json().map_err(map)?;
        Ok(HeadInfo {
            epoch: j.epoch,
            number: j.number,
            head: decode_32(&j.head).ok_or_else(|| PErr::Bad("head is not 32 bytes of hex".into()))?,
            genesis: decode(&j.genesis).ok_or_else(|| PErr::Bad("genesis is not hex".into()))?,
            delete_after: j.delete_after,
            server_time,
        })
    }

    async fn create(&self, genesis: &[u8], owner: &HybridSigningKey, login: &str) -> PResult<()> {
        let body = serde_json::json!({ "genesis": encode(genesis) });
        let req = Request::json(Method::Post, "/me/topology/v2", &body).map_err(|e| PErr::Bad(e.to_string()))?;
        let req = self.signed(owner, "POST", req).header("authorization", &format!("Bearer {login}"));
        self.client.send(req).await.map_err(map)?;
        Ok(())
    }

    async fn stage(&self, id: &[u8; 32], slot: &[u8; 32], delegation: &[u8], sealed: &[u8], issuer: &HybridSigningKey) -> PResult<()> {
        let hex = encode(sealed);
        let body = StageBody { delegation: encode(delegation), slice: &hex };
        let req = Request::json(Method::Put, format!("/topology/v2/{}/staged/{}", encode(id), encode(slot)), &body).map_err(|e| PErr::Bad(e.to_string()))?;
        self.client.send(self.signed(issuer, "PUT", req)).await.map_err(map)?;
        Ok(())
    }

    async fn put_revision(&self, id: &[u8; 32], bundle: &[u8], grant_key: &[u8; 32], proofs: &[([u8; 32], [u8; 32])], issuer: &HybridSigningKey) -> PResult<Accepted> {
        let body = serde_json::json!({
            "bundle": encode(bundle),
            "grant_key": encode(grant_key),
            "channel_proofs": proofs.iter().map(|(c, k)| serde_json::json!({"channel": encode(c), "key": encode(k)})).collect::<Vec<_>>(),
        });
        let mut req = Request::json(Method::Put, format!("/topology/v2/{}/revisions", encode(id)), &body).map_err(|e| PErr::Bad(e.to_string()))?;
        req.timeout = std::time::Duration::from_secs(60);
        let r = self.client.send(self.signed(issuer, "PUT", req)).await.map_err(map)?;
        #[derive(Deserialize)]
        struct A {
            number: u64,
            head: String,
        }
        let a: A = r.json().map_err(map)?;
        Ok(Accepted { number: a.number, head: decode_32(&a.head).ok_or_else(|| PErr::Bad("head".into()))? })
    }

    async fn put_lease(&self, id: &[u8; 32], lease: &[u8], delegation: &[u8], renewal: Option<&[u8]>) -> PResult<u64> {
        let body = serde_json::json!({ "lease": encode(lease), "delegation": encode(delegation), "issuer_renewal": renewal.map(encode) });
        let req = Request::json(Method::Put, format!("/topology/v2/{}/lease", encode(id)), &body).map_err(|e| PErr::Bad(e.to_string()))?;
        let r = self.client.send(req).await.map_err(map)?;
        #[derive(Deserialize)]
        struct L {
            until: u64,
        }
        Ok(r.json::<L>().map_err(map)?.until)
    }

    async fn put_checkpoint(&self, id: &[u8; 32], checkpoint: &[u8], owner: &HybridSigningKey) -> PResult<()> {
        let body = serde_json::json!({ "checkpoint": encode(checkpoint) });
        let req = Request::json(Method::Put, format!("/topology/v2/{}/checkpoint", encode(id)), &body).map_err(|e| PErr::Bad(e.to_string()))?;
        self.client.send(self.signed(owner, "PUT", req)).await.map_err(map)?;
        Ok(())
    }

    async fn stored_checkpoint(&self, id: &[u8; 32], epoch: u64, key: &HybridSigningKey) -> PResult<Option<Vec<u8>>> {
        #[derive(Deserialize)]
        struct I {
            kind: String,
            bytes: String,
        }
        #[derive(Deserialize)]
        struct Ch {
            items: Vec<I>,
        }
        let mut req = Request::get(format!("/topology/v2/{}/chain?after=0&epoch={epoch}", encode(id)));
        req.max_body = crate::topology::client::MAX_BODY_CEILING;
        let r = self.client.send(self.signed(key, "GET", req)).await.map_err(map)?;
        let ch: Ch = r.json().map_err(map)?;
        match ch.items.into_iter().find(|i| i.kind == "checkpoint") {
            Some(i) => Ok(Some(decode(&i.bytes).ok_or_else(|| PErr::Bad("checkpoint is not hex".into()))?)),
            None => Ok(None),
        }
    }

    async fn post_invites(&self, id: &[u8; 32], tags: &[[u8; 32]], valid_secs: u64, key: &HybridSigningKey) -> PResult<usize> {
        let body = serde_json::json!({ "tags": tags.iter().map(|t| encode(t)).collect::<Vec<_>>(), "valid_secs": valid_secs });
        let req = Request::json(Method::Post, format!("/topology/v2/{}/invites", encode(id)), &body).map_err(|e| PErr::Bad(e.to_string()))?;
        let r = self.client.send(self.signed(key, "POST", req)).await.map_err(map)?;
        #[derive(Deserialize)]
        struct I {
            added: usize,
        }
        Ok(r.json::<I>().map_err(map)?.added)
    }

    async fn claims(&self, id: &[u8; 32], after: i64, key: &HybridSigningKey) -> PResult<Vec<(i64, Vec<u8>)>> {
        #[derive(Deserialize)]
        struct C {
            id: i64,
            claim: String,
        }
        #[derive(Deserialize)]
        struct Cs {
            claims: Vec<C>,
        }
        // The control plane answers at most one page at a time; a page of sealed claims is more
        // than the default answer limit, so each page gets the largest limit there is, and the
        // pages are followed until one is not full (or a bound is reached: the rest comes next time).
        const PAGE: usize = 64;
        const MAX_CLAIMS_PER_CALL: usize = 512;
        let mut out: Vec<(i64, Vec<u8>)> = Vec::new();
        let mut cursor = after;
        loop {
            let mut req = Request::get(format!("/topology/v2/{}/claims?after={cursor}", encode(id)));
            req.max_body = crate::topology::client::MAX_BODY_CEILING;
            let r = self.client.send(self.signed(key, "GET", req)).await.map_err(map)?;
            let cs: Cs = r.json().map_err(map)?;
            let n = cs.claims.len();
            for c in cs.claims {
                cursor = cursor.max(c.id);
                out.push((c.id, decode(&c.claim).ok_or_else(|| PErr::Bad("claim is not hex".into()))?));
            }
            if n < PAGE || out.len() >= MAX_CLAIMS_PER_CALL {
                return Ok(out);
            }
        }
    }

    async fn ack_claims(&self, id: &[u8; 32], upto: i64, key: &HybridSigningKey) -> PResult<()> {
        let req = Request { method: Method::Delete, path: format!("/topology/v2/{}/claims?upto={upto}", encode(id)), headers: vec![], body: None, timeout: crate::topology::client::DEFAULT_TIMEOUT, max_body: 1 << 16 };
        self.client.send(self.signed(key, "DELETE", req)).await.map_err(map)?;
        Ok(())
    }

    async fn keep(&self, id: &[u8; 32], owner: &HybridSigningKey) -> PResult<()> {
        let req = Request::with_body(Method::Post, format!("/topology/v2/{}/keep", encode(id)), Vec::new());
        self.client.send(self.signed(owner, "POST", req)).await.map_err(map)?;
        Ok(())
    }

    async fn delete(&self, id: &[u8; 32], owner: &HybridSigningKey, login: &str) -> PResult<()> {
        let req = Request { method: Method::Delete, path: format!("/me/topology/v2/{}", encode(id)), headers: vec![], body: None, timeout: crate::topology::client::DEFAULT_TIMEOUT, max_body: 1 << 16 };
        let req = self.signed(owner, "DELETE", req).header("authorization", &format!("Bearer {login}"));
        self.client.send(req).await.map_err(map)?;
        Ok(())
    }
}

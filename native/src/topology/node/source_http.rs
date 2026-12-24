//! The real [`ChainSource`]: the member-readable routes of the control plane, signed as the
//! holder of this node's place.
//!
//! This is transport only. Whatever comes back goes through [`super::lease::Follower`]; the
//! answers' `fresh`, `head` and `hint_until` fields are not read at all. A 403 or 404 is
//! reported as [`SourceError::Refused`] (withholding, never a verdict about this node).

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use super::engine::decode_hex;
use super::source::{ChainBatch, ChainSource, Enrolment, LeaseProof, SourceError};
use crate::topology::client::{Class, Client, ClientError, Request};

const HOLDER_DOMAIN: &[u8] = b"ct-topology/2 holder request v1";
const HEADER: &str = "ct-topo-holder";

/// What a holder signs: method, request target, hash of the body, time and nonce.
pub fn holder_signing_bytes(method: &str, target: &str, body: &[u8], ts: u64, nonce: &[u8; 16]) -> Vec<u8> {
    ct_common::preimage::Preimage::new(HOLDER_DOMAIN).var_bytes(method.to_ascii_uppercase().as_bytes()).var_bytes(target.as_bytes()).fixed(&Sha256::digest(body)).u64(ts).fixed(nonce).finish()
}

/// The value of the `ct-topo-holder` header: `v1.<unix seconds>.<nonce hex>.<holder hex>.<signature hex>`.
pub fn holder_header(key: &SigningKey, method: &str, target: &str, body: &[u8], ts: u64, nonce: [u8; 16]) -> String {
    let sig = key.sign(&holder_signing_bytes(method, target, body, ts, &nonce));
    format!("v1.{ts}.{}.{}.{}", hex(&nonce), hex(&key.verifying_key().to_bytes()), hex(&sig.to_bytes()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Transport of one topology's member routes.
pub struct HttpSource {
    client: Client,
    id: String,
    key: SigningKey,
    /// `HybridPublicKey::encode` of the key this node signs sealed objects with (enrolment).
    author: Vec<u8>,
    /// The X25519 public key the node's channel processes use as their Noise static key.
    noise: [u8; 32],
}

impl HttpSource {
    /// `base` is the control plane's address from the invitation (HTTPS only, checked by the client).
    pub fn new(base: &str, topology: [u8; 32], holder_seed: &[u8; 32], author: Vec<u8>, noise: [u8; 32]) -> Result<Self, ClientError> {
        Ok(HttpSource { client: Client::new(base)?, id: hex(&topology), key: SigningKey::from_bytes(holder_seed), author, noise })
    }

    fn signed_get(&self, target: String) -> Request {
        self.signed("GET", target, Vec::new()).max_body(READ_MAX_BODY)
    }

    fn signed(&self, method: &str, target: String, body: Vec<u8>) -> Request {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let nonce: [u8; 16] = rand::random();
        let value = holder_header(&self.key, method, &target, &body, ts, nonce);
        let req = if body.is_empty() {
            Request::get(target)
        } else {
            let mut r = Request::with_body(crate::topology::client::Method::Post, target, body);
            r.headers.push(("content-type".to_string(), "application/json".to_string()));
            r
        };
        let mut req = req.header(HEADER, &value);
        if method == "POST" {
            req.method = crate::topology::client::Method::Post;
        }
        req
    }

    /// The body of an enrolment: the author key and, per channel, the grant and the proof that
    /// the Noise key is the holder's (signed with the holder key, so a provider cannot swap it).
    pub fn enrolment_body(&self, entries: &[Enrolment]) -> Vec<u8> {
        let list: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                let msg = ct_common::channel::member_noise_attest_bytes(&ct_common::channel::ChannelId(e.channel), &self.key.verifying_key().to_bytes(), &self.noise);
                serde_json::json!({
                    "channel": hex(&e.channel),
                    "grant": hex(&e.grant),
                    "noise_pubkey": hex(&self.noise),
                    "noise_attestation": hex(&self.key.sign(&msg).to_bytes()),
                })
            })
            .collect();
        serde_json::json!({ "author_key": hex(&self.author), "entries": list }).to_string().into_bytes()
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, target: String) -> Result<Option<T>, SourceError> {
        match self.client.send(self.signed_get(target)).await {
            Ok(reply) => reply.json::<T>().map(Some).map_err(map_err),
            // No proof yet is an answer, not a failure.
            Err(ClientError::Status { status: 409, .. }) => Ok(None),
            Err(e) => Err(map_err(e)),
        }
    }
}

/// The largest answer to a read: a page of up to 16 items and about 1 MiB of bytes, or one slice,
/// both sent as hex (twice the size) inside JSON. Over the client's default of 1 MiB, under its ceiling.
pub const READ_MAX_BODY: usize = 4 << 20;

fn map_err(e: ClientError) -> SourceError {
    match (&e, e.class()) {
        (ClientError::Status { status: status @ (403 | 404), .. }, _) => SourceError::Refused(format!("{status}: the control plane does not answer this machine as a member (it was removed, it is not approved yet, or the topology is gone; the control plane never says which)")),
        (_, Class::Transient) => SourceError::Unreachable(e.to_string()),
        (_, _) => SourceError::Unreachable(e.to_string()),
    }
}

/// What an enrolment that did not go through says, with the code the control plane named. A 404 is
/// the control plane's one answer for "not admitted", "removed" and "unknown": it is said so.
fn enrol_error(e: ClientError) -> SourceError {
    match &e {
        ClientError::Status { status: 404, .. } => SourceError::Refused("the control plane does not list this machine as admitted (404): not approved yet, removed, or the admission has run out".to_string()),
        ClientError::Status { status: 409, said, .. } => SourceError::Refused(format!("the control plane has no valid freshness proof for the topology yet{}", said.code.as_ref().map(|c| format!(" ({c})")).unwrap_or_default())),
        ClientError::Status { status: 403, said, .. } => SourceError::Refused(format!("the control plane refused the enrolment{}{}", said.code.as_ref().map(|c| format!(", code {c}")).unwrap_or_default(), said.message.as_ref().map(|m| format!(": {m}")).unwrap_or_default())),
        _ => map_err(e),
    }
}

#[derive(serde::Deserialize)]
struct ChainItem {
    kind: String,
    #[allow(dead_code)]
    number: u64,
    bytes: String,
}

#[derive(serde::Deserialize)]
struct ChainReply {
    items: Vec<ChainItem>,
    more: bool,
}

#[derive(serde::Deserialize)]
struct LeaseReply {
    lease: String,
    delegation: String,
    issuer_renewal: Option<String>,
}

#[derive(serde::Deserialize)]
struct SliceReply {
    slice: Option<String>,
    number: u64,
}

fn unhex(s: &str) -> Result<Vec<u8>, SourceError> {
    decode_hex(s).ok_or_else(|| SourceError::Unreachable("an answer field is not hex".into()))
}

impl ChainSource for HttpSource {
    async fn chain_after(&self, after: u64, epoch: u64) -> Result<ChainBatch, SourceError> {
        let target = format!("/topology/v2/{}/chain?after={after}&epoch={epoch}", self.id);
        let Some(page) = self.get::<ChainReply>(target).await? else { return Ok(ChainBatch::default()) };
        let mut batch = ChainBatch { more: page.more, ..ChainBatch::default() };
        for item in page.items {
            match item.kind.as_str() {
                "checkpoint" => batch.checkpoint = Some(unhex(&item.bytes)?),
                "revision" => batch.bundles.push(unhex(&item.bytes)?),
                _ => return Err(SourceError::Unreachable("an item of an unknown kind".into())),
            }
        }
        if !page.more {
            let target = format!("/topology/v2/{}/lease", self.id);
            if let Some(l) = self.get::<LeaseReply>(target).await? {
                batch.lease = Some(LeaseProof { lease: unhex(&l.lease)?, delegation: unhex(&l.delegation)?, renewal: l.issuer_renewal.as_deref().map(unhex).transpose()? });
            }
        }
        Ok(batch)
    }

    async fn enroll(&self, entries: &[Enrolment]) -> Result<(), SourceError> {
        let target = format!("/topology/v2/{}/enroll", self.id);
        let req = self.signed("POST", target, self.enrolment_body(entries));
        self.client.send(req).await.map(|_| ()).map_err(enrol_error)
    }

    async fn withdraw(&self) -> Result<(), SourceError> {
        // The body is not empty (the request type sends a POST only with one), and the route reads none.
        let target = format!("/topology/v2/{}/withdraw", self.id);
        let req = self.signed("POST", target, b"{}".to_vec());
        self.client.send(req).await.map(|_| ()).map_err(enrol_error)
    }

    async fn slice(&self, slot: [u8; 32], after: u64) -> Result<Option<Vec<u8>>, SourceError> {
        let target = format!("/topology/v2/{}/slices/{}", self.id, hex(&slot));
        let Some(r) = self.get::<SliceReply>(target).await? else { return Ok(None) };
        if r.number <= after {
            return Ok(None);
        }
        r.slice.as_deref().map(unhex).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_has_five_parts_and_the_signature_covers_method_target_body_time_and_nonce() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let nonce = [9u8; 16];
        let h = holder_header(&key, "get", "/topology/v2/ab/chain?after=1&epoch=1", b"", 1_700_000_000, nonce);
        let parts: Vec<&str> = h.split('.').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!((parts[0], parts[1]), ("v1", "1700000000"));
        assert_eq!(parts[3], hex(&key.verifying_key().to_bytes()));
        let sig = ed25519_dalek::Signature::from_bytes(&decode_hex(parts[4]).unwrap().try_into().unwrap());
        let ok = |m: &str, t: &str, b: &[u8], ts: u64, n: [u8; 16]| key.verifying_key().verify_strict(&holder_signing_bytes(m, t, b, ts, &n), &sig).is_ok();
        assert!(ok("GET", "/topology/v2/ab/chain?after=1&epoch=1", b"", 1_700_000_000, nonce), "the method is upper-cased");
        assert!(!ok("POST", "/topology/v2/ab/chain?after=1&epoch=1", b"", 1_700_000_000, nonce));
        assert!(!ok("GET", "/topology/v2/ab/chain?after=2&epoch=1", b"", 1_700_000_000, nonce), "the query is signed");
        assert!(!ok("GET", "/topology/v2/ab/chain?after=1&epoch=1", b"x", 1_700_000_000, nonce));
        assert!(!ok("GET", "/topology/v2/ab/chain?after=1&epoch=1", b"", 1_700_000_001, nonce));
        assert!(!ok("GET", "/topology/v2/ab/chain?after=1&epoch=1", b"", 1_700_000_000, [8; 16]));
    }

    /// A page of 16 items with about 1 MiB of bytes is 2 MiB of hex and must be read in full.
    #[test]
    fn a_read_takes_the_largest_page_the_server_may_send_in_hex() {
        let src = HttpSource::new("https://cp.example", [1; 32], &[7; 32], vec![], [9; 32]).unwrap();
        let req = src.signed_get("/topology/v2/ab/chain?after=0&epoch=1".into());
        let hex_of_a_full_page = 2 * (1 << 20) + 16 * 1024;
        assert!(req.max_body >= hex_of_a_full_page, "{}", req.max_body);
        assert!(req.max_body <= crate::topology::client::MAX_BODY_CEILING);
    }

    #[test]
    fn the_enrolment_matches_what_the_control_plane_checks() {
        let src = HttpSource::new("https://cp.example", [1; 32], &[7; 32], vec![0xAB; 5], [9; 32]).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&src.enrolment_body(&[Enrolment { channel: [3; 32], grant: vec![1, 2, 3] }])).unwrap();
        assert_eq!(body["author_key"], "ab".repeat(5));
        let e = &body["entries"][0];
        assert_eq!((e["channel"].as_str().unwrap(), e["grant"].as_str().unwrap()), ("03".repeat(32).as_str(), "010203"));
        let holder = SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes();
        let noise: [u8; 32] = decode_hex(e["noise_pubkey"].as_str().unwrap()).unwrap().try_into().unwrap();
        let att: [u8; 64] = decode_hex(e["noise_attestation"].as_str().unwrap()).unwrap().try_into().unwrap();
        assert_eq!(noise, [9; 32]);
        // The very check the control plane (and the edge) make: the holder vouches for the Noise key on this channel.
        assert!(ct_common::channel::verify_member_noise_attestation(&ct_common::channel::ChannelId([3; 32]), &holder, &noise, &att));
        assert!(!ct_common::channel::verify_member_noise_attestation(&ct_common::channel::ChannelId([4; 32]), &holder, &noise, &att), "bound to the channel");
        assert!(!ct_common::channel::verify_member_noise_attestation(&ct_common::channel::ChannelId([3; 32]), &holder, &[8; 32], &att), "bound to the key");
    }

    #[test]
    fn a_post_is_signed_over_its_body_and_a_404_is_said_in_words() {
        let src = HttpSource::new("https://cp.example", [1; 32], &[7; 32], vec![], [9; 32]).unwrap();
        let body = src.enrolment_body(&[]);
        let req = src.signed("POST", "/topology/v2/ab/enroll".into(), body.clone());
        let header = req.headers.iter().find(|(k, _)| k == HEADER).map(|(_, v)| v.clone()).unwrap();
        let parts: Vec<&str> = header.split('.').collect();
        let sig = ed25519_dalek::Signature::from_bytes(&decode_hex(parts[4]).unwrap().try_into().unwrap());
        let nonce: [u8; 16] = decode_hex(parts[2]).unwrap().try_into().unwrap();
        let ts: u64 = parts[1].parse().unwrap();
        let vk = SigningKey::from_bytes(&[7; 32]).verifying_key();
        assert!(vk.verify_strict(&holder_signing_bytes("POST", "/topology/v2/ab/enroll", &body, ts, &nonce), &sig).is_ok());
        assert!(vk.verify_strict(&holder_signing_bytes("POST", "/topology/v2/ab/enroll", b"{}", ts, &nonce), &sig).is_err(), "the body is covered");
        let said = crate::topology::client::ServerSaid::default();
        let SourceError::Refused(w) = enrol_error(ClientError::Status { status: 404, said, retry_after: None }) else { panic!() };
        assert!(w.contains("not approved yet"), "{w}");
    }

    #[test]
    fn answers_are_read_as_the_control_plane_writes_them() {
        let c: ChainReply = serde_json::from_str(r#"{"epoch":1,"number":2,"head":"00","items":[{"kind":"checkpoint","number":0,"bytes":"0a"},{"kind":"revision","number":1,"bytes":"0b0c"}],"more":true}"#).unwrap();
        assert!(c.more && c.items.len() == 2);
        let l: LeaseReply = serde_json::from_str(r#"{"epoch":1,"number":2,"head":"00","hint_until":5,"lease":"01","delegation":"02","issuer_renewal":null}"#).unwrap();
        assert!(l.issuer_renewal.is_none());
        let s: SliceReply = serde_json::from_str(r#"{"number":3,"head":"00","slice":null}"#).unwrap();
        assert!(s.slice.is_none() && s.number == 3);
    }

    #[test]
    fn a_403_or_404_is_withholding_and_a_plain_failure_is_an_outage() {
        let said = crate::topology::client::ServerSaid::default();
        assert!(matches!(map_err(ClientError::Status { status: 404, said: said.clone(), retry_after: None }), SourceError::Refused(_)));
        assert!(matches!(map_err(ClientError::Status { status: 403, said: said.clone(), retry_after: None }), SourceError::Refused(_)));
        assert!(matches!(map_err(ClientError::Status { status: 503, said, retry_after: None }), SourceError::Unreachable(_)));
        assert!(matches!(map_err(ClientError::Transport("x".into())), SourceError::Unreachable(_)));
    }
}

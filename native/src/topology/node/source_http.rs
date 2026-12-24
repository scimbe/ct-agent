//! The real [`ChainSource`]: the member-readable routes of the control plane, signed as the
//! holder of this node's place.
//!
//! This is transport only. Whatever comes back goes through [`super::lease::Follower`]; the
//! answers' `fresh`, `head` and `hint_until` fields are not read at all. A 403 or 404 is
//! reported as [`SourceError::Refused`] (withholding, never a verdict about this node).

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

use super::engine::decode_hex;
use super::source::{ChainBatch, ChainSource, LeaseProof, SourceError};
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
}

impl HttpSource {
    /// `base` is the control plane's address from the invitation (HTTPS only, checked by the client).
    pub fn new(base: &str, topology: [u8; 32], holder_seed: &[u8; 32]) -> Result<Self, ClientError> {
        Ok(HttpSource { client: Client::new(base)?, id: hex(&topology), key: SigningKey::from_bytes(holder_seed) })
    }

    fn signed_get(&self, target: String) -> Request {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let nonce: [u8; 16] = rand::random();
        let value = holder_header(&self.key, "GET", &target, &[], ts, nonce);
        Request::get(target).header(HEADER, &value)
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

fn map_err(e: ClientError) -> SourceError {
    match (&e, e.class()) {
        (ClientError::Status { status: 403 | 404, .. }, _) => SourceError::Refused(e.to_string()),
        (_, Class::Transient) => SourceError::Unreachable(e.to_string()),
        (_, _) => SourceError::Unreachable(e.to_string()),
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

//! The browser member of a ct-wrap channel (profile `legacy-forward`, suite `ct-e2e/1`).
//!
//! | module | what it is |
//! |---|---|
//! | [`identity`] | the member's three static keys |
//! | [`session`] | descriptor and grant checks, edge admission, the hybrid handshake, Noise records |
//! | [`mux`] | the initiate side of the channel forward multiplexer with flow control |
//! | [`http1`] | HTTP/1.1 request encoding and response parsing for the service worker |
//! | [`cookies`] | the service worker's cookie jar |
//! | [`vector`] | the known-answer run the shell performs before it handles a key |
//! | [`bindings`] | the JavaScript interface of all of the above |
//!
//! Everything except [`bindings`] is plain Rust without I/O and is tested natively
//! (`cargo test -p ct-agent-wasm`); the cryptography is `ct_common::ctwrap`, unchanged.
//! Nothing here touches the exports of the crate root, which existing pages use.

pub mod bindings;
pub mod cookies;
pub mod http1;
pub mod identity;
pub mod mux;
pub mod session;
pub mod vector;

#[cfg(test)]
mod tests;

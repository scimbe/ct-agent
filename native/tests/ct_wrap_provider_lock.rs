//! G10: the process-wide TLS provider is checked, not assumed.
//!
//! rustls allows one provider install per process. `ct-agent` installs the one with this
//! build's key-exchange policy first thing in `main`; a library user or a later dependency
//! may have installed another. The byte-store client used to call the install and drop its
//! result, and would then have opened TLS on whatever provider was there. This test is its
//! own process (one test, own binary) because the state it sets is process-wide and final.

use ct_agent::wrap::plane::PlaneClient;
use ct_common::channel::ChannelId;

#[test]
fn a_foreign_process_wide_tls_provider_is_refused_not_used() {
    // A provider that is not ours: classical groups only.
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let foreign = rustls::crypto::CryptoProvider { kx_groups: vec![kx_group::X25519], ..default_provider() };
    foreign.install_default().expect("first install in this process");
    assert!(!ct_common::tls_provider::install_default(), "the installed default is not this build's");
    let refused = PlaneClient::new("https://cp.invalid", &ChannelId([7u8; 32])).err().expect("no client on a foreign provider");
    assert!(refused.contains("TLS provider"), "{refused}");
}

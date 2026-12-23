//! rustls config builders on the process's one provider (`ct_common::tls_provider`).
//!
//! `ClientConfig::builder()`, `ServerConfig::builder()` and `builder_with_protocol_versions`
//! take the process-default provider implicitly and are deprecated in rustls 0.23.4x. These
//! take the same provider -- [`ct_common::tls_provider::provider`], the one `install_default`
//! installs, with the post-quantum hybrid group first -- explicitly, and the same protocol
//! versions (rustls's safe defaults unless a list is given). Same offered versions, key
//! exchange groups, and so the same ClientHello as before.

use rustls::{ClientConfig, ConfigBuilder, ServerConfig, SupportedProtocolVersion, WantsVerifier};

// `with_protocol_versions` fails only when the provider has no cipher suite for one of the
// versions asked for. The provider is aws-lc-rs with the "tls12" feature on (Cargo.toml), which
// has suites for TLS 1.2 and 1.3, so every list used here is satisfiable; the unit test below
// builds each of them.

/// `ClientConfig::builder()` on the process provider, safe default protocol versions.
#[allow(clippy::expect_used)]
pub fn client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(ct_common::tls_provider::provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs has suites for the default protocol versions")
}

/// `ServerConfig::builder()` on the process provider, safe default protocol versions.
#[allow(clippy::expect_used)]
pub fn server_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(ct_common::tls_provider::provider())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs has suites for the default protocol versions")
}

/// `ServerConfig::builder_with_protocol_versions(versions)` on the process provider.
#[allow(clippy::expect_used)]
pub fn server_builder_with_versions(versions: &[&'static SupportedProtocolVersion]) -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(ct_common::tls_provider::provider())
        .with_protocol_versions(versions)
        .expect("aws-lc-rs has suites for TLS 1.2 and 1.3")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The builders offer what the deprecated ones did: the provider's groups, in its order.
    #[test]
    fn the_builders_use_the_process_provider() {
        ct_common::tls_provider::install_default();
        let want: Vec<_> = ct_common::tls_provider::provider().kx_groups.iter().map(|g| g.name()).collect();
        let cfg = client_builder().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
        let got: Vec<_> = cfg.crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(got, want);
        assert_eq!(cfg.crypto_provider().kx_groups.first().map(|g| g.name()), Some(rustls::NamedGroup::X25519MLKEM768));
        let _ = (server_builder(), server_builder_with_versions(&[&rustls::version::TLS13]), server_builder_with_versions(&[&rustls::version::TLS12]));
    }
}

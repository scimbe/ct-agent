//! ct-wrap, profile `legacy-forward`: put an existing TCP or UDP service behind a channel
//! whose sessions are end-to-end encrypted with the hybrid suite `ct-e2e/1` (X25519 and
//! ML-KEM-768), without changing the service or its clients.
//!
//! `ct-agent expose` runs next to the service, `ct-agent wrap` next to the client. The
//! cryptography is `ct_common::ctwrap`; this module is everything around it: keys and the
//! redemption journal on disk ([`state`]), the byte store invitations and grants pass through
//! ([`plane`]), the session ([`session`]), the stream multiplexer inside it ([`fwd`]), the
//! target policy ([`policy`]), the local entrances of `wrap` ([`ingress`]), the browser
//! entrance of `expose` ([`web`]) and the two commands ([`cli`]).
//!
//! Nothing in here is reachable from the existing commands: the classic channels, the mesh
//! and the tunnel do not call into this module and keep their suite, grant v1 and wire format.

pub mod cli;
pub mod fwd;
pub mod fwd_wire;
pub mod ingress;
pub mod mcp;
pub mod plane;
pub mod policy;
pub mod release;
mod renew;
pub mod session;
pub mod state;
pub mod web;

#[cfg(test)]
mod e2e_tests;

/// Exit code: the command line or the configuration is wrong.
pub const EXIT_USAGE: i32 = 64;
/// Exit code: the channel refused this member (grant revoked, expired or not issued).
pub const EXIT_REFUSED: i32 = 77;
/// Exit code: a peer or a stored object failed verification (wrong channel id, bad signature,
/// a manifest older than the pinned one, a certificate that is not pinned).
pub const EXIT_VERIFY: i32 = 65;
/// Exit code: the state directory could not be read or written.
pub const EXIT_STATE: i32 = 74;
/// Exit code: the other side or the plane could not be reached.
pub const EXIT_UNAVAILABLE: i32 = 69;

#[cfg(test)]
mod isolation {
    //! The existing commands must not change because this module exists. Two things can be
    //! checked mechanically: no source file outside `wrap/` refers to it (so no classic code
    //! path can reach it), and what it added to shared tables came after what was there.

    use std::path::Path;

    fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "wrap") {
                    sources(&path, out);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn nothing_outside_this_module_calls_into_it() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&src, &mut files);
        assert!(files.len() > 30, "the walk found the crate's sources");
        for file in files {
            let name = file.strip_prefix(&src).unwrap().to_string_lossy().into_owned();
            // The browser strand's compatibility test (`channel_run/ctwrap_web_compat_tests.rs`,
            // compiled under `#[cfg(test)]` only) drives the classic forward engine with the
            // mux of the other crate, `ct_agent_wasm::wrap::mux`. Neither its name nor that
            // path is this module, so both are taken out before the text is searched. What is
            // left is held to the same rule as every other file.
            let text = std::fs::read_to_string(&file).unwrap().replace("ct_agent_wasm::wrap::", "").replace("ctwrap_web_compat_tests", "");
            // Only where that file exists: this check lives in the strand of the native
            // module and holds with and without the browser strand merged in.
            if name == "channel_run/mod.rs" && src.join("channel_run/ctwrap_web_compat_tests.rs").exists() {
                let raw = std::fs::read_to_string(&file).unwrap();
                assert!(raw.contains("#[cfg(test)]\nmod ctwrap_web_compat_tests;"), "the compatibility test is test-only code");
            }
            // The updater (decision 25): a build that pins a hybrid release key installs a
            // release only if its manifest verifies under Ed25519 and ML-DSA-65. For that
            // `self_update.rs` and its submodules call `wrap::release` -- the manifest format,
            // its verification and the key types -- and nothing else of this module, and they
            // name the candidates' version line in version strings (`0.9.0-ctwrap.rc.1`). Both
            // are taken out here; what is left is held to the rule as it was. A build without
            // a pinned hybrid key never calls the verification.
            let text = if name == "self_update.rs" || name.starts_with("self_update/") || name.starts_with("self_update\\") {
                text.replace("crate::wrap::release", "").replace("-ctwrap.", "-candidate.")
            } else {
                text
            };
            let uses = text.matches("wrap::").count() - text.matches("ct_wrap::").count() - text.matches("ctwrap::").count();
            match name.as_str() {
                // The declaration.
                "lib.rs" => assert_eq!(text.matches("pub mod wrap;").count(), 1),
                // The dispatch of the commands, and nothing else: `expose`, `wrap`,
                // `release-manifest`, and the first channel (`channel open|join|call|tools`
                // and `mcp`), which is a channel of this plane with a built-in service.
                "main.rs" => assert_eq!(text.matches("ct_agent::wrap::").count(), 4, "main.rs reaches ct-wrap only through the command dispatch"),
                _ => assert_eq!(uses, 0, "{name} refers to the ct-wrap module"),
            }
            if name != "lib.rs" && name != "main.rs" {
                // Profile mesh-pq (decision 23) is the one other user of the cryptography: the
                // suite for mesh channel sessions and tunnels lives in `mesh_pq.rs`, and the
                // channel session asks `ct_common::ctwrap::mesh` which suite the first frame
                // names. It is off unless a node is configured for it; that an unconfigured
                // node stays on the recorded classic transcript is what the golden test of
                // the mesh plane and `mesh_pq_tests.rs` hold. These files, these modules, and
                // no other: anything else is the rule as it was.
                let allowed: &[&str] = match name.as_str() {
                    "mesh_pq.rs" | "mesh_pq_tests.rs" => &["ctwrap::mesh", "ctwrap::e2e", "ctwrap::mlkem"],
                    "channel_run/session.rs" => &["ctwrap::mesh"],
                    // Signed topologies (AP-15): the keeper signs with the hybrid keys of ct-common
                    // and its requests carry a hybrid signature; the sealed claim key is an
                    // ML-KEM key. The modules of the signed-topology family, no other.
                    n if n.starts_with("topology/") || n.starts_with("topology\\") => &["ctwrap::hybrid_sig", "ctwrap::mlkem", "ctwrap::request"],
                    _ => &[],
                };
                let rest = allowed.iter().fold(text.clone(), |t, module| t.replace(module, ""));
                assert!(!rest.contains("ctwrap"), "{name} uses the ct-wrap cryptography");
                assert!(!text.contains("crate::wrap"), "{name} reaches into the ct-wrap module");
            }
        }
    }

    #[test]
    fn the_event_kinds_that_existed_keep_their_place() {
        // `/metrics` renders `ct_agent_events_total{kind}` in this order; the new kinds are
        // appended, so every existing series keeps its position and name.
        let before = [
            "registered", "registration_failed", "disconnected", "transport_switch", "fallback_exhausted",
            "direct_refused", "direct_legacy_served", "channel_session", "bridge_call", "manifest_install",
            "manifest_plan", "update_check", "update_applied", "credential_degraded", "doctor_sandbox",
            "origin_tls_terminated", "ssh_owner_auth_refused", "forward_refused", "forward_open", "forward_close",
            "local_auth_link",
        ];
        assert_eq!(&crate::events::KINDS[..before.len()], &before[..]);
        assert_eq!(&crate::events::KINDS[before.len()..], &["pq_e2e_established", "pq_refused", "wrap_stream"]);
    }
}

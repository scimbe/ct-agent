//! AP-15: confirming and signing a plan.
//!
//! Empty on purpose (AP-14 scaffold). The package named above replaces the body of [`run`] and
//! sets `available: true` on the entries of [`COMMANDS`] it finishes; nothing outside this
//! module changes (see the module documentation of `topology`).

use super::{Group, Spec};

/// The commands this module answers for.
pub const COMMANDS: &[Spec] = &[
    Spec { group: Group::Topology, name: "approve", summary: "Confirm and sign a submitted plan", available: true },
];

/// Run `command` of `group` with the arguments after it; returns the exit code.
pub async fn run(group: Group, command: &str, args: &[String]) -> i32 {
    super::keeper::cli::run(group, command, args).await
}

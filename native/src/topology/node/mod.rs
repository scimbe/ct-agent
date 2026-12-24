//! AP-16: the node (joining, and running the channel processes of this machine).
//!
//! Empty on purpose (AP-14 scaffold). The package named above replaces the body of [`run`] and
//! sets `available: true` on the entries of [`COMMANDS`] it finishes; nothing outside this
//! module changes (see the module documentation of `topology`).

use super::{not_available, Group, Spec};

/// The commands this module answers for.
pub const COMMANDS: &[Spec] = &[
    Spec { group: Group::Topology, name: "join", summary: "Join this machine to a topology", available: false },
    Spec { group: Group::Node, name: "run", summary: "Run this machine's channel processes", available: false },
];

/// Run `command` of `group` with the arguments after it; returns the exit code.
pub async fn run(group: Group, command: &str, _args: &[String]) -> i32 {
    not_available(group, command)
}

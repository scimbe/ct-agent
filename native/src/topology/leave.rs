//! AP-19: leaving a topology.
//!
//! Empty on purpose (AP-14 scaffold). The package named above replaces the body of [`run`] and
//! sets `available: true` on the entries of [`COMMANDS`] it finishes; nothing outside this
//! module changes (see the module documentation of `topology`).

use super::{not_available, Group, Spec};

/// The commands this module answers for.
pub const COMMANDS: &[Spec] = &[
    Spec { group: Group::Topology, name: "leave", summary: "Leave a topology", available: false },
    Spec { group: Group::Node, name: "leave", summary: "Leave a topology and remove its local material", available: false },
];

/// Run `command` of `group` with the arguments after it; returns the exit code.
pub async fn run(group: Group, command: &str, _args: &[String]) -> i32 {
    not_available(group, command)
}

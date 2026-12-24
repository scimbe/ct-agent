//! AP-15: the keeper (planning, signing, renewal, re-pairing, rollback, retirement).
//!
//! Empty on purpose (AP-14 scaffold). The package named above replaces the body of [`run`] and
//! sets `available: true` on the entries of [`COMMANDS`] it finishes; nothing outside this
//! module changes (see the module documentation of `topology`).

use super::{not_available, Group, Spec};

pub mod backup;
pub mod build;
pub mod core;
pub mod diff;
pub mod provider;
pub mod state;
#[cfg(test)]
mod tests;

/// The commands this module answers for.
pub const COMMANDS: &[Spec] = &[
    Spec { group: Group::Topology, name: "init", summary: "Create the keeper keys and a topology", available: false },
    Spec { group: Group::Topology, name: "keeper", summary: "Run the keeper", available: false },
    Spec { group: Group::Topology, name: "plan", summary: "Show what a change would do", available: false },
    Spec { group: Group::Topology, name: "rebind", summary: "Re-pair a place with another machine", available: false },
    Spec { group: Group::Topology, name: "rollback", summary: "Return to an earlier state as a new revision", available: false },
    Spec { group: Group::Topology, name: "retire", summary: "Retire a topology", available: false },
];

/// Run `command` of `group` with the arguments after it; returns the exit code.
pub async fn run(group: Group, command: &str, _args: &[String]) -> i32 {
    not_available(group, command)
}

//! Signed topologies in the agent: the `ct-agent topology …` and `ct-agent node …` commands.
//!
//! **Preview.** Nothing here is usable yet. This package (AP-14) is the scaffold: the command
//! table, the key files ([`keys`]), the control-plane client ([`client`]) and one empty module
//! per later package. Every command answers; one that is not built yet says so on stderr and
//! exits with [`EXIT_NOT_AVAILABLE`].
//!
//! # How the later packages plug in
//!
//! `main.rs` calls [`topology_command`] and [`node_command`] and nothing else, and this file
//! lists the modules below once. A package that builds a command edits **only its own module**:
//! it replaces the body of that module's `run`, sets `available: true` on the [`Spec`] it
//! finished (the table test then stops expecting "not available yet" for it), and may add
//! sub-modules. It does not touch this file or `main.rs`.
//!
//! | module | package | commands (reserved names) |
//! |---|---|---|
//! | [`keeper`] | AP-15 | `topology init`, `keeper`, `plan`, `rebind`, `rollback`, `retire` |
//! | [`approve`] | AP-15 | `topology approve` |
//! | [`codes`] | AP-15 | `topology codes` |
//! | [`backup`] | AP-15 | `topology backup` |
//! | [`node`] | AP-16 | `topology join`, `node run` |
//! | [`consent`] | AP-19 | `node accept` |
//! | [`leave`] | AP-19 | `topology leave`, `node leave` |
//! | [`ui`] | AP-20 | `topology ui` |
//! | [`observe`], [`report`] | AP-22 | `topology observe`, `topology report` |
//!
//! A module's `run(group, command, args)` gets the family and the command name (a module may own
//! several, and `leave` exists in both families) and the arguments after it, and returns the
//! process exit code. Exit codes of this family:
//! `0` done, `1` usage error or failure (as the other subcommands of this binary),
//! [`EXIT_NOT_AVAILABLE`] not built yet. Never `77`: the supervisor treats that as final.
//!
//! What may be said in help text: nothing about what a provider can or cannot see or do. Those
//! sentences are a fixed list (`docs/security/topology-claims.md` of CADS-Tunnel) with a work
//! package each, and none of them starts at this one.

pub mod approve;
pub mod backup;
pub mod client;
pub mod codes;
pub mod consent;
pub mod keeper;
pub mod keys;
pub mod leave;
pub mod messages;
pub mod node;
pub mod observe;
pub mod report;
pub mod ui;

/// Exit code of a command that is listed but not built yet (`EX_UNAVAILABLE`, sysexits). Not 1,
/// so a script can tell "wrong arguments" from "not there yet", and not 2 or 3, which the
/// planned `plan` and `test` commands use for their own verdicts.
pub const EXIT_NOT_AVAILABLE: i32 = 69;

/// Exit code of a usage error: the same `1` the other subcommands of this binary use.
pub const EXIT_USAGE: i32 = 1;

/// The two command families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// `ct-agent topology <command>`.
    Topology,
    /// `ct-agent node <command>`.
    Node,
}

impl Group {
    fn word(self) -> &'static str {
        match self {
            Group::Topology => "topology",
            Group::Node => "node",
        }
    }
}

/// One command of the table. A module lists its own in `COMMANDS`.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    /// The family.
    pub group: Group,
    /// The word after the family (`ct-agent topology <name>`).
    pub name: &'static str,
    /// One line for the help.
    pub summary: &'static str,
    /// `false` while the command only says that it is not built yet.
    pub available: bool,
}

#[derive(Clone, Copy, Debug)]
enum Owner {
    Keeper,
    Approve,
    Codes,
    Backup,
    Node,
    Consent,
    Leave,
    Ui,
    Observe,
    Report,
}

/// Every command, by the module that answers for it. The only list.
const TABLE: &[(Owner, &[Spec])] = &[
    (Owner::Keeper, keeper::COMMANDS),
    (Owner::Approve, approve::COMMANDS),
    (Owner::Codes, codes::COMMANDS),
    (Owner::Backup, backup::COMMANDS),
    (Owner::Node, node::COMMANDS),
    (Owner::Consent, consent::COMMANDS),
    (Owner::Leave, leave::COMMANDS),
    (Owner::Ui, ui::COMMANDS),
    (Owner::Observe, observe::COMMANDS),
    (Owner::Report, report::COMMANDS),
];

/// Every command of `group`, in table order.
pub fn specs(group: Group) -> impl Iterator<Item = &'static Spec> {
    TABLE.iter().flat_map(|(_, specs)| specs.iter()).filter(move |s| s.group == group)
}

async fn run_owner(owner: Owner, group: Group, command: &str, args: &[String]) -> i32 {
    match owner {
        Owner::Keeper => keeper::run(group, command, args).await,
        Owner::Approve => approve::run(group, command, args).await,
        Owner::Codes => codes::run(group, command, args).await,
        Owner::Backup => backup::run(group, command, args).await,
        Owner::Node => node::run(group, command, args).await,
        Owner::Consent => consent::run(group, command, args).await,
        Owner::Leave => leave::run(group, command, args).await,
        Owner::Ui => ui::run(group, command, args).await,
        Owner::Observe => observe::run(group, command, args).await,
        Owner::Report => report::run(group, command, args).await,
    }
}

/// What a command that is not built yet does: say so plainly on stderr, change nothing, and
/// return [`EXIT_NOT_AVAILABLE`]. A module's stub is this call.
pub fn not_available(group: Group, command: &str) -> i32 {
    eprintln!("ct-agent {} {command}: not available yet (preview). Nothing was done.", group.word());
    EXIT_NOT_AVAILABLE
}

/// The help of one family (`ct-agent topology --help`).
pub fn help(group: Group) -> String {
    let (title, tail) = match group {
        Group::Topology => ("ct-agent topology <command>   (preview)", "Signed topologies."),
        Group::Node => ("ct-agent node <command>   (preview)", "Running a machine that is part of a signed topology."),
    };
    let mut out = format!("{title}\n\n{tail} Preview: the commands below are listed so that they answer, but\nthe ones marked \"not available yet\" do nothing.\n\nCOMMANDS:\n");
    for spec in specs(group) {
        let mark = if spec.available { "" } else { "  [not available yet]" };
        out.push_str(&format!("    {:<10}{}{mark}\n", spec.name, spec.summary));
    }
    out.push_str("\nEach command takes -h/--help.\n");
    out
}

fn command_help(spec: &Spec) -> String {
    let mut out = format!("ct-agent {} {} (preview)\n\n{}\n", spec.group.word(), spec.name, spec.summary);
    if !spec.available {
        out.push_str("\nNot available yet: this command is reserved and does nothing.\n");
    }
    if spec.available {
        if let Some(extra) = keeper::cli::help_text(spec.group, spec.name) {
            out.push_str(&extra);
        }
    }
    out
}

async fn dispatch(group: Group, args: &[String]) -> i32 {
    let first = args.first().map(String::as_str);
    match first {
        Some("-h") | Some("--help") | Some("help") => {
            print!("{}", help(group));
            0
        }
        None => {
            eprint!("ct-agent: `{}` requires a command\n\n{}", group.word(), help(group));
            EXIT_USAGE
        }
        Some(name) => {
            let found = TABLE.iter().find_map(|(owner, specs)| specs.iter().find(|s| s.group == group && s.name == name).map(|s| (*owner, s)));
            let Some((owner, spec)) = found else {
                eprint!("ct-agent: unrecognized {} command '{name}'\n\n{}", group.word(), help(group));
                return EXIT_USAGE;
            };
            let rest = &args[1..];
            if rest.iter().any(|a| a == "-h" || a == "--help") {
                print!("{}", command_help(spec));
                return 0;
            }
            run_owner(owner, group, name, rest).await
        }
    }
}

/// `ct-agent topology …`: `args` is everything after the word `topology`. Returns the exit code.
pub async fn topology_command(args: &[String]) -> i32 {
    dispatch(Group::Topology, args).await
}

/// `ct-agent node …`: `args` is everything after the word `node`. Returns the exit code.
pub async fn node_command(args: &[String]) -> i32 {
    dispatch(Group::Node, args).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<&'static Spec> {
        specs(Group::Topology).chain(specs(Group::Node)).collect()
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_table_has_no_name_twice_and_every_name_is_plain() {
        let mut seen = std::collections::BTreeSet::new();
        for s in all() {
            assert!(seen.insert((s.group.word(), s.name)), "{} {} is listed twice", s.group.word(), s.name);
            assert!(!s.name.is_empty() && s.name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'), "{:?}", s.name);
            assert!(!s.summary.is_empty() && s.summary.len() <= 80, "{:?}", s.summary);
        }
        assert!(specs(Group::Topology).count() > 0 && specs(Group::Node).count() > 0);
    }

    /// Acceptance: every command answers, and one that is not built says so and fails.
    #[tokio::test]
    async fn every_unfinished_command_says_so_and_exits_non_zero() {
        for s in all().into_iter().filter(|s| !s.available) {
            let group = s.group;
            let code = dispatch(group, &args(&[s.name])).await;
            assert_eq!(code, EXIT_NOT_AVAILABLE, "{} {}", group.word(), s.name);
            // Arguments do not change that, and nothing is parsed from them.
            let code = dispatch(group, &args(&[s.name, "--some-flag", "value", "-"])).await;
            assert_eq!(code, EXIT_NOT_AVAILABLE, "{} {} with arguments", group.word(), s.name);
        }
    }

    #[tokio::test]
    async fn every_command_answers_its_help_with_exit_zero_and_a_plain_statement() {
        for s in all() {
            assert_eq!(dispatch(s.group, &args(&[s.name, "--help"])).await, 0, "{}", s.name);
            let text = command_help(s);
            assert!(text.contains(s.name) && text.contains("(preview)"), "{text}");
            assert_eq!(text.contains("Not available yet"), !s.available, "{text}");
        }
    }

    #[tokio::test]
    async fn an_unknown_or_missing_command_is_a_usage_error_not_a_start_of_something_else() {
        for group in [Group::Topology, Group::Node] {
            assert_eq!(dispatch(group, &[]).await, EXIT_USAGE);
            assert_eq!(dispatch(group, &args(&["no-such-command"])).await, EXIT_USAGE);
            // A command of the other family is unknown here.
            let other = if group == Group::Topology { Group::Node } else { Group::Topology };
            let foreign = specs(other).find(|s| !specs(group).any(|t| t.name == s.name)).map(|s| s.name);
            if let Some(name) = foreign {
                assert_eq!(dispatch(group, &args(&[name])).await, EXIT_USAGE, "{name}");
            }
            assert_eq!(dispatch(group, &args(&["--help"])).await, 0);
            assert_eq!(dispatch(group, &args(&["help"])).await, 0);
        }
    }

    #[test]
    fn exit_codes_avoid_the_ones_that_mean_something_else() {
        // 77: final for the supervisor; 2 and 3: planned verdicts of `plan` and `test`.
        for code in [EXIT_NOT_AVAILABLE, EXIT_USAGE] {
            assert!(![77, 2, 3].contains(&code));
        }
        assert_ne!(EXIT_NOT_AVAILABLE, EXIT_USAGE);
    }

    /// The help says nothing about what a provider sees or can do (the sentences of the claims
    /// list start at later packages), and no security promise at all.
    #[test]
    fn the_help_makes_no_claim_about_the_provider_or_about_security() {
        let mut text = help(Group::Topology) + &help(Group::Node);
        for s in all() {
            text.push_str(&command_help(s));
        }
        let text = text.to_lowercase();
        for word in ["provider", "anbieter", "zero-knowledge", "zero knowledge", "cannot read", "blind", "secure", "private", "encrypted", "post-quantum", "removed machine"] {
            assert!(!text.contains(word), "the help mentions {word:?}");
        }
        assert!(text.contains("preview"));
    }
}
